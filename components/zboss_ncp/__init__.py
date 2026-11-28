"""ZBOSS NCP Zigbee coordinator (tostmann/esp-coordinator) as an ESPHome component.

The coordinator firmware runs unchanged in spirit as an ESP-IDF component
(``zboss_ncp_idf/``); ESPHome brings the network (WiFi, Ethernet, WireGuard), OTA,
logging and the native API. Zigbee2MQTT (``adapter: zboss``) or ZHA
(``zigpy-zboss``) connect to the NCP over TCP.
"""

from pathlib import Path

from esphome import pins
import esphome.codegen as cg
from esphome.components import binary_sensor, sensor, socket, text_sensor
from esphome.components.esp32 import (
    VARIANT_ESP32C5,
    VARIANT_ESP32C6,
    add_idf_component,
    add_idf_sdkconfig_option,
    add_partition,
    include_builtin_idf_component,
    only_on_variant,
    require_mbedtls_ecp,
    require_mbedtls_tls_extras,
    require_vfs_select,
)
import esphome.config_validation as cv
from esphome.const import (
    CONF_AP,
    CONF_BRIGHTNESS,
    CONF_CHANNEL,
    CONF_COLOR,
    CONF_COLOR_MODE,
    CONF_COLOR_TEMPERATURE,
    CONF_COUNT,
    CONF_DURATION,
    CONF_EFFECT,
    CONF_ID,
    CONF_MODE,
    CONF_NAME,
    CONF_PORT,
    CONF_RX_PIN,
    CONF_TRANSITION_LENGTH,
    CONF_TX_PIN,
    CONF_UART_ID,
    CONF_VALUE,
    CONF_WIFI,
    ENTITY_CATEGORY_DIAGNOSTIC,
    STATE_CLASS_MEASUREMENT,
)
from esphome.core import CORE, CoroPriority, coroutine_with_priority
import esphome.final_validate as fv

CODEOWNERS = ["@whulshof"]
DEPENDENCIES = ["network"]
AUTO_LOAD = ["sensor", "binary_sensor", "text_sensor"]
CONFLICTS_WITH = ["zigbee", "openthread"]

CONF_ALLOWED_IPS = "allowed_ips"
CONF_UART = "uart"
CONF_BAUD_RATE = "baud_rate"
CONF_EXTERNAL_ANTENNA = "external_antenna"
CONF_PAN_ID = "pan_id"
CONF_EXT_PAN_ID = "extended_pan_id"
CONF_HOST_CONNECTED = "host_connected"
CONF_NETWORK_LOST = "network_lost"
CONF_SAFE_MODE = "safe_mode"
CONF_FIRMWARE_VERSION = "firmware_version"
CONF_OFFLINE_RULES = "offline_rules"
CONF_TRIGGER = "trigger"
CONF_TARGETS = "targets"
CONF_DEVICE = "device"
CONF_ENDPOINT = "endpoint"
CONF_WHEN = "when"
CONF_OFF_DELAY = "off_delay"
CONF_DP = "dp"
CONF_CLUSTER = "cluster"
CONF_ATTRIBUTE = "attribute"
CONF_COMMAND = "command"
CONF_MASK = "mask"
CONF_EVENT = "event"
CONF_ACTION = "action"
CONF_BIT = "bit"
CONF_BLINK = "blink"
CONF_ON_TIME = "on_time"
CONF_OFF_TIME = "off_time"
CONF_TUYA_DP = "tuya_dp"

# zboss_ncp_trigger_t / zboss_ncp_mode_t / zboss_ncp_color_t in zboss_ncp_api.h
TRIGGER_TUYA_DP = 0
TRIGGER_ATTRIBUTE = 1
TRIGGER_COMMAND = 2
RULE_MODES = {"until": 0, "for": 1, "toggle": 2, "on": 3, "off": 4, "blink": 5, "effect": 6}
COLOR_XY = 1
COLOR_TEMP = 2
COLOR_HS = 3
MAX_RULES = 16
MAX_RULE_TARGETS = 8

# Identify cluster "trigger effect" ids.
EFFECTS = {"blink": 0x00, "breathe": 0x01, "okay": 0x02, "channel_change": 0x0B}

# Z2M action names -> value in the frame.
TUYA_BUTTON_ACTIONS = {"single": 0, "double": 1, "hold": 2, "long": 2}
AQARA_BUTTON_ACTIONS = {"hold": 0, "long": 0, "single": 1, "double": 2, "triple": 3, "release": 255}


def ieee_address(value):
    """IEEE address as Z2M shows it (0x00158d0001a2b3c4) or colon-separated."""
    value = cv.string_strict(value).strip().lower().replace(":", "").replace("-", "")
    if value.startswith("0x"):
        value = value[2:]
    if len(value) != 16:
        raise cv.Invalid("IEEE address must have 16 hex digits, e.g. 0x00158d0001a2b3c4")
    try:
        return int(value, 16)
    except ValueError as err:
        raise cv.Invalid(f"Invalid IEEE address: {value}") from err


SOURCE_SCHEMA = cv.Schema(
    {
        cv.Required(CONF_DEVICE): ieee_address,
        cv.Optional(CONF_ENDPOINT, default=0): cv.int_range(min=0, max=240),  # 0 = any
    }
)

TRIGGER_TYPES = {
    # Any Tuya datapoint (TS0601 sensors, Tuya scene buttons).
    "tuya_dp": SOURCE_SCHEMA.extend(
        {
            cv.Required(CONF_DP): cv.int_range(min=1, max=255),
            cv.Optional(CONF_VALUE): cv.uint32_t,
            cv.Optional(CONF_EVENT, default=False): cv.boolean,
        }
    ),
    # Any ZCL attribute report / read response.
    "attribute": SOURCE_SCHEMA.extend(
        {
            cv.Required(CONF_CLUSTER): cv.hex_uint16_t,
            cv.Required(CONF_ATTRIBUTE): cv.hex_uint16_t,
            cv.Optional(CONF_VALUE): cv.uint32_t,
            cv.Optional(CONF_MASK, default=0xFFFFFFFF): cv.hex_uint32_t,
            cv.Optional(CONF_EVENT, default=False): cv.boolean,
        }
    ),
    # Any cluster-specific ZCL command sent to the coordinator; value = payload (LE).
    "command": SOURCE_SCHEMA.extend(
        {
            cv.Required(CONF_CLUSTER): cv.hex_uint16_t,
            cv.Required(CONF_COMMAND): cv.hex_uint8_t,
            cv.Optional(CONF_VALUE): cv.uint32_t,
            cv.Optional(CONF_MASK, default=0xFFFFFFFF): cv.hex_uint32_t,
            cv.Optional(CONF_EVENT, default=True): cv.boolean,
        }
    ),
    # Occupancy sensing cluster (PIR / mmWave sensors with standard ZCL).
    "occupancy": SOURCE_SCHEMA,
    # IAS zone alarm (motion, contact = open, water leak, smoke).
    "ias_zone": SOURCE_SCHEMA.extend(
        {cv.Optional(CONF_BIT, default=0): cv.int_range(min=0, max=15)}
    ),
    # On/Off state of another device (e.g. a wall switch).
    "on_off": SOURCE_SCHEMA,
    # Tuya TS004x scene buttons (On/Off cluster command 0xFD).
    "tuya_button": SOURCE_SCHEMA.extend(
        {cv.Required(CONF_ACTION): cv.one_of(*TUYA_BUTTON_ACTIONS, lower=True)}
    ),
    # Aqara buttons (multistate input presentValue).
    "aqara_button": SOURCE_SCHEMA.extend(
        {cv.Required(CONF_ACTION): cv.one_of(*AQARA_BUTTON_ACTIONS, lower=True)}
    ),
}


def _resolve_trigger(kind, conf):
    """Map a trigger (preset or raw) to the NCP's primitive form."""
    t = {
        "source": conf[CONF_DEVICE],
        "endpoint": conf[CONF_ENDPOINT],
        "has_value": True,
        "mask": 0xFFFFFFFF,
        "event": False,
    }
    if kind == "tuya_dp":
        t.update(kind=TRIGGER_TUYA_DP, cluster=0xEF00, id=conf[CONF_DP], event=conf[CONF_EVENT])
    elif kind == "attribute":
        t.update(kind=TRIGGER_ATTRIBUTE, cluster=conf[CONF_CLUSTER], id=conf[CONF_ATTRIBUTE],
                 mask=conf[CONF_MASK], event=conf[CONF_EVENT])
    elif kind == "command":
        t.update(kind=TRIGGER_COMMAND, cluster=conf[CONF_CLUSTER], id=conf[CONF_COMMAND],
                 mask=conf[CONF_MASK], event=conf[CONF_EVENT])
    elif kind == "occupancy":
        t.update(kind=TRIGGER_ATTRIBUTE, cluster=0x0406, id=0x0000, value=1, mask=0x01)
    elif kind == "ias_zone":
        bit = 1 << conf[CONF_BIT]
        t.update(kind=TRIGGER_COMMAND, cluster=0x0500, id=0x00, value=bit, mask=bit)
    elif kind == "on_off":
        t.update(kind=TRIGGER_ATTRIBUTE, cluster=0x0006, id=0x0000, value=1, mask=0x01)
    elif kind == "tuya_button":
        t.update(kind=TRIGGER_COMMAND, cluster=0x0006, id=0xFD,
                 value=TUYA_BUTTON_ACTIONS[conf[CONF_ACTION]], mask=0xFF, event=True)
    elif kind == "aqara_button":
        t.update(kind=TRIGGER_ATTRIBUTE, cluster=0x0012, id=0x0055,
                 value=AQARA_BUTTON_ACTIONS[conf[CONF_ACTION]], mask=0xFFFF, event=True)
    if "value" not in t:
        if CONF_VALUE in conf:
            t["value"] = conf[CONF_VALUE]
        else:
            t["value"] = 0
            t["has_value"] = False
    return t


def rgb_color(value):
    """'#ff8800', 'ff8800' or [255, 136, 0] -> (r, g, b)."""
    if isinstance(value, list):
        if len(value) != 3:
            raise cv.Invalid("color needs 3 values [r, g, b]")
        rgb = tuple(cv.int_range(min=0, max=255)(v) for v in value)
    else:
        s = cv.string_strict(value).strip().lstrip("#")
        if len(s) != 6:
            raise cv.Invalid("color must be '#RRGGBB' or [r, g, b]")
        try:
            rgb = tuple(int(s[i : i + 2], 16) for i in (0, 2, 4))
        except ValueError as err:
            raise cv.Invalid(f"Invalid color: {value}") from err
    if not any(rgb):
        raise cv.Invalid("color can't be black; use mode 'off' or a lower brightness")
    return rgb


def _rgb_to_xy(rgb):
    def lin(c):
        c /= 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(c) for c in rgb)
    x = r * 0.4124 + g * 0.3576 + b * 0.1805
    y = r * 0.2126 + g * 0.7152 + b * 0.0722
    z = r * 0.0193 + g * 0.1192 + b * 0.9505
    s = x + y + z
    return tuple(min(0xFEFF, round(v / s * 65536)) for v in (x, y))


def _rgb_to_hs(rgb):
    import colorsys

    h, s, _ = colorsys.rgb_to_hsv(*(c / 255 for c in rgb))
    return round(h * 254), round(s * 254)


def _light_args(rule):
    """(level, color_mode, color_a, color_b, transition_ds), or None."""
    if not any(k in rule for k in (CONF_BRIGHTNESS, CONF_COLOR, CONF_COLOR_TEMPERATURE, CONF_TRANSITION_LENGTH)):
        return None
    level = 0
    if CONF_BRIGHTNESS in rule:
        level = max(1, min(254, round(rule[CONF_BRIGHTNESS] * 254)))
    mode, a, b = 0, 0, 0
    if CONF_COLOR in rule:
        if rule[CONF_COLOR_MODE] == "hs":
            mode, (a, b) = COLOR_HS, _rgb_to_hs(rule[CONF_COLOR])
        else:
            mode, (a, b) = COLOR_XY, _rgb_to_xy(rule[CONF_COLOR])
    elif CONF_COLOR_TEMPERATURE in rule:
        mode, a = COLOR_TEMP, max(1, min(0xFEFF, round(rule[CONF_COLOR_TEMPERATURE])))
    transition = round(rule.get(CONF_TRANSITION_LENGTH, cv.TimePeriod(milliseconds=0)).total_milliseconds / 100)
    return level, mode, a, b, transition


BLINK_SCHEMA = cv.Schema(
    {
        cv.Optional(CONF_COUNT, default=3): cv.int_range(min=1, max=100),
        cv.Optional(CONF_ON_TIME, default="500ms"): cv.All(
            cv.positive_time_period_milliseconds,
            cv.Range(min=cv.TimePeriod(milliseconds=100), max=cv.TimePeriod(seconds=60)),
        ),
        cv.Optional(CONF_OFF_TIME, default="500ms"): cv.All(
            cv.positive_time_period_milliseconds,
            cv.Range(min=cv.TimePeriod(milliseconds=100), max=cv.TimePeriod(seconds=60)),
        ),
    }
)


def _target(value):
    if not isinstance(value, dict):
        value = {CONF_DEVICE: value}
    return cv.Schema(
        {
            cv.Required(CONF_DEVICE): ieee_address,
            cv.Optional(CONF_ENDPOINT, default=1): cv.int_range(min=1, max=240),
            # A Tuya bool datapoint (e.g. a sensor's LED indicator) instead of a light.
            cv.Optional(CONF_TUYA_DP): cv.int_range(min=1, max=255),
        }
    )(value)


def _validate_rule(rule):
    kind, conf = next(iter(rule[CONF_TRIGGER].items()))
    trig = _resolve_trigger(kind, conf)
    mode = rule[CONF_MODE]
    if trig["event"] and mode == "until":
        raise cv.Invalid(f"mode 'until' needs a state trigger; '{kind}' gives events")
    if not trig["event"] and not trig["has_value"]:
        raise cv.Invalid("a state trigger needs 'value' (the active value), or set 'event: true'")
    if mode == "for" and CONF_DURATION not in rule:
        raise cv.Invalid("mode 'for' needs 'duration'")
    if CONF_DURATION in rule and mode != "for":
        raise cv.Invalid("'duration' is only for mode 'for'")
    if CONF_OFF_DELAY in rule and mode != "until":
        raise cv.Invalid("'off_delay' is only for mode 'until'")
    light_keys = [k for k in (CONF_BRIGHTNESS, CONF_COLOR, CONF_COLOR_TEMPERATURE, CONF_TRANSITION_LENGTH) if k in rule]
    if light_keys and mode in ("off", "effect"):
        raise cv.Invalid(f"'{light_keys[0]}' does nothing with mode '{mode}'")
    if CONF_COLOR in rule and CONF_COLOR_TEMPERATURE in rule:
        raise cv.Invalid("use either 'color' or 'color_temperature'")
    if CONF_COLOR_MODE in rule and CONF_COLOR not in rule:
        raise cv.Invalid("'color_mode' needs 'color'")
    if CONF_BLINK in rule and mode != "blink":
        raise cv.Invalid("'blink' is only for mode 'blink'")
    if mode == "blink" and CONF_BLINK not in rule:
        rule[CONF_BLINK] = BLINK_SCHEMA({})
    if (CONF_EFFECT in rule) != (mode == "effect"):
        raise cv.Invalid("mode 'effect' needs 'effect', and 'effect' is only for mode 'effect'")
    if mode == "effect" and any(CONF_TUYA_DP in t for t in rule[CONF_TARGETS]):
        raise cv.Invalid("mode 'effect' can't target a Tuya datapoint")
    rule.setdefault(CONF_COLOR_MODE, "xy")
    return rule


OFFLINE_RULE_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.Optional(CONF_NAME): cv.string_strict,
            cv.Required(CONF_TRIGGER): cv.All(
                cv.Schema({cv.Optional(k): v for k, v in TRIGGER_TYPES.items()}),
                cv.has_exactly_one_key(*TRIGGER_TYPES),
            ),
            cv.Required(CONF_MODE): cv.one_of(*RULE_MODES, lower=True),
            cv.Optional(CONF_DURATION): cv.All(
                cv.positive_time_period_milliseconds,
                cv.Range(min=cv.TimePeriod(milliseconds=1), max=cv.TimePeriod(days=7)),
            ),
            cv.Optional(CONF_OFF_DELAY): cv.All(
                cv.positive_time_period_milliseconds,
                cv.Range(max=cv.TimePeriod(days=7)),
            ),
            cv.Optional(CONF_WHEN, default="offline"): cv.one_of("offline", "always", lower=True),
            cv.Optional(CONF_BRIGHTNESS): cv.All(cv.percentage, cv.Range(min=0.001)),
            cv.Optional(CONF_COLOR): rgb_color,
            cv.Optional(CONF_COLOR_MODE): cv.one_of("xy", "hs", lower=True),
            cv.Optional(CONF_COLOR_TEMPERATURE): cv.color_temperature,
            cv.Optional(CONF_TRANSITION_LENGTH): cv.All(
                cv.positive_time_period_milliseconds, cv.Range(max=cv.TimePeriod(seconds=6000))
            ),
            cv.Optional(CONF_BLINK): BLINK_SCHEMA,
            cv.Optional(CONF_EFFECT): cv.one_of(*EFFECTS, lower=True),
            cv.Required(CONF_TARGETS): cv.All(
                cv.ensure_list(_target), cv.Length(min=1, max=MAX_RULE_TARGETS)
            ),
        }
    ),
    _validate_rule,
)

zboss_ncp_ns = cg.esphome_ns.namespace("zboss_ncp")
ZbossNcpComponent = zboss_ncp_ns.class_(
    "ZbossNcpComponent", cg.PollingComponent
)

NCP_IDF_PATH = Path(__file__).parent / "zboss_ncp_idf"

UART_SCHEMA = cv.Schema(
    {
        cv.Required(CONF_TX_PIN): pins.internal_gpio_output_pin_number,
        cv.Required(CONF_RX_PIN): pins.internal_gpio_input_pin_number,
        cv.Optional(CONF_BAUD_RATE, default=115200): cv.positive_int,
    }
)

CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(ZbossNcpComponent),
            cv.Optional(CONF_PORT, default=6638): cv.port,
            # Only these hosts/networks may open the NCP port (e.g. the
            # WireGuard peer). Empty = anyone who reaches the port.
            cv.Optional(CONF_ALLOWED_IPS, default=[]): cv.ensure_list(
                cv.ipv4network
            ),
            # Extra NCP host link on UART1, next to TCP (e.g. a Pi header).
            cv.Optional(CONF_UART): UART_SCHEMA,
            # Seeed XIAO ESP32-C6: external U.FL antenna (GPIO3/GPIO14).
            cv.Optional(CONF_EXTERNAL_ANTENNA, default=False): cv.boolean,
            cv.Optional(CONF_CHANNEL): sensor.sensor_schema(
                accuracy_decimals=0,
                icon="mdi:zigbee",
                state_class=STATE_CLASS_MEASUREMENT,
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_PAN_ID): text_sensor.text_sensor_schema(
                icon="mdi:zigbee", entity_category=ENTITY_CATEGORY_DIAGNOSTIC
            ),
            cv.Optional(CONF_EXT_PAN_ID): text_sensor.text_sensor_schema(
                icon="mdi:zigbee", entity_category=ENTITY_CATEGORY_DIAGNOSTIC
            ),
            cv.Optional(CONF_FIRMWARE_VERSION): text_sensor.text_sensor_schema(
                icon="mdi:chip", entity_category=ENTITY_CATEGORY_DIAGNOSTIC
            ),
            cv.Optional(CONF_HOST_CONNECTED): binary_sensor.binary_sensor_schema(
                device_class="connectivity",
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            ),
            cv.Optional(CONF_NETWORK_LOST): binary_sensor.binary_sensor_schema(
                device_class="problem", entity_category=ENTITY_CATEGORY_DIAGNOSTIC
            ),
            cv.Optional(CONF_SAFE_MODE): binary_sensor.binary_sensor_schema(
                device_class="problem", entity_category=ENTITY_CATEGORY_DIAGNOSTIC
            ),
            # Automations the NCP runs itself, e.g. while the WireGuard
            # tunnel (and with it Z2M/ZHA) is down. See README.
            cv.Optional(CONF_OFFLINE_RULES): cv.All(
                cv.ensure_list(OFFLINE_RULE_SCHEMA), cv.Length(max=MAX_RULES)
            ),
        }
    ).extend(cv.polling_component_schema("10s")),
    cv.only_on_esp32,
    only_on_variant(supported=[VARIANT_ESP32C6, VARIANT_ESP32C5]),
    # The NCP's TCP server: one listener, the active host and a pending one
    # (a reconnecting host is accepted next to a half-open old session).
    # ESPHome sizes lwIP's socket pool from these registrations.
    socket.consume_sockets(2, "zboss_ncp"),
    socket.consume_sockets(1, "zboss_ncp", socket.SocketType.TCP_LISTEN),
)


def _final_validate(config):
    full = fv.full_config.get()
    if CONF_WIFI in full:
        if CONF_AP in full[CONF_WIFI]:
            raise cv.Invalid(
                "zboss_ncp: a WiFi access point (wifi: ap:) cannot share the radio "
                "with the Zigbee coordinator. Remove 'ap:' (and captive_portal)."
            )
        from esphome.components.wifi import force_power_save_off

        force_power_save_off(
            "zboss_ncp: WiFi power save starves the shared 802.15.4 radio"
        )
    return config


FINAL_VALIDATE_SCHEMA = _final_validate


@coroutine_with_priority(CoroPriority.WORKAROUNDS)
async def _late_sdkconfig(config):
    # Late, so these win over the esp32 component's defaults.
    add_idf_sdkconfig_option("CONFIG_ZB_ENABLED", True)
    add_idf_sdkconfig_option("CONFIG_ZB_ZCZR", True)
    add_idf_sdkconfig_option("CONFIG_ZB_RADIO_NATIVE", True)
    add_idf_sdkconfig_option("CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE", 4096)
    # The prebuilt esp-zigbee-lib 1.6 port layer reads esp_log_default_level,
    # which only exists with dynamic log levels (ESPHome turns them off).
    add_idf_sdkconfig_option("CONFIG_LOG_DYNAMIC_LEVEL_CONTROL", True)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)

    add_idf_component(name="zboss_ncp_idf", path=str(NCP_IDF_PATH))
    # Zigbee crypto (install codes, APS) inside the prebuilt libraries.
    require_mbedtls_ecp()
    require_mbedtls_tls_extras(
        ("CONFIG_MBEDTLS_CCM_C", "CONFIG_MBEDTLS_ECDSA_DETERMINISTIC")
    )
    require_vfs_select()

    # NCP settings (zboss_ncp_idf/Kconfig.projbuild)
    add_idf_sdkconfig_option("CONFIG_NCP_TCP_PORT", config[CONF_PORT])
    add_idf_sdkconfig_option("CONFIG_NCP_USB_TRANSPORT", False)
    if uart := config.get(CONF_UART):
        add_idf_sdkconfig_option("CONFIG_NCP_UART_TRANSPORT", True)
        add_idf_sdkconfig_option("CONFIG_NCP_UART_TX_GPIO", uart[CONF_TX_PIN])
        add_idf_sdkconfig_option("CONFIG_NCP_UART_RX_GPIO", uart[CONF_RX_PIN])
        add_idf_sdkconfig_option("CONFIG_NCP_UART_BAUD", uart[CONF_BAUD_RATE])
    else:
        add_idf_sdkconfig_option("CONFIG_NCP_UART_TRANSPORT", False)
    add_idf_sdkconfig_option(
        "CONFIG_NCP_XIAO_EXT_ANTENNA", config[CONF_EXTERNAL_ANTENNA]
    )
    # The TCP server, its pending second client and ESPHome's own sockets.
    add_idf_sdkconfig_option("CONFIG_LWIP_SO_REUSE", True)

    use_wifi = CONF_WIFI in CORE.config
    cg.add(var.set_use_wifi(use_wifi))
    if use_wifi:
        include_builtin_idf_component("esp_coex")
        add_idf_sdkconfig_option("CONFIG_ESP_COEX_SW_COEXIST_ENABLE", True)

    CORE.add_job(_late_sdkconfig, config)

    # Partitions the firmware expects, by name. zb_nvs is the NCP's own NVS
    # half of a network backup (upstream backs up "nvs", which is ESPHome's
    # here); same sizes as the stick, so backups stay 40 KB and interchangeable.
    add_partition("zb_storage", "data", "fat", 0x4000)
    add_partition("zb_fct", "data", "fat", 0x1000)
    add_partition("zb_nvs", "data", "nvs", 0x6000)

    for net in config[CONF_ALLOWED_IPS]:
        cg.add(
            var.add_allowed_network(
                int(net.network_address), int(net.netmask)
            )
        )

    if conf := config.get(CONF_CHANNEL):
        cg.add(var.set_channel_sensor(await sensor.new_sensor(conf)))
    if conf := config.get(CONF_PAN_ID):
        cg.add(var.set_pan_id_sensor(await text_sensor.new_text_sensor(conf)))
    if conf := config.get(CONF_EXT_PAN_ID):
        cg.add(var.set_ext_pan_id_sensor(await text_sensor.new_text_sensor(conf)))
    if conf := config.get(CONF_FIRMWARE_VERSION):
        cg.add(var.set_version_sensor(await text_sensor.new_text_sensor(conf)))
    if conf := config.get(CONF_HOST_CONNECTED):
        cg.add(var.set_host_connected_sensor(await binary_sensor.new_binary_sensor(conf)))
    if conf := config.get(CONF_NETWORK_LOST):
        cg.add(var.set_network_lost_sensor(await binary_sensor.new_binary_sensor(conf)))
    if conf := config.get(CONF_SAFE_MODE):
        cg.add(var.set_safe_mode_sensor(await binary_sensor.new_binary_sensor(conf)))
    for i, rule in enumerate(config.get(CONF_OFFLINE_RULES, [])):
        kind, conf = next(iter(rule[CONF_TRIGGER].items()))
        t = _resolve_trigger(kind, conf)
        mode = rule[CONF_MODE]
        if mode == "for":
            duration = rule[CONF_DURATION].total_milliseconds
        elif mode == "until" and CONF_OFF_DELAY in rule:
            duration = rule[CONF_OFF_DELAY].total_milliseconds
        else:
            duration = 0
        cg.add(
            var.add_offline_rule(
                rule.get(CONF_NAME, f"rule {i + 1}"),
                t["kind"],
                cg.RawExpression(f"0x{t['source']:016X}ULL"),
                t["endpoint"],
                t["cluster"],
                t["id"],
                t["has_value"],
                t["value"],
                t["mask"],
                t["event"],
                RULE_MODES[mode],
                rule[CONF_WHEN] == "always",
                duration,
            )
        )
        for target in rule[CONF_TARGETS]:
            cg.add(
                var.add_offline_rule_target(
                    cg.RawExpression(f"0x{target[CONF_DEVICE]:016X}ULL"),
                    target[CONF_ENDPOINT],
                    target.get(CONF_TUYA_DP, 0),
                )
            )
        if (light := _light_args(rule)) is not None:
            cg.add(var.set_offline_rule_light(*light))
        if mode == "blink":
            blink = rule[CONF_BLINK]
            cg.add(
                var.set_offline_rule_blink(
                    blink[CONF_COUNT],
                    blink[CONF_ON_TIME].total_milliseconds,
                    blink[CONF_OFF_TIME].total_milliseconds,
                )
            )
        if mode == "effect":
            cg.add(var.set_offline_rule_effect(EFFECTS[rule[CONF_EFFECT]]))
