// Offline rules: small Zigbee automations the NCP runs itself, so they keep
// working while the host (Z2M/ZHA) is unreachable. All rule state lives on the
// ZBOSS task (data_indication and ZBOSS alarms); rules are registered before
// the NCP starts.
#include "offline_rules.h"
#include "transport.h"
#include "zb_ncp.h"
#include "zboss_ncp_api.h"

#include <esp_log.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <atomic>
#include <cstring>

namespace {

const char* const TAG = "NCP_RULES";

constexpr uint16_t TUYA_CLUSTER = 0xEF00;
constexpr uint16_t IDENTIFY_CLUSTER = 0x0003;
constexpr uint16_t ON_OFF_CLUSTER = 0x0006;
constexpr uint16_t LEVEL_CLUSTER = 0x0008;
constexpr uint16_t COLOR_CLUSTER = 0x0300;
constexpr uint16_t ON_OFF_ATTR = 0x0000;
constexpr uint16_t PROFILE_HA = 0x0104;
constexpr uint8_t COORD_ENDPOINT = 1;
constexpr uint8_t ZCL_READ_ATTR_RSP = 0x01;
constexpr uint8_t ZCL_REPORT_ATTR = 0x0A;
constexpr uint8_t ZCL_CMD_OFF = 0x00;
constexpr uint8_t ZCL_CMD_ON = 0x01;
constexpr uint8_t ZCL_CMD_MOVE_TO_LEVEL_ON_OFF = 0x04;
constexpr uint8_t ZCL_CMD_MOVE_TO_HUE_SAT = 0x06;
constexpr uint8_t ZCL_CMD_MOVE_TO_COLOR = 0x07;
constexpr uint8_t ZCL_CMD_MOVE_TO_COLOR_TEMP = 0x0A;
constexpr uint8_t ZCL_CMD_TRIGGER_EFFECT = 0x40;
constexpr uint8_t TUYA_CMD_SET_DATA = 0x00;
constexpr uint8_t TUYA_TYPE_BOOL = 0x01;
constexpr size_t MAX_KNOWN = ZBOSS_NCP_MAX_RULES * ZBOSS_NCP_MAX_RULE_TARGETS;
// A button's repeated ZCL frame (same TSN) within this window is one press.
constexpr TickType_t DUPLICATE_WINDOW = pdMS_TO_TICKS(1000);

struct rule_state_t {
    int8_t last_active;   // state triggers: -1 unknown, 0, 1
    bool has_last_event;  // event triggers: duplicate filter
    uint16_t last_src;
    uint8_t last_tsn;
    TickType_t last_event;
};

// Last known On/Off state of each target, from its reports and our commands.
struct known_t {
    uint64_t ieee;
    uint8_t endpoint;
    uint8_t dp;  // Tuya datapoint target, 0 for a light
    int8_t on;   // -1 unknown
};

struct blink_state_t {
    bool active;
    uint8_t phases_left;  // on and off phases still to run
    int8_t prev[ZBOSS_NCP_MAX_RULE_TARGETS];  // states to restore afterwards
};

zboss_ncp_rule_t s_rules[ZBOSS_NCP_MAX_RULES];
rule_state_t s_state[ZBOSS_NCP_MAX_RULES];
blink_state_t s_blink[ZBOSS_NCP_MAX_RULES];
std::atomic<size_t> s_rule_count{0};
std::atomic<bool> s_enabled{true};

known_t s_known[MAX_KNOWN];
size_t s_known_count = 0;
uint8_t s_tsn = 0xA0;
uint16_t s_tuya_seq = 0;

uint32_t read_le(const uint8_t* p, size_t n) {
    uint32_t v = 0;
    for (size_t k = 0; k < n && k < 4; k++) v |= uint32_t(p[k]) << (8 * k);
    return v;
}

uint32_t read_be_tail(const uint8_t* p, size_t n) {
    const size_t k = n > 4 ? 4 : n;
    uint32_t v = 0;
    for (size_t j = n - k; j < n; j++) v = (v << 8) | p[j];
    return v;
}

// Size of a ZCL attribute value, 0 when unknown or not parseable.
size_t zcl_value_size(uint8_t type, const uint8_t* v, size_t avail) {
    switch (type) {
        case 0x10: case 0x30: return 1;                    // bool, enum8
        case 0x31: case 0x38: case 0xE8: case 0xE9: return 2;  // enum16, semi, cluster/attr id
        case 0x39: case 0xE0: case 0xE1: case 0xE2: case 0xEA: return 4;
        case 0x3A: case 0xF0: return 8;                    // double, IEEE
        case 0xF1: return 16;                              // security key
        case 0x41: case 0x42:                              // octet/char string
            if (avail < 1) return 0;
            return 1 + (v[0] == 0xFF ? 0 : v[0]);
        case 0x43: case 0x44:                              // long strings
            if (avail < 2) return 0;
            return 2 + ((v[0] | (v[1] << 8)) == 0xFFFF ? 0 : (v[0] | (v[1] << 8)));
    }
    // data8..64, bitmap8..64, uint8..64, int8..64
    if ((type >= 0x08 && type <= 0x0F) || (type >= 0x18 && type <= 0x1F) || (type >= 0x20 && type <= 0x2F))
        return (type & 0x07) + 1;
    return 0;
}

// Attribute `attr` in a Report Attributes / Read Attributes Response payload.
bool find_attribute(const uint8_t* p, size_t len, size_t i, uint8_t cmd, uint16_t attr, uint32_t& out) {
    while (i + 3 <= len) {
        const uint16_t id = uint16_t(p[i] | (p[i + 1] << 8));
        i += 2;
        if (cmd == ZCL_READ_ATTR_RSP && p[i++] != 0) continue;  // unsupported: no type/value
        if (i >= len) return false;
        const uint8_t type = p[i++];
        const size_t size = zcl_value_size(type, p + i, len - i);
        if (size == 0 || i + size > len) return false;
        if (id == attr) {
            out = read_le(p + i, size);
            return true;
        }
        i += size;
    }
    return false;
}

// Tuya datapoint `dp` (payload: seq16 then dp/type/len16/value records).
bool find_tuya_dp(const uint8_t* p, size_t len, size_t i, uint8_t dp, uint32_t& out) {
    i += 2;
    while (i + 4 <= len) {
        const uint8_t id = p[i];
        const size_t dlen = (size_t(p[i + 2]) << 8) | p[i + 3];
        i += 4;
        if (i + dlen > len) return false;
        if (id == dp) {
            if (dlen == 0) return false;
            out = read_be_tail(p + i, dlen);
            return true;
        }
        i += dlen;
    }
    return false;
}

known_t* find_known(uint64_t ieee, uint8_t endpoint, uint8_t dp = 0) {
    for (size_t k = 0; k < s_known_count; k++)
        if (s_known[k].ieee == ieee && s_known[k].endpoint == endpoint && s_known[k].dp == dp) return &s_known[k];
    return nullptr;
}

known_t* find_known(const zboss_ncp_rule_target_t& t) { return find_known(t.ieee, t.endpoint, t.tuya_dp); }

// Confirms of our own sends have no host send record: free them. The host's
// do_request re-installs its handler, which drops+frees ours the same way.
void tx_confirm(zb_uint8_t buf) {
    if (!buf) return;
    if (zb_ncp::apsde_has_send_record(buf))
        zb_ncp::apsde_host_tx_confirm(buf);
    else
        zb_buf_free(buf);
}

bool send_zcl(const zboss_ncp_rule_target_t& t, uint16_t cluster, uint8_t cmd, const uint8_t* payload, size_t n) {
    zb_bufid_t buf = zb_buf_get_out();
    if (!buf) {
        ESP_LOGW(TAG, "no free buffer, command dropped");
        return false;
    }
    zb_addr_u dst;
    memset(&dst, 0, sizeof(dst));
    memcpy(dst.addr_long, &t.ieee, sizeof(zb_ieee_addr_t));  // both little-endian
    // ZCL: cluster-specific, client->server, default response disabled.
    zb_uint8_t zcl[3 + 7] = {0x11, s_tsn++, cmd};
    if (n > sizeof(zcl) - 3) n = sizeof(zcl) - 3;
    if (n) memcpy(zcl + 3, payload, n);
    zb_aps_set_user_data_tx_cb(&tx_confirm);
    const zb_ret_t ret = zb_aps_send_user_payload(buf, dst, PROFILE_HA, cluster, t.endpoint, COORD_ENDPOINT,
                                                  ZB_APS_ADDR_MODE_64_ENDP_PRESENT, ZB_TRUE, zcl, zb_uint8_t(3 + n));
    if (ret != RET_OK) {
        ESP_LOGW(TAG, "command to 0x%016llx/%u rejected: %d", (unsigned long long) t.ieee, t.endpoint, int(ret));
        zb_buf_free(buf);
        return false;
    }
    return true;
}

void put16(uint8_t* p, uint16_t v) {
    p[0] = uint8_t(v);
    p[1] = uint8_t(v >> 8);
}

void set_known(const zboss_ncp_rule_target_t& t, bool on) {
    if (known_t* k = find_known(t)) k->on = on ? 1 : 0;
}

// Tuya "set data" with one bool datapoint, as Z2M writes e.g. an LED indicator.
void send_dp(const zboss_ncp_rule_target_t& t, bool on) {
    const uint16_t seq = s_tuya_seq++;
    const uint8_t pl[7] = {uint8_t(seq >> 8), uint8_t(seq), t.tuya_dp, TUYA_TYPE_BOOL, 0x00, 0x01, uint8_t(on ? 1 : 0)};
    if (send_zcl(t, TUYA_CLUSTER, TUYA_CMD_SET_DATA, pl, sizeof(pl))) set_known(t, on);
}

void send_plain_on(const zboss_ncp_rule_target_t& t) {
    if (t.tuya_dp)
        send_dp(t, true);
    else if (send_zcl(t, ON_OFF_CLUSTER, ZCL_CMD_ON, nullptr, 0))
        set_known(t, true);
}

// On (at the rule's level), then the rule's color: color commands are ignored
// by a light that is off.
void send_on(const zboss_ncp_rule_t& r, const zboss_ncp_rule_target_t& t) {
    if (t.tuya_dp) {
        send_dp(t, true);
        return;
    }
    uint8_t pl[6];
    bool ok;
    if (r.level) {
        pl[0] = r.level;
        put16(pl + 1, r.transition_ds);
        ok = send_zcl(t, LEVEL_CLUSTER, ZCL_CMD_MOVE_TO_LEVEL_ON_OFF, pl, 3);
    } else {
        ok = send_zcl(t, ON_OFF_CLUSTER, ZCL_CMD_ON, nullptr, 0);
    }
    if (ok) set_known(t, true);
    switch (r.color_mode) {
        case ZBOSS_NCP_COLOR_XY:
            put16(pl, r.color_a);
            put16(pl + 2, r.color_b);
            put16(pl + 4, r.transition_ds);
            send_zcl(t, COLOR_CLUSTER, ZCL_CMD_MOVE_TO_COLOR, pl, 6);
            break;
        case ZBOSS_NCP_COLOR_TEMP:
            put16(pl, r.color_a);
            put16(pl + 2, r.transition_ds);
            send_zcl(t, COLOR_CLUSTER, ZCL_CMD_MOVE_TO_COLOR_TEMP, pl, 4);
            break;
        case ZBOSS_NCP_COLOR_HS:
            pl[0] = uint8_t(r.color_a);
            pl[1] = uint8_t(r.color_b);
            put16(pl + 2, r.transition_ds);
            send_zcl(t, COLOR_CLUSTER, ZCL_CMD_MOVE_TO_HUE_SAT, pl, 4);
            break;
    }
}

void send_off(const zboss_ncp_rule_target_t& t) {
    if (t.tuya_dp)
        send_dp(t, false);
    else if (send_zcl(t, ON_OFF_CLUSTER, ZCL_CMD_OFF, nullptr, 0))
        set_known(t, false);
}

void send_all(const zboss_ncp_rule_t& r, bool on) {
    for (size_t t = 0; t < r.target_count; t++) on ? send_on(r, r.targets[t]) : send_off(r.targets[t]);
}

void set_all(size_t idx, bool on) {
    const zboss_ncp_rule_t& r = s_rules[idx];
    ESP_LOGI(TAG, "%s: %s", r.name, on ? "on" : "off");
    send_all(r, on);
}

void blink_step(zb_uint8_t idx) {
    if (idx >= s_rule_count.load(std::memory_order_acquire)) return;
    const zboss_ncp_rule_t& r = s_rules[idx];
    blink_state_t& b = s_blink[idx];
    if (!b.active) return;
    if (b.phases_left == 0) {
        // Back to the states from before; lights left on keep their last level/color.
        b.active = false;
        for (size_t t = 0; t < r.target_count; t++)
            if (b.prev[t] == 1) send_plain_on(r.targets[t]);
        return;
    }
    const bool on = (b.phases_left % 2) == 0;  // even count left: an on phase
    b.phases_left--;
    send_all(r, on);
    ZB_SCHEDULE_APP_ALARM(blink_step, idx, ZB_MILLISECONDS_TO_SYS_TIMER_INTERVAL(on ? r.blink_on_ms : r.blink_off_ms));
}

void start_blink(size_t idx) {
    const zboss_ncp_rule_t& r = s_rules[idx];
    blink_state_t& b = s_blink[idx];
    ESP_LOGI(TAG, "%s: blink x%u", r.name, (unsigned) r.blink_count);
    ZB_SCHEDULE_APP_ALARM_CANCEL(blink_step, zb_uint8_t(idx));
    if (!b.active) {  // a re-trigger restarts the count but keeps the original states
        for (size_t t = 0; t < r.target_count; t++) {
            const known_t* k = find_known(r.targets[t]);
            b.prev[t] = k ? k->on : -1;
        }
        b.active = true;
    }
    b.phases_left = uint8_t(r.blink_count * 2);
    blink_step(zb_uint8_t(idx));
}

void trigger_effect(size_t idx) {
    const zboss_ncp_rule_t& r = s_rules[idx];
    ESP_LOGI(TAG, "%s: effect %u", r.name, (unsigned) r.effect_id);
    const uint8_t pl[2] = {r.effect_id, 0x00};
    for (size_t t = 0; t < r.target_count; t++)
        if (!r.targets[t].tuya_dp) send_zcl(r.targets[t], IDENTIFY_CLUSTER, ZCL_CMD_TRIGGER_EFFECT, pl, sizeof(pl));
}

void off_alarm(zb_uint8_t idx) {
    if (idx < s_rule_count.load(std::memory_order_acquire)) set_all(idx, false);
}

void arm_off(size_t idx, uint32_t ms) {
    ZB_SCHEDULE_APP_ALARM_CANCEL(off_alarm, zb_uint8_t(idx));
    ZB_SCHEDULE_APP_ALARM(off_alarm, zb_uint8_t(idx), ZB_MILLISECONDS_TO_SYS_TIMER_INTERVAL(ms));
}

void toggle(size_t idx) {
    const zboss_ncp_rule_t& r = s_rules[idx];
    bool any_on = false;
    for (size_t t = 0; t < r.target_count && !any_on; t++) {
        const known_t* k = find_known(r.targets[t]);
        any_on = k && k->on == 1;
    }
    set_all(idx, !any_on);
}

// An activation: a button event, or a state trigger becoming active.
void activate(size_t idx) {
    const zboss_ncp_rule_t& r = s_rules[idx];
    switch (r.mode) {
        case ZBOSS_NCP_MODE_TOGGLE: toggle(idx); break;
        case ZBOSS_NCP_MODE_OFF:
            ZB_SCHEDULE_APP_ALARM_CANCEL(off_alarm, zb_uint8_t(idx));
            set_all(idx, false);
            break;
        case ZBOSS_NCP_MODE_FOR:
            set_all(idx, true);
            arm_off(idx, r.duration_ms);
            break;
        case ZBOSS_NCP_MODE_BLINK: start_blink(idx); break;
        case ZBOSS_NCP_MODE_EFFECT: trigger_effect(idx); break;
        default:  // ON, UNTIL
            ZB_SCHEDULE_APP_ALARM_CANCEL(off_alarm, zb_uint8_t(idx));
            set_all(idx, true);
            break;
    }
}

void deactivate(size_t idx) {
    const zboss_ncp_rule_t& r = s_rules[idx];
    if (r.mode != ZBOSS_NCP_MODE_UNTIL) return;
    if (r.duration_ms == 0)
        set_all(idx, false);
    else
        arm_off(idx, r.duration_ms);
}

// The trigger's value from this frame, if the frame carries it.
bool extract(const zboss_ncp_rule_t& r, uint8_t frame_type, uint8_t cmd, const uint8_t* p, size_t len, size_t hdr,
             uint32_t& value) {
    value = 0;
    switch (r.trigger) {
        case ZBOSS_NCP_TRIGGER_TUYA_DP:
            if (frame_type != 1 || (cmd != 0x01 && cmd != 0x02 && cmd != 0x06)) return false;
            return find_tuya_dp(p, len, hdr, uint8_t(r.id), value);
        case ZBOSS_NCP_TRIGGER_ATTRIBUTE:
            if (frame_type != 0 || (cmd != ZCL_REPORT_ATTR && cmd != ZCL_READ_ATTR_RSP)) return false;
            return find_attribute(p, len, hdr, cmd, r.id, value);
        case ZBOSS_NCP_TRIGGER_COMMAND:
            if (frame_type != 1 || cmd != r.id) return false;
            if (r.has_value && len <= hdr) return false;
            value = read_le(p + hdr, len - hdr);
            return true;
    }
    return false;
}

// Same for Tuya datapoint targets, from the device's datapoint reports.
void track_tuya_dp(uint64_t ieee, uint8_t endpoint, const uint8_t* p, size_t len, size_t hdr) {
    for (size_t k = 0; k < s_known_count; k++) {
        known_t& kn = s_known[k];
        uint32_t v;
        if (kn.dp && kn.ieee == ieee && kn.endpoint == endpoint && find_tuya_dp(p, len, hdr, kn.dp, v))
            kn.on = v ? 1 : 0;
    }
}

// Keep target states current from their On/Off reports (host online or not).
void track_on_off(uint64_t ieee, uint8_t endpoint, uint8_t cmd, const uint8_t* p, size_t len, size_t hdr) {
    known_t* k = find_known(ieee, endpoint);
    uint32_t v;
    if (k && find_attribute(p, len, hdr, cmd, ON_OFF_ATTR, v)) k->on = v ? 1 : 0;
}

// A frame names its sender by short address only. A sleepy device that joined
// through a router can be missing from the address table after a reboot
// without host; its parent answers a NWK_addr_req for it.
constexpr zb_uint8_t RESOLVE_ALARM_PARAM = 0xFE;
constexpr zb_uint16_t BROADCAST_RX_ON_WHEN_IDLE = 0xFFFD;
constexpr TickType_t RESOLVE_MIN_GAP = pdMS_TO_TICKS(5000);
constexpr TickType_t REPLAY_WINDOW = pdMS_TO_TICKS(3000);
constexpr size_t PENDING_SLOTS = 4;
constexpr size_t PENDING_LEN = 48;

struct pending_t {
    bool used;
    TickType_t when;
    zb_apsde_data_indication_t ind;
    uint8_t len;
    uint8_t data[PENDING_LEN];
};

pending_t s_pending[PENDING_SLOTS];
size_t s_pending_next = 0;
bool s_resolve_started = false;
TickType_t s_last_resolve = 0;
uint8_t s_resolve_rounds = 0;

bool is_rule_source(uint64_t ieee) {
    const size_t n = s_rule_count.load(std::memory_order_acquire);
    for (size_t i = 0; i < n; i++)
        if (s_rules[i].source_ieee == ieee) return true;
    return false;
}

bool short_known(uint64_t ieee) {
    zb_ieee_addr_t a;
    memcpy(a, &ieee, sizeof(a));
    return zb_address_short_by_ieee(a) != ZB_UNKNOWN_SHORT_ADDR;
}

void remember_unknown(const zb_apsde_data_indication_t* ind, const uint8_t* p, size_t len) {
    if (len > PENDING_LEN) return;
    pending_t& s = s_pending[s_pending_next];
    s_pending_next = (s_pending_next + 1) % PENDING_SLOTS;
    s.used = true;
    s.when = xTaskGetTickCount();
    s.ind = *ind;
    s.len = uint8_t(len);
    memcpy(s.data, p, len);
}

void replay(zb_uint16_t short_addr) {
    const TickType_t now = xTaskGetTickCount();
    for (size_t k = 0; k < PENDING_SLOTS; k++) {
        pending_t& s = s_pending[(s_pending_next + k) % PENDING_SLOTS];  // oldest first
        if (!s.used || s.ind.src_addr != short_addr) continue;
        s.used = false;
        if (now - s.when > REPLAY_WINDOW) continue;
        pending_t copy = s;
        offline_rules_on_indication(&copy.ind, copy.data, copy.len);
    }
}

void resolve_cb(zb_uint8_t buf) {
    const auto* resp = static_cast<const zb_zdo_nwk_addr_resp_head_t*>(zb_buf_begin(buf));
    if (zb_buf_len(buf) >= sizeof(*resp) && resp->status == ZB_ZDP_STATUS_SUCCESS) {
        zb_ieee_addr_t ieee;
        zb_uint16_t nwk;
        memcpy(ieee, resp->ieee_addr, sizeof(ieee));
        memcpy(&nwk, &resp->nwk_addr, sizeof(nwk));
        uint64_t id;
        memcpy(&id, ieee, sizeof(id));
        zb_address_ieee_ref_t ref;
        if (id && nwk < 0xFFF8 && is_rule_source(id) && zb_address_update(ieee, nwk, ZB_FALSE, &ref) == RET_OK) {
            ESP_LOGI(TAG, "found 0x%016llx at 0x%04x", (unsigned long long) id, nwk);
            replay(nwk);
        }
    }
    zb_buf_free(buf);
}

bool request_short(uint64_t ieee) {
    zb_bufid_t buf = zb_buf_get_out();
    if (!buf) return false;
    auto* req = ZB_BUF_GET_PARAM(buf, zb_zdo_nwk_addr_req_param_t);
    req->dst_addr = BROADCAST_RX_ON_WHEN_IDLE;
    memcpy(req->ieee_addr, &ieee, sizeof(req->ieee_addr));
    req->request_type = ZB_ZDO_SINGLE_DEVICE_RESP;
    req->start_index = 0;
    if (zb_zdo_nwk_addr_req(buf, resolve_cb) == 0xFF) {
        zb_buf_free(buf);
        return false;
    }
    return true;
}

// Asks for every rule source missing from the address table; returns how many.
size_t resolve_sources() {
    const TickType_t now = xTaskGetTickCount();
    if (s_resolve_started && now - s_last_resolve < RESOLVE_MIN_GAP) return 0;
    s_resolve_started = true;
    s_last_resolve = now;
    const size_t n = s_rule_count.load(std::memory_order_acquire);
    size_t asked = 0;
    for (size_t i = 0; i < n; i++) {
        const uint64_t ieee = s_rules[i].source_ieee;
        bool seen = false;
        for (size_t j = 0; j < i && !seen; j++) seen = s_rules[j].source_ieee == ieee;
        if (!ieee || seen || short_known(ieee)) continue;
        if (request_short(ieee)) asked++;
    }
    return asked;
}

void resolve_alarm(zb_uint8_t) {
    s_resolve_started = false;
    if (!resolve_sources()) return;
    if (s_resolve_rounds < 255) s_resolve_rounds++;
    ZB_SCHEDULE_APP_ALARM(resolve_alarm, RESOLVE_ALARM_PARAM,
                          ZB_MILLISECONDS_TO_SYS_TIMER_INTERVAL(s_resolve_rounds < 10 ? 30000 : 300000));
}

}  // namespace

void offline_rules_network_up() {
    if (s_rule_count.load(std::memory_order_acquire) == 0) return;
    s_resolve_rounds = 0;
    ZB_SCHEDULE_APP_ALARM_CANCEL(resolve_alarm, RESOLVE_ALARM_PARAM);
    // Give routers a moment to come back after a power cut.
    ZB_SCHEDULE_APP_ALARM(resolve_alarm, RESOLVE_ALARM_PARAM, ZB_MILLISECONDS_TO_SYS_TIMER_INTERVAL(5000));
}

extern "C" int zboss_ncp_rule_add(const zboss_ncp_rule_t* rule) {
    const size_t n = s_rule_count.load(std::memory_order_acquire);
    if (!rule || n >= ZBOSS_NCP_MAX_RULES || rule->target_count == 0 ||
        rule->target_count > ZBOSS_NCP_MAX_RULE_TARGETS || rule->mode > ZBOSS_NCP_MODE_EFFECT ||
        rule->color_mode > ZBOSS_NCP_COLOR_HS ||
        (rule->mode == ZBOSS_NCP_MODE_BLINK &&
         (rule->blink_count == 0 || rule->blink_count > 100 || !rule->blink_on_ms || !rule->blink_off_ms)))
        return -1;
    s_rules[n] = *rule;
    if (!s_rules[n].name) s_rules[n].name = "rule";
    s_state[n] = {-1, false, 0, 0, 0};
    s_blink[n] = {};
    for (size_t t = 0; t < rule->target_count; t++) {
        const auto& tg = rule->targets[t];
        if (!find_known(tg) && s_known_count < MAX_KNOWN)
            s_known[s_known_count++] = {tg.ieee, tg.endpoint, tg.tuya_dp, -1};
    }
    s_rule_count.store(n + 1, std::memory_order_release);
    return int(n);
}

extern "C" void zboss_ncp_rules_enable(bool enabled) { s_enabled.store(enabled, std::memory_order_relaxed); }

void offline_rules_on_indication(const zb_apsde_data_indication_t* ind, const uint8_t* p, size_t len) {
    const size_t n = s_rule_count.load(std::memory_order_acquire);
    if (n == 0 || !p || len < 3) return;

    const uint8_t fc = p[0];
    const size_t hdr = (fc & 0x04) ? 5 : 3;  // +2 manufacturer code
    if (len < hdr) return;
    const uint8_t frame_type = fc & 0x03;
    const uint8_t tsn = p[hdr - 2];
    const uint8_t cmd = p[hdr - 1];

    bool have_ieee = false;
    uint64_t src = 0;
    auto source_ieee = [&]() -> bool {
        if (!have_ieee) {
            zb_ieee_addr_t a;
            if (zb_address_ieee_by_short(ind->src_addr, a) != RET_OK) return false;
            memcpy(&src, a, sizeof(src));
            have_ieee = true;
        }
        return true;
    };

    if (ind->clusterid == ON_OFF_CLUSTER && frame_type == 0 &&
        (cmd == ZCL_REPORT_ATTR || cmd == ZCL_READ_ATTR_RSP) && source_ieee())
        track_on_off(src, ind->src_endpoint, cmd, p, len, hdr);
    else if (ind->clusterid == TUYA_CLUSTER && frame_type == 1 && (cmd == 0x01 || cmd == 0x02 || cmd == 0x06) &&
             source_ieee())
        track_tuya_dp(src, ind->src_endpoint, p, len, hdr);

    const bool host = transport::tcp_route_active();
    const bool enabled = s_enabled.load(std::memory_order_relaxed);

    for (size_t idx = 0; idx < n; idx++) {
        const zboss_ncp_rule_t& r = s_rules[idx];
        if (r.cluster != ind->clusterid) continue;
        if (r.source_endpoint && r.source_endpoint != ind->src_endpoint) continue;
        if (!source_ieee()) {
            // Sender not in the address table yet: look it up, retry the frame then.
            remember_unknown(ind, p, len);
            resolve_sources();
            return;
        }
        if (src != r.source_ieee) continue;

        uint32_t value;
        if (!extract(r, frame_type, cmd, p, len, hdr, value)) continue;
        const bool match = !r.has_value || (value & r.mask) == r.value;
        const bool may_act = enabled && (r.always || !host);
        rule_state_t& st = s_state[idx];

        if (r.event) {
            if (!match) continue;
            const TickType_t now = xTaskGetTickCount();
            const bool duplicate = st.has_last_event && st.last_src == ind->src_addr && st.last_tsn == tsn &&
                                   now - st.last_event < DUPLICATE_WINDOW;
            st = {st.last_active, true, ind->src_addr, tsn, now};
            if (!duplicate && may_act) activate(idx);
        } else {
            // State: act on changes only; track even while the host is in charge.
            const int8_t active = match ? 1 : 0;
            if (active == st.last_active) continue;
            st.last_active = active;
            if (!may_act) continue;
            if (active)
                activate(idx);
            else
                deactivate(idx);
        }
    }
}
