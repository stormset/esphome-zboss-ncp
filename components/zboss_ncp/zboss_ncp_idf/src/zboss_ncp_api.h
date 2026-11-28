#pragma once
// Public entry points of the zboss_ncp IDF component (used by the ESPHome
// component in components/zboss_ncp/).
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    // True when the host network is up (IP assigned). Called from the NCP's
    // TCP task; must be thread-safe (ESPHome publishes an atomic flag).
    bool (*network_up)(void);
    // allowed_ips filter: peer IPv4 in network byte order. NULL = allow all.
    bool (*peer_allowed)(uint32_t ipv4_be);
    // ESPHome runs WiFi: enable WiFi/802.15.4 software coexistence.
    bool use_wifi;
} ncp_host_hooks_t;

// Set before zboss_ncp_main(); the struct is copied.
void ncp_host_set_hooks(const ncp_host_hooks_t* hooks);

// Upstream app_main(): boot guard, pending erase, NCP init and the event pump.
// Does not return while the NCP runs; call it on a task of its own.
void zboss_ncp_main(void);

// True once the radio may be shared: the Zigbee stack is up and coexistence
// enabled (or the NCP is in safe mode, without a stack). Start WiFi only then.
bool zboss_ncp_radio_ready(void);

// Enable WiFi/802.15.4 coexistence again (call once WiFi has started).
void ncp_host_reapply_coex(void);

// Status for ESPHome sensors (read-only snapshots, safe from any task).
typedef struct {
    bool     valid;          // stack has published its identity at least once
    bool     joined;
    uint16_t pan_id;         // 0xFFFF = none
    uint8_t  channel;        // 0xFF = unknown
    uint8_t  ext_pan_id[8];  // as ZBOSS returns it (little-endian)
    bool     network_lost;   // stored network vanished (silent-wipe alarm)
    bool     host_connected; // a host (z2m/ZHA) is the active TCP client
    bool     safe_mode;      // boot guard: ZBOSS not started
} ncp_status_t;

void ncp_get_status(ncp_status_t* out);

const char* zboss_ncp_version(void);

// Offline rules: Zigbee automations the NCP runs itself (e.g. while the host
// is unreachable). A trigger frame from one device switches On/Off targets.
#define ZBOSS_NCP_MAX_RULES 16
#define ZBOSS_NCP_MAX_RULE_TARGETS 8

typedef enum {
    ZBOSS_NCP_TRIGGER_TUYA_DP = 0,   // cluster 0xEF00 datapoint `id`, value big-endian
    ZBOSS_NCP_TRIGGER_ATTRIBUTE = 1, // attribute `id` in a report / read response
    ZBOSS_NCP_TRIGGER_COMMAND = 2,   // cluster-specific command `id`, value = payload LE
} zboss_ncp_trigger_t;

typedef enum {
    ZBOSS_NCP_MODE_UNTIL = 0,  // on while the trigger is active, off after (duration_ms delay)
    ZBOSS_NCP_MODE_FOR = 1,    // on at activation, off duration_ms later (re-armed)
    ZBOSS_NCP_MODE_TOGGLE = 2, // any target on -> all off, else all on
    ZBOSS_NCP_MODE_ON = 3,
    ZBOSS_NCP_MODE_OFF = 4,
    ZBOSS_NCP_MODE_BLINK = 5,  // blink_count on/off cycles, then restore the known states
    ZBOSS_NCP_MODE_EFFECT = 6, // Identify "trigger effect" (effect_id), the light restores itself
} zboss_ncp_mode_t;

typedef enum {
    ZBOSS_NCP_COLOR_NONE = 0,
    ZBOSS_NCP_COLOR_XY = 1,    // color_a/b = CIE x/y (0..0xFEFF)
    ZBOSS_NCP_COLOR_TEMP = 2,  // color_a = mireds
    ZBOSS_NCP_COLOR_HS = 3,    // color_a/b = hue/saturation (0..254)
} zboss_ncp_color_t;

typedef struct {
    uint64_t ieee;
    uint8_t endpoint;
    uint8_t tuya_dp;  // 0: a light; else a Tuya bool datapoint switched on/off (e.g. an LED indicator)
} zboss_ncp_rule_target_t;

typedef struct {
    const char* name;          // static string, for logs
    uint8_t trigger;           // zboss_ncp_trigger_t
    uint64_t source_ieee;
    uint8_t source_endpoint;   // 0 = any
    uint16_t cluster;
    uint16_t id;               // Tuya DP, attribute id or command id
    bool has_value;            // false: any frame of this kind matches
    uint32_t value;            // matches when (frame value & mask) == value
    uint32_t mask;
    bool event;                // true: each matching frame is an activation (buttons);
                               // false: a state, acting on changes (sensors)
    uint8_t mode;              // zboss_ncp_mode_t
    bool always;               // false: only while no host is connected
    uint32_t duration_ms;      // FOR: on time; UNTIL: off delay (0 = none)
    // "On" with these (any mode that switches on, incl. BLINK's on phases):
    uint8_t level;             // 0: plain On; 1..254: Move to Level with On/Off
    uint8_t color_mode;        // zboss_ncp_color_t, sent after the On/level command
    uint16_t color_a, color_b;
    uint16_t transition_ds;    // level/color transition, 1/10 s
    uint8_t blink_count;       // BLINK
    uint16_t blink_on_ms, blink_off_ms;
    uint8_t effect_id;         // EFFECT: 0 blink, 1 breathe, 2 okay, 0x0B channel change
    uint8_t target_count;
    zboss_ncp_rule_target_t targets[ZBOSS_NCP_MAX_RULE_TARGETS];
} zboss_ncp_rule_t;

// Before zboss_ncp_main(). Returns the rule index, or -1 when full/invalid.
int zboss_ncp_rule_add(const zboss_ncp_rule_t* rule);
// Safe from any task.
void zboss_ncp_rules_enable(bool enabled);

#ifdef __cplusplus
}
#endif
