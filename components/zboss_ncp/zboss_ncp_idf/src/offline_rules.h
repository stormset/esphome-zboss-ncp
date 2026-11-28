#pragma once
// Offline rules (see zboss_ncp_rule_t in zboss_ncp_api.h).
#include <cstddef>
#include <cstdint>
#include "zboss_decl.h"

// ZBOSS task context: called from data_indication for every non-ZDP frame.
void offline_rules_on_indication(const zb_apsde_data_indication_t* ind, const uint8_t* data, size_t len);

// ZBOSS task context: the network is up (resumed at boot). Looks up rule
// devices missing from the address table.
void offline_rules_network_up();
