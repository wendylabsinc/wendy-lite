// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "wendy_com_msg.pb.h"

#define WN_TOPOLOGY_ROLE "wendy.topology.v1"

WendyComResult wn_topology_request(int client, uint32_t request, const uint8_t *peer,
                                   const WendyComTopologyRequest *query);
void wn_topology_cancel(int client, uint32_t request, bool all);
