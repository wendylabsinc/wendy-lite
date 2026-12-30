/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "wendy_net_router.h"
#include "wendy_net_roles.h"

bool wn_role_rank(const uint8_t tenant[16], const char *, const uint8_t device[16],
                  uint8_t score[32]);
/* Mesh actor owns the routing snapshot. No pointer into it escapes this call. */
void wn_roles_tick(struct wnr_core *, int64_t now, bool authorised, int64_t own_deadline);
size_t wn_roles_snapshot(struct wn_role out[WN_ROLE_MAX], uint64_t *revision);
bool wn_roles_current(uint64_t revision);
void wn_roles_commit(uint64_t revision);
bool wn_roles_shutdown(void);
#ifndef ESP_PLATFORM
void wn_roles_dispatch(void);
#endif
