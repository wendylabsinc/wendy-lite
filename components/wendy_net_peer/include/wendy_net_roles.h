/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

struct wn_role_view {
    uint8_t device[16];
    uint64_t run;
    bool reachable, contested, partial;
};

/* One registration per role. The framework calls these outside the mesh
 * actor and without its mutex. Start and stop must finish promptly. A
 * successful start always has a matching stop, even if cancelled in flight.
 * A worker that exits or loses resources must set eligible to false. */
struct wn_role_handler {
    bool (*start)(void *context, uint64_t run);
    void (*stop)(void *context, uint64_t run);
    void (*changed)(void *context, const struct wn_role_view *view);
    void *context;
};

/* Registration starts in observation mode. A handler with only changed
 * observes without volunteering. Endpoint gateways are observers only. */
bool wn_role_register(const char *role, const struct wn_role_handler *);
bool wn_role_set_eligible(const char *role, bool eligible);
/* Retry until true before releasing context. False means callbacks are draining. */
bool wn_role_unregister(const char *role);

/* Install a permanent observer for WendyOS holders advertising Agent mTLS.
 * One such policy slot is available even on constrained gateways. */
bool wn_role_observe_os(const char *role);
/* Query a registered role or permanent observer. Results are copies. */
bool wn_role_lookup(const char *role, uint8_t device[16], uint64_t *run);
/* Workers can poll during preparation and while serving, including before
 * committing side effects. True means this generation has been cancelled. */
bool wn_role_cancelled(const char *role, uint64_t run);
bool wn_role_confirm(const char *role, uint64_t run, bool *established);

/* The transport authenticates the expected device and tenant. Return 0 on
 * an authoritative response. A failed/expired request never causes a yield. */
typedef int (*wn_role_probe_fn)(const uint8_t device[16], const char *role, uint64_t run,
                                bool *ready, bool *established);
void wn_role_set_probe(wn_role_probe_fn);
