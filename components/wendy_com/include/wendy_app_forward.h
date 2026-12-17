#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Native applications opt in after starting a TCP listener on IPv4 loopback
 * (or INADDR_ANY). Only FULL WendyCom operators can reach registered ports.
 * Unregister BEFORE stopping the listener; this also closes its active flows.
 * Registration is process-local, never persisted, and does not start a server.
 * Management and mesh transport ports cannot be registered. */
bool wendy_app_forward_register(uint16_t port);
void wendy_app_forward_unregister(uint16_t port);

#ifdef __cplusplus
}
#endif
