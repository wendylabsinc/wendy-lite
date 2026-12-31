#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* Caller runs on a worker outside the mesh actor. Only a complete reply from
 * the authenticated, requested peer reports success, including a negative
 * answer about an old acquisition. */
int wn_role_probe(const uint8_t device[16], const char *role, uint64_t run,
                  bool *ready, bool *established);

/* Worker-only. Deliver borrows a single encoded TopologyFrame; returning
 * false or becoming stale retires the stream and releases its actor slot. */
int wn_graph_relay(const uint8_t device[16], uint64_t run, bool watch, void *context,
                   bool (*deliver)(void *, const uint8_t *frame, size_t size),
                   bool (*cancelled)(void *));
