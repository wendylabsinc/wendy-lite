#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* Caller runs on a worker outside the mesh actor. Only a complete reply from
 * the authenticated, requested peer reports success, including a negative
 * answer about an old acquisition. */
int wn_role_probe(const uint8_t device[16], const char *role, uint64_t run,
                  bool *ready, bool *established);
