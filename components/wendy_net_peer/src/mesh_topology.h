// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct wn_direct_watch;
struct wn_direct_watch *wn_direct_open(void);
/* Nonblocking, single consumer. 1 lends an encoded frame until next poll or
 * close, 0 means not ready or unchanged, -1 requires stream retirement. */
int wn_direct_poll(struct wn_direct_watch *, const uint8_t **data, size_t *size);
void wn_direct_close(struct wn_direct_watch *);

/* Only the mesh actor invokes sample. Borrowed pointers never escape the call.
 * Report devices first, then operators, matching Definitions assignment order. */
struct wn_direct_link {
    uint64_t id;
    uint16_t cost;
    uint8_t carrier;
    uint8_t uuid[16];
    const char *operator_suffix;
};
void wn_direct_sample(void *context, void (*sample)(struct wn_direct_watch *, void *));
void wn_direct_add(struct wn_direct_watch *, const struct wn_direct_link *);
