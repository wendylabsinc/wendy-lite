#pragma once

#include <stddef.h>
#include <stdint.h>

enum { WCOM_APP_CATEGORY = 2, WCOM_APP_CHUNK = 1024,
       WCOM_APP_BODY = WCOM_APP_CHUNK + 3, WCOM_APP_FLOWS = 4 };

/* Called only after handshake on channel zero with FULL permission.
 * Caller provides WCOM_APP_BODY bytes even for short requests. All I/O is
 * nonblocking; no application socket can stall the WendyCom dispatcher. */
size_t wcom_app_exchange(int link_id, uint8_t *body, size_t size);
void wcom_app_disconnect(int link_id);
