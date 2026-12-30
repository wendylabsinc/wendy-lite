#pragma once
#include "wendy_net_role_transport.h"

struct wn_rpc;
/* The single actor owns the authenticated app TLS stream. Each connection
 * carries one typed RPC with no user-selected port or host. */
struct wn_rpc *wn_rpc_take(char peer[37]);
void wn_rpc_listen(bool enabled);
void wn_rpc_close(struct wn_rpc *);
bool wn_rpc_cancelled(struct wn_rpc *);
bool wn_rpc_readable(struct wn_rpc *);
struct wn_rpc *wn_rpc_accept(const uint8_t peer[16], uint16_t method);
int wn_rpc_step(struct wn_rpc *, void *tls, int64_t now, bool drained);
int64_t wn_rpc_deadline(const struct wn_rpc *);
