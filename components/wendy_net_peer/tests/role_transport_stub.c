/* The isolated app actor fixtures do not run leadership discovery. */
#include "role_transport.h"
#include <assert.h>

struct wn_rpc *wn_rpc_take(char peer[37]) { (void)peer; return NULL; }
void wn_rpc_listen(bool enabled) { (void)enabled; }
void wn_rpc_close(struct wn_rpc *call) { assert(!call); }
bool wn_rpc_cancelled(struct wn_rpc *call) { assert(!call); return false; }
bool wn_rpc_readable(struct wn_rpc *call) { assert(!call); return false; }
struct wn_rpc *wn_rpc_accept(const uint8_t peer[16], uint16_t method)
{
    (void)peer;
    (void)method;
    return NULL;
}
int wn_rpc_step(struct wn_rpc *call, void *tls, int64_t now, bool drained)
{
    (void)tls;
    (void)now;
    (void)drained;
    assert(!call);
    return -1;
}
int64_t wn_rpc_deadline(const struct wn_rpc *call) { assert(!call); return 0; }
