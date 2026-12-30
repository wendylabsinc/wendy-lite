/* Pump the real actor/worker handoff over a one-byte, backpressured BIO. */
#include "role_transport.h"
#include "wendy_net_roles.h"
#include "wendy_net_peer_protocol.h"
#include "wendy_pki.h"
#include <assert.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>

static const uint8_t peer[16] = {1};
static wn_role_probe_fn probe;
static int64_t now = 1000;
int64_t esp_timer_get_time(void) { return now; }
void wnad_wake(void) {}
void wn_role_set_probe(wn_role_probe_fn fn) { probe = fn; }
bool wn_role_confirm(const char *role, uint64_t run, bool *established)
{
    assert(!strcmp(role, "wendy.topology.v1"));
    return *established = run == 42;
}

struct pipe {
    uint8_t bytes[1024];
    size_t at, end;
    bool block;
};
ssize_t wendy_pki_write(void *context, const void *data, size_t size)
{
    struct pipe *p = context;
    p->block = !p->block;
    if (p->block)
        return -3;
    assert(size && p->end < sizeof p->bytes);
    p->bytes[p->end++] = *(const uint8_t *)data;
    return 1;
}
ssize_t wendy_pki_read(void *context, void *out, size_t size)
{
    struct pipe *p = context;
    if (p->at == p->end)
        return -2;
    assert(size);
    *(uint8_t *)out = p->bytes[p->at++];
    return 1;
}

static void *client(void *arg)
{
    uint64_t run = *(uint64_t *)arg;
    bool ready = false, established = false;
    int result = probe(peer, "wendy.topology.v1", run, &ready, &established);
    assert(run == 44 ? result == -1 : !result);
    assert(ready == (run == 42) && established == ready);
    return NULL;
}

static struct wn_rpc *take(void)
{
    struct wn_rpc *call;
    char name[37];
    while (!(call = wn_rpc_take(name)))
        usleep(1000);
    uint8_t device[16];
    assert(!wn_uuid_parse(name, device) && !memcmp(device, peer, 16));
    return call;
}

static void round_trip(uint64_t run)
{
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, client, &run));
    struct wn_rpc *out = take();
    struct pipe wire = {0};
    while (!wn_rpc_readable(out))
        assert(wn_rpc_step(out, &wire, now, true) >= 0);
    assert(!memcmp(wire.bytes, "WMR1\0\1", 6));
    assert(wn_get16(wire.bytes + 6) + 8u == wire.end);
    wire.at = 6;
    if (run == 44) {
        /* Overlong reply is rejected before reading the body. */
        wn_put16(wire.bytes + wire.at, 4097);
        assert(wn_rpc_step(out, &wire, now, true) > 0);
        assert(wn_rpc_step(out, &wire, now, true) < 0);
    } else {
        struct wn_rpc *in = wn_rpc_accept(peer, 1);
        assert(in);
        while (wn_rpc_step(in, &wire, now, true) >= 0) {}
        wn_rpc_close(in);
        assert(wire.end - wire.at == (run == 42 ? 6u : 2u));
        while (wire.at < wire.end)
            assert(wn_rpc_step(out, &wire, now, true) > 0);
    }
    wn_rpc_close(out);
    assert(!pthread_join(thread, NULL));
}

int main(void)
{
    wn_rpc_listen(true);
    assert(probe && !wn_rpc_accept(peer, 999));
    /* A valid held role followed by NUL and a suffix is a different name. */
    struct pipe invalid = {.bytes = "\0\x17\x0a\x13wendy.topology.v1\0x\x10\x2a", .end = 25};
    struct wn_rpc *in = wn_rpc_accept(peer, 1);
    assert(in);
    while (wn_rpc_step(in, &invalid, now, true) >= 0) {}
    assert(invalid.end == 25);
    wn_rpc_close(in);
    round_trip(42);
    round_trip(43); /* Empty protobuf is a valid negative reply. */
    round_trip(44);
    wn_rpc_listen(false);
    bool ready, established;
    assert(probe(peer, "wendy.topology.v1", 42, &ready, &established) == -1);
    return 0;
}
