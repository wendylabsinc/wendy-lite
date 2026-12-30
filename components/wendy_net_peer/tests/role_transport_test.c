/* Pump the real actor/worker handoff over a one-byte, backpressured BIO. */
#include "role_transport.h"
#include "mesh_topology.h"
#include "mesh_topology_rpc.h"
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
static bool active;
static uint64_t leader_run = UINT64_C(0xfedcba9876543210);
static const uint8_t report[280] = {1, 2, 3, 4};
struct wn_direct_watch { int deliveries; };
static struct wn_direct_watch subscription;

struct wn_direct_watch *wn_direct_open(void)
{
    assert(!active);
    active = true;
    subscription.deliveries = 0;
    return &subscription;
}

void wn_direct_close(struct wn_direct_watch *watch)
{
    assert(watch == &subscription && active);
    active = false;
}

int wn_direct_poll(struct wn_direct_watch *watch, const uint8_t **data, size_t *size)
{
    assert(watch == &subscription && active);
    *data = report;
    *size = watch->deliveries++ ? 3 : sizeof report;
    return 1;
}

bool wn_role_lookup(const char *role, uint8_t device[16], uint64_t *run)
{
    assert(!strcmp(role, WN_TOPOLOGY_ROLE));
    memcpy(device, peer, 16);
    *run = leader_run;
    return true;
}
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

static void direct(void)
{
    struct pipe request = {
        .bytes = {0, 11, 8, 0x90, 0xe4, 0xd0, 0xb2, 0x87, 0xd3, 0xae, 0xee, 0xfe, 1},
        .end = 13,
    };
    uint8_t stranger[16] = {2};
    struct wn_rpc *call = wn_rpc_accept(stranger, 4);
    struct pipe wire = request;
    assert(call);
    while (wn_rpc_step(call, &wire, now, true) >= 0) {}
    assert(!active && wire.end == request.end);
    wn_rpc_close(call);
    /* Revoke the run after a partial TLS write. Never send the suffix of
     * the report, even if the socket becomes writable again. */
    call = wn_rpc_accept(peer, 4);
    wire = request;
    while (wire.end < request.end + 140)
        assert(wn_rpc_step(call, &wire, now, true) >= 0);
    leader_run++;
    assert(wn_rpc_cancelled(call));
    assert(wn_rpc_step(call, &wire, now, true) < 0);
    assert(wire.end == request.end + 140);
    wn_rpc_close(call);
    assert(!active);
    leader_run--;

    call = wn_rpc_accept(peer, 4);
    wire = request;
    while (wn_rpc_step(call, &wire, now, true) >= 0) {}
    assert(active && wire.end == request.end + 2 + sizeof report);
    assert(wn_get16(wire.bytes + request.end) == sizeof report);
    assert(!memcmp(wire.bytes + request.end + 2, report, sizeof report));
    wn_rpc_close(call);
    assert(!active);

    /* A watch keeps the same stream, sends the next smaller frame after
     * extended idle, and closes before sampling under a superseded run. */
    call = wn_rpc_accept(peer, 5);
    wire = request;
    while (wire.end < request.end + 2 + sizeof report)
        assert(wn_rpc_step(call, &wire, now, true) >= 0);
    wire.at = wire.end;
    assert(wn_rpc_step(call, &wire, now, true) == 0);
    assert(wn_rpc_deadline(call) == now + 100000);
    now += INT64_C(3600000000);
    while (wire.end < wire.at + 5)
        assert(wn_rpc_step(call, &wire, now, true) >= 0);
    assert(wn_get16(wire.bytes + wire.at) == 3);
    wire.at = wire.end;
    leader_run++;
    now += 100000;
    assert(wn_rpc_step(call, &wire, now, true) < 0);
    assert(subscription.deliveries == 2);
    wn_rpc_close(call);
    assert(!active);
    leader_run--;
}

struct viewer {
    bool watch;
    unsigned received;
};
static bool consume(void *ctx, const uint8_t *data, size_t size)
{
    struct viewer *viewer = ctx;
    assert(size == 3 && !memcmp(data, report, size));
    viewer->received++;
    return true;
}

static bool stale(void *ctx)
{
    return ((struct viewer *)ctx)->received >= 2;
}

static void *relay(void *ctx)
{
    struct viewer *viewer = ctx;
    int result = wn_graph_relay(peer, leader_run, viewer->watch, viewer, consume, stale);
    assert(viewer->watch ? result == -1 : result == 0);
    return NULL;
}

static void graph(bool watch)
{
    struct viewer viewer = {.watch = watch};
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, relay, &viewer));
    struct wn_rpc *out = take();
    struct pipe wire = {0};
    while (!wn_rpc_readable(out))
        assert(wn_rpc_step(out, &wire, now, true) >= 0);
    assert(!memcmp(wire.bytes, "WMR1", 4));
    assert(wn_get16(wire.bytes + 4) == (watch ? 3 : 2));
    assert(wn_get16(wire.bytes + 6) + 8u == wire.end);
    wire.at = wire.end;
    for (int i = 0; i < 1 + watch; ++i) {
        wn_put16(wire.bytes + wire.end, 3);
        memcpy(wire.bytes + wire.end + 2, report, 3);
        wire.end += 5;
        while (wire.at < wire.end)
            assert(wn_rpc_step(out, &wire, now, true) >= 0);
    }
    assert(!pthread_join(thread, NULL));
    assert(wn_rpc_cancelled(out));
    wn_rpc_close(out);
    assert(viewer.received == 1u + watch);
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
    direct();
    graph(false);
    graph(true);
    wn_rpc_listen(false);
    bool ready, established;
    assert(probe(peer, "wendy.topology.v1", 42, &ready, &established) == -1);
    return 0;
}
