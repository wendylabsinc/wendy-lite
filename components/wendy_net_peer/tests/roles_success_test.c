/* SPDX-License-Identifier: Apache-2.0
 * Mesh time and the committed Babel lookup are deterministic. Manifest
 * deadlines and route proof checks go through the production directory.
 */
#include "roles_internal.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ROLE "example.worker.v1"
#define OBSERVER "example.os.v1"
#define SECOND INT64_C(1000000)
static int64_t now;
static uint64_t sequence = 100, running;
static unsigned starts, stops, probes, updates;
static bool route, fail, cancel, unreachable, disowned, old;
static struct wn_role_view observed;
static struct wnr_core core = {.ready = true};
static struct wnd_entry peer;
static struct wn_role offered[WN_ROLE_MAX];

int64_t esp_timer_get_time(void) { return now; }

void esp_fill_random(void *dst, size_t size)
{
    assert(size == sizeof sequence);
    sequence++;
    memcpy(dst, &sequence, size);
}

bool wnr_lookup(const struct wnr_core *c, const uint8_t dst[16], int64_t t, struct wb_route *r)
{
    assert(c == &core && t == now &&
           (!memcmp(dst, peer.address, 16) ||
            (peer.next && !memcmp(dst, peer.next->address, 16))));
    *r = (struct wb_route){.router = 5, .seqno = 10};
    return route;
}

static bool start(void *ctx, uint64_t run)
{
    assert(ctx == &running && !running && !wn_role_cancelled(ROLE, run));
    starts++;
    if (cancel) {
        assert(wn_role_set_eligible(ROLE, false));
        assert(wn_role_cancelled(ROLE, run));
    }
    if (fail)
        return false;
    running = run;
    return true;
}

static void stop_worker(void *ctx, uint64_t run)
{
    assert(ctx == &running && running == run && wn_role_cancelled(ROLE, run));
    running = 0;
    stops++;
}

static void changed(void *ctx, const struct wn_role_view *view)
{
    assert(ctx == &running);
    updates++;
    observed = *view;
}

static int probe(const uint8_t device[16], const char *name, uint64_t run, bool *ready,
                 bool *established)
{
    assert(!strcmp(name, ROLE) && !memcmp(device, peer.device, 16) &&
           run == peer.manifest.roles->entries[0].run);
    probes++;
    *ready = !disowned;
    *established = old;
    return unreachable ? -1 : 0;
}

static void tick(int64_t second)
{
    now = second * SECOND;
    wn_roles_tick(&core, now, true, 1000 * SECOND);
    wn_roles_dispatch();
}

static uint64_t publish(size_t expected)
{
    uint64_t revision;
    assert(wn_roles_snapshot(offered, &revision) == expected);
    if (expected)
        assert(!strcmp(offered[0].name, ROLE));
    assert(wn_roles_current(revision));
    wn_roles_commit(revision);
    return revision;
}

int main(void)
{
    const uint8_t expected[] = {0x63, 0xa5, 0xe6, 0x87, 0x71, 0x0d, 0x4a, 0xd0, 0x4f, 0x3b, 0xa0,
                                0x62, 0xb1, 0x3e, 0x40, 0xd1, 0x3b, 0xed, 0x28, 0x2f, 0x75, 0xcf,
                                0x1a, 0xe2, 0xac, 0x3b, 0x11, 0xfd, 0xd6, 0x49, 0x97, 0xb8};
    uint8_t tenant[16] = {0}, score[32], device[16];
    uint64_t run;
    bool established;
    wn_uuid_format(tenant, core.directory.tenant);
    core.directory.self[15] = 1;
    peer.device[15] = 2;
    assert(wn_role_rank(tenant, ROLE, core.directory.self, score) && !memcmp(score, expected, 32));
    assert(wn_role_rank(tenant, ROLE, peer.device, score) && memcmp(score, expected, 32) > 0);
    wn_address(peer.device, peer.address);
    core.directory.entries = &peer;
    peer.deadline_us = 900 * SECOND;
    peer.manifest.origin = (struct wn_origin){.router_id = 5, .seqno = 10};
    struct wnd_roles *roles = calloc(1, sizeof *roles + 2 * sizeof(struct wn_role));
    assert(roles);
    roles->count = 2;
    strcpy(roles->entries[0].name, ROLE);
    strcpy(roles->entries[1].name, OBSERVER);
    roles->entries[1].run = 44;
    peer.manifest.roles = roles;

    const struct wn_role_handler h = {start, stop_worker, changed, &running};
    assert(wn_role_observe_os(OBSERVER));
    assert(!wn_role_register(OBSERVER, &h));
    assert(!wn_role_set_eligible(OBSERVER, true));
    assert(wn_role_register(ROLE, &h));
    assert(!wn_role_register(ROLE, &h));
    assert(wn_role_set_eligible(ROLE, true));
    wn_role_set_probe(probe);
    tick(1);
    uint64_t draft = publish(1);
    assert(!offered[0].run && updates == 1 && !observed.reachable);
    tick(3);
    assert(!starts);
    tick(4);
    assert(starts == 1 && running && !wn_role_confirm(ROLE, running, NULL));
    tick(5);
    assert(!wn_roles_current(draft));
    publish(1);
    assert(offered[0].run == running && wn_role_confirm(ROLE, running, &established) &&
           !established);
    assert(wn_role_lookup(ROLE, device, &run) && run == running && device[15] == 1);

    /* Higher-ranked offers and a short-lived double hold never evict us. */
    route = true;
    tick(6);
    assert(!stops && updates == 2 && !wn_role_lookup(OBSERVER, device, &run));
    peer.manifest.platform_os = true;
    tick(6);
    assert(!wn_role_lookup(OBSERVER, device, &run));
    peer.manifest.agent_mtls = true;
    roles->entries[0].run = 11;
    tick(7);
    assert(observed.contested && wn_role_lookup(OBSERVER, device, &run) && run == 44);
    route = false;
    tick(11);
    assert(!observed.contested && !probes && !stops);
    route = true;
    unreachable = true;
    tick(12);
    tick(17);
    tick(18);
    assert(probes == 1 && !stops);
    unreachable = false;
    disowned = true;
    tick(22);
    tick(23);
    assert(probes == 2 && !stops && !observed.contested);
    disowned = false;
    roles->entries[0].run = 12;
    tick(24);
    tick(29);
    /* A positive reply for run 12 cannot yield to a new run 13. */
    roles->entries[0].run = 13;
    tick(30);
    assert(probes == 3 && running && !stops);
    tick(35);
    /* A reply ready at 35 is stale if the actor only reconciles at 42.
     * Retain our worker and require a fresh confirmation before yielding. */
    tick(42);
    assert(probes == 5 && running && !stops);
    tick(43);
    assert(!running && stops == 1);
    assert(wn_role_lookup(ROLE, device, &run) && run == 13 && device[15] == 2);
    publish(1);
    assert(!offered[0].run);

    /* A missing proof makes lookup fail immediately. Restore inside grace. */
    peer.manifest.origin.seqno++;
    tick(44);
    assert(!wn_role_lookup(ROLE, device, &run) && observed.run == 13 && !observed.reachable);
    tick(49);
    peer.manifest.origin.seqno--;
    tick(50);
    assert(!running && starts == 1);
    route = false;
    tick(51);
    tick(60);
    assert(!running);
    tick(61);
    tick(62);
    assert(starts == 2 && running != 101 && running);
    publish(1);

    /* An established worker outlives a higher-ranked recent stand-in. */
    tick(123);
    assert(wn_role_confirm(ROLE, running, &established) && established);
    route = true;
    tick(124);
    tick(129);
    tick(130);
    assert(!old && running && probes == 6);
    old = true;
    tick(134);
    tick(135);
    assert(!running && probes == 7 && stops == 2);

    /* Explicit withdrawal with a higher-ranked offer retains one stagger. */
    roles->entries[0].run = 0;
    tick(136);
    tick(139);
    assert(!running);
    cancel = true;
    tick(142);
    assert(starts == 3 && stops == 3 && !running);
    publish(0);
    cancel = false;
    fail = true;
    route = false;
    assert(wn_role_set_eligible(ROLE, true));
    tick(143);
    tick(146);
    assert(starts == 4 && !running && stops == 3);
    publish(0);

    fail = false;
    assert(wn_role_set_eligible(ROLE, true));
    tick(147);
    tick(150);
    tick(151);
    assert(running && wn_role_confirm(ROLE, running, NULL));
    tick(166);
    assert(!running && stops == 4);
    publish(0);
    /* Partial gateway visibility can resolve an OS binding but never lead. */
    core.config.endpoint_gateway = true;
    struct wne_entry endpoint = {.roles = roles, .platform_os = true, .deadline_us = 168 * SECOND};
    memcpy(endpoint.device, peer.device, 16);
    core.endpoints.entries = &endpoint;
    route = true;
    assert(wn_role_set_eligible(ROLE, true));
    tick(167);
    assert(observed.partial && !wn_role_lookup(OBSERVER, device, &run));
    endpoint.agent_mtls = true;
    tick(167);
    assert(wn_role_lookup(OBSERVER, device, &run) && run == 44);
    now = 168 * SECOND;
    assert(!wn_role_lookup(OBSERVER, device, &run));
    tick(180);
    publish(0);
    assert(!running);
    /* An offer arriving during discovery participates in the first slot. */
    core.config.endpoint_gateway = false;
    route = false;
    tick(181);
    route = true;
    tick(183);
    tick(184);
    assert(!running);
    tick(187);
    tick(188);
    assert(running);
    assert(!wn_role_unregister(ROLE));
    tick(189);
    assert(!running && wn_role_unregister(ROLE));

    /* A new observer chooses by shared rendezvous rank, then remains sticky.
     * The fixture score for device 3 is higher than device 1. */
    core.directory.self[15] = 2;
    peer.device[15] = 1;
    wn_address(peer.device, peer.address);
    roles->entries[0].run = 41;
    struct wnd_entry other = peer;
    other.device[15] = 3;
    wn_address(other.device, other.address);
    peer.next = &other;
    assert(wn_role_register(ROLE, &h));
    tick(190);
    assert(observed.contested && observed.device[15] == 3);
    other.manifest.origin.seqno++;
    tick(191);
    assert(!observed.contested && observed.device[15] == 1);
    other.manifest.origin.seqno--;
    tick(192);
    assert(observed.contested && observed.device[15] == 1);
    assert(wn_role_unregister(ROLE));
    /* An all-zero UUID is a valid candidate, not an implicit incumbent.
     * Device 2 outranks device 0 in this fixture. */
    core.directory.self[15] = 1;
    peer.device[15] = 0;
    other.device[15] = 2;
    wn_address(peer.device, peer.address);
    wn_address(other.device, other.address);
    assert(wn_role_register(ROLE, &h));
    tick(193);
    assert(observed.contested && observed.device[15] == 2);
    assert(wn_role_unregister(ROLE));
    assert(wn_roles_shutdown());
    free(roles);
    puts("role election lifecycle passed");
    return 0;
}
