/* SPDX-License-Identifier: Apache-2.0
 * The router owns all directory reads. Only small copied values cross to a
 * worker for a callback or authenticated RPC. Per-role deadlines use uptime.
 */
#include "roles_internal.h"
#include "wendy_net_profile.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "wendy_pki_crypto.h"
#include <pthread.h>
#include <string.h>
#if defined(ESP_PLATFORM) && CONFIG_WENDY_NET_PEER
#include "wendy_net_task.h"
#endif

#define SECOND INT64_C(1000000)
#define DISCOVERY (3 * SECOND)
#define LOSS_GRACE (10 * SECOND)
#define STAGGER (3 * SECOND)
#define MERGE (5 * SECOND)
#define ESTABLISHED (60 * SECOND)
#define PREPARE_LIMIT (15 * SECOND)
#define MAX_AGE (3 * SECOND)

/* Reserve the first slot for the permanent observer. */
#if WENDY_NET_SMALL_RESOURCES
#define SLOT_COUNT 2
#else
#define SLOT_COUNT (WN_ROLE_MAX + 1)
#endif

struct holder {
    uint8_t device[16];
    uint64_t run;
};
enum phase { IDLE, START, PREPARED, ACTIVE, STOP };
struct role_slot {
    char name[WN_ROLE_NAME_MAX + 1];
    struct wn_role_handler handler;
    struct wn_role_view view;
    int64_t until;
    bool registered, eligible, offer, closing, busy, starting, notify, loss;
    enum phase phase;
    uint64_t local;
    int64_t started, vacancy, due, publish_by;
    struct holder rival, rejected, cursor;
    int64_t probe_at, confirmed_until;
    bool probe, established, rotate;
};
static struct role_slot slots[SLOT_COUNT];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static wn_role_probe_fn probe_fn;
static uint64_t changes, published;
static bool working;

bool wn_role_rank(const uint8_t tenant[16], const char *name, const uint8_t device[16],
                  uint8_t score[32])
{
    if (!wn_role_name_valid(name))
        return false;
    uint8_t input[sizeof("wendy-role-v1") + 16 + WN_ROLE_NAME_MAX + 1 + 16] = "wendy-role-v1";
    size_t offset = sizeof("wendy-role-v1");
    memcpy(input + offset, tenant, 16);
    offset += 16;
    memcpy(input + offset, name, strlen(name) + 1);
    offset += strlen(name) + 1;
    memcpy(input + offset, device, 16);
    return !wendy_pki_sha256(input, offset + 16, score);
}

static struct role_slot *find(const char *name)
{
    if (wn_role_name_valid(name))
        for (unsigned i = 0; i < SLOT_COUNT; ++i)
            if (!strcmp(slots[i].name, name))
                return slots + i;
    return NULL;
}

void wn_role_set_probe(wn_role_probe_fn fn)
{
    pthread_mutex_lock(&lock);
    probe_fn = fn;
    pthread_mutex_unlock(&lock);
}

bool wn_role_observe_os(const char *name)
{
    pthread_mutex_lock(&lock);
    bool ok = wn_role_name_valid(name) && (!slots[0].name[0] ? !find(name) : find(name) == slots);
    if (ok)
        strcpy(slots[0].name, name);
    pthread_mutex_unlock(&lock);
    return ok;
}

bool wn_role_register(const char *name, const struct wn_role_handler *handler)
{
    if (!wn_role_name_valid(name) || !handler || (!handler->start && !handler->changed) ||
        (!!handler->start != !!handler->stop) || (handler->start && WENDY_NET_SMALL_RESOURCES))
        return false;
    pthread_mutex_lock(&lock);
    struct role_slot *s = find(name);
    if (!s)
        for (unsigned i = 1; i < SLOT_COUNT; i++)
            if (!slots[i].name[0]) {
                s = slots + i;
                strcpy(s->name, name);
                break;
            }
    bool ok = s && !s->registered && !(s == slots && handler->start);
    if (ok) {
        s->registered = true;
        s->handler = *handler;
        s->notify = handler->changed != NULL;
    }
    pthread_mutex_unlock(&lock);
    return ok;
}

static void stop(struct role_slot *s)
{
    if (s->phase == ACTIVE) {
        changes++;
        s->until = 0;
    }
    if (s->phase != IDLE)
        s->phase = s->phase == START && !s->starting ? IDLE : STOP;
    s->probe = s->rotate = false;
    s->confirmed_until = 0;
    s->rival.run = 0;
    s->publish_by = s->due = 0;
}

static void withdraw(struct role_slot *s)
{
    if (s->offer)
        changes++;
    s->offer = false;
    stop(s);
}

bool wn_role_set_eligible(const char *name, bool eligible)
{
    pthread_mutex_lock(&lock);
    struct role_slot *s = find(name);
    bool ok = s && s->registered && s->handler.start && !s->closing;
    if (ok) {
        s->eligible = eligible;
        if (!eligible)
            withdraw(s);
    }
    pthread_mutex_unlock(&lock);
    return ok;
}

bool wn_role_unregister(const char *name)
{
    pthread_mutex_lock(&lock);
    struct role_slot *s = find(name);
    bool done = true;
    if (s && s->registered) {
        s->closing = true;
        s->eligible = s->notify = false;
        withdraw(s);
        done = !s->busy && s->phase == IDLE;
        if (done) {
            if (s == slots) {
                s->registered = s->closing = false;
                s->handler = (struct wn_role_handler){0};
            } else
                memset(s, 0, sizeof *s);
        }
    }
    pthread_mutex_unlock(&lock);
    return done;
}

bool wn_role_lookup(const char *name, uint8_t device[16], uint64_t *run)
{
    pthread_mutex_lock(&lock);
    struct role_slot *s = find(name);
    bool ok = s && device && run && s->view.reachable && s->until > esp_timer_get_time();
    if (ok) {
        memcpy(device, s->view.device, 16);
        *run = s->view.run;
    }
    pthread_mutex_unlock(&lock);
    return ok;
}

bool wn_role_confirm(const char *name, uint64_t run, bool *established)
{
    pthread_mutex_lock(&lock);
    struct role_slot *s = find(name);
    int64_t now = esp_timer_get_time();
    bool ready = s && run && s->phase == ACTIVE && s->local == run && s->until > now;
    if (established)
        *established = ready && now - s->started >= ESTABLISHED;
    pthread_mutex_unlock(&lock);
    return ready;
}

bool wn_role_cancelled(const char *name, uint64_t run)
{
    pthread_mutex_lock(&lock);
    struct role_slot *s = find(name);
    bool cancelled = !s || !run || s->local != run || s->phase == IDLE || s->phase == STOP;
    pthread_mutex_unlock(&lock);
    return cancelled;
}

size_t wn_roles_snapshot(struct wn_role out[WN_ROLE_MAX], uint64_t *revision)
{
    size_t count = 0;
    pthread_mutex_lock(&lock);
    for (unsigned i = 1; i < SLOT_COUNT; ++i) {
        struct role_slot *s = slots + i;
        if (!s->offer)
            continue;
        strcpy(out[count].name, s->name);
        out[count++].run = s->phase == ACTIVE ? s->local : 0;
    }
    *revision = changes;
    pthread_mutex_unlock(&lock);
    return count;
}

bool wn_roles_current(uint64_t revision)
{
    pthread_mutex_lock(&lock);
    bool current = revision == changes;
    pthread_mutex_unlock(&lock);
    return current;
}

void wn_roles_commit(uint64_t revision)
{
    pthread_mutex_lock(&lock);
    published = revision;
    if (revision == changes)
        for (unsigned i = 1; i < SLOT_COUNT; ++i)
            slots[i].publish_by = 0;
    pthread_mutex_unlock(&lock);
}

static bool same(const struct holder *a, const struct holder *b)
{
    return a->run == b->run && !memcmp(a->device, b->device, 16);
}

static void update(struct role_slot *s, const struct holder *binding, bool contested, bool partial,
                   int64_t until)
{
    struct wn_role_view *view = &s->view;
    s->until = until;
    if (view->reachable == !!until && view->contested == contested && view->partial == partial &&
        view->run == binding->run && !memcmp(view->device, binding->device, 16))
        return;
    *view = (struct wn_role_view){
        .run = binding->run, .reachable = until != 0, .contested = contested, .partial = partial};
    memcpy(view->device, binding->device, 16);
    if (s->handler.changed && !s->closing)
        s->notify = true;
}

struct observations {
    const uint8_t *tenant, *self;
    uint8_t score[32];
    bool ranked, released;
    unsigned ahead, holders;
    struct holder peer;
    int64_t until;
};

static bool higher(struct observations *o, const char *name, const uint8_t device[16])
{
    uint8_t score[32];
    if (!o->ranked)
        o->ranked = wn_role_rank(o->tenant, name, o->self, o->score);
    if (!o->ranked || !wn_role_rank(o->tenant, name, device, score))
        return false;
    int cmp = memcmp(score, o->score, 32);
    return cmp > 0 || (!cmp && memcmp(device, o->self, 16) > 0);
}

/* Observers keep an existing binding while reachable. A holder visits
 * competitors in a ring so one stale or unresponsive claim cannot mask
 * another. Don't switch targets while a comparison is in flight. */
static bool prefer(const struct role_slot *s, const struct observations *o,
                   const struct holder *candidate)
{
    const struct holder *old = &o->peer;
    if (!old->run)
        return true;
    if (s->phase != ACTIVE) {
        if (s->view.run && !memcmp(old->device, s->view.device, 16))
            return false;
        if (s->view.run && !memcmp(candidate->device, s->view.device, 16))
            return true;
        struct observations comparison = {.tenant = o->tenant, .self = old->device};
        return higher(&comparison, s->name, candidate->device);
    } else {
        if (same(old, &s->rival))
            return false;
        if (same(candidate, &s->rival))
            return true;
        bool after = memcmp(candidate->device, s->cursor.device, 16) > 0;
        if (after != (memcmp(old->device, s->cursor.device, 16) > 0))
            return after;
    }
    return memcmp(candidate->device, old->device, 16) < 0;
}

static void observe(const struct role_slot *s, struct observations *o,
                    const struct wnd_roles *roles, bool os, const uint8_t device[16], int64_t until)
{
    if (!memcmp(o->self, device, 16))
        return;
    if (roles && (s != slots || os))
        for (unsigned i = 0; i < roles->count; ++i) {
            const struct wn_role *role = &roles->entries[i];
            if (strcmp(s->name, role->name))
                continue;
            if (!role->run) {
                if (s->offer && s->phase == IDLE && higher(o, s->name, device))
                    o->ahead++;
                break;
            }
            struct holder peer = {.run = role->run};
            memcpy(peer.device, device, 16);
            if (same(&peer, &s->rejected))
                break;
            o->holders++;
            if (prefer(s, o, &peer)) {
                o->peer = peer;
                o->until = until;
            }
            return;
        }
    if (s->view.run && !memcmp(device, s->view.device, 16))
        o->released = true;
}

static void gather(struct wnr_core *core, const struct role_slot *s, struct observations *o,
                   int64_t now)
{
    struct wb_route route;
    if (core->config.endpoint_gateway) {
        for (const struct wne_entry *e = core->endpoints.entries; e; e = e->next) {
            if (e->withdraw || !e->roles || e->deadline_us <= now)
                continue;
            uint8_t address[16];
            wn_address(e->device, address);
            if (wnr_lookup(core, address, now, &route) && !route.local)
                observe(s, o, e->roles, e->platform_os && e->agent_mtls, e->device,
                        e->deadline_us);
        }
        return;
    }
    for (const struct wnd_entry *e = core->directory.entries; e; e = e->next) {
        if (e->manifest.withdraw || e->pending_receipt || e->deadline_us <= now ||
            (!e->manifest.roles && (!s->view.run || memcmp(e->device, s->view.device, 16))) ||
            !wnr_lookup(core, e->address, now, &route) || route.local)
            continue;
        int64_t until =
            wnd_route_deadline(&core->directory, e->address, route.router, route.seqno, now);
        if (until > now)
            observe(s, o, e->manifest.roles, e->manifest.platform_os && e->manifest.agent_mtls,
                    e->device, until);
    }
}

static bool reconcile_conflict(struct role_slot *s, struct observations *o, int64_t now)
{
    if (!same(&s->rival, &o->peer)) {
        s->rival = o->peer;
        s->probe_at = now + MERGE;
        s->probe = s->rotate = false;
        s->confirmed_until = 0;
    }
    if (!s->rival.run)
        return false;
    /* A live response can still age out between worker completion and
     * the next router turn. An expired response cannot force a handoff. */
    if (s->confirmed_until > now) {
        s->confirmed_until = 0;
        bool local_established = now - s->started >= ESTABLISHED;
        if (local_established != s->established ? s->established
                                                : higher(o, s->name, s->rival.device))
            return true;
    }
    if (s->rotate && o->holders > 1) {
        s->cursor = s->rival;
        s->rival.run = 0;
        s->rotate = false;
    } else if (!s->busy && !s->probe && probe_fn && now >= s->probe_at) {
        s->probe = true;
        s->probe_at = now + MERGE;
    }
    return false;
}

static void reconcile(struct role_slot *s, struct observations *o, bool partial, int64_t now,
                      int64_t own_deadline)
{
    if (o->peer.run) {
        s->due = 0;
        if (s->phase == START || s->phase == PREPARED ||
            (s->phase == ACTIVE && reconcile_conflict(s, o, now)))
            stop(s);
        if (s->phase != ACTIVE) {
            update(s, &o->peer, o->holders > 1, partial,
                   o->until < now + MAX_AGE ? o->until : now + MAX_AGE);
            return;
        }
    } else if (s->phase == ACTIVE) {
        (void)reconcile_conflict(s, o, now);
    } else if (s->phase == PREPARED) {
        s->phase = ACTIVE;
        s->started = now;
        s->publish_by = now + PREPARE_LIMIT;
        changes++;
    }
    if (s->phase == ACTIVE) {
        struct holder local = {.run = s->local};
        memcpy(local.device, o->self, 16);
        update(s, &local, o->holders > 0, false,
               own_deadline < now + MAX_AGE ? own_deadline : now + MAX_AGE);
        return;
    }

    /* Preserve a missing binding as suspect, but never allow dialing it. */
    bool lost = s->view.run && !o->released && memcmp(s->view.device, o->self, 16);
    if (s->view.reachable || !s->vacancy || o->released) {
        s->vacancy = now;
        s->loss = lost;
    }
    struct holder history = {0};
    if (lost && now - s->vacancy < LOSS_GRACE) {
        memcpy(history.device, s->view.device, 16);
        history.run = s->view.run;
    }
    update(s, &history, false, partial, 0);
    if (!s->offer || s->phase != IDLE)
        return;
    /* Count offers learned during discovery. Once the wait elapses, a
     * late offer cannot continually postpone a candidate's turn. */
    int64_t start = s->vacancy + (s->loss ? LOSS_GRACE : DISCOVERY);
    if (now < start)
        return;
    int64_t due = start + STAGGER * o->ahead;
    if (!s->due || due < s->due)
        s->due = due;
    if (now >= s->due) {
        do {
            esp_fill_random(&s->local, sizeof s->local);
        } while (!s->local);
        s->phase = START;
        s->started = now;
        s->due = 0;
    }
}

static bool pending(const struct role_slot *s)
{
    return s->phase == START || s->phase == STOP || s->notify || s->probe;
}

#if defined(ESP_PLATFORM) && CONFIG_WENDY_NET_PEER
static void worker(void *unused);
#endif
static void kick(void)
{
    if (working)
        return;
    for (unsigned i = 0; i < SLOT_COUNT; ++i)
        if (pending(slots + i)) {
            working = true;
#if defined(ESP_PLATFORM) && CONFIG_WENDY_NET_PEER
            if (wendy_net_task_create(worker, "mesh-roles", 8192, NULL, 4, NULL) != pdPASS)
                working = false;
#endif
            break;
        }
}

void wn_roles_tick(struct wnr_core *core, int64_t now, bool authorised, int64_t own_deadline)
{
    uint8_t tenant[16];
    bool partial = core->config.endpoint_gateway;
    authorised = authorised && !core->stopped && core->ready && own_deadline > now &&
                 !wn_uuid_parse(core->directory.tenant, tenant);
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        struct role_slot *s = slots + i;
        if (!s->name[0])
            continue;
        if (!authorised) {
            withdraw(s);
            update(s, &(struct holder){0}, false, partial, 0);
            s->vacancy = 0;
            continue;
        }
        if (((s->phase == START || s->phase == PREPARED) && now - s->started >= PREPARE_LIMIT) ||
            (s->publish_by && s->publish_by <= now))
            s->eligible = false;
        if (!s->eligible || partial)
            withdraw(s);
        else if (!s->offer) {
            s->offer = true;
            s->vacancy = now;
            s->loss = false;
            changes++;
        }
        struct observations o = {.tenant = tenant, .self = core->directory.self};
        gather(core, s, &o, now);
        reconcile(s, &o, partial, now, own_deadline);
        /* No publication is possible while isolated. Keep the draft dirty
         * for immediate publication on the next attachment. */
        if (own_deadline == INT64_MAX)
            s->publish_by = 0;
    }
    if (published != changes)
        core->publication_dirty = true;
    kick();
    pthread_mutex_unlock(&lock);
}

bool wn_roles_shutdown(void)
{
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < SLOT_COUNT; ++i) {
        struct role_slot *s = slots + i;
        withdraw(s);
        s->vacancy = 0;
        s->rejected.run = 0;
        update(s, &(struct holder){0}, false, false, 0);
    }
    kick();
    bool done = !working;
    for (unsigned i = 0; i < SLOT_COUNT; ++i)
        done = done && !pending(slots + i);
    pthread_mutex_unlock(&lock);
    return done;
}

/* One short-lived dispatcher serializes callbacks. Never lend a directory
 * reference or hold the supervisor mutex across application or RPC code. */
#if defined(ESP_PLATFORM) && CONFIG_WENDY_NET_PEER
static void worker(void *unused)
{
    (void)unused;
#else
void wn_roles_dispatch(void)
{
#endif
    pthread_mutex_lock(&lock);
    for (;;) {
        struct role_slot *s = NULL;
        for (unsigned i = 0; i < SLOT_COUNT; ++i)
            if (pending(slots + i)) {
                s = slots + i;
                break;
            }
        if (!s)
            break;
        s->busy = true;
        struct wn_role_handler h = s->handler;
        uint64_t local = s->local;
        if (s->phase == STOP) {
            pthread_mutex_unlock(&lock);
            h.stop(h.context, local);
            pthread_mutex_lock(&lock);
            s->phase = IDLE;
        } else if (s->phase == START) {
            s->starting = true;
            pthread_mutex_unlock(&lock);
            bool ready = h.start(h.context, local);
            pthread_mutex_lock(&lock);
            s->starting = false;
            if (!ready) {
                s->phase = IDLE;
                s->eligible = false;
                withdraw(s);
            } else if (s->phase == START)
                s->phase = PREPARED;
        } else if (s->notify) {
            struct wn_role_view view = s->view;
            s->notify = false;
            pthread_mutex_unlock(&lock);
            h.changed(h.context, &view);
            pthread_mutex_lock(&lock);
        } else {
            struct holder peer = s->rival;
            wn_role_probe_fn fn = probe_fn;
            int64_t deadline = s->probe_at;
            s->probe = false;
            pthread_mutex_unlock(&lock);
            bool ready = false, established = false;
            int err = fn && esp_timer_get_time() < deadline
                          ? fn(peer.device, s->name, peer.run, &ready, &established)
                          : -1;
            int64_t received = esp_timer_get_time();
            pthread_mutex_lock(&lock);
            if (s->phase == ACTIVE && s->local == local && same(&s->rival, &peer) &&
                s->probe_at == deadline) {
                s->rotate = true;
                if (received >= deadline + SECOND)
                    err = -1;
                if (!err && ready) {
                    s->confirmed_until = received + MERGE;
                    s->established = established;
                } else if (!err) {
                    s->rejected = peer;
                    s->cursor = peer;
                }
            }
        }
        s->busy = false;
    }
    working = false;
    pthread_mutex_unlock(&lock);
}
