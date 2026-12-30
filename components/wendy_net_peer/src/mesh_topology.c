// SPDX-License-Identifier: Apache-2.0
#include "mesh_topology.h"
#include "esp_timer.h"
#include "wendy_net_alloc.h"
#include "topology.pb.h"
#include "pb_encode.h"
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

/* At most eight attached carriers per router. The additional dictionary
 * entries are retained across churn and charged only as identities arrive. */
#define MAX_EDGES 8
#define MAX_ENDPOINTS 64
#define MAX_REPORTS 4
#define FRAME_LIMIT 4096
#define FRAME_TAG(name) wendy_mesh_topology_v1_TopologyFrame_##name##_tag

struct endpoint {
    uint8_t uuid[16];
    char *suffix;
};
struct edge {
    uint64_t id;
    uint16_t cost;
    uint8_t ref, carrier;
};
struct wn_direct_watch {
    struct endpoint *peers;
    unsigned defined, count;
    struct edge delivered[MAX_EDGES], captured[MAX_EDGES];
    unsigned degree;
    uint8_t *buffer;
    size_t capacity;
    int64_t due;
    bool sampled, initial, failed;
};

static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;
static struct wn_direct_watch *readers[MAX_REPORTS];
static atomic_uint active;

struct wn_direct_watch *wn_direct_open(void)
{
    struct wn_direct_watch *w = wendy_net_calloc(1, sizeof *w);
    if (!w)
        return NULL;
    w->initial = true;
    w->due = esp_timer_get_time();
    pthread_mutex_lock(&guard);
    for (unsigned i = 0; i < MAX_REPORTS; ++i) {
        if (readers[i])
            continue;
        readers[i] = w;
        atomic_fetch_add(&active, 1);
        pthread_mutex_unlock(&guard);
        return w;
    }
    pthread_mutex_unlock(&guard);
    wendy_net_free(w);
    return NULL;
}

void wn_direct_close(struct wn_direct_watch *w)
{
    if (!w)
        return;
    pthread_mutex_lock(&guard);
    for (unsigned i = 0; i < MAX_REPORTS; ++i)
        if (readers[i] == w) {
            readers[i] = NULL;
            atomic_fetch_sub(&active, 1);
        }
    pthread_mutex_unlock(&guard);
    for (unsigned i = 0; i < w->count; ++i)
        wendy_net_free(w->peers[i].suffix);
    wendy_net_free(w->peers);
    wendy_net_free(w->buffer);
    wendy_net_free(w);
}

static unsigned endpoint_ref(struct wn_direct_watch *w, const struct wn_direct_link *link)
{
    for (unsigned i = 0; i < w->count; ++i) {
        const struct endpoint *p = &w->peers[i];
        if (memcmp(p->uuid, link->uuid, 16))
            continue;
        if ((!p->suffix && !link->operator_suffix) ||
            (p->suffix && link->operator_suffix && !strcmp(p->suffix, link->operator_suffix)))
            return i + 1;
    }
    if (w->count == MAX_ENDPOINTS ||
        (link->operator_suffix && (!*link->operator_suffix || strlen(link->operator_suffix) > 1024)))
        return 0;
    struct endpoint *next = wendy_net_realloc(w->peers, (w->count + 1) * sizeof *next);
    if (!next)
        return 0;
    w->peers = next;
    struct endpoint *p = &next[w->count];
    memcpy(p->uuid, link->uuid, 16);
    p->suffix = link->operator_suffix ? wendy_net_strdup(link->operator_suffix) : NULL;
    if (link->operator_suffix && !p->suffix)
        return 0;
    return ++w->count;
}

void wn_direct_add(struct wn_direct_watch *w, const struct wn_direct_link *link)
{
    if (w->failed)
        return;
    if (!link || !link->cost || !link->id || w->degree == MAX_EDGES) {
        w->failed = true;
        return;
    }
    unsigned ref = endpoint_ref(w, link);
    if (!ref) {
        w->failed = true;
        return;
    }
    w->captured[w->degree++] = (struct edge){link->id, link->cost, ref, link->carrier};
}

void wn_direct_sample(void *context, void (*sample)(struct wn_direct_watch *, void *))
{
    if (!atomic_load(&active) || pthread_mutex_trylock(&guard))
        return;
    int64_t now = esp_timer_get_time();
    for (unsigned i = 0; i < MAX_REPORTS; ++i) {
        struct wn_direct_watch *w = readers[i];
        if (!w || w->sampled || w->due > now)
            continue;
        w->degree = 0;
        sample(w, context);
        w->sampled = true;
    }
    pthread_mutex_unlock(&guard);
}

static bool field(pb_ostream_t *out, unsigned tag, uint32_t value)
{
    return pb_encode_tag(out, PB_WT_VARINT, tag) && pb_encode_varint(out, value);
}

static bool length(pb_ostream_t *out, unsigned tag, size_t size)
{
    return pb_encode_tag(out, PB_WT_STRING, tag) && pb_encode_varint(out, size);
}

static bool write_operator(pb_ostream_t *out, const struct endpoint *p)
{
    size_t n = strlen(p->suffix);
    return length(out, wendy_mesh_refs_v1_Operator_principal_suffix_tag, n) &&
           pb_write(out, (const uint8_t *)p->suffix, n) &&
           length(out, wendy_mesh_refs_v1_Operator_installation_uuid_tag, 16) &&
           pb_write(out, p->uuid, 16);
}

static bool definitions(pb_ostream_t *out, const struct wn_direct_watch *w)
{
    unsigned i = w->defined;
    while (i < w->count && !w->peers[i].suffix)
        ++i;
    if (i != w->defined) {
        if (!length(out, wendy_mesh_refs_v1_Definitions_device_uuids_tag, (i-w->defined)*16))
            return false;
        for (unsigned j = w->defined; j < i; ++j)
            if (!pb_write(out, w->peers[j].uuid, 16))
                return false;
    }
    for (; i < w->count; ++i) {
        pb_ostream_t n = PB_OSTREAM_SIZING;
        if (!w->peers[i].suffix || !write_operator(&n, &w->peers[i]) ||
            !length(out, wendy_mesh_refs_v1_Definitions_operators_tag, n.bytes_written) ||
            !write_operator(out, &w->peers[i]))
            return false;
    }
    return true;
}

static unsigned cost_code(uint16_t cost)
{
    for (unsigned i = 0; i <= 6; ++i)
        if (cost == (64u << i))
            return i;
    return 7u + cost;
}

static bool encode(pb_ostream_t *out, const struct wn_direct_watch *w, struct edge *next)
{
    if (w->count > w->defined) {
        pb_ostream_t n = PB_OSTREAM_SIZING;
        if (!definitions(&n, w) || !length(out, FRAME_TAG(define), n.bytes_written) ||
            !definitions(out, w))
            return false;
    }
    uint8_t values[1 + MAX_EDGES * 6];
    pb_ostream_t packed = pb_ostream_from_buffer(values, sizeof values);
    bool matched[MAX_EDGES] = {0};
    memset(next, 0, sizeof w->delivered);
    if (w->initial) {
        if (!field(out, FRAME_TAG(snapshot), wendy_mesh_topology_v1_TopologyFrame_Snapshot_SNAPSHOT_COMPLETE) ||
            !pb_encode_varint(&packed, w->degree * 8))
            return false;
    } else {
        /* Keep parallel links independent. A different enumeration order
         * must never change a slot or cause a write. */
        for (unsigned slot = 0; slot < MAX_EDGES; ++slot) {
            const struct edge *old = &w->delivered[slot];
            if (!old->id)
                continue;
            for (unsigned j = 0; j < w->degree; ++j) {
                const struct edge *e = &w->captured[j];
                if (matched[j] || old->id != e->id || old->ref != e->ref || old->carrier != e->carrier)
                    continue;
                next[slot] = *e;
                matched[j] = true;
                break;
            }
            if (!next[slot].id) {
                if (!field(out, FRAME_TAG(drop_link), slot + 1))
                    return false;
            } else if (next[slot].cost != old->cost) {
                unsigned code = cost_code(next[slot].cost);
                if (!(code < 7 ? field(out, FRAME_TAG(set_cost), slot * 8 + code)
                               : field(out, FRAME_TAG(set_exact_cost), slot * 65536 + next[slot].cost)))
                    return false;
            }
        }
    }
    unsigned slot = 0;
    for (unsigned i = 0; i < w->degree; ++i) {
        if (matched[i])
            continue;
        const struct edge *e = &w->captured[i];
        while (slot < MAX_EDGES && next[slot].id)
            ++slot;
        if (slot == MAX_EDGES)
            return false;
        next[slot++] = *e;
        if (!pb_encode_varint(&packed, e->ref) ||
            !pb_encode_varint(&packed, cost_code(e->cost) * 16 + e->carrier))
            return false;
    }
    if (!packed.bytes_written)
        return true;
    return length(out, w->initial ? FRAME_TAG(rows) : FRAME_TAG(add), packed.bytes_written) &&
           pb_write(out, values, packed.bytes_written);
}

int wn_direct_poll(struct wn_direct_watch *w, const uint8_t **data, size_t *size)
{
    if (!w || !data || !size)
        return -1;
    if (pthread_mutex_trylock(&guard))
        return 0;
    bool sampled = w->sampled;
    pthread_mutex_unlock(&guard);
    if (!sampled)
        return esp_timer_get_time() > w->due + 5000000 ? -1 : 0;
    if (w->failed)
        return -1;
    struct edge next[MAX_EDGES] = {0};
    pb_ostream_t n = PB_OSTREAM_SIZING;
    if (!encode(&n, w, next) || n.bytes_written > FRAME_LIMIT)
        return -1;
    if (n.bytes_written > w->capacity) {
        uint8_t *buffer = wendy_net_realloc(w->buffer, n.bytes_written);
        if (!buffer)
            return -1;
        w->buffer = buffer;
        w->capacity = n.bytes_written;
    }
    if (n.bytes_written) {
        pb_ostream_t out = pb_ostream_from_buffer(w->buffer, w->capacity);
        if (!encode(&out, w, next) || out.bytes_written != n.bytes_written)
            return -1;
        memcpy(w->delivered, next, sizeof next);
        w->defined = w->count;
        w->initial = false;
        *data = w->buffer;
        *size = n.bytes_written;
    }
    pthread_mutex_lock(&guard);
    w->due = esp_timer_get_time() + 250000;
    w->sampled = false;
    pthread_mutex_unlock(&guard);
    return n.bytes_written ? 1 : 0;
}
