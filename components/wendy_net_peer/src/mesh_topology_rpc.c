// SPDX-License-Identifier: Apache-2.0
#include "mesh_topology_rpc.h"
#include "mesh_topology.h"
#include "wendy_net_roles.h"
#include "wendy_net_role_transport.h"
#include "wendy_net_task.h"
#include "wendy_com_agent.h"
#include "wendy_com_link.h"
#include "wendy_pki.h"
#include "esp_timer.h"
#include "pb_encode.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

/* Only the COM task admits requests and cancels by channel generation. Each
 * worker owns at most one borrowed frame until COM has finished using it. */
#define MAX_JOBS 3
struct query {
    int client;
    uint32_t request;
    uint8_t leader[16];
    uint64_t run;
    int64_t retry_until, first_frame_at;
    bool direct, delivered, watch;
    atomic_bool cancelled;
};
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct query jobs[MAX_JOBS];

struct transmission {
    struct wcom_operation op;
    struct query *query;
    const uint8_t *frame;
    size_t size;
    struct wcom_agent_msg_header header;
    uint8_t prefix[32];
    size_t used;
    struct wcom_tx_chunk chunks[3];
    bool ok;
    atomic_bool complete;
};

static bool stale(void *context)
{
    struct query *q = context;
    uint8_t device[16];
    uint64_t run;
    return atomic_load(&q->cancelled) || wendy_pki_reset_in_progress() ||
           (!q->delivered && q->retry_until && esp_timer_get_time() >= q->retry_until) ||
           !wn_role_lookup(WN_TOPOLOGY_ROLE, device, &run) || run != q->run ||
           memcmp(q->leader, device, 16);
}

/* Encode only the reply or event envelope. The last field is the borrowed frame,
 * queued as a separate chunk to avoid duplicating up to 4096 bytes on Lite. */
static bool write_prefix(pb_ostream_t *out, const pb_byte_t *data, size_t size)
{
    struct transmission *tx = out->state;
    if (data == tx->frame && size == tx->size)
        return true;
    if (size > sizeof tx->prefix - tx->used)
        return false;
    memcpy(tx->prefix + tx->used, data, size);
    tx->used += size;
    return true;
}

static bool write_frame(pb_ostream_t *out, const pb_field_t *field, void *const *arg)
{
    const struct transmission *tx = *arg;
    return pb_encode_tag_for_field(out, field) && pb_encode_string(out, tx->frame, tx->size);
}

static void sent(int link_id, const struct wcom_tx_chunk *chunk, bool success)
{
    (void)link_id;
    struct transmission *tx =
        (struct transmission *)((char *)chunk - offsetof(struct transmission, chunks[2]));
    /* Release channel admission on the COM task before the host can
     * request a chunked fallback. The worker still owns its storage. */
    if (!tx->query->watch || !tx->frame || !success)
        atomic_store(&tx->query->cancelled, true);
    tx->ok = success;
    atomic_store(&tx->complete, true);
}

static bool enqueue_frame(struct transmission *tx)
{
    int client = tx->query->client;
    int link = wcom_get_link_id(client);
    if (link < 0)
        return false;
    WendyComMessage msg = WendyComMessage_init_zero;
    pb_callback_t body = {.funcs.encode = write_frame, .arg = tx};
    if (tx->query->watch) {
        msg.which_msg = WendyComMessage_event_tag;
        msg.msg.event.which_data = WendyComEvent_mesh_topology_tag;
        WendyComTopologyEvent *event = &msg.msg.event.data.mesh_topology;
        event->request_id = tx->query->request;
        if (tx->frame)
            event->frame = body;
        else
            event->result = WendyComResult_WENDY_COM_RESULT_BAD_STATE;
    } else {
        msg.which_msg = WendyComMessage_response_tag;
        WendyComResponse *reply = &msg.msg.response;
        reply->request_id = tx->query->request;
        if (tx->frame) {
            reply->which_data = WendyComResponse_mesh_topology_tag;
            reply->data.mesh_topology = body;
        } else {
            reply->result = WendyComResult_WENDY_COM_RESULT_BUSY;
        }
    }
    pb_ostream_t out = {.callback = write_prefix, .state = tx, .max_size = UINT16_MAX};
    if (!pb_encode(&out, WendyComMessage_fields, &msg) || out.bytes_written != tx->used + tx->size)
        return false;
    tx->header = (struct wcom_agent_msg_header){
        .magic = WCOM_AGENT_MSG_MAGIC, .version = WCOM_AGENT_MSG_VERSION,
        .channel = wcom_get_channel(client), .body_size = htons(out.bytes_written),
    };
    struct wcom_tx_chunk *last = &tx->chunks[2];
    struct wcom_tx_chunk *prefix = last;
    if (tx->frame) {
        prefix = &tx->chunks[1];
        prefix->next = last;
        last->data = tx->frame;
        last->size = tx->size;
    }
    prefix->data = tx->prefix;
    prefix->size = tx->used;
    last->done_handler = sent;
    tx->chunks[0] = (struct wcom_tx_chunk){
        .data = &tx->header, .size = sizeof tx->header, .next = prefix,
    };
    wcom_send(link, tx->chunks);
    return true;
}

static void transmit(struct wcom_operation *op)
{
    struct transmission *tx = (struct transmission *)op;
    struct query *q = tx->query;
    if (!atomic_load(&q->cancelled)) {
        if (tx->frame && stale(q)) {
            if (q->watch) {
                atomic_store(&tx->complete, true);
                return;
            }
            tx->frame = NULL;
            tx->size = 0;
        }
        if (enqueue_frame(tx))
            return; // The final chunk returns ownership, even on disconnect.
    }
    atomic_store(&tx->complete, true);
}

static bool deliver(void *context, const uint8_t *frame, size_t size)
{
    struct query *q = context;
    if ((!q->watch && q->delivered) || atomic_load(&q->cancelled))
        return false;
    struct transmission tx = {.op.func = transmit, .query = q, .frame = frame, .size = size};
    wcom_core_exec(&tx.op);
    while (!atomic_load(&tx.complete))
        vTaskDelay(1);
    if (tx.ok && !q->delivered) {
        q->first_frame_at = esp_timer_get_time();
        q->delivered = true;
    }
    return tx.ok;
}

static void report(struct query *q)
{
    struct wn_direct_watch *w = wn_direct_open();
    while (w && !stale(q)) {
        const uint8_t *data;
        size_t size;
        int status = wn_direct_poll(w, &data, &size);
        if (status < 0)
            break;
        if (status > 0 && (!deliver(q, data, size) || !q->watch))
            break;
        vTaskDelay(pdMS_TO_TICKS(40) + 1);
    }
    wn_direct_close(w);
}

static void retire(struct query *q)
{
    pthread_mutex_lock(&lock);
    q->client = 0;
    pthread_mutex_unlock(&lock);
}

static void relay_watch(struct query *q)
{
    /* A new collector connection always starts a self-contained snapshot,
     * including after an interrupted multi-frame baseline. Do not forward
     * another update from a stale acquisition after a handoff. */
    /* Election after a route withdrawal can itself take longer than the
     * initial retry window. Leave an established viewer time to learn the
     * replacement manifest, authenticate and receive its first snapshot.
     * Allow for one 30 s connection attempt to the departing collector
     * and another to the replacement, in addition to election time. */
    const int64_t setup_retry_us = 15000000;
    const int64_t recovery_us = 90000000;
    unsigned backoff_ms = 250;
    while (!atomic_load(&q->cancelled) && !wendy_pki_reset_in_progress()) {
        if (q->retry_until && esp_timer_get_time() >= q->retry_until)
            return;
        q->delivered = false;
        if (wn_role_lookup(WN_TOPOLOGY_ROLE, q->leader, &q->run))
            (void)wn_graph_relay(q->leader, q->run, true, q, deliver, stale);
        if (atomic_load(&q->cancelled))
            return;
        int64_t now = esp_timer_get_time();
        /* A collector that repeatedly drops the stream just after sending
         * a snapshot must not trigger an endless full-state replay loop.
         * Handshake and collection latency do not count as healthy uptime. */
        if (!q->retry_until || (q->delivered && now - q->first_frame_at >= setup_retry_us)) {
            q->retry_until = now + (q->delivered ? recovery_us : setup_retry_us);
            backoff_ms = 250;
        } else if (q->delivered && q->retry_until > now + setup_retry_us) {
            /* The replacement is reachable but unstable. Limit further
             * snapshot replays to the shorter setup window. */
            q->retry_until = now + setup_retry_us;
        }
        if (now >= q->retry_until)
            return;
        vTaskDelay(pdMS_TO_TICKS(backoff_ms) + 1);
        if (backoff_ms < 4000)
            backoff_ms *= 2;
    }
}

static void serve(void *context)
{
    struct query *q = context;
    if (q->direct)
        report(q);
    else if (q->watch)
        relay_watch(q);
    else if (!stale(q))
        (void)wn_graph_relay(q->leader, q->run, false, q, deliver, stale);
    if (q->watch || !q->delivered)
        deliver(q, NULL, 0);
    retire(q);
}

WendyComResult wn_topology_request(int client, uint32_t request, const uint8_t *peer,
                                   const WendyComTopologyRequest *query)
{
    uint8_t device[16];
    uint64_t run;
    if (!wn_role_lookup(WN_TOPOLOGY_ROLE, device, &run))
        return WendyComResult_WENDY_COM_RESULT_BAD_STATE;
    if (peer && (query->scope.direct.collector_run != run || memcmp(peer, device, 16)))
        return WendyComResult_WENDY_COM_RESULT_BAD_STATE;

    struct query *q = NULL;
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < MAX_JOBS; ++i) {
        if (jobs[i].client == client && !atomic_load(&jobs[i].cancelled)) {
            pthread_mutex_unlock(&lock);
            return WendyComResult_WENDY_COM_RESULT_BUSY;
        }
        if (!jobs[i].client)
            q = &jobs[i];
    }
    if (q) {
        *q = (struct query){
            .client = client, .request = request, .run = run,
            .direct = peer != NULL, .watch = query->watch,
        };
        memcpy(q->leader, device, 16);
    }
    pthread_mutex_unlock(&lock);
    if (!q)
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    if (wendy_net_task_create(serve, "mesh-read", 4096, q, 4, NULL) != pdPASS) {
        retire(q);
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    }
    return WendyComResult_WENDY_COM_RESULT_OK;
}

void wn_topology_cancel(int client, uint32_t request, bool all)
{
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < MAX_JOBS; ++i) {
        struct query *q = &jobs[i];
        if (q->client == client && (all || (q->watch && q->request == request)))
            atomic_store(&q->cancelled, true);
    }
    pthread_mutex_unlock(&lock);
}
