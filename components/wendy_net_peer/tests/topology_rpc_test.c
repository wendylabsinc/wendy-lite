// FreeRTOS and authenticated transport effects run deterministically inline.
#include <assert.h>
typedef int BaseType_t;
typedef unsigned UBaseType_t;
typedef void (*TaskFunction_t)(void *);
void vTaskDelay(unsigned ticks);
#define pdPASS 1
#define pdMS_TO_TICKS(ms) (ms)
#include "../src/mesh_topology_rpc.c"

static int64_t now, replacement_at;
static unsigned leader = 7, relays, events, terminal, replies;
static bool fail, interrupted, slow;
static const uint8_t baseline_chunk[4096] = {0x38, 2, 0x52, 0xfb, 0x1f};
static const uint8_t initial[] = {0x38, 1, 0x42, 1, 0};
static const uint8_t edit[] = {0x10, 0};
static TaskFunction_t worker;
static void *job;

int64_t esp_timer_get_time(void) { return now; }
bool wendy_pki_reset_in_progress(void) { return false; }
bool wn_role_lookup(const char *role, uint8_t device[16], uint64_t *run)
{
    assert(!strcmp(role, "wendy.topology.v1"));
    memset(device, leader, 16);
    *run = leader + 100;
    return leader != 0 && now >= replacement_at;
}
BaseType_t wendy_net_task_create(TaskFunction_t function, const char *name, uint32_t stack_bytes,
                                 void *argument, UBaseType_t priority, TaskHandle_t *task)
{
    worker = function;
    job = argument;
    return pdPASS;
}
static void empty(struct wn_direct_watch *w, void *context) {}
void vTaskDelay(unsigned ticks)
{
    now += ticks * 1000;
    wn_direct_sample(NULL, empty);
}
void wcom_core_exec(struct wcom_operation *op) { op->func(op); }
int wcom_get_link_id(int client) { assert(client == 22); return 5; }
int wcom_get_channel(int client) { assert(client == 22); return 4; }
void wcom_send(int link, struct wcom_tx_chunk *chunk)
{
    const struct wcom_agent_msg_header *h = chunk->data;
    assert(link == 5 && h->channel == 4 && h->magic == WCOM_AGENT_MSG_MAGIC);
    const struct wcom_tx_chunk *prefix = chunk->next;
    const struct wcom_tx_chunk *body = prefix->next;
    if (*(const uint8_t *)prefix->data == 0x22) {
        if (body) {
            const uint8_t expected[] = {0x22, 9, 8, 3, 0x7a, 5};
            assert(prefix->size == sizeof expected && !memcmp(prefix->data, expected, sizeof expected));
            assert(body->size == sizeof initial && !memcmp(body->data, initial, sizeof initial));
            ++replies;
            body->done_handler(link, body, true);
        } else {
            const uint8_t expected[] = {0x22, 4, 8, 3, 16, 4};
            assert(prefix->size == sizeof expected && !memcmp(prefix->data, expected, sizeof expected));
            prefix->done_handler(link, prefix, true);
            /* Model a host retry before the failed unary worker gets CPU. */
            WendyComTopologyRequest retry = {.which_scope = WendyComTopologyRequest_full_tag, .watch = true};
            assert(!wn_topology_request(22, 4, NULL, &retry));
        }
    } else if (body && interrupted) {
        const uint8_t expected[] = {0x2a, 0x88, 0x20, 0x2a, 0x85, 0x20, 8, 3, 0x12, 0x80, 0x20};
        assert(prefix->size == sizeof expected && !memcmp(prefix->data, expected, sizeof expected));
        assert(ntohs(h->body_size) == sizeof expected + sizeof baseline_chunk);
        assert(body->data == baseline_chunk && body->size == sizeof baseline_chunk);
        ++events;
        body->done_handler(link, body, true);
    } else if (body) {
        const uint8_t n = body->size;
        const uint8_t expected[] = {0x2a, n+6, 0x2a, n+4, 8, 3, 0x12, n};
        assert(prefix->size == sizeof expected && !memcmp(prefix->data, expected, sizeof expected));
        assert(ntohs(h->body_size) == sizeof expected + n);
        assert(body->data == (events == 1 ? edit : initial));
        ++events;
        body->done_handler(link, body, true);
    } else {
        const uint8_t expected[] = {0x2a, 6, 0x2a, 4, 8, 3, 0x18, WendyComResult_WENDY_COM_RESULT_BAD_STATE};
        assert(prefix->size == sizeof expected && !memcmp(prefix->data, expected, sizeof expected));
        ++terminal;
        prefix->done_handler(link, prefix, true);
    }
}
int wn_graph_relay(const uint8_t device[16], uint64_t run, bool watch, void *context,
                   bool (*send_frame)(void *, const uint8_t *, size_t), bool (*cancelled)(void *))
{
    assert(device[0] == leader && run == leader + 100 && !cancelled(context));
    ++relays;
    if (fail)
        return -1;
    if (interrupted) {
        if (slow) {
            now += 91000000;
            if (cancelled(context))
                return -1;
            assert(events < 20);
        }
        assert(send_frame(context, baseline_chunk, sizeof baseline_chunk));
        return -1;
    }
    assert(send_frame(context, initial, sizeof initial));
    if (!watch)
        return 0;
    if (leader == 7) {
        wn_topology_cancel(99, 3, false);
        wn_topology_cancel(22, 4, false);
        assert(send_frame(context, edit, sizeof edit));
        ++leader;
        /* A busy mixed mesh can take over 40 s to deliver a new baseline. */
        replacement_at = now + 60000000;
        assert(cancelled(context));
        assert(!send_frame(context, edit, sizeof edit));
    } else {
        assert(now >= replacement_at);
        wn_topology_cancel(22, 3, false);
        assert(cancelled(context));
    }
    return -1;
}

int main(void)
{
    WendyComTopologyRequest q = {.which_scope = WendyComTopologyRequest_direct_tag};
    uint8_t peer[16];
    memset(peer, 7, 16);
    q.scope.direct.collector_run = 106;
    assert(wn_topology_request(22, 3, peer, &q) == WendyComResult_WENDY_COM_RESULT_BAD_STATE);
    q.scope.direct.collector_run = 107;
    peer[0] = 8;
    assert(wn_topology_request(22, 3, peer, &q) == WendyComResult_WENDY_COM_RESULT_BAD_STATE);
    peer[0] = 7;
    assert(!wn_topology_request(22, 3, peer, &q));
    worker(job);
    assert(replies == 1 && !relays);
    q.which_scope = WendyComTopologyRequest_full_tag;
    leader = 0;
    assert(wn_topology_request(22, 3, NULL, &q) == WendyComResult_WENDY_COM_RESULT_BAD_STATE);
    q.watch = true;
    assert(wn_topology_request(22, 3, NULL, &q) == WendyComResult_WENDY_COM_RESULT_BAD_STATE);
    q.watch = false;
    leader = 7;
    assert(!wn_topology_request(22, 3, NULL, &q));
    worker(job);
    assert(replies == 2 && relays == 1);
    q.watch = true;
    assert(!wn_topology_request(22, 3, NULL, &q));
    assert(wn_topology_request(22, 4, NULL, &q) == WendyComResult_WENDY_COM_RESULT_BUSY);
    worker(job);
    assert(relays == 3 && events == 3 && !terminal);
    fail = true;
    assert(!wn_topology_request(22, 3, NULL, &q));
    worker(job);
    assert(terminal == 1 && events == 3 && relays < 20);
    assert(!wn_topology_request(22, 3, NULL, &q));
    wn_topology_cancel(22, 0, true);
    worker(job);
    assert(terminal == 1 && events == 3);
    fail = false;
    interrupted = true;
    assert(!wn_topology_request(22, 3, NULL, &q));
    worker(job);
    assert(terminal == 2 && events > 4 && events < 20);
    /* Slow handshakes with immediate drops cannot keep renewing recovery. */
    slow = true;
    unsigned before = events;
    assert(!wn_topology_request(22, 3, NULL, &q));
    worker(job);
    assert(terminal == 3 && events == before + 1);
    q.watch = false;
    fail = true;
    assert(!wn_topology_request(22, 3, NULL, &q));
    void *unary = job;
    worker(job);
    assert(job != unary);
    wn_topology_cancel(22, 4, false);
    worker(job);
    return 0;
}
