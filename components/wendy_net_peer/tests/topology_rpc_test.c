// FreeRTOS and authenticated transport effects run deterministically inline.
#include <assert.h>
typedef int BaseType_t;
typedef unsigned UBaseType_t;
typedef void (*TaskFunction_t)(void *);
void vTaskDelay(unsigned ticks);
#define pdPASS 1
#define pdMS_TO_TICKS(ms) (ms)
#include "../src/mesh_topology_rpc.c"

static int64_t now;
static unsigned leader = 7, relays, replies;
static bool fail;
static const uint8_t initial[] = {0x38, 1, 0x42, 1, 0};
static TaskFunction_t worker;
static void *job;

int64_t esp_timer_get_time(void) { return now; }
bool wendy_pki_reset_in_progress(void) { return false; }
bool wn_role_lookup(const char *role, uint8_t device[16], uint64_t *run)
{
    assert(!strcmp(role, "wendy.topology.v1"));
    memset(device, leader, 16);
    *run = leader + 100;
    return leader != 0;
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
        WendyComTopologyRequest retry = {.which_scope = WendyComTopologyRequest_full_tag};
        assert(!wn_topology_request(22, 4, NULL, &retry));
    }
}
int wn_graph_relay(const uint8_t device[16], uint64_t run, bool watch, void *context,
                   bool (*send_frame)(void *, const uint8_t *, size_t), bool (*cancelled)(void *))
{
    assert(device[0] == leader && run == leader + 100 && !cancelled(context));
    ++relays;
    if (fail)
        return -1;
    assert(!watch);
    assert(send_frame(context, initial, sizeof initial));
    return 0;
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
    fail = true;
    assert(!wn_topology_request(22, 3, NULL, &q));
    void *unary = job;
    worker(job);
    assert(job != unary);
    wn_topology_cancel(22, 4, false);
    worker(job);
    return 0;
}
