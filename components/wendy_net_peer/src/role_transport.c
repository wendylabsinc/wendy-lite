/* One WMR1 call over a pinned application mTLS stream. The actor owns TLS,
 * endpoint lookup and all IO. The requesting worker only exchanges complete
 * protobuf frames with the actor. No worker stack pointers reach the actor. */
#include "role_transport.h"
#include "actor_driver.h"
#include "wendy_net_alloc.h"
#include "wendy_net_peer_protocol.h"
#include "wendy_com_role.h"
#include "wendy_net_roles.h"
#include "wendy_pki.h"
#include "leadership.pb.h"
#include "topology.pb.h"
#include "mesh_topology.h"
#include "mesh_topology_rpc.h"
#include "pb_decode.h"
#include "pb_encode.h"
#include "esp_timer.h"
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#ifdef ESP_PLATFORM
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#else
#include <unistd.h>
#endif

#define PROBE_TIMEOUT_US INT64_C(5000000)

#define GRAPH_TIMEOUT_US INT64_C(30000000)
#define SAMPLE_INTERVAL_US INT64_C(100000)
enum { CONFIRM_ROLE = 1, GET_GRAPH = 2, WATCH_GRAPH = 3, GET_DIRECT = 4, WATCH_DIRECT = 5 };
enum { MAX_REQUEST = 128, MAX_FRAME = 4096 };
enum rpc_stage { WRITE_REQUEST, READ_LENGTH, READ_BODY, WRITE_REPLY, DRAIN_REPLY, WAIT_DIRECT, WRITE_TAIL };

struct wn_rpc {
    atomic_uint owners;
    atomic_bool stop, closed, available;
    uint8_t peer[16];
    uint16_t method;
    bool server;
    enum rpc_stage stage;
    int64_t deadline, poll_at;
    struct wn_direct_watch *direct;
    uint64_t run;
    const uint8_t *tail;
    size_t remaining;
    size_t offset, size, capacity;
    uint8_t prefix[2];
    uint8_t request[MAX_REQUEST + 8];
    uint8_t frame[];
};

static pthread_mutex_t rpc_lock = PTHREAD_MUTEX_INITIALIZER;
static bool listening;
static struct wn_rpc *mailbox;

static struct wn_rpc *new_rpc(const uint8_t peer[16], uint16_t method, size_t capacity)
{
    struct wn_rpc *call = wendy_net_calloc(1, sizeof *call + capacity);
    if (call) {
        atomic_init(&call->owners, 1);
        atomic_init(&call->stop, false);
        atomic_init(&call->closed, false);
        atomic_init(&call->available, false);
        call->method = method;
        memcpy(call->peer, peer, 16);
        call->capacity = capacity;
        call->deadline = esp_timer_get_time() +
                         (method == CONFIRM_ROLE ? PROBE_TIMEOUT_US : GRAPH_TIMEOUT_US);
    }
    return call;
}

static void release(struct wn_rpc *call)
{
    if (atomic_fetch_sub(&call->owners, 1) == 1)
        wendy_net_free(call);
}

void wn_rpc_close(struct wn_rpc *call)
{
    if (call) {
        if (call->direct)
            wn_direct_close(call->direct);
        atomic_store(&call->closed, true);
        release(call);
    }
}

static bool authorized(const struct wn_rpc *call)
{
    uint8_t owner[16];
    uint64_t run;
    return wn_role_lookup(WN_TOPOLOGY_ROLE, owner, &run) &&
           run == call->run && !memcmp(call->peer, owner, sizeof owner);
}

bool wn_rpc_cancelled(struct wn_rpc *call)
{
    /* app_step also calls this before flushing pending TLS output. Recheck
     * the owner while a partial reply is stalled, including its final drain. */
    return call && (atomic_load(&call->stop) || (call->direct && !authorized(call)));
}

int64_t wn_rpc_deadline(const struct wn_rpc *call)
{
    if (call->stage == WAIT_DIRECT && call->poll_at < call->deadline)
        return call->poll_at;
    return call->deadline;
}

bool wn_rpc_readable(struct wn_rpc *call)
{
    return !atomic_load(&call->available) &&
           (call->stage == READ_LENGTH || call->stage == READ_BODY || call->stage == WAIT_DIRECT);
}

void wn_rpc_listen(bool enabled)
{
    pthread_mutex_lock(&rpc_lock);
    listening = enabled;
    struct wn_rpc *orphan = NULL;
    if (!enabled) {
        orphan = mailbox;
        mailbox = NULL;
    }
    pthread_mutex_unlock(&rpc_lock);
    wn_rpc_close(orphan);
    if (enabled)
        wn_role_set_probe(wn_role_probe);
}

struct wn_rpc *wn_rpc_take(char peer[37])
{
    pthread_mutex_lock(&rpc_lock);
    struct wn_rpc *call = mailbox;
    mailbox = NULL;
    pthread_mutex_unlock(&rpc_lock);
    if (call)
        wn_uuid_format(call->peer, peer);
    return call;
}

static bool submit(struct wn_rpc *call, const pb_msgdesc_t *fields, const void *request)
{
    pb_ostream_t stream = pb_ostream_from_buffer(call->request + 8, MAX_REQUEST);
    if (!pb_encode(&stream, fields, request))
        return false;
    memcpy(call->request, "WMR1", 4);
    wn_put16(call->request + 4, call->method);
    wn_put16(call->request + 6, (uint16_t)stream.bytes_written);
    call->size = stream.bytes_written + 8;
    call->stage = WRITE_REQUEST;
    pthread_mutex_lock(&rpc_lock);
    bool accepted = listening && !mailbox;
    if (accepted) {
        atomic_fetch_add(&call->owners, 1);
        mailbox = call;
    }
    pthread_mutex_unlock(&rpc_lock);
    if (accepted)
        wnad_wake();
    return accepted;
}

static void cancel(struct wn_rpc *call)
{
    atomic_store(&call->stop, true);
    wnad_wake();
    release(call);
}

static bool wait_frame(struct wn_rpc *call, int64_t deadline, void *context,
                       bool (*cancelled)(void *))
{
    for (;;) {
        if (cancelled && cancelled(context))
            return false;
        bool closed = atomic_load(&call->closed);
        if (atomic_load(&call->available))
            return true;
        if (closed || esp_timer_get_time() >= deadline)
            return false;
#ifdef ESP_PLATFORM
        vTaskDelay(pdMS_TO_TICKS(deadline == INT64_MAX ? 100 : 20) + 1);
#else
        usleep(1000);
#endif
    }
}

int wn_role_probe(const uint8_t device[16], const char *role, uint64_t run,
                  bool *ready, bool *established)
{
    if (!device || !role || !wn_role_name_valid(role) || !run || !ready || !established)
        return -1;
    wendy_mesh_roles_v1_ConfirmRoleRequest request = {.run = run};
    _Static_assert(WN_ROLE_NAME_MAX == sizeof request.role.bytes, "role name capacity");
    request.role.size = strlen(role);
    memcpy(request.role.bytes, role, request.role.size);
    struct wn_rpc *call = new_rpc(device, CONFIRM_ROLE, 32);
    if (!call)
        return -1;
    int result = -1;
    if (submit(call, wendy_mesh_roles_v1_ConfirmRoleRequest_fields, &request) &&
        wait_frame(call, call->deadline, NULL, NULL)) {
        wendy_mesh_roles_v1_ConfirmRoleResponse response = {0};
        pb_istream_t stream = pb_istream_from_buffer(call->frame, call->size);
        if (pb_decode(&stream, wendy_mesh_roles_v1_ConfirmRoleResponse_fields, &response)) {
            *ready = response.ready;
            *established = response.ready && response.established;
            result = 0;
        }
    }
    cancel(call);
    return result;
}

int wn_graph_relay(const uint8_t device[16], uint64_t run, bool watch, void *context,
                   bool (*deliver)(void *, const uint8_t *, size_t),
                   bool (*cancelled)(void *))
{
    if (!device || !run || !deliver || !cancelled || cancelled(context))
        return -1;
    wendy_mesh_topology_v1_CollectorRequest request = {
        .expected_run = run, .include_directory = true};
    struct wn_rpc *call = new_rpc(device, watch ? WATCH_GRAPH : GET_GRAPH, MAX_FRAME);
    if (!call)
        return -1;
    int result = -1;
    int64_t deadline = call->deadline;
    if (submit(call, wendy_mesh_topology_v1_CollectorRequest_fields, &request)) {
        while (wait_frame(call, deadline, context, cancelled)) {
            if (!deliver(context, call->frame, call->size))
                break;
            if (!watch) {
                result = 0;
                break;
            }
            /* Do not let TLS overwrite the loan while WendyCom sends it.
             * The next frame may arrive immediately or after hours of silence. */
            atomic_store(&call->available, false);
            wnad_wake();
            deadline = INT64_MAX;
        }
    }
    cancel(call);
    return result;
}

struct wn_rpc *wn_rpc_accept(const uint8_t peer[16], uint16_t method)
{
    if (method != CONFIRM_ROLE && method != GET_DIRECT && method != WATCH_DIRECT)
        return NULL;
    struct wn_rpc *call = new_rpc(peer, method, MAX_REQUEST);
    if (call) {
        call->server = true;
        call->stage = READ_LENGTH;
    }
    return call;
}

static int poll_direct(struct wn_rpc *call, void *tls, int64_t now)
{
    /* No second request is legal. A FIN or application data retires demand. */
    uint8_t extra;
    ssize_t n = wendy_pki_read(tls, &extra, 1);
    if (n != -2 && n != -3)
        return -1;
    if (now < call->poll_at)
        return 0;
    call->poll_at = now + SAMPLE_INTERVAL_US;
    const uint8_t *body;
    size_t size;
    int status = wn_direct_poll(call->direct, &body, &size);
    if (status <= 0)
        return status;
    if (!body || !size || size > MAX_FRAME)
        return -1;

    /* Most frames fit here with the length, costing just one TLS record.
     * A larger baseline lends the remaining bytes until the next poll. */
    size_t first = size > sizeof call->request - 2 ? sizeof call->request - 2 : size;
    wn_put16(call->request, (uint16_t)size);
    memcpy(call->request + 2, body, first);
    call->size = first + 2;
    call->tail = body + first;
    call->remaining = size - first;
    call->deadline = now + GRAPH_TIMEOUT_US;
    call->stage = WRITE_REPLY;
    return 1;
}

static int start_server(struct wn_rpc *call)
{
    pb_istream_t input = pb_istream_from_buffer(call->frame, call->size);
    if (call->method == GET_DIRECT || call->method == WATCH_DIRECT) {
        wendy_mesh_topology_v1_ReporterRequest request = {0};
        if (!pb_decode(&input, wendy_mesh_topology_v1_ReporterRequest_fields, &request) ||
            !request.collector_run)
            return -1;
        call->run = request.collector_run;
        if (!authorized(call) || !(call->direct = wn_direct_open()))
            return -1;
        call->stage = WAIT_DIRECT;
        return 1;
    }
    wendy_mesh_roles_v1_ConfirmRoleRequest request = {0};
    wendy_mesh_roles_v1_ConfirmRoleResponse reply = {0};
    wcom_role_name role;
    if (!pb_decode(&input, wendy_mesh_roles_v1_ConfirmRoleRequest_fields, &request) ||
        !request.run || !wcom_read_role(&request.role, role) || !wn_role_name_valid(role))
        return -1;
    reply.ready = wn_role_confirm(role, request.run, &reply.established);
    pb_ostream_t output = pb_ostream_from_buffer(call->request + 2, MAX_REQUEST);
    if (!pb_encode(&output, wendy_mesh_roles_v1_ConfirmRoleResponse_fields, &reply))
        return -1;
    wn_put16(call->request, (uint16_t)output.bytes_written);
    call->size = output.bytes_written + 2;
    call->stage = WRITE_REPLY;
    return 1;
}

int wn_rpc_step(struct wn_rpc *call, void *tls, int64_t now, bool drained)
{
    if (wn_rpc_cancelled(call) || now >= call->deadline)
        return -1;
    if (atomic_load(&call->available))
        return 0;
    if (call->stage == DRAIN_REPLY) {
        if (!drained)
            return 0;
        if (call->method != WATCH_DIRECT)
            return -1;
        call->stage = WAIT_DIRECT;
        call->deadline = INT64_MAX;
    }
    if (call->stage == WAIT_DIRECT)
        return poll_direct(call, tls, now);
    if (call->stage == WRITE_TAIL) {
        size_t part = call->remaining > 1024 ? 1024 : call->remaining;
        ssize_t n = wendy_pki_write(tls, call->tail, part);
        if (n <= 0)
            return n == -2 || n == -3 ? 0 : -1;
        call->tail += n;
        call->remaining -= (size_t)n;
        if (!call->remaining)
            call->stage = DRAIN_REPLY;
        return 1;
    }
    bool writing = call->stage == WRITE_REQUEST || call->stage == WRITE_REPLY;
    uint8_t *data = writing ? call->request :
                    call->stage == READ_LENGTH ? call->prefix : call->frame;
    size_t size = call->stage == READ_LENGTH ? 2 : call->size;
    ssize_t n = writing ? wendy_pki_write(tls, data + call->offset, size - call->offset)
                        : wendy_pki_read(tls, data + call->offset, size - call->offset);
    if (n <= 0)
        return n == -2 || n == -3 ? 0 : -1;
    if (call->deadline == INT64_MAX)
        call->deadline = now + GRAPH_TIMEOUT_US; /* partial frame */
    call->offset += (size_t)n;
    if (call->offset != size)
        return 1;
    call->offset = 0;
    if (writing) {
        call->stage = call->stage == WRITE_REQUEST ? READ_LENGTH :
                      call->remaining ? WRITE_TAIL : DRAIN_REPLY;
        return 1;
    }
    if (call->stage == READ_LENGTH) {
        call->size = wn_get16(call->prefix);
        if (call->size > call->capacity || (!call->size && call->method != CONFIRM_ROLE))
            return -1;
        call->stage = READ_BODY;
        if (call->size)
            return 1;
    }
    if (call->server)
        return start_server(call);
    call->stage = READ_LENGTH;
    if (call->method == WATCH_GRAPH)
        call->deadline = INT64_MAX;
    atomic_store(&call->available, true);
    return 1;
}
