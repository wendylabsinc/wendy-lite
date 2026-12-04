/* Production SensorLink framing and cross-task submissions with a transport
 * whose completion order is controlled by the test. Both borrowed payloads and
 * XIAO coalesced messages are decoded to verify bytes, ordering and lifetime. */
#include <arpa/inet.h>
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "wendy_com_sensor.h"
#include "wendy_com_agent.h"
#include "wendy_com_link.h"
#include "wendy_sensor.h"
#include "pb_decode.h"

#define OK WendyComResult_WENDY_COM_RESULT_OK
#define BUSY WendyComResult_WENDY_COM_RESULT_BUSY
#define BAD_STATE WendyComResult_WENDY_COM_RESULT_BAD_STATE
#define CORE_OK WENDY_SENSOR_OK
#define CORE_BUSY WENDY_SENSOR_BUSY
#define CORE_BAD_ARG WENDY_SENSOR_BAD_ARG
#define FRAME_SIZE (32 * 1024)

static const uint32_t channels[] = {0, 1, 99, UINT32_MAX};
static unsigned completions[4], end_completions[4], chunks[4], frame_seq[4];
static enum wendy_sensor_result last_result[4], last_end_result[4];
static int last_client[4];
static size_t received[4];
static uint8_t payload[4][FRAME_SIZE];
static bool connected[] = {false, true, true};
static int link_ids[] = {0, 10, 10};
static struct wcom_tx_chunk *wire_first, *wire_last;
static struct wcom_operation *op_first, *op_last;
static pthread_mutex_t op_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned wire_messages, control_messages;
static uint32_t order[512];
static bool slow_links, mixed_links;
static size_t wire_bytes, first_message_bytes;
static unsigned tx_nodes;
// What every chunk on the wire must say about its frame's sample time.
static uint64_t expected_ts_us = UINT64_MAX;
static bool expected_has_uncertainty;
static uint32_t expected_uncertainty_us;

size_t wcom_link_sensor_message_limit(int link_id)
{
    assert(link_id == 10 || link_id == 20);
    return slow_links && (!mixed_links || link_id == 10) ? 1024 : 10 * 1024;
}

static unsigned expected_chunks(int link_id)
{
    // 32 KiB is 34 messages in the slow profile and 4 on a direct socket.
    return wcom_link_sensor_message_limit(link_id) == 1024 ? 34 : 4;
}
static unsigned order_count;

static size_t channel_index(uint32_t channel)
{
    for (size_t i = 0; i < 4; i++)
        if (channels[i] == channel) return i;
    assert(!"unknown channel");
    return 0;
}

int wcom_get_link_id(int client)
{
    return client > 0 && client < 3 && connected[client] ? link_ids[client] : -1;
}
int wcom_get_channel(int client) { return wcom_get_link_id(client) > 0 ? client : -1; }
void wcom_set_sensor_link_delegate(const struct wcom_sensor_link_delegate *delegate) {}

void wcom_exec(struct wcom_operation *op)
{
    pthread_mutex_lock(&op_lock);
    for (struct wcom_operation *it = op_first; it; it = it->next)
        assert(it != op); // Reusing an intrusive node corrupts the actual queue.
    op->next = NULL;
    if (op_last) op_last->next = op;
    else op_first = op;
    op_last = op;
    pthread_mutex_unlock(&op_lock);
}

void wcom_core_exec(struct wcom_operation *op) { wcom_exec(op); }

static void run_ops(void)
{
    while (op_first) {
        struct wcom_operation *op = op_first;
        op_first = op->next;
        if (!op_first) op_last = NULL;
        op->func(op);
    }
}

void wcom_send(int link_id, struct wcom_tx_chunk *chunk)
{
    assert(link_id == 10 || link_id == 20);
#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
    assert(chunk->next == NULL); // One node per submission, before queue linkage.
#endif
    if (wire_last) wire_last->next = chunk;
    else wire_first = chunk;
    for (;;) {
        tx_nodes++;
        if (!chunk->next) break;
        chunk = chunk->next;
    }
    wire_last = chunk;
}

static void frame_done(uint32_t channel) { completions[channel_index(channel)]++; }
static void wcom_frame_done(uint32_t channel, void *ctx) { assert(!ctx); frame_done(channel); }
static void core_done(int client, uint32_t channel, enum wendy_sensor_result result)
{
    size_t i = channel_index(channel);
    completions[i]++;
    last_result[i] = result;
    last_client[i] = client;
}
static void end_done(int client, uint32_t channel, enum wendy_sensor_result result)
{
    size_t i = channel_index(channel);
    end_completions[i]++;
    last_end_result[i] = result;
}

static bool decode_payload(pb_istream_t *stream, const pb_field_t *field, void **arg)
{
    size_t i = *(size_t *)*arg;
    size_t size = stream->bytes_left;
    assert(size > 0 && received[i] + size <= FRAME_SIZE);
    uint8_t actual[FRAME_SIZE];
    assert(pb_read(stream, actual, size));
    assert(memcmp(actual, payload[i] + received[i], size) == 0);
    received[i] += size;
    return true;
}

static void pump_message(void)
{
    assert(wire_first);
    struct wcom_agent_msg_header header;
    assert(wire_first->size >= sizeof(header));
    memcpy(&header, wire_first->data, sizeof(header));
#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
    assert(wire_first->size == sizeof(header) + ntohs(header.body_size));
#else
    assert(wire_first->size == sizeof(header));
#endif
    assert(header.magic == WCOM_AGENT_MSG_MAGIC && header.version == WCOM_AGENT_MSG_VERSION);
    uint8_t bytes[10 * 1024];
    size_t size = 0;
    for (unsigned n = 0; size < sizeof(header) + ntohs(header.body_size); n++) {
        (void)n; /* coalesced and borrowed-buffer variants share this loop */
        struct wcom_tx_chunk *chunk = wire_first;
        assert(chunk && size + chunk->size <= sizeof(bytes));
#if !CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
        if (n == 2) {
            bool borrowed = false;
            for (size_t i = 0; i < 4; i++) {
                uintptr_t ptr = (uintptr_t)chunk->data;
                uintptr_t start = (uintptr_t)payload[i];
                borrowed |= ptr >= start && ptr + chunk->size <= start + sizeof(payload[i]);
            }
            assert(borrowed); // The payload tx node references the producer.
        }
#endif
        memcpy(bytes + size, chunk->data, chunk->size);
        size += chunk->size;
        wire_first = chunk->next;
        if (!wire_first) wire_last = NULL;
        if (chunk->done_handler) chunk->done_handler(link_ids[header.channel], chunk, true);
    }
    assert(size == sizeof(header) + ntohs(header.body_size));
    assert(size <= wcom_link_sensor_message_limit(link_ids[header.channel]));
    wire_bytes += size;
    if (!first_message_bytes) first_message_bytes = size;
    pb_istream_t outer = pb_istream_from_buffer(bytes + sizeof(header), ntohs(header.body_size));
    pb_wire_type_t wire_type;
    uint32_t tag;
    bool eof;
    assert(pb_decode_tag(&outer, &wire_type, &tag, &eof));
    assert(!eof && wire_type == PB_WT_STRING && tag == WendyComMessage_sensor_data_tag);
    pb_istream_t inner;
    assert(pb_make_string_substream(&outer, &inner));
    // Decode scalars first so the payload callback knows its channel.
    wendy_lite_sensorlink_SensorData data = wendy_lite_sensorlink_SensorData_init_zero;
    pb_istream_t scalars = inner;
    assert(pb_decode(&scalars, wendy_lite_sensorlink_SensorData_fields, &data));
    size_t i = channel_index(data.channel_id);
    assert(data.frame_seq == frame_seq[i]);
    assert(data.chunk_seq == chunks[i]++);
    assert(data.ts_us == expected_ts_us);
    // A frame claims an uncertainty only when its producer measured one, and
    // then every chunk of the frame carries it.
    assert(data.has_ts_uncertainty_us == expected_has_uncertainty);
    if (expected_has_uncertainty) assert(data.ts_uncertainty_us == expected_uncertainty_us);
    assert(data.flags & 1); // Independent frame/keyframe flag.
    data = (wendy_lite_sensorlink_SensorData)wendy_lite_sensorlink_SensorData_init_zero;
    data.payload.funcs.decode = decode_payload;
    data.payload.arg = &i;
    assert(pb_decode(&inner, wendy_lite_sensorlink_SensorData_fields, &data));
    assert(pb_close_string_substream(&outer, &inner) && outer.bytes_left == 0);
    if (data.flags & 2) assert(received[i] == FRAME_SIZE);
    order[order_count++ % 512] = data.channel_id;
    wire_messages++;
}

static void drain(void)
{
    while (wire_first || op_first) {
        run_ops();
        if (wire_first) pump_message();
    }
}
static void open_stream(size_t i, int client) { assert(wcom_sensor_stream_begin(client, channels[i]) == OK); }
static void push(size_t i, int client)
{
    assert(wcom_sensor_stream_push(client, channels[i], payload[i], FRAME_SIZE, UINT64_MAX,
                                   wcom_frame_done, NULL) == OK);
}
static void core_push(size_t i, int client)
{
    wendy_sensor_stream_push(client, channels[i], payload[i], FRAME_SIZE, UINT64_MAX, core_done);
}

static void control_done(int link_id, const struct wcom_tx_chunk *chunk, bool success)
{
    assert(success);
    control_messages++;
}

static void test_parallel(void)
{
    open_stream(0, 1); open_stream(1, 1);
    push(0, 1); push(1, 1);
    static const uint8_t response = 42;
    struct wcom_tx_chunk control = {.data = &response, .size = 1, .done_handler = control_done};
    wcom_send(10, &control);
    pump_message();
    assert(op_first); // Continuation yields to RX/operations in the com loop.
    // Control traffic queued behind video is next, before audio or more video.
    assert(wire_first == &control && !completions[0] && !completions[1]);
    wire_first = control.next;
    if (!wire_first) wire_last = NULL;
    control.done_handler(10, &control, true);
    drain();
    unsigned expected = 2 * expected_chunks(10);
    assert(control_messages == 1 && wire_messages == expected);
    for (size_t i = 0; i < expected; i++) assert(order[i] == channels[i % 2]);
    // A control response waited for exactly one bounded sensor message.
    assert(first_message_bytes <= (slow_links ? 1024 : 10240));
    printf("two_frames payload=65536 wire=%zu messages=%u tx_nodes=%u control_wait_bytes=%zu\n",
           wire_bytes, wire_messages, tx_nodes, first_message_bytes);
    assert(completions[0] == 1 && completions[1] == 1);
    // Sequences belong to each stream and advance independently.
    received[0] = chunks[0] = 0;
    frame_seq[0] = 1;
    push(0, 1); drain();
    assert(completions[0] == 2 && completions[1] == 1);
}

static void test_independent_links(void)
{
    link_ids[2] = 20;
    for (size_t i = 0; i < 4; i++) open_stream(i, i < 2 ? 1 : 2);
    for (size_t i = 0; i < 4; i++) push(i, i < 2 ? 1 : 2);
    drain();
    unsigned seen[2] = {0};
    for (size_t n = 0; n < order_count; n++) {
        size_t i = channel_index(order[n]);
        size_t link = i / 2;
        assert(i == 2 * link + seen[link] % 2);
        seen[link]++;
    }
    assert(seen[0] == 2 * expected_chunks(10) && seen[1] == 2 * expected_chunks(20));
    for (size_t i = 0; i < 4; i++) assert(completions[i] == 1);
}

static void test_cancel_deferred(void)
{
    open_stream(0, 1); open_stream(1, 1);
    push(0, 1); push(1, 1);
    pump_message();
    assert(!wire_first && op_first && !completions[0] && !completions[1]);
    connected[1] = false;
    wcom_sensor_client_disconnected(1);
    assert(completions[0] == 1 && completions[1] == 1);
    run_ops();
    assert(!wire_first); // A stale scheduler cannot resurrect disconnected data.
}

static void test_busy(void)
{
    assert(wcom_sensor_stream_begin(0, 0) == BAD_STATE);
    assert(wcom_sensor_stream_push(1, 0, payload[0], FRAME_SIZE, 0, wcom_frame_done, NULL) == BAD_STATE);
    for (size_t i = 0; i < 4; i++) open_stream(i, 1);
    assert(wcom_sensor_stream_begin(1, 0) == BUSY);
    assert(wcom_sensor_stream_begin(2, 10) == BUSY);
    assert(wcom_sensor_stream_push(1, 0, NULL, 1, 0, wcom_frame_done, NULL) == BAD_STATE);
    for (size_t i = 0; i < 4; i++) push(i, 1);
    assert(wcom_sensor_stream_push(1, 0, payload[0], FRAME_SIZE, 0, wcom_frame_done, NULL) == BUSY);
    assert(!completions[0]);
    drain();
    for (size_t i = 0; i < 4; i++) {
        assert(completions[i] == 1);
        assert(wcom_sensor_stream_end(1, channels[i]) == OK);
        assert(wcom_sensor_stream_end(1, channels[i]) == BAD_STATE);
    }
    assert(wcom_sensor_stream_begin(2, 10) == OK);
}

static void test_cancel(void)
{
    open_stream(0, 1); open_stream(1, 1); open_stream(2, 1);
    push(0, 1); push(1, 1); push(2, 1);
    assert(wcom_sensor_stream_end(1, 1) == OK);
    assert(completions[1] == 1 && !received[1]); // Waiting buffer released now.
    assert(wcom_sensor_stream_begin(1, 1) == OK);
    assert(wcom_sensor_stream_end(1, 0) == OK);
    assert(!completions[0]); // The transport still borrows this buffer.
    assert(wcom_sensor_stream_begin(1, 0) == BUSY);
    pump_message();
    assert(completions[0] == 1 && received[0] < FRAME_SIZE);
    assert(wcom_sensor_stream_begin(1, 0) == OK);
    drain();
    assert(completions[0] == 1 && completions[1] == 1 && completions[2] == 1);
    assert(chunks[0] == 1 && chunks[1] == 0 && received[2] == FRAME_SIZE);
}

static void test_disconnect(void)
{
    open_stream(0, 1); open_stream(1, 1); open_stream(2, 2);
    push(0, 1); push(1, 1); push(2, 2);
    connected[1] = false;
    wcom_sensor_client_disconnected(1);
    assert(!completions[0] && completions[1] == 1 && !completions[2]);
    pump_message();
    assert(completions[0] == 1);
    drain();
    assert(completions[2] == 1 && received[2] == FRAME_SIZE);
    wcom_sensor_client_disconnected(1);
    assert(completions[0] == 1 && completions[1] == 1);
    connected[1] = true;
    open_stream(0, 1); open_stream(1, 1);
}

static void test_link_failure(void)
{
    for (size_t i = 0; i < 4; i++) { open_stream(i, 1); push(i, 1); }
    // Mimic transport teardown, including its rule that callbacks cannot
    // append to the queue being destroyed.
    struct wcom_tx_chunk *chunk = wire_first;
    wire_first = wire_last = NULL;
    while (chunk) {
        struct wcom_tx_chunk *next = chunk->next;
        if (chunk->done_handler) chunk->done_handler(10, chunk, false);
        assert(!wire_first);
        chunk = next;
    }
    connected[1] = false;
    wcom_sensor_client_disconnected(1);
    for (size_t i = 0; i < 4; i++) assert(completions[i] == 1);
    connected[1] = true;
    link_ids[1] = 20;
    open_stream(0, 1); push(0, 1); drain();
    assert(completions[0] == 2);
}

static void test_core_queue(void)
{
    // Each stream takes a slot of its own; a fifth stream finds none.
    for (size_t i = 0; i < 4; i++) assert(wendy_sensor_stream_begin(1, channels[i]) == CORE_OK);
    assert(wendy_sensor_stream_begin(2, 10) == CORE_BUSY);
    assert(wendy_sensor_stream_begin(1, 0) == CORE_BUSY); // Already holds a slot.
    assert(wendy_sensor_stream_begin(-1, 0) == CORE_BAD_ARG);
    // Begin and push use distinct ops and preserve queue order.
    for (size_t i = 0; i < 4; i++)
        assert(wendy_sensor_stream_try_push(1, channels[i], payload[i], FRAME_SIZE, UINT64_MAX, frame_done) == OK);
    // Only this stream's own push op is still queued.
    assert(wendy_sensor_stream_try_push(1, 0, payload[0], FRAME_SIZE, UINT64_MAX, frame_done) == BUSY);
    assert(wendy_sensor_stream_try_push(1, 0, NULL, FRAME_SIZE, UINT64_MAX, frame_done) == BAD_STATE);
    assert(wendy_sensor_stream_try_push(2, 10, payload[0], FRAME_SIZE, UINT64_MAX, frame_done) == BAD_STATE);
    assert(!completions[0]);
    // push() reports a refusal through done, before it returns.
    core_push(0, 1);
    assert(completions[0] == 1 && last_result[0] == CORE_BUSY && last_client[0] == 1);
    wendy_sensor_stream_push(1, 0, payload[0], 0, UINT64_MAX, core_done);
    assert(completions[0] == 2 && last_result[0] == CORE_BAD_ARG);
    run_ops(); drain();
    for (size_t i = 0; i < 4; i++) assert(completions[i] == (i == 0 ? 3 : 1));

    // The com task refuses a second frame while the first is on the transport.
    received[0] = chunks[0] = 0; frame_seq[0] = 1;
    core_push(0, 1);
    run_ops();
    core_push(0, 1);
    run_ops();
    assert(completions[0] == 4 && last_result[0] == CORE_BUSY);
    drain();
    assert(completions[0] == 5 && last_result[0] == CORE_OK && received[0] == FRAME_SIZE);

    // end() closes the stream at once; the slot returns once the com task ran it.
    wendy_sensor_stream_end(1, channels[3], end_done);
    core_push(3, 1);
    assert(completions[3] == 2 && last_result[3] == CORE_BAD_ARG);
    assert(wendy_sensor_stream_begin(1, channels[3]) == CORE_BUSY);
    assert(wendy_sensor_stream_begin(2, 0) == CORE_BUSY);
    assert(!end_completions[3]);
    run_ops();
    assert(end_completions[3] == 1 && last_end_result[3] == CORE_OK);

    // The freed slot serves a second client on a channel id already in use;
    // its frame reports to its own stream.
    assert(wendy_sensor_stream_begin(2, 0) == CORE_OK);
    run_ops();
    received[0] = chunks[0] = 0; frame_seq[0] = 0;
    core_push(0, 2);
    drain();
    assert(completions[0] == 6 && last_result[0] == CORE_OK && last_client[0] == 2);

    // A chunk already on the transport keeps the slot until its frame is done.
    received[0] = chunks[0] = 0; frame_seq[0] = 1;
    core_push(0, 2);
    run_ops();
    assert(wire_first);
    wendy_sensor_stream_end(2, 0, end_done);
    run_ops();
    assert(end_completions[0] == 1 && last_end_result[0] == CORE_OK && completions[0] == 6);
    assert(wendy_sensor_stream_begin(2, 0) == CORE_BUSY);
    assert(wendy_sensor_stream_begin(2, 10) == CORE_BUSY);
    pump_message();
    assert(completions[0] == 7 && last_result[0] == CORE_OK && received[0] < FRAME_SIZE);
    assert(!wire_first);
    assert(wendy_sensor_stream_begin(2, 0) == CORE_OK);
    run_ops();

    // Every stream ends once and the transport streams are closed.
    wendy_sensor_stream_end(2, 0, end_done);
    for (size_t i = 0; i < 3; i++) wendy_sensor_stream_end(1, channels[i], end_done);
    run_ops();
    assert(end_completions[0] == 3 && end_completions[1] == 1 && end_completions[2] == 1);
    wendy_sensor_stream_end(1, 0, end_done);
    assert(end_completions[0] == 4 && last_end_result[0] == CORE_BAD_ARG);
    for (size_t i = 0; i < 4; i++) open_stream(i, 1);
}

static void expect_time(unsigned seq, uint64_t ts_us, bool has_uncertainty, uint32_t uncertainty_us)
{
    received[3] = chunks[3] = 0;
    frame_seq[3] = seq;
    expected_ts_us = ts_us;
    expected_has_uncertainty = has_uncertainty;
    expected_uncertainty_us = uncertainty_us;
}

static void test_timed(void)
{
    open_stream(3, 1);
    // A producer that measured when it took the sample says how well it knows.
    expect_time(0, 123456, true, 250);
    assert(wcom_sensor_stream_push_timed(1, channels[3], payload[3], FRAME_SIZE, 123456, 250,
                                         wcom_frame_done, NULL) == OK);
    drain();
    assert(completions[3] == 1 && chunks[3] == expected_chunks(10));
    // Zero is a claim too and goes on the wire: it is not "no claim".
    expect_time(1, 123456, true, 0);
    assert(wcom_sensor_stream_push_timed(1, channels[3], payload[3], FRAME_SIZE, 123456, 0,
                                         wcom_frame_done, NULL) == OK);
    drain();
    // The largest values still fit the fixed prefix of a chunk.
    expect_time(2, UINT64_MAX, true, UINT32_MAX);
    assert(wcom_sensor_stream_push_timed(1, channels[3], payload[3], FRAME_SIZE, UINT64_MAX,
                                         UINT32_MAX, wcom_frame_done, NULL) == OK);
    drain();
    assert(completions[3] == 3 && chunks[3] == expected_chunks(10));
    // The plain push makes no claim, so the host sees none.
    expect_time(3, UINT64_MAX, false, 0);
    push(3, 1);
    drain();
    // The same two choices through Wendy Sensor, callable from any task. Its
    // begin opens the stream again, so the frame sequence restarts.
    assert(wcom_sensor_stream_end(1, channels[3]) == OK);
    assert(wendy_sensor_stream_begin(1, channels[3]) == CORE_OK);
    expect_time(0, 42, true, 7);
    wendy_sensor_stream_push_timed(1, channels[3], payload[3], FRAME_SIZE, 42, 7, core_done);
    run_ops(); drain();
    assert(last_result[3] == CORE_OK);
    expect_time(1, 43, false, 0);
    wendy_sensor_stream_push(1, channels[3], payload[3], FRAME_SIZE, 43, core_done);
    run_ops(); drain();
    expect_time(2, 44, false, 0);
    assert(wendy_sensor_stream_try_push(1, channels[3], payload[3], FRAME_SIZE, 44, frame_done) == OK);
    run_ops(); drain();
    assert(completions[3] == 7 && received[3] == FRAME_SIZE);
    // A refused timed push hands the buffer back, as the plain one does.
    wendy_sensor_stream_push_timed(1, channels[3], NULL, 1, 45, 9, core_done);
    assert(completions[3] == 8 && last_result[3] == CORE_BAD_ARG);
}

static void test_sample_time(void)
{
    uint64_t ts = 0;
    uint32_t uncertainty = 99;
    // Two readings in the same microsecond: the time is known to that tick.
    assert(wendy_sensor_sample_time(1000, 1000, &ts, &uncertainty) && ts == 1000 && uncertainty == 0);
    // Otherwise the midpoint, with half the interval rounded up, so that
    // [time - uncertainty, time + uncertainty] covers both readings.
    assert(wendy_sensor_sample_time(1000, 1001, &ts, &uncertainty) && ts == 1000 && uncertainty == 1);
    assert(wendy_sensor_sample_time(1000, 1400, &ts, &uncertainty) && ts == 1200 && uncertainty == 200);
    assert(wendy_sensor_sample_time(1000, 1401, &ts, &uncertainty) && ts == 1200 && uncertainty == 201);
    // Readings passed the wrong way round describe the same interval. They
    // must not turn into a claim that the time is known exactly.
    assert(wendy_sensor_sample_time(1400, 1000, &ts, &uncertainty) && ts == 1200 && uncertainty == 200);
    // The widest interval whose bound still fits the field.
    assert(wendy_sensor_sample_time(0, 2 * (uint64_t)UINT32_MAX, &ts, &uncertainty) &&
           ts == UINT32_MAX && uncertainty == UINT32_MAX);
    // A wider one has no bound that can be sent. That is no claim, never a
    // smaller claim than the truth: the caller pushes the frame without one.
    assert(!wendy_sensor_sample_time(0, 2 * (uint64_t)UINT32_MAX + 1, &ts, &uncertainty));
    assert(!wendy_sensor_sample_time(0, UINT64_MAX, &ts, &uncertainty) && ts == UINT64_MAX / 2);
}

static void *producer(void *arg)
{
    size_t i = *(size_t *)arg;
    assert(wendy_sensor_stream_begin(1, channels[i]) == CORE_OK);
    wendy_sensor_stream_push(1, channels[i], payload[i], FRAME_SIZE, UINT64_MAX, core_done);
    return NULL;
}

static void test_core_parallel(void)
{
    // Producers claim slots and push at the same time; each round frees them.
    for (unsigned round = 0; round < 100; round++) {
        pthread_t threads[4];
        size_t indices[] = {0, 1, 2, 3};
        for (size_t i = 0; i < 4; i++) {
            received[i] = chunks[i] = 0;
            frame_seq[i] = 0;
            assert(pthread_create(&threads[i], NULL, producer, &indices[i]) == 0);
        }
        for (size_t i = 0; i < 4; i++) assert(pthread_join(threads[i], NULL) == 0);
        run_ops(); drain();
        for (size_t i = 0; i < 4; i++) {
            assert(completions[i] == round + 1 && last_result[i] == CORE_OK);
            wendy_sensor_stream_end(1, channels[i], end_done);
        }
        run_ops();
        for (size_t i = 0; i < 4; i++) assert(end_completions[i] == round + 1);
    }
}

static atomic_bool race_start;

static void *racing_begin(void *arg)
{
    enum wendy_sensor_result *result = arg;
    while (!atomic_load(&race_start)) {}
    *result = wendy_sensor_stream_begin(1, channels[0]);
    return NULL;
}

static void test_core_begin_race(void)
{
    // Producers begin the same stream at the same time; only one gets a slot.
    for (unsigned round = 0; round < 200; round++) {
        pthread_t threads[4];
        enum wendy_sensor_result results[4];
        atomic_store(&race_start, false);
        for (size_t i = 0; i < 4; i++)
            assert(pthread_create(&threads[i], NULL, racing_begin, &results[i]) == 0);
        atomic_store(&race_start, true);
        for (size_t i = 0; i < 4; i++) assert(pthread_join(threads[i], NULL) == 0);
        unsigned ok = 0;
        for (size_t i = 0; i < 4; i++) {
            assert(results[i] == CORE_OK || results[i] == CORE_BUSY);
            ok += results[i] == CORE_OK;
        }
        assert(ok == 1);
        // A second slot for the stream would stay OPEN here and fail the next round.
        run_ops();
        wendy_sensor_stream_end(1, channels[0], end_done);
        run_ops();
        assert(end_completions[0] == round + 1 && last_end_result[0] == CORE_OK);
    }
}

int main(int argc, char **argv)
{
    assert((argc == 2 || argc == 3) && WCOM_SENSOR_MAX_STREAMS == 4);
    slow_links = argc == 3;
    mixed_links = slow_links && !strcmp(argv[2], "mixed");
    for (size_t i = 0; i < 4; i++)
        for (size_t j = 0; j < FRAME_SIZE; j++) payload[i][j] = (uint8_t)(i * 17 + j);
    if (!strcmp(argv[1], "parallel")) test_parallel();
    else if (!strcmp(argv[1], "independent_links")) test_independent_links();
    else if (!strcmp(argv[1], "cancel_deferred")) test_cancel_deferred();
    else if (!strcmp(argv[1], "busy")) test_busy();
    else if (!strcmp(argv[1], "cancel")) test_cancel();
    else if (!strcmp(argv[1], "disconnect")) test_disconnect();
    else if (!strcmp(argv[1], "link_failure")) test_link_failure();
    else if (!strcmp(argv[1], "core_queue")) test_core_queue();
    else if (!strcmp(argv[1], "core_parallel")) test_core_parallel();
    else if (!strcmp(argv[1], "core_begin_race")) test_core_begin_race();
    else if (!strcmp(argv[1], "timed")) test_timed();
    else if (!strcmp(argv[1], "sample_time")) test_sample_time();
    else assert(!"unknown scenario");
    return 0;
}
