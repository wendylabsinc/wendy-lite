"""Exercise the actual ESP-NOW transmit paths with deterministic driver results."""
from pathlib import Path
import subprocess
import os
import tempfile


source = (Path(__file__).resolve().parent.parent / "src/espnow_carrier.c").read_text()
retry = next(line for line in source.splitlines() if line.startswith("enum { TX_RETRY_DELAY_US"))
worker = source[source.index("static esp_err_t submit_frame("):source.index("static bool discovery_identity(")]
state = source[source.index("struct tx_retry {"):source.index("static void run_radio(void *context);")]
actor = source[source.index("void wn_espnow_poll("):source.index("\n#else\nbool wn_espnow_supported")]
stub = r"""
#include <assert.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#define CONFIG_IDF_TARGET_ESP32S3 1
#define pdTRUE 1
#define portMAX_DELAY UINT_MAX
#define pdMS_TO_TICKS(ms) ((ms) / 10)
enum { ESP_OK, ESP_ERR_ESPNOW_NO_MEM, ESP_ERR_INVALID_STATE, ESP_ERR_NOT_FOUND, ESP_ERR_NOT_FINISHED, ESP_FAIL,
       WORKER_RX_BUDGET = 8, QUEUE_DEPTH = 4, HEADER_SIZE = 5, AD_SIZE = 40,
       IPV6 = 2, PRESENCE = 1, WN_ESPNOW = 4, WN_ESPNOW_PORT = 43025, WN_ESPNOW_COST = 1024,
       AF_INET6 = 10 };
typedef unsigned TickType_t;
typedef int esp_err_t;
struct frame { unsigned generation, id; unsigned char mac[6], bytes[AD_SIZE]; size_t size; };
struct queue { struct frame frames[3]; unsigned next, count; };
enum radio_event { RADIO_UNCHANGED, RADIO_PAUSE, RADIO_RESUME };
struct event {
    int64_t at;
    bool timed_wait, rx, completed, stop;
    enum radio_event radio;
};
struct send { unsigned id; int result; int64_t at; unsigned received; };
static struct queue tx_queue, rx_queue, adv_queue;
static struct queue *tx = &tx_queue, *data_rx = &rx_queue, *advertisements = &adv_queue;
static struct queue actor_rx;
static struct queue *rx = &actor_rx;
static int listener, worker;
static unsigned running_generation;
static int64_t advertise_at;
static unsigned wakes;
static const unsigned char prefix[HEADER_SIZE - 1] = {0}, broadcast[6] = {0};
struct wn_ble_scope { unsigned char network_hash[2], tenant_wire[16]; };
struct wn_candidate { int medium, port, cost; char address[46], device[37]; };
struct wn_selection { int unused; };

static void wake_data_path(void) { wakes++; }
static unsigned esp_random(void) { return 0; }
static bool discovery_identity(struct wn_ble_scope *scope, uint8_t uuid[16],
                               const char *tenant, const char *device)
{
    (void)tenant;
    (void)device;
    memset(scope, 0, sizeof *scope);
    memset(uuid, 0, 16);
    return true;
}
static void address_from_mac(uint8_t address[16], const uint8_t *mac)
{
    memset(address, 0, 16);
    memcpy(address, mac, 6);
}
static void wn_uuid_format(const uint8_t *uuid, char *device) { (void)uuid; (void)device; }
static void inet_ntop(int family, const void *ip, char *out, size_t size)
{ (void)family; (void)ip; (void)out; (void)size; }
static void wn_candidate_seen(struct wn_selection *sel, struct wn_candidate *hint, int64_t ms)
{ (void)sel; (void)hint; (void)ms; }
static void xQueueOverwrite(struct queue *queue, struct frame *packet)
{ *queue = (struct queue){.frames = {*packet}, .count = 1}; }
static atomic_uint generation, send_deadline_ms;
static atomic_bool worker_stop, worker_stopped, radio_paused, accepting_connections;
static unsigned char station[6];
static const struct event *events;
static const struct send *sends;
static unsigned event_index, send_index, received;
static int64_t now;
static int64_t esp_timer_get_time(void) { return now; }
static unsigned send_timeout_at(int64_t at) { return (unsigned)at + 2000000; }
static void *xTaskGetCurrentTaskHandle(void) { return NULL; }
static void xTaskNotifyGive(void *unused) { (void)unused; }
static void vTaskDelay(TickType_t ticks) { (void)ticks; }
static void vTaskSuspend(void *unused) { (void)unused; }
static unsigned uxQueueMessagesWaiting(struct queue *queue) { return queue->count - queue->next; }
static int xQueuePeek(struct queue *queue, struct frame *frame, TickType_t unused)
{
    (void)unused;
    if (!uxQueueMessagesWaiting(queue))
        return 0;
    *frame = queue->frames[queue->next];
    return pdTRUE;
}
static int xQueueReceive(struct queue *queue, struct frame *frame, TickType_t unused)
{
    (void)unused;
    if (!uxQueueMessagesWaiting(queue))
        return 0;
    *frame = queue->frames[queue->next++];
    return pdTRUE;
}
static void ulTaskNotifyTake(bool clear, TickType_t wait)
{
    assert(clear);
    const struct event *event = &events[event_index++];
    if (event->radio != RADIO_UNCHANGED)
        atomic_store(&radio_paused, event->radio == RADIO_PAUSE);
    assert(event->timed_wait == (wait != portMAX_DELAY));
    now = event->at;
    if (event->rx)
        *data_rx = (struct queue){.frames = {{.generation = 1, .mac = {1}}}, .count = 1};
    if (event->completed)
        atomic_store(&send_deadline_ms, 0);
    atomic_store(&worker_stop, event->stop);
}
static void deliver_ip(const struct frame *frame, bool accepting)
{
    (void)frame;
    (void)accepting;
    received++;
}
static esp_err_t radio_send(const struct frame *frame)
{
    const struct send *send = &sends[send_index++];
    assert((frame->bytes[4] == PRESENCE ? 0 : frame->id) == send->id);
    assert(now == send->at && received == send->received);
    return send->result;
}
"""
checks = r"""
static void check(const struct event *scenario, const struct send *expected, unsigned count)
{
    events = scenario;
    sends = expected;
    event_index = send_index = received = 0;
    tx_queue = (struct queue){.frames = {{.generation = 1,.id = 1},{.generation = 1,.id = 2}}, .count = 2};
    rx_queue = adv_queue = (struct queue){0};
    atomic_store(&generation, 1);
    atomic_store(&radio_paused, false);
    atomic_store(&worker_stop, false);
    atomic_store(&worker_stopped, false);
    atomic_store(&send_deadline_ms, 0);
    run_radio(NULL);
    assert(send_index == count && atomic_load(&worker_stopped));
}
static void check_actor(void)
{
    const struct send expected[] = {
        {1, ESP_ERR_ESPNOW_NO_MEM, 100000, 0}, {1, ESP_OK, 130000, 0},
        {0, ESP_ERR_ESPNOW_NO_MEM, 131000, 0}, {2, ESP_OK, 132000, 0}
    };
    sends = expected;
    send_index = received = 0;
    listener = 1;
    worker = 0;
    running_generation = 1;
    advertise_at = 120000;
    actor_retry = (struct tx_retry){0};
    tx_queue = (struct queue){.frames = {{.generation = 1, .id = 1},
                                         {.generation = 1, .id = 2}}, .count = 2};
    atomic_store(&radio_paused, false);
    atomic_store(&send_deadline_ms, 0);
    struct wn_selection selection = {0};
    now = 100000;
    wn_espnow_poll("", "", false, &selection, now);
    assert(wn_espnow_tx_deadline() == 110000 && uxQueueMessagesWaiting(tx) == 2);
    now = 108000;
    wn_espnow_poll("", "", false, &selection, now);
    assert(send_index == 1);
    atomic_store(&radio_paused, true);
    now = 124000;
    wn_espnow_poll("", "", false, &selection, now);
    assert(wn_espnow_tx_deadline() == INT64_MAX && send_index == 1);
    atomic_store(&radio_paused, false);
    now = 130000;
    wn_espnow_poll("", "", false, &selection, now);
    assert(send_index == 2 && wn_espnow_tx_deadline() == INT64_MAX);
    assert(uxQueueMessagesWaiting(tx) == 1);
    atomic_store(&send_deadline_ms, 0);
    now = 131000;
    wn_espnow_poll("", "", false, &selection, now);
    assert(send_index == 3 && wn_espnow_tx_deadline() == INT64_MAX);
    now = 132000;
    wn_espnow_poll("", "", false, &selection, now);
    assert(send_index == 4 && !uxQueueMessagesWaiting(tx));
}

int main(void)
{
    const struct event recover[] = {
        {100000, false, false, false, false, RADIO_UNCHANGED}, {105000, true, true, false, false, RADIO_UNCHANGED}, {110000, true, false, false, false, RADIO_UNCHANGED},
        {112000, false, false, true, false, RADIO_UNCHANGED}, {113000, false, false, false, true, RADIO_UNCHANGED},
    };
    const struct send recovered[] = {
        {1,ESP_ERR_ESPNOW_NO_MEM,100000,0}, {1,ESP_OK,110000,1}, {2,ESP_OK,112000,1},
    };
    check(recover, recovered, 3);
    const struct event scan[] = {
        {100000, false, false, false, false, RADIO_UNCHANGED}, {105002, true, true, false, false, RADIO_PAUSE},
        {120002, false, false, false, false, RADIO_RESUME}, {121000, false, false, false, true, RADIO_UNCHANGED},
    };
    const struct send resumed[] = {
        {1,ESP_ERR_ESPNOW_NO_MEM,100000,0}, {1,ESP_OK,120002,1},
    };
    check(scan, resumed, 2);
    const struct event exhaust[] = {
        {100000, false, false, false, false, RADIO_UNCHANGED}, {110000, true, false, false, false, RADIO_UNCHANGED}, {120000, true, false, false, false, RADIO_UNCHANGED},
        {130000, true, false, false, false, RADIO_UNCHANGED}, {131000, false, false, false, false, RADIO_UNCHANGED}, {132000, false, false, false, true, RADIO_UNCHANGED},
    };
    const struct send exhausted[] = {
        {1,ESP_ERR_ESPNOW_NO_MEM,100000,0}, {1,ESP_ERR_ESPNOW_NO_MEM,110000,0},
        {1,ESP_ERR_ESPNOW_NO_MEM,120000,0}, {1,ESP_ERR_ESPNOW_NO_MEM,130000,0}, {2,ESP_OK,131000,0},
    };
    check(exhaust, exhausted, 5);
    const struct event shutdown[] = {{100000, false, false, false, false, RADIO_UNCHANGED},{105000, true, false, false, true, RADIO_UNCHANGED}};
    check(shutdown, recovered, 1);
    const struct event ordinary_failure[] = {
        {100000, false, false, false, false, RADIO_UNCHANGED},{101000, false, false, false, false, RADIO_UNCHANGED},{102000, false, false, false, true, RADIO_UNCHANGED},
    };
    const struct send failed[] = {{1,ESP_FAIL,100000,0},{2,ESP_OK,101000,0}};
    check(ordinary_failure, failed, 2);
    check_actor();
    puts("Passed retry timing, RX, scan and resume, exhaustion, shutdown, and actor fallback.");
}
"""
with tempfile.TemporaryDirectory() as directory:
    path = Path(directory)
    (path / "check.c").write_text(stub + retry + "\n" + state + worker + actor + checks)
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                    str(path / "check.c"), "-o", str(path / "check")], check=True)
    subprocess.run([str(path / "check")], check=True)
