"""Exercise the S3 transmit queue with deterministic scan, discovery and SDK events."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

peer = Path(__file__).resolve().parent.parent
source = (peer / "src/espnow_carrier.c").read_text()


def section(start, end):
    return source[source.index(start):source.index(end, source.index(start))]


headers = r"""
#include "espnow_carrier.h"
#include <arpa/inet.h>
#undef IP_MTU  /* Linux socket option with the same name as the carrier MTU. */
#include <assert.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#define pdTRUE 1
enum { ESP_ERR_NOT_FINISHED = 0x10c, ESP_ERR_ESPNOW_NO_MEM = 0x3067 };
#define ESP_NOW_MAX_DATA_LEN_V2 1470
"""
stubs = r"""
static struct frame packets[2] = {
    {.generation = 1, .mac = {1}}, {.generation = 1, .mac = {2}}
};
static unsigned head, wakes, sends;
static bool pause_on_peek;
static bool identity_available = true;
static int64_t now;
static esp_err_t sdk_result = ESP_OK;
static int tx = 1, rx = 2, advertisements = 3;
static int listener = 1, worker;
static unsigned running_generation = 1;
static atomic_uint generation = 1, send_deadline_ms;
static atomic_bool radio_paused, accepting_connections;
static int64_t advertise_at;
static uint8_t station[6], last_mac[6];

static int xQueuePeek(int queue, struct frame *packet, int wait)
{
    if (queue != tx || head == 2)
        return 0;
    *packet = packets[head];
    if (pause_on_peek)
        atomic_store(&radio_paused, true);
    return pdTRUE;
}
static int xQueueReceive(int queue, struct frame *packet, int wait)
{
    if (queue != tx || head == 2)
        return 0;
    *packet = packets[head++];
    return pdTRUE;
}
static unsigned uxQueueMessagesWaiting(int queue) { return queue == tx ? 2 - head : 0; }
static int64_t esp_timer_get_time(void) { return now; }
static void wake_data_path(void) { wakes++; }
static unsigned esp_random(void) { return 0; }
static esp_err_t radio_send(const struct frame *packet)
{
    sends++;
    memcpy(last_mac, packet->mac, sizeof last_mac);
    return sdk_result;
}
static bool discovery_identity(struct wn_ble_scope *scope, uint8_t uuid[16],
                               const char *tenant, const char *device)
{
    memset(scope, 0, sizeof *scope);
    memset(uuid, 0, 16);
    return identity_available;
}
/* These tests use an empty RX queue and the actor's own broadcast path. */
#define deliver_ip(...) abort()
#define address_from_mac(...) abort()
#define wn_uuid_format(...) abort()
#define wn_candidate_seen(...) abort()
#define xQueueOverwrite(queue, packet) ((void)(queue), abort())
"""
cases = r"""
static void scan_between_peek_and_send(void)
{
    struct frame packet;
    struct tx_retry retry = {0};
    sdk_result = ESP_ERR_ESPNOW_NO_MEM;
    assert(submit_queued_ip(&packet, 1, now, &retry) == sdk_result);
    assert(head == 0 && retry.count == 1 && sends == 1);
    int64_t retry_at = retry.at;

    now = retry_at;
    pause_on_peek = true;
    sdk_result = ESP_OK;
    (void)submit_queued_ip(&packet, 1, now, &retry);
    assert(head == 0 && sends == 1 && !atomic_load(&send_deadline_ms));
    assert(retry.count == 1 && retry.at == retry_at);

    pause_on_peek = false;
    atomic_store(&radio_paused, false);
    assert(submit_queued_ip(&packet, 1, now, &retry) == ESP_OK);
    assert(head == 1 && sends == 2 && last_mac[0] == 1 && !retry.count);

    /* An actual driver error still consumes its packet. */
    atomic_store(&send_deadline_ms, 0);
    sdk_result = ESP_ERR_INVALID_STATE;
    assert(submit_queued_ip(&packet, 1, now, &retry) == sdk_result);
    assert(head == 2 && sends == 3 && last_mac[0] == 2);
}
static void rejected_broadcast(void)
{
    sdk_result = ESP_ERR_ESPNOW_NO_MEM;
    wn_espnow_poll("", "", false, NULL, now);
    assert(!memcmp(last_mac, broadcast, 6) && head == 0 && sends == 1);
    assert(wakes == 1 && !atomic_load(&send_deadline_ms));

    sdk_result = ESP_OK;
    wn_espnow_poll("", "", false, NULL, now);
    assert(head == 1 && last_mac[0] == 1 && sends == 2 && wakes == 1);

    /* Accepted broadcasts have a completion callback. An empty IP queue
     * needs no wake even if the broadcast fails. */
    atomic_store(&send_deadline_ms, 0);
    now = advertise_at;
    wn_espnow_poll("", "", false, NULL, now);
    assert(!memcmp(last_mac, broadcast, 6) && head == 1 && wakes == 1);

    head = 2;
    atomic_store(&send_deadline_ms, 0);
    now = advertise_at;
    sdk_result = ESP_FAIL;
    wn_espnow_poll("", "", false, NULL, now);
    assert(sends == 4 && wakes == 1);
}
static void identity_loss_during_retry(void)
{
    advertise_at = INT64_MAX;
    sdk_result = ESP_ERR_ESPNOW_NO_MEM;
    wn_espnow_poll("", "", false, NULL, now);
    assert(head == 0 && sends == 1 && last_mac[0] == 1);

    for (unsigned retry = 1; retry <= 3; retry++) {
        int64_t due = now + 10000;
        assert(wn_espnow_tx_deadline() == due);
        identity_available = false;
        now = due - 2;
        wn_espnow_poll("", "", false, NULL, now);
        assert(wn_espnow_tx_deadline() == INT64_MAX && sends == retry);

        identity_available = true;
        now = due - 1;
        wn_espnow_poll("", "", false, NULL, now);
        assert(wn_espnow_tx_deadline() == due && sends == retry && head == 0);

        identity_available = false;
        now = due;
        wn_espnow_poll("", "", false, NULL, now);
        assert(wn_espnow_tx_deadline() == INT64_MAX && sends == retry);

        identity_available = true;
        now = due + 1;
        wn_espnow_poll("", "", false, NULL, now);
        assert(sends == retry + 1 && last_mac[0] == 1);
    }
    assert(head == 1 && wn_espnow_tx_deadline() == INT64_MAX);
    sdk_result = ESP_OK;
    wn_espnow_poll("", "", false, NULL, now);
    assert(head == 2 && last_mac[0] == 2 && sends == 5);
}
int main(int argc, char **argv)
{
    assert(argc == 2);
    if (!strcmp(argv[1], "scan"))
        scan_between_peek_and_send();
    else if (!strcmp(argv[1], "broadcast"))
        rejected_broadcast();
    else {
        assert(!strcmp(argv[1], "identity"));
        identity_loss_during_retry();
    }
}
"""
code = (headers + section("enum { IP_MTU", "static struct netif interface")
        + section("struct tx_retry {", "static void run_radio(void *context);")
        + stubs + section("static uint32_t send_timeout_at(", "static void address_from_mac(")
        + section("static esp_err_t submit_frame(", "static void run_radio(void *context)\n{")
        + section("void wn_espnow_poll(", "\n#else\nbool wn_espnow_supported(") + cases)
with tempfile.TemporaryDirectory() as temporary:
    out = Path(temporary)
    (out / "check.c").write_text(code)
    includes = [peer / "src", peer / "include", peer.parent / "wendy_net_common/include",
                peer.parent / "wendy_pki/tests/stubs"]
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-parameter", "-DCONFIG_IDF_TARGET_ESP32S3=1",
                    *["-I" + str(path) for path in includes], str(out / "check.c"),
                    "-o", str(out / "check")], check=True)
    failed = False
    for case in ("scan", "broadcast", "identity"):
        result = subprocess.run([str(out / "check"), case])
        print(f"{case}: {'FAIL' if result.returncode else 'PASS'}", flush=True)
        failed |= result.returncode != 0
    sys.exit(int(failed))
