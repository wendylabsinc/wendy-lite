#include "simple_sensor_loop.h"

#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"

#include "wendy_sensor.h"

static const char *TAG = "simple_sensor_loop";

static void run_stream(int client_id, uint32_t channel_id);

static struct source_task s_task = {
    .name = "simple_sensor",
    .run = run_stream,
    .lock = portMUX_INITIALIZER_UNLOCKED,
};

#define PERIOD_US (1000000LL / SIMPLE_SENSOR_RATE_HZ)

// The synthetic temperature: a slow drift of +-1.5 degrees around 22 degrees
// Celsius, one cycle a minute.
#define TEMPERATURE_MEAN_C 22.0f
#define TEMPERATURE_SWING_C 1.5f
#define TEMPERATURE_CYCLE_US 60000000LL

_Static_assert(sizeof(float) == SIMPLE_SENSOR_SAMPLE_BYTES, "a sample is one float32");

// The sample being sent. Written only once the previous push's done has run.
static uint8_t s_sample[SIMPLE_SENSOR_SAMPLE_BYTES];

// The temperature at boot time t_us. It follows the boot clock, not the
// stream, so the curve carries on where it was across resubscribes.
static float temperature_at(int64_t t_us)
{
    // Reduce in integers first, so the phase stays precise however long the
    // device has been up.
    float phase = 2.0f * (float)M_PI * (float)(t_us % TEMPERATURE_CYCLE_US) / (float)TEMPERATURE_CYCLE_US;
    return TEMPERATURE_MEAN_C + TEMPERATURE_SWING_C * sinf(phase);
}

// Ticks to sleep for wait_us (> 0), rounded up so the task does not wake
// before its deadline and spin.
static TickType_t ticks_for_us(int64_t wait_us)
{
    const int64_t tick_us = 1000000 / configTICK_RATE_HZ;
    return (TickType_t)((wait_us + tick_us - 1) / tick_us);
}

static void stream_push_cb(int client_id, uint32_t channel_id, enum wendy_sensor_result result)
{
    xEventGroupSetBits(s_task.events, SOURCE_FRAME_DONE);
}

static void stream_end_cb(int client_id, uint32_t channel_id, enum wendy_sensor_result result)
{
    xEventGroupSetBits(s_task.events, SOURCE_STREAM_ENDED);
}

static void run_stream(int client_id, uint32_t channel_id)
{
    // Sample n is taken and sent at t0 + n * PERIOD_US. The first one goes
    // out straight away, so a client does not wait a whole period.
    int64_t t0 = esp_timer_get_time();
    int64_t n = 0;
    bool pending = false;

    for (;;) {
        if (source_task_stop_requested(&s_task)) {
            break;
        }

        int64_t due = t0 + n * PERIOD_US;
        int64_t now = esp_timer_get_time();
        if (now < due) {
            // Sleep until the sample is due; a stop wakes us at once.
            xEventGroupWaitBits(s_task.events, SOURCE_STOP, pdFALSE, pdFALSE, ticks_for_us(due - now));
            continue;
        }

        if (pending) {
            // The previous sample is still in flight; wait for its done
            // callback before overwriting it.
            if (!source_task_wait_for_frame(&s_task)) {
                break;
            }
            pending = false;
            now = esp_timer_get_time();
        }

        if (now - due >= PERIOD_US) {
            // The link stalled past the next sample. Skip the missed
            // samples rather than sending them in a burst.
            int64_t realigned = (now - t0) / PERIOD_US;
            ESP_LOGW(TAG, "link stalled for client %d channel %" PRIu32 ", skipped %" PRId64 " samples",
                     client_id, channel_id, realigned - n);
            n = realigned;
        }

        // f32le: the ESP32 is little-endian, so the float's bytes are
        // already in wire order.
        float celsius = temperature_at(now);
        memcpy(s_sample, &celsius, sizeof(celsius));

        pending = true;
        xEventGroupClearBits(s_task.events, SOURCE_FRAME_DONE);
        wendy_sensor_stream_push(client_id, channel_id, s_sample, sizeof(s_sample), (uint64_t)now,
                                 stream_push_cb);
        n++;
    }

    if (pending) {
        // The last sample sent may still be in flight; wait for its done
        // callback before closing the stream.
        xEventGroupWaitBits(s_task.events, SOURCE_FRAME_DONE, pdTRUE, pdFALSE, portMAX_DELAY);
    }

    // Wait for the end to take effect: a begin sent before then could
    // be dropped, leaving the next stream closed.
    xEventGroupClearBits(s_task.events, SOURCE_STREAM_ENDED);
    wendy_sensor_stream_end(client_id, channel_id, stream_end_cb);
    xEventGroupWaitBits(s_task.events, SOURCE_STREAM_ENDED, pdTRUE, pdFALSE, portMAX_DELAY);
    ESP_LOGI(TAG, "stopped stream for client %d channel %" PRIu32, client_id, channel_id);
}

esp_err_t simple_sensor_loop_init(void)
{
    return source_task_init(&s_task);
}

esp_err_t simple_sensor_loop_start(int client_id, uint32_t channel_id, bool *worker_created)
{
    return source_task_start(&s_task, client_id, channel_id, worker_created);
}

void simple_sensor_loop_stop(int client_id, uint32_t channel_id, source_task_cb_t on_stopped)
{
    source_task_stop(&s_task, client_id, channel_id, on_stopped);
}
