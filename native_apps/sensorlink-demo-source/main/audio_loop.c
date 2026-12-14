#include "audio_loop.h"

#include <inttypes.h>
#include <math.h>
#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"

#include "esp_log.h"
#include "esp_timer.h"

#include "wendy_sensor.h"

static const char *TAG = "audio_loop";

// The test tone: an 800 Hz sine at about -6 dBFS.
#define AUDIO_TONE_HZ 800
#define AUDIO_TONE_AMPLITUDE 16384

// One push carries 20 ms of audio.
#define AUDIO_BUFFER_SAMPLES 320
#define AUDIO_BUFFER_US (AUDIO_BUFFER_SAMPLES * 1000000LL / AUDIO_SAMPLE_RATE_HZ)

// The buffer is sent over and over, so it must end where it starts: it has to
// hold a whole number of periods of the tone, or every push would click.
_Static_assert((AUDIO_BUFFER_SAMPLES * AUDIO_TONE_HZ) % AUDIO_SAMPLE_RATE_HZ == 0,
               "the tone buffer must hold a whole number of periods");

// Once the stream is this far behind real time, the late audio is dropped.
#define AUDIO_MAX_LAG_US (5 * AUDIO_BUFFER_US)

#define FRAME_DONE_BIT (1 << 0)
#define STOP_BIT (1 << 1)
#define START_BIT (1 << 2)
#define STREAM_ENDED_BIT (1 << 3)

// Computed once by audio_loop_init() and never written again, so every push
// can point straight at it. PCM_S16LE: the ESP32 is little-endian, so an
// int16_t array is already in wire order.
static int16_t s_tone[AUDIO_BUFFER_SAMPLES];

static TaskHandle_t s_task;
static EventGroupHandle_t s_events;

// Guards the pending/active target fields below.
static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;

static bool s_pending_valid;
static int s_pending_client_id;
static uint32_t s_pending_channel_id;

static bool s_active_valid;
static int s_active_client_id;
static uint32_t s_active_channel_id;

static void tone_init(void)
{
    for (size_t i = 0; i < AUDIO_BUFFER_SAMPLES; i++) {
        // Reduce the phase to [0, 2pi) in integers before going to float.
        uint32_t step = (uint32_t)((i * AUDIO_TONE_HZ) % AUDIO_SAMPLE_RATE_HZ);
        float phase = 2.0f * (float)M_PI * (float)step / (float)AUDIO_SAMPLE_RATE_HZ;
        s_tone[i] = (int16_t)lroundf(AUDIO_TONE_AMPLITUDE * sinf(phase));
    }
}

// Time from the start of the stream to the first sample of buffer n.
static int64_t buffer_offset_us(uint64_t n)
{
    return (int64_t)(n * AUDIO_BUFFER_SAMPLES * 1000000ULL / AUDIO_SAMPLE_RATE_HZ);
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
    xEventGroupSetBits(s_events, FRAME_DONE_BIT);
}

static void stream_end_cb(int client_id, uint32_t channel_id, enum wendy_sensor_result result)
{
    xEventGroupSetBits(s_events, STREAM_ENDED_BIT);
}

static void audio_loop_task(void *arg)
{
    for (;;) {
        xEventGroupWaitBits(s_events, START_BIT, pdTRUE, pdFALSE, portMAX_DELAY);
        // Clear the previous stop before publishing the new active client.
        xEventGroupClearBits(s_events, STOP_BIT);

        taskENTER_CRITICAL(&s_lock);
        bool valid = s_pending_valid;
        int client_id = s_pending_client_id;
        uint32_t channel_id = s_pending_channel_id;
        if (valid) {
            s_pending_valid = false;
            s_active_valid = true;
            s_active_client_id = client_id;
            s_active_channel_id = channel_id;
        }
        taskEXIT_CRITICAL(&s_lock);

        if (!valid) {
            // Latched start was cancelled by a race with audio_loop_stop()
            // before we got here.
            continue;
        }

        ESP_LOGI(TAG, "starting stream for client %d channel %" PRIu32, client_id, channel_id);
        enum wendy_sensor_result begun = wendy_sensor_stream_begin(client_id, channel_id);
        if (begun != WENDY_SENSOR_OK) {
            ESP_LOGW(TAG, "stream begin refused for client %d channel %" PRIu32 ": %d",
                     client_id, channel_id, begun);
            taskENTER_CRITICAL(&s_lock);
            s_active_valid = false;
            taskEXIT_CRITICAL(&s_lock);
            continue;
        }

        // A microphone hands over samples in real time; a computed tone has
        // to pace itself, or it would flood the link. Buffer n is pushed once
        // its last sample would have been captured, at t0 + offset(n + 1).
        // The deadlines are absolute, so a late wakeup never adds up to drift.
        int64_t t0 = esp_timer_get_time();
        uint64_t n = 0;
        bool pending = false;
        int64_t dropped_us = 0;
        int64_t last_drop_log_us = 0;

        for (;;) {
            if (xEventGroupGetBits(s_events) & STOP_BIT) {
                break;
            }

            int64_t due = t0 + buffer_offset_us(n + 1);
            int64_t now = esp_timer_get_time();
            if (now < due) {
                // Sleep until the buffer is due; a stop wakes us at once.
                xEventGroupWaitBits(s_events, STOP_BIT, pdFALSE, pdFALSE, ticks_for_us(due - now));
                continue;
            }

            if (pending) {
                // The previous buffer is still in flight; wait for its done
                // callback. Only one push may be in flight at a time.
                EventBits_t bits = xEventGroupWaitBits(s_events, FRAME_DONE_BIT | STOP_BIT, pdFALSE, pdFALSE,
                                                       portMAX_DELAY);
                if (bits & STOP_BIT) {
                    break;
                }
                pending = false;
                now = esp_timer_get_time();
            }

            if (now - due > AUDIO_MAX_LAG_US) {
                // The link fell behind. Drop the late audio and make buffer n
                // due now, rather than bursting to catch up: the stream stays
                // real time, and the timestamps show the gap.
                dropped_us += now - due;
                t0 = now - buffer_offset_us(n + 1);
                if (now - last_drop_log_us >= 1000000) {
                    ESP_LOGW(TAG, "link too slow for client %d channel %" PRIu32 ", dropped %" PRId64 " ms of audio",
                             client_id, channel_id, dropped_us / 1000);
                    dropped_us = 0;
                    last_drop_log_us = now;
                }
            }

            pending = true;
            xEventGroupClearBits(s_events, FRAME_DONE_BIT);
            wendy_sensor_stream_push(client_id, channel_id, s_tone, sizeof(s_tone),
                                     (uint64_t)(t0 + buffer_offset_us(n)), stream_push_cb);
            n++;
        }

        if (pending) {
            // The last buffer sent may still be in flight; wait for its done
            // callback before closing the stream.
            xEventGroupWaitBits(s_events, FRAME_DONE_BIT, pdTRUE, pdFALSE, portMAX_DELAY);
        }

        // Wait for the end to take effect: a begin sent before then could
        // be dropped, leaving the next stream closed.
        xEventGroupClearBits(s_events, STREAM_ENDED_BIT);
        wendy_sensor_stream_end(client_id, channel_id, stream_end_cb);
        xEventGroupWaitBits(s_events, STREAM_ENDED_BIT, pdTRUE, pdFALSE, portMAX_DELAY);
        ESP_LOGI(TAG, "stopped stream for client %d channel %" PRIu32, client_id, channel_id);

        taskENTER_CRITICAL(&s_lock);
        s_active_valid = false;
        taskEXIT_CRITICAL(&s_lock);
    }
}

esp_err_t audio_loop_init(void)
{
    tone_init();

    s_events = xEventGroupCreate();
    if (!s_events) {
        return ESP_ERR_NO_MEM;
    }

    if (xTaskCreate(audio_loop_task, "audio_loop", 4096, NULL, 5, &s_task) != pdPASS) {
        vEventGroupDelete(s_events);
        s_events = NULL;
        return ESP_ERR_NO_MEM;
    }

    return ESP_OK;
}

void audio_loop_start(int client_id, uint32_t channel_id)
{
    taskENTER_CRITICAL(&s_lock);
    s_pending_valid = true;
    s_pending_client_id = client_id;
    s_pending_channel_id = channel_id;
    taskEXIT_CRITICAL(&s_lock);

    xEventGroupSetBits(s_events, START_BIT);
}

void audio_loop_stop(int client_id, uint32_t channel_id)
{
    bool stop_active = false;

    taskENTER_CRITICAL(&s_lock);
    if (s_pending_valid && s_pending_client_id == client_id && s_pending_channel_id == channel_id) {
        s_pending_valid = false;
    }
    if (s_active_valid && s_active_client_id == client_id && s_active_channel_id == channel_id) {
        stop_active = true;
    }
    taskEXIT_CRITICAL(&s_lock);

    if (stop_active) {
        xEventGroupSetBits(s_events, STOP_BIT);
    }
}
