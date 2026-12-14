#include "composed_sensor_loop.h"

#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"

#include "esp_log.h"
#include "esp_timer.h"

#include "wendy_sensor.h"

static const char *TAG = "composed_sensor_loop";

#define PERIOD_US (1000000LL / COMPOSED_SENSOR_RATE_HZ)

#define FRAME_DONE_BIT (1 << 0)
#define STOP_BIT (1 << 1)
#define START_BIT (1 << 2)
#define STREAM_ENDED_BIT (1 << 3)

// The width of a float32 field, which takes the full width of its schema.
#define F32_BITS 32

// The synthetic values. Each temperature drifts on a sine around its mean.
// The encoder turns ENCODER_STEP counts a sample and wraps around within its
// signed field; the push button toggles on every sample.
#define CPU_TEMP_MEAN_C 45.0f
#define CPU_TEMP_SWING_C 3.0f
#define CPU_TEMP_CYCLE_US 90000000LL
#define AMBIENT_TEMP_MEAN_C 22.0f
#define AMBIENT_TEMP_SWING_C 1.5f
#define AMBIENT_TEMP_CYCLE_US 60000000LL
#define ENCODER_STEP 100
#define ENCODER_MAX ((1 << (COMPOSED_SENSOR_ENCODER_BITS - 1)) - 1)

_Static_assert(sizeof(float) == sizeof(uint32_t), "a float is 32 bits");
_Static_assert(COMPOSED_SENSOR_CPU_TEMP_BIT + F32_BITS <= COMPOSED_SENSOR_AMBIENT_TEMP_BIT,
               "cpu_temp overlaps ambient_temp");
_Static_assert(COMPOSED_SENSOR_AMBIENT_TEMP_BIT + F32_BITS <= COMPOSED_SENSOR_ENCODER_BIT,
               "ambient_temp overlaps encoder");
_Static_assert(COMPOSED_SENSOR_ENCODER_BIT + COMPOSED_SENSOR_ENCODER_BITS <= COMPOSED_SENSOR_PUSH_BUTTON_BIT,
               "encoder overlaps push_button");

// The sample being sent. Written only once the previous push's done has run.
static uint8_t s_sample[COMPOSED_SENSOR_SAMPLE_BYTES];

// The encoder and push button carry on across resubscribes, as a real one's
// would.
static int32_t s_encoder;
static bool s_push_button;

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

// A value drifting on a sine around mean, one cycle every cycle_us. It
// follows the boot clock, not the stream, so the curve carries on where it
// was across resubscribes.
static float drift_at(int64_t t_us, float mean, float swing, int64_t cycle_us)
{
    // Reduce in integers first, so the phase stays precise however long the
    // device has been up.
    float phase = 2.0f * (float)M_PI * (float)(t_us % cycle_us) / (float)cycle_us;
    return mean + swing * sinf(phase);
}

static uint32_t float_bits(float f)
{
    uint32_t bits;
    memcpy(&bits, &f, sizeof(bits));
    return bits;
}

// Writes the low `bits` bits of value into sample from bit `index` on, least
// significant bit first: bit n of the sample is bit n % 8 of byte n / 8. The
// sample must have been cleared.
static void pack_le(uint8_t *sample, unsigned index, unsigned bits, uint32_t value)
{
    for (unsigned i = 0; i < bits; i++) {
        if (value & (UINT32_C(1) << i)) {
            unsigned n = index + i;
            sample[n / 8] |= (uint8_t)(1u << (n % 8));
        }
    }
}

// Fills s_sample with the values at t_us, then moves the encoder and the
// push button on for the next sample.
static void build_sample(int64_t t_us)
{
    memset(s_sample, 0, sizeof(s_sample));
    pack_le(s_sample, COMPOSED_SENSOR_CPU_TEMP_BIT, F32_BITS,
            float_bits(drift_at(t_us, CPU_TEMP_MEAN_C, CPU_TEMP_SWING_C, CPU_TEMP_CYCLE_US)));
    pack_le(s_sample, COMPOSED_SENSOR_AMBIENT_TEMP_BIT, F32_BITS,
            float_bits(drift_at(t_us, AMBIENT_TEMP_MEAN_C, AMBIENT_TEMP_SWING_C, AMBIENT_TEMP_CYCLE_US)));
    // Two's complement: the field keeps the low bits, and the receiver
    // sign-extends them back.
    pack_le(s_sample, COMPOSED_SENSOR_ENCODER_BIT, COMPOSED_SENSOR_ENCODER_BITS, (uint32_t)s_encoder);
    pack_le(s_sample, COMPOSED_SENSOR_PUSH_BUTTON_BIT, COMPOSED_SENSOR_PUSH_BUTTON_BITS, s_push_button ? 1 : 0);

    s_encoder += ENCODER_STEP;
    if (s_encoder > ENCODER_MAX) {
        s_encoder -= 1 << COMPOSED_SENSOR_ENCODER_BITS;
    }
    s_push_button = !s_push_button;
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

static void composed_sensor_loop_task(void *arg)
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
            // Latched start was cancelled by a race with
            // composed_sensor_loop_stop() before we got here.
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

        // Sample n is taken and sent at t0 + n * PERIOD_US. The first one goes
        // out straight away, so a client does not wait a whole period.
        int64_t t0 = esp_timer_get_time();
        int64_t n = 0;
        bool pending = false;

        for (;;) {
            if (xEventGroupGetBits(s_events) & STOP_BIT) {
                break;
            }

            int64_t due = t0 + n * PERIOD_US;
            int64_t now = esp_timer_get_time();
            if (now < due) {
                // Sleep until the sample is due; a stop wakes us at once.
                xEventGroupWaitBits(s_events, STOP_BIT, pdFALSE, pdFALSE, ticks_for_us(due - now));
                continue;
            }

            if (pending) {
                // The previous sample is still in flight; wait for its done
                // callback before overwriting it.
                EventBits_t bits = xEventGroupWaitBits(s_events, FRAME_DONE_BIT | STOP_BIT, pdFALSE, pdFALSE,
                                                       portMAX_DELAY);
                if (bits & STOP_BIT) {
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

            build_sample(now);

            pending = true;
            xEventGroupClearBits(s_events, FRAME_DONE_BIT);
            wendy_sensor_stream_push(client_id, channel_id, s_sample, sizeof(s_sample), (uint64_t)now,
                                     stream_push_cb);
            n++;
        }

        if (pending) {
            // The last sample sent may still be in flight; wait for its done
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

esp_err_t composed_sensor_loop_init(void)
{
    s_events = xEventGroupCreate();
    if (!s_events) {
        return ESP_ERR_NO_MEM;
    }

    if (xTaskCreate(composed_sensor_loop_task, "composed_sensor", 4096, NULL, 5, &s_task) != pdPASS) {
        vEventGroupDelete(s_events);
        s_events = NULL;
        return ESP_ERR_NO_MEM;
    }

    return ESP_OK;
}

void composed_sensor_loop_start(int client_id, uint32_t channel_id)
{
    taskENTER_CRITICAL(&s_lock);
    s_pending_valid = true;
    s_pending_client_id = client_id;
    s_pending_channel_id = channel_id;
    taskEXIT_CRITICAL(&s_lock);

    xEventGroupSetBits(s_events, START_BIT);
}

void composed_sensor_loop_stop(int client_id, uint32_t channel_id)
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
