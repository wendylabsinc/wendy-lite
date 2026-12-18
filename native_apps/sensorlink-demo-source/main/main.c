#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "frames.h"

#include "wendy_core.h"
#include "wendy_com.h"

#include "audio_loop.h"
#include "composed_sensor_loop.h"
#include "simple_sensor_loop.h"
#include "video_loop.h"

#define CAMERA_CHANNEL_ID 0
#define AUDIO_CHANNEL_ID 1
#define SIMPLE_SENSOR_CHANNEL_ID 2
#define COMPOSED_SENSOR_CHANNEL_ID 3

static const char *TAG = "main";

static enum wcom_sensor_link_result sensor_link_get_manifest(struct wcom_sensor_descriptor *sensors,
                                                               size_t max_sensors,
                                                               size_t *sensor_count)
{
    *sensor_count = 0;

    // The frames embedded by tools/gen-frames.sh, advertised as a camera.
    if (*sensor_count < max_sensors) {
        sensors[(*sensor_count)++] = (struct wcom_sensor_descriptor){
            .channel_id = CAMERA_CHANNEL_ID,
            .input_id = 0,
            .name = "camera",
            .format_kind = WCOM_SENSOR_FORMAT_VIDEO,
            .format.video = {
                .codec = wendy_lite_sensorlink_VideoFormat_Codec_MJPEG,
                .width = 800,
                .height = 600,
                .fps = 0,
            },
        };
    }

    // The 800 Hz test tone computed by audio_loop. A separate input, so it
    // can stream alongside the camera.
    if (*sensor_count < max_sensors) {
        sensors[(*sensor_count)++] = (struct wcom_sensor_descriptor){
            .channel_id = AUDIO_CHANNEL_ID,
            .input_id = 1,
            .name = "tone",
            .format_kind = WCOM_SENSOR_FORMAT_AUDIO,
            .format.audio = {
                .codec = wendy_lite_sensorlink_AudioFormat_Codec_PCM_S16LE,
                .sample_rate = AUDIO_SAMPLE_RATE_HZ,
                .channels = AUDIO_CHANNELS,
            },
        };
    }

    // The synthetic temperature of simple_sensor_loop, in the standard Wendy
    // temperature schema.
    if (*sensor_count < max_sensors) {
        sensors[(*sensor_count)++] = (struct wcom_sensor_descriptor){
            .channel_id = SIMPLE_SENSOR_CHANNEL_ID,
            .input_id = 2,
            .name = "temperature",
            .format_kind = WCOM_SENSOR_FORMAT_SENSOR,
            .format.sensor = {
                .schema = SIMPLE_SENSOR_SCHEMA,
                .rate_hz = SIMPLE_SENSOR_RATE_HZ,
                .sample_bytes = SIMPLE_SENSOR_SAMPLE_BYTES,
            },
        };
    }

    // The composed sensor: four values packed into one sample.
    if (*sensor_count < max_sensors) {
        sensors[(*sensor_count)++] = (struct wcom_sensor_descriptor){
            .channel_id = COMPOSED_SENSOR_CHANNEL_ID,
            .input_id = 3,
            .name = "composed",
            .format_kind = WCOM_SENSOR_FORMAT_SENSOR,
            .format.sensor = {
                .schema = COMPOSED_SENSOR_SCHEMA,
                .rate_hz = COMPOSED_SENSOR_RATE_HZ,
                .sample_bytes = COMPOSED_SENSOR_SAMPLE_BYTES,
            },
        };
    }

    return WCOM_SENSOR_LINK_OK;
}

struct source_channel {
    esp_err_t (*init)(void);
    esp_err_t (*start)(int client_id, uint32_t channel_id, bool *worker_created);
    void (*stop)(int client_id, uint32_t channel_id, source_task_cb_t on_stopped);
    bool occupied;
    int owner;
};

static struct source_channel s_channels[] = {
    [CAMERA_CHANNEL_ID] = {video_loop_init, video_loop_start, video_loop_stop},
    [AUDIO_CHANNEL_ID] = {audio_loop_init, audio_loop_start, audio_loop_stop},
    [SIMPLE_SENSOR_CHANNEL_ID] = {simple_sensor_loop_init, simple_sensor_loop_start, simple_sensor_loop_stop},
    [COMPOSED_SENSOR_CHANNEL_ID] = {composed_sensor_loop_init, composed_sensor_loop_start, composed_sensor_loop_stop},
};

#define CHANNEL_COUNT (sizeof(s_channels) / sizeof(s_channels[0]))

// Commands run on the com task. Stop callbacks clear ownership from
// the FreeRTOS idle task, so guard the ownership fields across both contexts.
static portMUX_TYPE s_channel_lock = portMUX_INITIALIZER_UNLOCKED;

static bool all_channels_known(const uint32_t *channel_ids, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (channel_ids[i] >= CHANNEL_COUNT) {
            return false;
        }
    }
    return true;
}

static void release_channel(int client_id, uint32_t channel_id)
{
    struct source_channel *channel = &s_channels[channel_id];
    taskENTER_CRITICAL(&s_channel_lock);
    if (channel->occupied && channel->owner == client_id) {
        channel->occupied = false;
    }
    taskEXIT_CRITICAL(&s_channel_lock);
}

static void request_channel_stop(int client_id, uint32_t channel_id)
{
    struct source_channel *channel = &s_channels[channel_id];
    taskENTER_CRITICAL(&s_channel_lock);
    bool owned = channel->occupied && channel->owner == client_id;
    taskEXIT_CRITICAL(&s_channel_lock);

    if (owned) {
        channel->stop(client_id, channel_id, release_channel);
    }
}

static enum wcom_sensor_link_result sensor_link_subscribe(int client_id, const uint32_t *channel_ids, size_t count)
{
    if (!all_channels_known(channel_ids, count)) {
        return WCOM_SENSOR_LINK_FAIL;
    }

    uint32_t requested = 0;
    for (size_t i = 0; i < count; i++) {
        uint32_t bit = 1U << channel_ids[i];
        if (requested & bit) {
            return WCOM_SENSOR_LINK_FAIL;
        }
        requested |= bit;
    }

    taskENTER_CRITICAL(&s_channel_lock);
    for (size_t i = 0; i < count; i++) {
        if (s_channels[channel_ids[i]].occupied) {
            taskEXIT_CRITICAL(&s_channel_lock);
            return WCOM_SENSOR_LINK_BUSY;
        }
    }
    for (size_t i = 0; i < count; i++) {
        struct source_channel *channel = &s_channels[channel_ids[i]];
        channel->owner = client_id;
        channel->occupied = true;
    }
    taskEXIT_CRITICAL(&s_channel_lock);

    for (size_t i = 0; i < count; i++) {
        uint32_t channel_id = channel_ids[i];
        bool worker_created;
        esp_err_t err = s_channels[channel_id].start(client_id, channel_id, &worker_created);
        if (err != ESP_OK) {
            // Workers already created keep their ownership until they exit.
            size_t started = i + (worker_created ? 1 : 0);
            for (size_t j = 0; j < started; j++) {
                request_channel_stop(client_id, channel_ids[j]);
            }
            for (size_t j = started; j < count; j++) {
                release_channel(client_id, channel_ids[j]);
            }
            return err == ESP_ERR_INVALID_STATE ? WCOM_SENSOR_LINK_BUSY : WCOM_SENSOR_LINK_FAIL;
        }
    }
    return WCOM_SENSOR_LINK_OK;
}

static enum wcom_sensor_link_result sensor_link_unsubscribe(int client_id, const uint32_t *channel_ids, size_t count)
{
    if (!all_channels_known(channel_ids, count)) {
        return WCOM_SENSOR_LINK_FAIL;
    }
    for (size_t i = 0; i < count; i++) {
        request_channel_stop(client_id, channel_ids[i]);
    }
    return WCOM_SENSOR_LINK_OK;
}

static void sensor_link_disconnected(int client_id)
{
    for (uint32_t channel_id = 0; channel_id < CHANNEL_COUNT; channel_id++) {
        request_channel_stop(client_id, channel_id);
    }
}

static const struct wcom_sensor_link_delegate sensor_link_delegate = {
    .on_sensor_link_get_manifest = sensor_link_get_manifest,
    .on_sensor_link_subscribe = sensor_link_subscribe,
    .on_sensor_link_unsubscribe = sensor_link_unsubscribe,
    .on_sensor_link_disconnected = sensor_link_disconnected,
};

// Walks the frames embedded by EMBED_FILES. Every JPEG must open with the
// SOI marker 0xFF 0xD8, so this also proves the linker symbols resolved to
// the right offsets and that flash .rodata is readable as-is.
static void log_frames(void)
{
    for (size_t i = 0; i < frames_count(); i++) {
        struct frame_span f = frames_get(i);
        if (f.data == NULL || f.size < 2) {
            ESP_LOGE(TAG, "frame %u is missing", (unsigned)i);
            continue;
        }
        ESP_LOGI(TAG, "frame %u: %u bytes, starts %02x %02x%s",
                 (unsigned)i, (unsigned)f.size, f.data[0], f.data[1],
                 (f.data[0] == 0xFF && f.data[1] == 0xD8) ? "" : " -- not a JPEG!");
    }
}

void app_main(void)
{
    // Initialize the loops before wendy_core_init(), which allows clients
    // to subscribe and start streaming.
    for (size_t i = 0; i < CHANNEL_COUNT; i++) {
        ESP_ERROR_CHECK(s_channels[i].init());
    }

    wendy_sensor_register_source(&sensor_link_delegate);
    ESP_ERROR_CHECK(wendy_core_init());

    log_frames();

    // Nothing left to do here. The loops run in their own tasks, and
    // returning from app_main ends only this one.
}
