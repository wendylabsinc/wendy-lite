#include "wendy_sensor_link.h"

#include <stdbool.h>

#include "esp_log.h"

#include "cam_capture.h"
#include "cam_loop.h"
#include "mic.h"
#include "wendy_sensor.h"

static const char *TAG = "wendy_sensor_link";

static bool s_camera_ready;
static bool s_microphone_ready;
static bool s_initialized;
// Startup precedes console capture. Keep results until the next init attempt,
// so a console opened long after boot can explain missing sensors.
static bool s_startup_attempted;
static esp_err_t s_camera_error, s_microphone_error, s_sender_error;

void wendy_sensor_link_log_startup(void)
{
    if (!s_startup_attempted) return;
    if (s_camera_error != ESP_OK)
        ESP_LOGW(TAG, "SensorLink startup: camera failed: %s (0x%x)",
                 esp_err_to_name(s_camera_error), (unsigned)s_camera_error);
    if (s_microphone_error != ESP_OK)
        ESP_LOGW(TAG, "SensorLink startup: microphone failed: %s (0x%x)",
                 esp_err_to_name(s_microphone_error), (unsigned)s_microphone_error);
    if (s_sender_error != ESP_OK)
        ESP_LOGW(TAG, "SensorLink startup: sender failed: %s (0x%x)",
                 esp_err_to_name(s_sender_error), (unsigned)s_sender_error);
}

#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
static bool s_vga_ready;
#endif

static struct wcom_sensor_descriptor video_descriptor(uint32_t channel, const char *name,
                                                       uint32_t width, uint32_t height)
{
    return (struct wcom_sensor_descriptor){
        .channel_id = channel,
        .input_id = CAM_CHANNEL_PRIMARY,
        .name = name,
        .format_kind = WCOM_SENSOR_FORMAT_VIDEO,
        .format.video = {
            .codec = wendy_lite_sensorlink_VideoFormat_Codec_MJPEG,
            .width = width,
            .height = height,
#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
            .nominal_horizontal_fov_deg = cam_capture_nominal_horizontal_fov_deg(),
#endif
        },
    };
}

static enum wcom_sensor_link_result sensor_link_get_manifest(
    struct wcom_sensor_descriptor *sensors, size_t max_sensors, size_t *sensor_count)
{
    *sensor_count = 0;
    if (s_camera_ready && *sensor_count < max_sensors) {
        uint32_t width;
        uint32_t height;
        cam_capture_primary_dimensions(&width, &height);
        sensors[(*sensor_count)++] = video_descriptor(CAM_CHANNEL_PRIMARY, "camera", width, height);
    }
    if (s_microphone_ready && *sensor_count < max_sensors) {
        sensors[(*sensor_count)++] = (struct wcom_sensor_descriptor){
            .channel_id = CAM_CHANNEL_MICROPHONE,
            // Its own input: a client may stream it alongside the camera.
            .input_id = CAM_CHANNEL_MICROPHONE,
            .name = "microphone",
            .format_kind = WCOM_SENSOR_FORMAT_AUDIO,
            .format.audio = {
                .codec = wendy_lite_sensorlink_AudioFormat_Codec_PCM_S16LE,
                .sample_rate = MIC_SAMPLE_RATE_HZ,
                .channels = MIC_CHANNELS,
            },
        };
    }
#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
    if (s_vga_ready && *sensor_count < max_sensors) {
        sensors[(*sensor_count)++] = video_descriptor(CAM_CHANNEL_VGA, "camera-vga",
                                                       CAM_FRAME_WIDTH, CAM_FRAME_HEIGHT);
    }
#endif
    return WCOM_SENSOR_LINK_OK;
}

static enum wcom_sensor_link_result subscribe_channels(
    int client_id, const uint32_t *channel_ids, size_t count, wcom_sensor_link_subscribe_done_t done)
{
    if (count == 0) {
        return WCOM_SENSOR_LINK_OK;
    }
    if (!channel_ids || count > 2) {
        return WCOM_SENSOR_LINK_FAIL;
    }
    for (size_t i = 0; i < count; ++i) {
        switch (channel_ids[i]) {
        case CAM_CHANNEL_PRIMARY:
            if (s_camera_ready) continue;
            break;
        case CAM_CHANNEL_MICROPHONE:
            if (s_microphone_ready) continue;
            break;
#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
        case CAM_CHANNEL_VGA:
            if (s_vga_ready) continue;
            break;
#endif
        }
        return WCOM_SENSOR_LINK_FAIL;
    }
    return cam_loop_start_many(client_id, channel_ids, count, done);
}

#if !CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
static enum wcom_sensor_link_result sensor_link_subscribe(
    int client_id, const uint32_t *channel_ids, size_t count)
{
    return subscribe_channels(client_id, channel_ids, count, NULL);
}
#endif
static enum wcom_sensor_link_result sensor_link_unsubscribe(
    int client_id, const uint32_t *channel_ids, size_t count)
{
    if (count == 0) {
        return WCOM_SENSOR_LINK_OK;
    }
    if (!channel_ids || count > CAM_CHANNEL_COUNT) {
        return WCOM_SENSOR_LINK_FAIL;
    }
    for (size_t i = 0; i < count; ++i) {
        if (channel_ids[i] >= CAM_CHANNEL_COUNT) {
            return WCOM_SENSOR_LINK_FAIL;
        }
    }
    for (size_t i = 0; i < count; ++i) {
        cam_loop_stop(client_id, channel_ids[i]);
    }
    return WCOM_SENSOR_LINK_OK;
}

static void sensor_link_disconnected(int client_id)
{
    for (uint32_t channel = 0; channel < CAM_CHANNEL_COUNT; channel++) {
        cam_loop_stop(client_id, channel);
    }
}

static const struct wcom_sensor_link_delegate s_delegate = {
    .on_sensor_link_get_manifest = sensor_link_get_manifest,
#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
    .on_sensor_link_subscribe_async = subscribe_channels,
#else
    .on_sensor_link_subscribe = sensor_link_subscribe,
#endif
    .on_sensor_link_unsubscribe = sensor_link_unsubscribe,
    .on_sensor_link_disconnected = sensor_link_disconnected,
};

esp_err_t wendy_sensor_link_init(void)
{
    if (s_initialized) {
        return ESP_OK;
    }

    // Reserve internal DMA memory before WiFi and TLS fragment the heap.
    s_startup_attempted = true;
    s_sender_error = ESP_OK;
    esp_err_t err = cam_capture_init();
    s_camera_error = err;
    s_camera_ready = err == ESP_OK;
#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
    s_vga_ready = false;
    if (s_camera_ready) {
        uint32_t width;
        uint32_t height;
        cam_capture_primary_dimensions(&width, &height);
        s_vga_ready = width >= CAM_FRAME_WIDTH && height >= CAM_FRAME_HEIGHT &&
                      (width > CAM_FRAME_WIDTH || height > CAM_FRAME_HEIGHT);
    }
#endif
    if (!s_camera_ready) {
        ESP_LOGW(TAG, "camera unavailable: %s", esp_err_to_name(err));
    }

    err = mic_init();
    s_microphone_error = err;
    s_microphone_ready = err == ESP_OK;
    if (!s_microphone_ready) {
        ESP_LOGW(TAG, "microphone unavailable: %s", esp_err_to_name(err));
    }
    if (!s_camera_ready && !s_microphone_ready) {
        return ESP_ERR_NOT_FOUND;
    }

    err = cam_loop_init();
    s_sender_error = err;
    if (err != ESP_OK) {
        // Nothing can stream. Return the DMA memory to device management.
        if (s_camera_ready) {
            cam_capture_deinit();
            s_camera_ready = false;
        }
#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
        s_vga_ready = false;
#endif
        if (s_microphone_ready) {
            mic_deinit();
            s_microphone_ready = false;
        }
        return err;
    }

    wendy_sensor_register_source(&s_delegate);
    s_initialized = true;
    return ESP_OK;
}
