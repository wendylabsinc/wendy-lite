#include "cam_capture.h"

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "esp_camera.h"
#include "esp_log.h"

static const char *TAG = "cam_capture";

// Camera on the XIAO ESP32S3 Sense expansion board (DVP interface).
#define CAM_PIN_PWDN  -1
#define CAM_PIN_RESET -1
#define CAM_PIN_XCLK  10
#define CAM_PIN_SIOD  40
#define CAM_PIN_SIOC  39
#define CAM_PIN_D7    48
#define CAM_PIN_D6    11
#define CAM_PIN_D5    12
#define CAM_PIN_D4    14
#define CAM_PIN_D3    16
#define CAM_PIN_D2    18
#define CAM_PIN_D1    17
#define CAM_PIN_D0    15
#define CAM_PIN_VSYNC 38
#define CAM_PIN_HREF  47
#define CAM_PIN_PCLK  13

// How many frame buffers the driver owns, and therefore how many frames can be
// checked out at once: the driver never hands out more than it has. Callers
// must not hold this many and expect another capture to succeed. cam_loop
// returns its transmitted frame before requesting the next capture.
#define CAM_CAPTURE_MAX_INFLIGHT 2

static const camera_config_t s_config = {
    .pin_pwdn = CAM_PIN_PWDN,
    .pin_reset = CAM_PIN_RESET,
    .pin_xclk = CAM_PIN_XCLK,
    .pin_sccb_sda = CAM_PIN_SIOD,
    .pin_sccb_scl = CAM_PIN_SIOC,
    .pin_d7 = CAM_PIN_D7,
    .pin_d6 = CAM_PIN_D6,
    .pin_d5 = CAM_PIN_D5,
    .pin_d4 = CAM_PIN_D4,
    .pin_d3 = CAM_PIN_D3,
    .pin_d2 = CAM_PIN_D2,
    .pin_d1 = CAM_PIN_D1,
    .pin_d0 = CAM_PIN_D0,
    .pin_vsync = CAM_PIN_VSYNC,
    .pin_href = CAM_PIN_HREF,
    .pin_pclk = CAM_PIN_PCLK,

    .xclk_freq_hz = 20000000,
    .ledc_timer = LEDC_TIMER_0,
    .ledc_channel = LEDC_CHANNEL_0,

    .pixel_format = PIXFORMAT_JPEG,
    // esp_camera_init clamps this to the detected sensor's supported maximum.
    .frame_size = FRAMESIZE_5MP,
    .jpeg_quality = 24,
    .fb_count = CAM_CAPTURE_MAX_INFLIGHT,
    .fb_location = CAMERA_FB_IN_PSRAM,
    .grab_mode = CAMERA_GRAB_LATEST,
    .sccb_i2c_port = -1,
};

// Frames handed out and not released yet, so cam_capture_release_frame() can
// map a JPEG pointer back to the camera_fb_t it came from.
static camera_fb_t *s_inflight[CAM_CAPTURE_MAX_INFLIGHT];

static SemaphoreHandle_t s_mutex;
static framesize_t s_primary_size = FRAMESIZE_INVALID;
static framesize_t s_active_size = FRAMESIZE_INVALID;
static uint16_t s_sensor_pid;

// Seeed specifies the OV3660 angle horizontally. The OV2640 and fixed-focus
// OV5640 estimates convert the published diagonal angles to horizontal at 4:3.
float cam_capture_nominal_horizontal_fov_deg(void)
{
    switch (s_sensor_pid) {
    case OV3660_PID: return 85.0f;
    case OV2640_PID: return 57.33f;
    case OV5640_PID: return 56.70f;
    default: return 0;
    }
}

static esp_err_t configure_camera(framesize_t requested)
{
    camera_config_t config = s_config;
    if (requested != FRAMESIZE_INVALID) {
        config.frame_size = requested;
    }
    s_active_size = FRAMESIZE_INVALID;
    esp_err_t err = esp_camera_reconfigure(&config);
    if (err != ESP_OK) {
        return err;
    }
    sensor_t *sensor = esp_camera_sensor_get();
    if (!sensor || (unsigned)sensor->status.framesize >= FRAMESIZE_INVALID ||
        (requested != FRAMESIZE_INVALID && sensor->status.framesize != requested)) {
        esp_camera_deinit();
        return ESP_ERR_INVALID_STATE;
    }
    // Preserve the board's image orientation after a sensor reset.
    if (sensor->set_hmirror) {
        sensor->set_hmirror(sensor, 1);
    }
    s_active_size = sensor->status.framesize;
    ESP_LOGI(TAG, "camera ready: %ux%u", (unsigned)resolution[s_active_size].width,
             (unsigned)resolution[s_active_size].height);
    return ESP_OK;
}

esp_err_t cam_capture_init(void)
{
    if (s_primary_size != FRAMESIZE_INVALID) {
        return ESP_OK;
    }

    if (!s_mutex) {
        s_mutex = xSemaphoreCreateMutex();
        if (!s_mutex) {
            return ESP_ERR_NO_MEM;
        }
    }

    esp_err_t err = configure_camera(FRAMESIZE_INVALID);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "maximum resolution unavailable: %s; trying VGA", esp_err_to_name(err));
        err = configure_camera(FRAMESIZE_VGA);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "camera initialization failed: %s", esp_err_to_name(err));
        vSemaphoreDelete(s_mutex);
        s_mutex = NULL;
        return err;
    }

    s_sensor_pid = esp_camera_sensor_get()->id.PID;
    s_primary_size = s_active_size;
    return ESP_OK;
}

void cam_capture_primary_dimensions(uint32_t *width, uint32_t *height)
{
    const resolution_info_t selected = s_primary_size == FRAMESIZE_INVALID ?
                                       (resolution_info_t){0} : resolution[s_primary_size];
    *width = selected.width;
    *height = selected.height;
}

esp_err_t cam_capture_select_mode(bool vga)
{
    if (s_primary_size == FRAMESIZE_INVALID) {
        return ESP_ERR_INVALID_STATE;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    framesize_t requested = vga ? FRAMESIZE_VGA : s_primary_size;
    esp_err_t err = ESP_OK;
    if (s_active_size != requested) {
        for (size_t i = 0; i < CAM_CAPTURE_MAX_INFLIGHT; ++i) {
            if (s_inflight[i]) {
                xSemaphoreGive(s_mutex);
                return ESP_ERR_INVALID_STATE;
            }
        }
        framesize_t previous = s_active_size;
        err = configure_camera(requested);
        if (err != ESP_OK && previous != FRAMESIZE_INVALID) {
            esp_err_t restored = configure_camera(previous);
            if (restored != ESP_OK) {
                ESP_LOGW(TAG, "failed to restore the previous camera mode: %s", esp_err_to_name(restored));
            }
        }
    }
    xSemaphoreGive(s_mutex);
    return err;
}

void cam_capture_deinit(void)
{
    if (s_active_size != FRAMESIZE_INVALID) {
        esp_camera_deinit();
    }
    s_active_size = FRAMESIZE_INVALID;
    s_primary_size = FRAMESIZE_INVALID;
    s_sensor_pid = 0;
    if (s_mutex) {
        vSemaphoreDelete(s_mutex);
        s_mutex = NULL;
    }
}

esp_err_t cam_capture_retrieve_jpeg_frame(const uint8_t **jpeg, size_t *jpeg_len, int *width, int *height)
{
    if (!jpeg || !jpeg_len || !width || !height) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_mutex) {
        return ESP_ERR_INVALID_STATE;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);

    esp_err_t err = ESP_FAIL;
    if (s_active_size == FRAMESIZE_INVALID) {
        err = ESP_ERR_INVALID_STATE;
        goto done;
    }

    // Claim the slot before grabbing a frame: a frame we cannot track is a
    // frame we could never hand back to the driver.
    int slot = -1;
    for (int i = 0; i < CAM_CAPTURE_MAX_INFLIGHT; i++) {
        if (!s_inflight[i]) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        ESP_LOGE(TAG, "all %d frames are still checked out", CAM_CAPTURE_MAX_INFLIGHT);
        err = ESP_ERR_NO_MEM;
        goto done;
    }

    camera_fb_t *fb = esp_camera_fb_get();
    if (!fb) {
        ESP_LOGE(TAG, "capture failed");
        goto done;
    }

    // Hand out the driver's buffer as-is. It goes back to the driver in
    // cam_capture_release_frame(), not here.
    s_inflight[slot] = fb;
    *jpeg = fb->buf;
    *jpeg_len = fb->len;
    *width = fb->width;
    *height = fb->height;
    err = ESP_OK;

done:
    xSemaphoreGive(s_mutex);
    return err;
}

void cam_capture_release_frame(const uint8_t *jpeg)
{
    if (!jpeg) {
        return;
    }

    bool found = false;

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    for (int i = 0; i < CAM_CAPTURE_MAX_INFLIGHT; i++) {
        if (s_inflight[i] && s_inflight[i]->buf == jpeg) {
            esp_camera_fb_return(s_inflight[i]);
            s_inflight[i] = NULL;
            found = true;
            break;
        }
    }
    xSemaphoreGive(s_mutex);

    if (!found) {
        // Either a double release or a pointer from somewhere else. Both are
        // caller bugs, and both would starve the driver of frame buffers.
        ESP_LOGE(TAG, "release of a frame we never handed out: %p", jpeg);
    }
}
