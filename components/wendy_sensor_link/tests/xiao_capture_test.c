#include <assert.h>
#include <string.h>

#include "cam_capture.h"
#include "esp_camera.h"
#include "freertos/semphr.h"

const resolution_info_t resolution[FRAMESIZE_INVALID] = {
    [FRAMESIZE_VGA] = {640, 480},
    [FRAMESIZE_QXGA] = {2048, 1536},
    [FRAMESIZE_5MP] = {2592, 1944},
};

static struct test_semaphore { bool held; } mutex;
static sensor_t sensor;
static framesize_t failed_mode = FRAMESIZE_INVALID;
static unsigned configure_count;
static bool camera_open;

SemaphoreHandle_t xSemaphoreCreateMutex(void) { return &mutex; }
int xSemaphoreTake(SemaphoreHandle_t s, TickType_t ticks)
{
    assert(!s->held);
    s->held = true;
    return 1;
}
int xSemaphoreGive(SemaphoreHandle_t s)
{
    assert(s->held);
    s->held = false;
    return 1;
}
void vSemaphoreDelete(SemaphoreHandle_t s) { assert(!s->held); }
void sensor_link_test_warning(const char *tag, const char *format, ...) {}
const char *esp_err_to_name(esp_err_t error) { return "injected failure"; }

esp_err_t esp_camera_reconfigure(const camera_config_t *config)
{
    ++configure_count;
    camera_open = config->frame_size != failed_mode;
    if (!camera_open) {
        return ESP_ERR_NO_MEM;
    }
    sensor.status.framesize = config->frame_size == FRAMESIZE_5MP ? FRAMESIZE_QXGA : config->frame_size;
    return ESP_OK;
}

esp_err_t esp_camera_deinit(void)
{
    camera_open = false;
    return ESP_OK;
}
sensor_t *esp_camera_sensor_get(void) { return camera_open ? &sensor : NULL; }
camera_fb_t *esp_camera_fb_get(void) { return NULL; }
void esp_camera_fb_return(camera_fb_t *fb) { assert(false); }

static void assert_primary_dimensions(uint32_t expected_width, uint32_t expected_height)
{
    uint32_t width, height;
    cam_capture_primary_dimensions(&width, &height);
    assert(width == expected_width && height == expected_height);
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    sensor.id.PID = OV3660_PID;
    if (strcmp(argv[1], "boot_fallback") == 0) {
        failed_mode = FRAMESIZE_5MP;
        assert(cam_capture_init() == ESP_OK);
        assert(configure_count == 2 && sensor.status.framesize == FRAMESIZE_VGA);
        assert_primary_dimensions(640, 480);
        assert(cam_capture_select_mode(false) == ESP_OK);
        assert(configure_count == 2);
    } else {
        assert(strcmp(argv[1], "switch_rollback") == 0);
        assert(cam_capture_init() == ESP_OK);
        failed_mode = FRAMESIZE_VGA;
        assert(cam_capture_select_mode(true) == ESP_ERR_NO_MEM);
        assert(configure_count == 3 && camera_open && sensor.status.framesize == FRAMESIZE_QXGA);
        assert_primary_dimensions(2048, 1536);
        failed_mode = FRAMESIZE_INVALID;
        assert(cam_capture_select_mode(true) == ESP_OK);
        assert(configure_count == 4 && sensor.status.framesize == FRAMESIZE_VGA);
        assert_primary_dimensions(2048, 1536);
    }
    assert(cam_capture_nominal_horizontal_fov_deg() == 85);
    cam_capture_deinit();
    assert(!camera_open);
    assert(cam_capture_nominal_horizontal_fov_deg() == 0);
}
