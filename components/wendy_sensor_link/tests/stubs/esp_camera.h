#pragma once

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

typedef enum { FRAMESIZE_VGA, FRAMESIZE_QXGA, FRAMESIZE_5MP, FRAMESIZE_INVALID } framesize_t;
typedef struct { uint16_t width, height; } resolution_info_t;
extern const resolution_info_t resolution[];

enum { LEDC_TIMER_0, LEDC_CHANNEL_0, PIXFORMAT_JPEG, CAMERA_FB_IN_PSRAM, CAMERA_GRAB_LATEST };
typedef struct {
    int pin_pwdn, pin_reset, pin_xclk, pin_sccb_sda, pin_sccb_scl;
    int pin_d7, pin_d6, pin_d5, pin_d4, pin_d3, pin_d2, pin_d1, pin_d0;
    int pin_vsync, pin_href, pin_pclk, xclk_freq_hz, ledc_timer, ledc_channel;
    int pixel_format, jpeg_quality, fb_count, fb_location, grab_mode, sccb_i2c_port;
    framesize_t frame_size;
} camera_config_t;

enum { OV2640_PID = 0x26, OV3660_PID = 0x3660, OV5640_PID = 0x5640 };
typedef struct sensor {
    struct { uint16_t PID; } id;
    struct { framesize_t framesize; } status;
    int (*set_hmirror)(struct sensor *, int);
} sensor_t;
typedef struct {
    uint8_t *buf;
    size_t len;
    int width, height;
} camera_fb_t;

esp_err_t esp_camera_reconfigure(const camera_config_t *config);
esp_err_t esp_camera_deinit(void);
sensor_t *esp_camera_sensor_get(void);
camera_fb_t *esp_camera_fb_get(void);
void esp_camera_fb_return(camera_fb_t *fb);
