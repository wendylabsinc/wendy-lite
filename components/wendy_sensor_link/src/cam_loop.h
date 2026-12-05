#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "esp_err.h"
#include "wendy_com_common.h"
#include "cam_capture.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Starts the camera and audio senders. Capture drivers must be initialized first. */
esp_err_t cam_loop_init(void);

enum {
    CAM_CHANNEL_PRIMARY = 0,
    CAM_CHANNEL_MICROPHONE = 1,
#if CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3
    CAM_CHANNEL_VGA = 2,
#endif
    CAM_CHANNEL_COUNT,
};

/* Atomically validates and reserves all requested channels. Returns BUSY
 * while an input is owned by another stream or stopping. XIAO requires a
 * callback for deferred camera preparation. Call on the com task. */
enum wcom_sensor_link_result cam_loop_start_many(
    int client_id, const uint32_t *channel_ids, size_t count, wcom_sensor_link_subscribe_done_t done);

/* Stops the stream matching (client_id, channel_id) as soon as possible,
 * or cancels it if it was only latched and not yet started. No-op if
 * neither matches. */
void cam_loop_stop(int client_id, uint32_t channel_id);

#ifdef __cplusplus
}
#endif
