#pragma once

#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Initializes the selected board's sensors and registers the SensorLink
 * delegate. wendy_core_init() calls it before networking starts, to reserve
 * DMA memory, so the firmware and the native apps do not call it themselves.
 * A repeated call after a successful start does nothing. Available for
 * CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3,
 * CONFIG_WENDY_SENSOR_LINK_ESP32S31_KORVO_1, CONFIG_WENDY_SENSOR_LINK_MOSAICO
 * or CONFIG_WENDY_SENSOR_LINK_FIREBEETLE_P4. The first three boards stream
 * camera and microphone concurrently. Korvo audio is stereo; Mosaico and XIAO
 * audio is mono. The FireBeetle P4 streams its CSI camera only.
 *
 * A missing camera or microphone does not prevent the other from working.
 * Returns ESP_OK when at least one sensor can stream, ESP_ERR_NOT_FOUND if
 * neither is available, or an error if the sender could not be initialized.
 * Device management may start normally after any error. */
esp_err_t wendy_sensor_link_init(void);

/* Reports retained initialization failures to the current console. Core calls
 * this on a new console attachment, after startup has finished. Does not retry
 * sensors or report capture errors. A successful retry clears prior failures. */
void wendy_sensor_link_log_startup(void);

struct wendy_sensor_link_stats {
    uint64_t frames_submitted;
    uint64_t frames_completed;
    uint64_t bytes_submitted;
    uint64_t capture_errors;
    uint64_t capture_time_us;
    uint64_t capture_time_max_us;
    uint64_t completion_time_us;
    uint64_t completion_time_max_us;
    uint64_t queue_rejected;
};

/* Lifetime counters for channel 0 (camera), 1 (microphone), or 2 (XIAO VGA), copied under a
 * lock. Available before initialization, initially all zero. Capture time
 * includes failed attempts and timeouts. A frame counts as submitted and
 * completed, with its bytes, when its done reports that the transport took
 * it; the buffer then came back after transmission or cancellation, so this
 * is not a successful-delivery count. Queue rejections count frames refused
 * by wendy_core or the com task and do not increment the other counters. */
esp_err_t wendy_sensor_link_get_stats(uint32_t channel_id, struct wendy_sensor_link_stats *stats);

#ifdef __cplusplus
}
#endif
