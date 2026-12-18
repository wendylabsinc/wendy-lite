#pragma once

#include <stdint.h>

#include "source_task.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Format of the simple sensor's samples: one temperature in degrees Celsius,
 * as a little-endian float32, once a second. The schema is the standard Wendy
 * one, so existing tools can decode it. */
#define SIMPLE_SENSOR_SCHEMA "wendy.temperature.celsius.f32le.v1"
#define SIMPLE_SENSOR_RATE_HZ 1
#define SIMPLE_SENSOR_SAMPLE_BYTES 4

/* Initializes this source. See source_task.h for the lifecycle contract. */
esp_err_t simple_sensor_loop_init(void);
esp_err_t simple_sensor_loop_start(int client_id, uint32_t channel_id, bool *worker_created);
void simple_sensor_loop_stop(int client_id, uint32_t channel_id, source_task_cb_t on_stopped);

#ifdef __cplusplus
}
#endif
