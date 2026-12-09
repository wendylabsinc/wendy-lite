#pragma once

#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Format of the simple sensor's samples: one temperature in degrees Celsius,
 * as a little-endian float32, once a second. The schema is the standard Wendy
 * one, so existing tools can decode it. */
#define SIMPLE_SENSOR_SCHEMA "wendy.temperature.celsius.f32le.v1"
#define SIMPLE_SENSOR_RATE_HZ 1
#define SIMPLE_SENSOR_SAMPLE_BYTES 4

/* Starts the internal task that will stream the temperature once a stream is
 * requested. The temperature is synthetic: no sensor hardware is needed. */
esp_err_t simple_sensor_loop_init(void);

/* Latches (client_id, channel_id) as the stream to run. Only the most
 * recent call matters if the task hasn't picked up a previous one yet; an
 * already-running stream is left alone until it stops on its own. */
void simple_sensor_loop_start(int client_id, uint32_t channel_id);

/* Stops the stream matching (client_id, channel_id) as soon as possible,
 * or cancels it if it was only latched and not yet started. No-op if
 * neither matches. */
void simple_sensor_loop_stop(int client_id, uint32_t channel_id);

#ifdef __cplusplus
}
#endif
