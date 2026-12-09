#pragma once

#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Format of the composed sensor's samples: four values packed into one
 * sample, sent once a second. The README describes the composed schema.
 *
 * The layout is defined only here, in bits: the schema string and the packing
 * are both built from it. The values must stay plain decimal numbers, as they
 * are pasted into the schema string. A field with no _BITS takes the full
 * width of its schema. */
#define COMPOSED_SENSOR_CPU_TEMP_BIT 0
#define COMPOSED_SENSOR_AMBIENT_TEMP_BIT 32
#define COMPOSED_SENSOR_ENCODER_BIT 64
#define COMPOSED_SENSOR_ENCODER_BITS 12
#define COMPOSED_SENSOR_PUSH_BUTTON_BIT 76
#define COMPOSED_SENSOR_PUSH_BUTTON_BITS 1

#define COMPOSED_SENSOR_STR_(x) #x
#define COMPOSED_SENSOR_STR(x) COMPOSED_SENSOR_STR_(x)

#define COMPOSED_SENSOR_SCHEMA                                            \
    "["                                                                   \
    "cpu_temp@" COMPOSED_SENSOR_STR(COMPOSED_SENSOR_CPU_TEMP_BIT)         \
        ":wendy.temperature.celsius.f32le.v1,"                            \
    "ambient_temp@" COMPOSED_SENSOR_STR(COMPOSED_SENSOR_AMBIENT_TEMP_BIT) \
        ":wendy.temperature.celsius.f32le.v1,"                            \
    "encoder@" COMPOSED_SENSOR_STR(COMPOSED_SENSOR_ENCODER_BIT)           \
        "." COMPOSED_SENSOR_STR(COMPOSED_SENSOR_ENCODER_BITS)             \
        ":wendy.raw.i32le.v1,"                                            \
    "push_button@" COMPOSED_SENSOR_STR(COMPOSED_SENSOR_PUSH_BUTTON_BIT)   \
        "." COMPOSED_SENSOR_STR(COMPOSED_SENSOR_PUSH_BUTTON_BITS)         \
        ":wendy.raw.bool.v1"                                              \
    "]"

/* The last field ends the sample, rounded up to a whole byte: 10 bytes. */
#define COMPOSED_SENSOR_SAMPLE_BYTES ((COMPOSED_SENSOR_PUSH_BUTTON_BIT + COMPOSED_SENSOR_PUSH_BUTTON_BITS + 7) / 8)
#define COMPOSED_SENSOR_RATE_HZ 1

/* Starts the internal task that will stream the samples once a stream is
 * requested. */
esp_err_t composed_sensor_loop_init(void);

/* Latches (client_id, channel_id) as the stream to run. Only the most
 * recent call matters if the task hasn't picked up a previous one yet; an
 * already-running stream is left alone until it stops on its own. */
void composed_sensor_loop_start(int client_id, uint32_t channel_id);

/* Stops the stream matching (client_id, channel_id) as soon as possible,
 * or cancels it if it was only latched and not yet started. No-op if
 * neither matches. */
void composed_sensor_loop_stop(int client_id, uint32_t channel_id);

#ifdef __cplusplus
}
#endif
