#pragma once

#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Format of the audio stream: signed 16-bit little-endian PCM, mono. */
#define AUDIO_SAMPLE_RATE_HZ 16000
#define AUDIO_CHANNELS 1

/* Precomputes the test tone (an 800 Hz sine) and starts the internal task
 * that will stream it once a stream is requested. */
esp_err_t audio_loop_init(void);

/* Latches (client_id, channel_id) as the stream to run. Only the most
 * recent call matters if the task hasn't picked up a previous one yet; an
 * already-running stream is left alone until it stops on its own. */
void audio_loop_start(int client_id, uint32_t channel_id);

/* Stops the stream matching (client_id, channel_id) as soon as possible,
 * or cancels it if it was only latched and not yet started. No-op if
 * neither matches. */
void audio_loop_stop(int client_id, uint32_t channel_id);

#ifdef __cplusplus
}
#endif
