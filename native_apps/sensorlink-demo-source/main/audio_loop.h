#pragma once

#include <stdint.h>

#include "source_task.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Format of the audio stream: signed 16-bit little-endian PCM, mono. */
#define AUDIO_SAMPLE_RATE_HZ 16000
#define AUDIO_CHANNELS 1

/* Initializes this source. See source_task.h for the lifecycle contract. */
esp_err_t audio_loop_init(void);
esp_err_t audio_loop_start(int client_id, uint32_t channel_id, bool *worker_created);
void audio_loop_stop(int client_id, uint32_t channel_id, source_task_cb_t on_stopped);

#ifdef __cplusplus
}
#endif
