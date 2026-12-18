#pragma once

#include <stdint.h>

#include "source_task.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Initializes this source. See source_task.h for the lifecycle contract. */
esp_err_t video_loop_init(void);
esp_err_t video_loop_start(int client_id, uint32_t channel_id, bool *worker_created);
void video_loop_stop(int client_id, uint32_t channel_id, source_task_cb_t on_stopped);

#ifdef __cplusplus
}
#endif
