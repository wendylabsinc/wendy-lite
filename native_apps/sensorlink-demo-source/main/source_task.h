#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

enum {
    SOURCE_FRAME_DONE = 1 << 0,
    SOURCE_STOP = 1 << 1,
    SOURCE_STREAM_ENDED = 1 << 2,
};

typedef void (*source_task_cb_t)(int client_id, uint32_t channel_id);

struct source_task {
    const char *name;
    void (*run)(int client_id, uint32_t channel_id);
    EventGroupHandle_t events;
    portMUX_TYPE lock;
    source_task_cb_t on_stopped;
    int client_id;
    uint32_t channel_id;
    bool active;
    bool stop_requested;
};

/* Initializes the source's task resources at boot. */
esp_err_t source_task_init(struct source_task *task);

/* Creates a worker and opens its stream. Returns ESP_ERR_INVALID_STATE if
 * the worker or stream slot is busy. On failure, stop only if worker_created
 * is true. */
esp_err_t source_task_start(struct source_task *task, int client_id, uint32_t channel_id,
                            bool *worker_created);

/* Requests stop and returns immediately. Only the first matching request can
 * register on_stopped. It runs in the FreeRTOS idle task after the worker exits
 * and must be nonblocking. */
void source_task_stop(struct source_task *task, int client_id, uint32_t channel_id,
                      source_task_cb_t on_stopped);

bool source_task_stop_requested(struct source_task *task);
bool source_task_wait_for_frame(struct source_task *task);
