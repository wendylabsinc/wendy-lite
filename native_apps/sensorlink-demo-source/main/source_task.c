#include "source_task.h"

#include <inttypes.h>

#include "esp_log.h"
#include "freertos/task.h"
#include "wendy_sensor.h"

#define TASK_CLEANUP_TLS_SLOT 1

enum startup_result {
    STREAM_OPEN_FAILED = 1,
    STREAM_OPENED,
};

static void finish_task(struct source_task *task)
{
    taskENTER_CRITICAL(&task->lock);
    int client_id = task->client_id;
    uint32_t channel_id = task->channel_id;
    source_task_cb_t on_stopped = task->on_stopped;
    task->active = false;
    taskEXIT_CRITICAL(&task->lock);

    if (on_stopped) {
        on_stopped(client_id, channel_id);
    }
}

static void task_deleted(int slot, void *context)
{
    // FreeRTOS calls this once the self-deleted task is no longer running.
    finish_task(context);
}

static void run_task(void *context)
{
    struct source_task *task = context;
    vTaskSetThreadLocalStoragePointerAndDelCallback(NULL, TASK_CLEANUP_TLS_SLOT, task, task_deleted);
    uint32_t startup_result = 0;
    xTaskNotifyWait(0, 0, &startup_result, portMAX_DELAY);
    if (startup_result == STREAM_OPENED) {
        task->run(task->client_id, task->channel_id);
    } else {
        // Keep the worker available for the caller's rollback stop request.
        while (!source_task_stop_requested(task)) {
            xEventGroupWaitBits(task->events, SOURCE_STOP, pdFALSE, pdFALSE, portMAX_DELAY);
        }
    }
    vTaskDelete(NULL);
}

esp_err_t source_task_init(struct source_task *task)
{
    task->events = xEventGroupCreate();
    return task->events ? ESP_OK : ESP_ERR_NO_MEM;
}

esp_err_t source_task_start(struct source_task *task, int client_id, uint32_t channel_id,
                            bool *worker_created)
{
    *worker_created = false;
    taskENTER_CRITICAL(&task->lock);
    if (task->active) {
        taskEXIT_CRITICAL(&task->lock);
        return ESP_ERR_INVALID_STATE;
    }
    task->active = true;
    task->client_id = client_id;
    task->channel_id = channel_id;
    task->stop_requested = false;
    task->on_stopped = NULL;
    taskEXIT_CRITICAL(&task->lock);

    TaskHandle_t worker;
    if (xTaskCreate(run_task, task->name, 4096, task, 5, &worker) != pdPASS) {
        finish_task(task);
        return ESP_ERR_NO_MEM;
    }
    *worker_created = true;

    ESP_LOGI(task->name, "starting stream for client %d channel %" PRIu32, client_id, channel_id);
    enum wendy_sensor_result result = wendy_sensor_stream_begin(client_id, channel_id);
    if (result != WENDY_SENSOR_OK) {
        ESP_LOGW(task->name, "stream begin refused for client %d channel %" PRIu32 ": %d",
                 client_id, channel_id, result);
        xTaskNotify(worker, STREAM_OPEN_FAILED, eSetValueWithOverwrite);
        return result == WENDY_SENSOR_BUSY ? ESP_ERR_INVALID_STATE : ESP_FAIL;
    }
    xTaskNotify(worker, STREAM_OPENED, eSetValueWithOverwrite);
    return ESP_OK;
}

void source_task_stop(struct source_task *task, int client_id, uint32_t channel_id,
                      source_task_cb_t on_stopped)
{
    taskENTER_CRITICAL(&task->lock);
    bool request_stop = task->active && task->client_id == client_id &&
                        task->channel_id == channel_id && !task->stop_requested;
    if (request_stop) {
        task->stop_requested = true;
        task->on_stopped = on_stopped;
    }
    taskEXIT_CRITICAL(&task->lock);

    if (request_stop) {
        xEventGroupSetBits(task->events, SOURCE_STOP);
    }
}

bool source_task_stop_requested(struct source_task *task)
{
    // Clear the wakeup before reading the request. A delayed bit from the
    // previous worker can wake this worker, but cannot stop it.
    xEventGroupClearBits(task->events, SOURCE_STOP);
    taskENTER_CRITICAL(&task->lock);
    bool requested = task->stop_requested;
    taskEXIT_CRITICAL(&task->lock);
    return requested;
}

bool source_task_wait_for_frame(struct source_task *task)
{
    for (;;) {
        EventBits_t bits = xEventGroupWaitBits(task->events, SOURCE_FRAME_DONE | SOURCE_STOP,
                                               pdFALSE, pdFALSE, portMAX_DELAY);
        if (source_task_stop_requested(task)) {
            return false;
        }
        if (bits & SOURCE_FRAME_DONE) {
            return true;
        }
    }
}
