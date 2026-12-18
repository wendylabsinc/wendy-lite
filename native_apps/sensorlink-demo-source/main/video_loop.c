#include "video_loop.h"

#include <inttypes.h>

#include "freertos/task.h"

#include "esp_log.h"
#include "esp_timer.h"

#include "video_capture.h"
#include "wendy_sensor.h"

static const char *TAG = "video_loop";

static void run_stream(int client_id, uint32_t channel_id);

static struct source_task s_task = {
    .name = "video_loop",
    .run = run_stream,
    .lock = portMUX_INITIALIZER_UNLOCKED,
};

static void stream_push_cb(int client_id, uint32_t channel_id, enum wendy_sensor_result result)
{
    xEventGroupSetBits(s_task.events, SOURCE_FRAME_DONE);
}

static void stream_end_cb(int client_id, uint32_t channel_id, enum wendy_sensor_result result)
{
    xEventGroupSetBits(s_task.events, SOURCE_STREAM_ENDED);
}

static void run_stream(int client_id, uint32_t channel_id)
{
    const uint8_t *pending_jpeg = NULL;

    for (;;) {
        if (source_task_stop_requested(&s_task)) {
            break;
        }

        const uint8_t *jpeg;
        size_t jpeg_len;
        int width, height;
        esp_err_t err = video_capture_retrieve_jpeg_frame(&jpeg, &jpeg_len, &width, &height);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "video_capture_retrieve_jpeg_frame failed: %s", esp_err_to_name(err));
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }

        if (pending_jpeg) {
            // A previous frame is still in flight; wait for its done
            // callback before reusing the slot. Nothing to wait for on
            // the very first frame of a stream.
            if (!source_task_wait_for_frame(&s_task)) {
                video_capture_release_frame(jpeg);
                break;
            }

            video_capture_release_frame(pending_jpeg);
        } else if (source_task_stop_requested(&s_task)) {
            // Nothing in flight to wait for, but a stop may have arrived
            // while we were capturing.
            video_capture_release_frame(jpeg);
            break;
        }

        pending_jpeg = jpeg;
        xEventGroupClearBits(s_task.events, SOURCE_FRAME_DONE);
        wendy_sensor_stream_push(client_id, channel_id, jpeg, jpeg_len, esp_timer_get_time(), stream_push_cb);
    }

    if (pending_jpeg) {
        // The last frame sent may still be in flight; wait for its done
        // callback before handing the buffer back.
        xEventGroupWaitBits(s_task.events, SOURCE_FRAME_DONE, pdTRUE, pdFALSE, portMAX_DELAY);
        video_capture_release_frame(pending_jpeg);
    }

    // Wait for the end to take effect: a begin sent before then could
    // be dropped, leaving the next stream closed.
    xEventGroupClearBits(s_task.events, SOURCE_STREAM_ENDED);
    wendy_sensor_stream_end(client_id, channel_id, stream_end_cb);
    xEventGroupWaitBits(s_task.events, SOURCE_STREAM_ENDED, pdTRUE, pdFALSE, portMAX_DELAY);
    ESP_LOGI(TAG, "stopped stream for client %d channel %" PRIu32, client_id, channel_id);
}

esp_err_t video_loop_init(void)
{
    esp_err_t err = video_capture_init();
    if (err != ESP_OK) {
        return err;
    }
    return source_task_init(&s_task);
}

esp_err_t video_loop_start(int client_id, uint32_t channel_id, bool *worker_created)
{
    return source_task_start(&s_task, client_id, channel_id, worker_created);
}

void video_loop_stop(int client_id, uint32_t channel_id, source_task_cb_t on_stopped)
{
    source_task_stop(&s_task, client_id, channel_id, on_stopped);
}
