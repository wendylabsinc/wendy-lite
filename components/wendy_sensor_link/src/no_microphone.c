/* Camera-only boards deliberately expose no audio channel. */
#include "mic.h"
esp_err_t mic_init(void) { return ESP_ERR_NOT_SUPPORTED; }
void mic_deinit(void) {}
esp_err_t mic_start(void) { return ESP_ERR_NOT_SUPPORTED; }
esp_err_t mic_read(int16_t *buffer, size_t samples, size_t *bytes_read) { (void)buffer; (void)samples; *bytes_read = 0; return ESP_ERR_NOT_SUPPORTED; }
esp_err_t mic_read_queued(int16_t *buffer, size_t samples, size_t *bytes_read) { return mic_read(buffer, samples, bytes_read); }
void mic_stop(void) {}
