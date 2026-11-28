#include "esp_log.h"
#include "wendy_core.h"
#include "wendy_sensor_link.h"
void app_main(void)
{
    // Register SensorLink capabilities before core starts its server.
    esp_err_t err = wendy_sensor_link_init();
    ESP_ERROR_CHECK(wendy_core_init());
    if (err != ESP_OK) {
        ESP_LOGW("camera_app", "Camera unavailable: %s; management remains active", esp_err_to_name(err));
    }
}
