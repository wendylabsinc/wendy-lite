#include <stdbool.h>
#include <stdio.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include "wendy_core.h"

#if CONFIG_IDF_TARGET_ESP32C5
#define BLINK_RGB_GPIO 27
#elif CONFIG_IDF_TARGET_ESP32C6 || CONFIG_IDF_TARGET_ESP32C61
#define BLINK_RGB_GPIO 8
#elif CONFIG_IDF_TARGET_ESP32P4
#define BLINK_GPIO 3
#define BLINK_GPIO_ON 1
#elif CONFIG_IDF_TARGET_ESP32S3
#define BLINK_GPIO 21
#define BLINK_GPIO_ON 0
#endif

#if defined(BLINK_RGB_GPIO)
#include "rgb_led.h"

static esp_err_t blink_led_init(void)
{
    return rgb_led_init(BLINK_RGB_GPIO, 1);
}

static esp_err_t blink_led_set(bool on)
{
    return on ? rgb_led_set(0, 12, 23, 7) : rgb_led_clear();
}
#elif defined(BLINK_GPIO)
#include "driver/gpio.h"

static esp_err_t blink_led_init(void)
{
    const gpio_config_t config = {
        .pin_bit_mask = 1ULL << BLINK_GPIO,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    return gpio_config(&config);
}

static esp_err_t blink_led_set(bool on)
{
    return gpio_set_level(BLINK_GPIO, on ? BLINK_GPIO_ON : !BLINK_GPIO_ON);
}
#endif

void app_main(void)
{
    ESP_ERROR_CHECK(wendy_core_init());

#if defined(BLINK_RGB_GPIO) || defined(BLINK_GPIO)
    ESP_ERROR_CHECK(blink_led_init());
    int count = 0;
    bool on = false;
    while (true) {
        on = !on;
        ESP_ERROR_CHECK(blink_led_set(on));
        vTaskDelay(pdMS_TO_TICKS(500));
        printf("Cycle %d\n", count++);
    }
#else
    ESP_LOGW("blink-led", "No onboard LED mapping for %s", CONFIG_IDF_TARGET);
#endif
}
