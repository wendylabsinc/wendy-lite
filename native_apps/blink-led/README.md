# Blink LED

A Wendy Lite native app that toggles the onboard LED every 500 ms. The ESP-IDF target selects the LED type and pin at build time. RGB LEDs blink at 10% brightness.

## Sample boards

| Board | ESP-IDF target | LED | GPIO |
| --- | --- | --- | --- |
| ESP32-C5-DevKitC-1 | `esp32c5` | WS2812 via RMT | 27 |
| ESP32-C6-DevKitC-1 | `esp32c6` | WS2812 via RMT | 8 |
| ESP32-C6-DevKitM-1 | `esp32c6` | WS2812 via RMT | 8 |
| ESP32-C61-DevKitC-1 | `esp32c61` | WS2812 via SPI | 8 |
| DFRobot FireBeetle 2 ESP32-P4 (DFR1172) | `esp32p4` | Active-high GPIO LED | 3 |
| Seeed Studio XIAO ESP32S3 | `esp32s3` | Active-low GPIO LED | 21 |

Other boards with the same chip use the same mapping. For example, the Waveshare ESP32-P4 build uses GPIO 3. Targets outside the table initialize Wendy and log that no onboard LED is mapped.
