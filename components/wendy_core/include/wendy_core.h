#pragma once

#include "esp_err.h"
#include "wendy_com.h"
#include "wendy_core_sensor.h"

#ifdef __cplusplus
extern "C" {
#endif

/// Wendy Net boot policy or peer initialization failed. The core logs the cause.
#define WENDY_CORE_ERR_NET_STARTUP ((esp_err_t)0x10000000)

/// This is the heart of Wendy Lite. It brings up all main peripherals and the
/// Wendy communication channel: PKI, BLE and Wi-Fi (with the radios that the
/// saved Wendy Net settings select), the services and, when
/// CONFIG_WENDY_NET_PEER is on, Wendy Net. It also starts the board
/// peripherals that the configuration enables: the SensorLink camera and
/// microphone (CONFIG_WENDY_SENSOR_LINK_*) and the Korvo-1 LCD status page
/// (CONFIG_WENDY_DISPLAY_ESP32S31_KORVO_1). An app that drives these
/// peripherals itself leaves these options off. The firmware and the native
/// apps start the same way through this function. To expose other sensor
/// sources, register a sensor-link delegate via
/// wendy_core_register_sensor_link_source() first. Called once, as the first
/// step of app_main(). */
esp_err_t wendy_core_init(void);

#ifdef __cplusplus
}
#endif
