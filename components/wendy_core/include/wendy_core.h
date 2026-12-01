#pragma once

#include "esp_err.h"
#include "wendy_com.h"
#include "wendy_sensor.h"
#include "wendy_sensor_compat.h"  // deprecated names, for older native apps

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
/// wendy_sensor_register_source() before calling wendy_core_init(). Call
/// wendy_core_init() once from app_main().
esp_err_t wendy_core_init(void);

#ifdef __cplusplus
}
#endif
