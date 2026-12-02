#pragma once

/* Integration test fixture (CONFIG_WENDY_NET_TEST_SENSOR_SERVICE): registers
 * the SoC temperature as SensorLink channel 42. wendy_core_init() calls it
 * before SensorLink, so a bundled SensorLink source replaces it. */
void wendy_net_sensor_probe_init(void);
