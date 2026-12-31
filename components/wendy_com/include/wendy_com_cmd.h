#ifndef WENDY_COM_CMD_H
#define WENDY_COM_CMD_H

#include <stdint.h>
#include <stddef.h>
#include "wendy_com_msg.pb.h"
#include "wendy_com_common.h"

#ifdef __cplusplus
extern "C" {
#endif

WendyComResult wcom_cmd_ping(void);
WendyComResult wcom_cmd_reboot(bool app_auto_start, uint32_t app_auto_start_delay_ms);
WendyComResult wcom_cmd_app_push_begin(int client_id, size_t size, WendyComAppType app_type);
WendyComResult wcom_cmd_app_push_data(int client_id, size_t offset, const uint8_t *data, size_t size);
WendyComResult wcom_cmd_app_push_end(int client_id);
WendyComResult wcom_cmd_get_hosted_companion(WendyComHostedCompanionInfo *out);
WendyComResult wcom_cmd_hosted_companion_ota_begin(int client_id, size_t size);
WendyComResult wcom_cmd_hosted_companion_ota_write(int client_id, size_t offset, const uint8_t *data, size_t size);
WendyComResult wcom_cmd_hosted_companion_ota_end(int client_id);
WendyComResult wcom_cmd_conf_push_begin(int client_id, size_t size, WendyComConfPushMode mode, bool wifi_only);
WendyComResult wcom_cmd_conf_push_data(int client_id, size_t offset, const uint8_t *data, size_t size);
WendyComResult wcom_cmd_conf_push_end(int client_id);
WendyComResult wcom_cmd_app_start(int client_id);
WendyComResult wcom_cmd_app_stop(int client_id);
WendyComResult wcom_cmd_get_device_identity(WendyComDeviceIdentity *out);
WendyComResult wcom_cmd_get_device_info(WendyComDeviceInfo *out);
WendyComResult wcom_cmd_get_build_info(WendyComBuildInfo *out);
WendyComResult wcom_cmd_console_attach(int client_id, uint32_t event_id, uint32_t duration_ms, bool blocking);
WendyComResult wcom_cmd_console_detach(int client_id, uint32_t event_id);
void wcom_cmd_console_stdin_data(int client_id, const uint8_t *data, size_t size);

WendyComResult wcom_cmd_sensor_link_get_manifest(wendy_lite_sensorlink_SensorManifest *out);
bool wcom_cmd_sensor_link_available(void);
WendyComResult wcom_cmd_sensor_link_result(enum wcom_sensor_link_result result);
enum wcom_sensor_link_result wcom_cmd_sensor_link_subscribe(
    int client_id, const uint32_t *channel_ids, size_t count, wcom_sensor_link_subscribe_done_t done);
WendyComResult wcom_cmd_sensor_link_unsubscribe(int client_id, const uint32_t *channel_ids, size_t count);

void wcom_cmd_client_disconnected(int client_id);

void wcom_cmd_set_app_delegate(const struct wcom_app_delegate *delegate);
void wcom_cmd_set_hosted_companion_delegate(const struct wcom_hosted_companion_delegate *delegate);
void wcom_cmd_set_bluetooth_power_delegate(const struct wcom_bluetooth_power_delegate *);
WendyComResult wcom_cmd_bluetooth_power_get(WendyComBluetoothPowerStatus *);
WendyComResult wcom_cmd_bluetooth_power_set(const WendyComBluetoothPowerConfig *,
                                            WendyComBluetoothPowerStatus *, uint32_t *);
void wcom_cmd_bluetooth_power_reply_complete(uint32_t);
const struct wcom_net_delegate *wcom_cmd_net_delegate(void);
void wcom_cmd_set_net_delegate(const struct wcom_net_delegate *);
WendyComResult wcom_cmd_net_get(WendyComNetStatus *);
WendyComResult wcom_cmd_net_topology(const WendyComNetTopologyParams *, WendyComNetTopologyPage *);
void wcom_cmd_net_topology_release(WendyComNetTopologyPage *);
WendyComResult wcom_cmd_net_set(const WendyComNetConfig *, WendyComNetStatus *,
                                uint32_t *reply_token);
void wcom_cmd_net_reply_complete(uint32_t reply_token);
void wcom_cmd_set_sensor_link_delegate(const struct wcom_sensor_link_delegate *delegate);

#ifdef __cplusplus
}
#endif

#endif
