#include <string.h>
#include <inttypes.h>
#include "wendy_com_cmd.h"
#include "wendy_com_msg.pb.h"
#include "esp_log.h"
#include "esp_system.h"
#include "wendy_com_common.h"
#include "wendy_com_stdio_pump.h"
#include "wendy_com_sensor.h"
#include "wendy_stdio.h"
#include <pb_encode.h>


static const char *TAG = "wcom_cmd";
static const struct wcom_app_delegate *_app_delegate;
static const struct wcom_hosted_companion_delegate *_hosted_companion_delegate;
static const struct wcom_net_delegate *net_delegate;
const struct wcom_net_delegate *wcom_cmd_net_delegate(void)
{
    return net_delegate;
}
void wcom_cmd_set_net_delegate(const struct wcom_net_delegate *delegate)
{
    net_delegate = delegate;
}
static const struct wcom_bluetooth_power_delegate *bluetooth_power;
void wcom_cmd_set_bluetooth_power_delegate(const struct wcom_bluetooth_power_delegate *delegate)
{
    bluetooth_power = delegate;
}
WendyComResult wcom_cmd_bluetooth_power_get(WendyComBluetoothPowerStatus *out)
{
    *out = (WendyComBluetoothPowerStatus)WendyComBluetoothPowerStatus_init_zero;
    return bluetooth_power && bluetooth_power->get ? bluetooth_power->get(out)
                                                   : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
}
WendyComResult wcom_cmd_bluetooth_power_set(const WendyComBluetoothPowerConfig *config,
                                            WendyComBluetoothPowerStatus *out, uint32_t *token)
{
    *token = 0;
    *out = (WendyComBluetoothPowerStatus)WendyComBluetoothPowerStatus_init_zero;
    return bluetooth_power && bluetooth_power->set ? bluetooth_power->set(config, out, token)
                                                   : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
}
void wcom_cmd_bluetooth_power_reply_complete(uint32_t token)
{
    if (token && bluetooth_power && bluetooth_power->reply_complete)
        bluetooth_power->reply_complete(token);
}
WendyComResult wcom_cmd_net_get(WendyComNetStatus *status)
{
    return net_delegate && net_delegate->get ? net_delegate->get(status)
                                             : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
}
WendyComResult wcom_cmd_net_topology(const WendyComNetTopologyParams *params,
                                     WendyComNetTopologyPage *page)
{
    /* The response oneof starts with a different member. Initialize the
     * selected page, including the optional record's encoding callback. */
    *page = (WendyComNetTopologyPage)WendyComNetTopologyPage_init_zero;
    return net_delegate && net_delegate->topology ? net_delegate->topology(params, page)
                                                  : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
}
void wcom_cmd_net_topology_release(WendyComNetTopologyPage *page)
{
    if (net_delegate && net_delegate->topology_release)
        net_delegate->topology_release(page);
}
WendyComResult wcom_cmd_net_set(const WendyComNetConfig *config, WendyComNetStatus *status,
                                uint32_t *token)
{
    *token = 0;
    return net_delegate && net_delegate->set ? net_delegate->set(config, status, token)
                                             : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
}
void wcom_cmd_net_reply_complete(uint32_t token)
{
    if (token && net_delegate && net_delegate->reply_complete)
        net_delegate->reply_complete(token);
}
static const struct wcom_sensor_link_delegate *_sensor_link_delegate;
bool wcom_cmd_sensor_link_available(void)
{
    return _sensor_link_delegate && _sensor_link_delegate->on_sensor_link_get_manifest;
}

// App, configuration, and radio uploads share one owner.
enum _push_kind { PUSH_NONE, PUSH_APP, PUSH_CONF, PUSH_COMPANION };
static enum _push_kind _push_kind = PUSH_NONE;
static int _pushing_client_id = 0;

static void set_push_owner(enum _push_kind kind, int client_id)
{
    _push_kind = kind;
    _pushing_client_id = client_id;
}

static bool push_owned_by(enum _push_kind kind, int client_id)
{
    return _push_kind == kind && _pushing_client_id == client_id;
}


WendyComResult wcom_cmd_ping(void)
{
    ESP_LOGI(TAG, "PING");
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_reboot(bool app_auto_start, uint32_t app_auto_start_delay_ms)
{
    ESP_LOGI(TAG, "REBOOT auto_start=%d delay=%" PRIu32 "ms",
             (int)app_auto_start, app_auto_start_delay_ms);
    if (_app_delegate && _app_delegate->on_reboot)
        return _app_delegate->on_reboot(app_auto_start, app_auto_start_delay_ms);
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_app_push_begin(int client_id, size_t size, WendyComAppType app_type)
{
    ESP_LOGI(TAG, "APP_PUSH_BEGIN client=%d size=%zu type=%d", client_id, size, (int)app_type);
    // A future app format must not fall through to the WASM delegate or
    // acquire upload ownership on firmware that cannot interpret it.
    if (app_type != WendyComAppType_WENDY_COM_APP_TYPE_WASM &&
        app_type != WendyComAppType_WENDY_COM_APP_TYPE_NATIVE)
        return WendyComResult_WENDY_COM_RESULT_BAD_APP_TYPE;
    if (_push_kind != PUSH_NONE) {
        ESP_LOGW(TAG, "APP_PUSH_BEGIN from client=%d while client=%d is pushing", client_id, _pushing_client_id);
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    }
    WendyComResult result = _app_delegate && _app_delegate->on_app_push_begin
        ? _app_delegate->on_app_push_begin(size, app_type)
        : WendyComResult_WENDY_COM_RESULT_OK;
    if (result == WendyComResult_WENDY_COM_RESULT_OK)
        set_push_owner(PUSH_APP, client_id);
    return result;
}

WendyComResult wcom_cmd_get_hosted_companion(WendyComHostedCompanionInfo *out)
{
    return _hosted_companion_delegate
        ? _hosted_companion_delegate->on_get(out)
        : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
}

WendyComResult wcom_cmd_hosted_companion_ota_begin(int client_id, size_t size)
{
    if (!_hosted_companion_delegate)
        return WendyComResult_WENDY_COM_RESULT_BAD_STATE;
    if (_push_kind != PUSH_NONE)
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    WendyComResult result = _hosted_companion_delegate->on_begin(size);
    if (result == WendyComResult_WENDY_COM_RESULT_OK)
        set_push_owner(PUSH_COMPANION, client_id);
    return result;
}

WendyComResult wcom_cmd_hosted_companion_ota_write(int client_id, size_t offset, const uint8_t *data, size_t size)
{
    if (!push_owned_by(PUSH_COMPANION, client_id))
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    return _hosted_companion_delegate->on_write(offset, data, size);
}

WendyComResult wcom_cmd_hosted_companion_ota_end(int client_id)
{
    if (!push_owned_by(PUSH_COMPANION, client_id))
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    set_push_owner(PUSH_NONE, 0);
    return _hosted_companion_delegate->on_end();
}

WendyComResult wcom_cmd_app_push_data(int client_id, size_t offset, const uint8_t *data, size_t size)
{
    ESP_LOGI(TAG, "APP_PUSH_DATA client=%d offset=%zu size=%zu", client_id, offset, size);
    if (!push_owned_by(PUSH_APP, client_id)) {
        ESP_LOGW(TAG, "APP_PUSH_DATA from unexpected client=%d (expected=%d)", client_id, _pushing_client_id);
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    }
    if (_app_delegate && _app_delegate->on_app_push_data)
        return _app_delegate->on_app_push_data(offset, data, size);
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_app_push_end(int client_id)
{
    ESP_LOGI(TAG, "APP_PUSH_END client=%d", client_id);
    if (!push_owned_by(PUSH_APP, client_id)) {
        ESP_LOGW(TAG, "APP_PUSH_END from unexpected client=%d (expected=%d)", client_id, _pushing_client_id);
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    }
    set_push_owner(PUSH_NONE, 0);
    if (_app_delegate && _app_delegate->on_app_push_end)
        return _app_delegate->on_app_push_end();
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_conf_push_begin(int client_id, size_t size, WendyComConfPushMode mode, bool wifi_only)
{
    ESP_LOGI(TAG, "CONF_PUSH_BEGIN client=%d size=%zu mode=%s", client_id, size,
             mode == WendyComConfPushMode_WENDY_COM_CONF_PUSH_MODE_UPDATE ? "update" : "replace");
    // Unknown update semantics cannot safely be interpreted as REPLACE.
    if (mode != WendyComConfPushMode_WENDY_COM_CONF_PUSH_MODE_REPLACE &&
        mode != WendyComConfPushMode_WENDY_COM_CONF_PUSH_MODE_UPDATE)
        return WendyComResult_WENDY_COM_RESULT_BAD_STATE;
    if (_push_kind != PUSH_NONE) {
        ESP_LOGW(TAG, "CONF_PUSH_BEGIN from client=%d while client=%d is pushing", client_id, _pushing_client_id);
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    }
    set_push_owner(PUSH_CONF, client_id);
    if (_app_delegate && _app_delegate->on_conf_push_begin)
        return _app_delegate->on_conf_push_begin(size, mode, wifi_only);
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_conf_push_data(int client_id, size_t offset, const uint8_t *data, size_t size)
{
    ESP_LOGI(TAG, "CONF_PUSH_DATA client=%d offset=%zu size=%zu", client_id, offset, size);
    if (!push_owned_by(PUSH_CONF, client_id)) {
        ESP_LOGW(TAG, "CONF_PUSH_DATA from unexpected client=%d (expected=%d)", client_id, _pushing_client_id);
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    }
    if (_app_delegate && _app_delegate->on_conf_push_data)
        return _app_delegate->on_conf_push_data(offset, data, size);
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_conf_push_end(int client_id)
{
    ESP_LOGI(TAG, "CONF_PUSH_END client=%d", client_id);
    if (!push_owned_by(PUSH_CONF, client_id)) {
        ESP_LOGW(TAG, "CONF_PUSH_END from unexpected client=%d (expected=%d)", client_id, _pushing_client_id);
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    }
    set_push_owner(PUSH_NONE, 0);
    if (_app_delegate && _app_delegate->on_conf_push_end)
        return _app_delegate->on_conf_push_end();
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_app_start(int client_id)
{
    ESP_LOGI(TAG, "APP_START client=%d", client_id);
    if (_app_delegate && _app_delegate->on_app_start)
        return _app_delegate->on_app_start();
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_app_stop(int client_id)
{
    ESP_LOGI(TAG, "APP_STOP client=%d", client_id);
    if (_app_delegate && _app_delegate->on_app_stop)
        return _app_delegate->on_app_stop();
    return WendyComResult_WENDY_COM_RESULT_OK;
}

static bool _encode_string(pb_ostream_t *stream, const pb_field_t *field, void * const *arg)
{
    const char *str = *arg;
    return pb_encode_tag_for_field(stream, field) &&
           pb_encode_string(stream, (const uint8_t *)str, strlen(str));
}

WendyComResult wcom_cmd_get_device_identity(WendyComDeviceIdentity *out)
{
    ESP_LOGI(TAG, "GET_DEVICE_IDENTITY");
    const char *id = "???", *name = "???", *display_name = "???", *enrolled_device_id = "";
    if (_app_delegate && _app_delegate->on_get_device_identity)
        _app_delegate->on_get_device_identity(&id, &name, &display_name, &enrolled_device_id);
    out->id.funcs.encode           = _encode_string;
    out->id.arg                    = (void *)id;
    out->name.funcs.encode         = _encode_string;
    out->name.arg                  = (void *)name;
    out->display_name.funcs.encode = _encode_string;
    out->display_name.arg          = (void *)display_name;
    out->enrolled_device_id.funcs.encode = _encode_string;
    out->enrolled_device_id.arg          = (void *)enrolled_device_id;
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_get_device_info(WendyComDeviceInfo *out)
{
    ESP_LOGI(TAG, "GET_DEVICE_INFO");
    const char *os = "???", *os_version = "???", *cpu_architecture = "???", *target = "???";
    const char *board = ""; /* an empty board means "board not known" */
    bool wasm_app_support = false, native_app_support = false;
    if (_app_delegate && _app_delegate->on_get_device_info)
        _app_delegate->on_get_device_info(&os, &os_version, &cpu_architecture, &target, &board,
                                          &wasm_app_support, &native_app_support);
    out->os.funcs.encode               = _encode_string;
    out->os.arg                        = (void *)os;
    out->os_version.funcs.encode       = _encode_string;
    out->os_version.arg                = (void *)os_version;
    out->cpu_architecture.funcs.encode = _encode_string;
    out->cpu_architecture.arg          = (void *)cpu_architecture;
    out->target.funcs.encode           = _encode_string;
    out->target.arg                    = (void *)target;
    out->board.funcs.encode            = _encode_string;
    out->board.arg                     = (void *)board;
    out->wasm_app_support              = wasm_app_support;
    out->native_app_support            = native_app_support;
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_get_build_info(WendyComBuildInfo *out)
{
    ESP_LOGI(TAG, "GET_BUILD_INFO");
    /* An empty field means "not known" */
    const char *os_version = "", *build_profile = "", *build_tool = "";
    if (_app_delegate && _app_delegate->on_get_build_info)
        _app_delegate->on_get_build_info(&os_version, &build_profile, &build_tool);
    out->os_version.funcs.encode    = _encode_string;
    out->os_version.arg             = (void *)os_version;
    out->build_profile.funcs.encode = _encode_string;
    out->build_profile.arg          = (void *)build_profile;
    out->build_tool.funcs.encode    = _encode_string;
    out->build_tool.arg             = (void *)build_tool;
    return WendyComResult_WENDY_COM_RESULT_OK;
}

WendyComResult wcom_cmd_console_attach(int client_id, uint32_t event_id, uint32_t duration_ms, bool blocking)
{
    ESP_LOGI(TAG, "CONSOLE_ATTACH client=%d event_id=%u duration=%ums blocking=%d",
             client_id, (unsigned)event_id, (unsigned)duration_ms, (int)blocking);
    return wcom_stdio_pump_attach(client_id, event_id, duration_ms, blocking);
}

WendyComResult wcom_cmd_console_detach(int client_id, uint32_t event_id)
{
    ESP_LOGI(TAG, "CONSOLE_DETACH client=%d event_id=%u", client_id, (unsigned)event_id);
    return wcom_stdio_pump_detach(client_id, event_id);
}

// Logs at DEBUG, unlike the other wrappers: this fires per keystroke, and an
// INFO log would itself be captured and streamed back to the attached console.
void wcom_cmd_console_stdin_data(int client_id, const uint8_t *data, size_t size)
{
    ESP_LOGD(TAG, "CONSOLE_STDIN client=%d size=%zu", client_id, size);
    size_t accepted = wendy_stdio_put_stdin_data(data, size);
    if (accepted < size)
        ESP_LOGW(TAG, "CONSOLE_STDIN client=%d dropped %zu of %zu bytes",
                 client_id, size - accepted, size);
}

void wcom_cmd_client_disconnected(int client_id)
{
    if (net_delegate && net_delegate->cancel_topology)
        net_delegate->cancel_topology(client_id, 0, true);
    if (_push_kind != PUSH_NONE && client_id == _pushing_client_id) {
        ESP_LOGW(TAG, "client %d disconnected while pushing, aborting push", client_id);
        enum _push_kind kind = _push_kind;
        set_push_owner(PUSH_NONE, 0);
        if (kind == PUSH_APP && _app_delegate && _app_delegate->on_app_push_abort)
            _app_delegate->on_app_push_abort();
        else if (kind == PUSH_CONF && _app_delegate && _app_delegate->on_conf_push_abort)
            _app_delegate->on_conf_push_abort();
        else if (kind == PUSH_COMPANION)
            _hosted_companion_delegate->on_abort();
    }
    wcom_stdio_pump_client_disconnected(client_id);
    // After wcom_sensor, not before: with the stream already dropped, a
    // delegate that answers by pushing one last frame is refused rather than
    // sending into a link on its way out.
    wcom_sensor_client_disconnected(client_id);
    if (_sensor_link_delegate && _sensor_link_delegate->on_sensor_link_disconnected)
        _sensor_link_delegate->on_sensor_link_disconnected(client_id);
}

void wcom_cmd_set_hosted_companion_delegate(const struct wcom_hosted_companion_delegate *delegate)
{
    _hosted_companion_delegate = delegate;
}

void wcom_cmd_set_app_delegate(const struct wcom_app_delegate *delegate)
{
    _app_delegate = delegate;
    wcom_stdio_pump_set_attach_handler(delegate ? delegate->on_console_attach : NULL);
}

// The delegate speaks wcom_sensor_link_result; the protocol speaks
// WendyComResult, which has no general failure code beyond UNKNOWN_ERROR.
WendyComResult wcom_cmd_sensor_link_result(enum wcom_sensor_link_result result)
{
    switch (result) {
    case WCOM_SENSOR_LINK_OK:
        return WendyComResult_WENDY_COM_RESULT_OK;
    case WCOM_SENSOR_LINK_BUSY:
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    default:
        return WendyComResult_WENDY_COM_RESULT_UNKNOWN_ERROR;
    }
}

WendyComResult wcom_cmd_sensor_link_get_manifest(wendy_lite_sensorlink_SensorManifest *out)
{
    ESP_LOGI(TAG, "SENSOR_LINK_GET_MANIFEST");
    struct wcom_sensor_descriptor sensors[WCOM_SENSOR_LINK_MAX_SENSORS];
    size_t sensor_count = 0;
    enum wcom_sensor_link_result result = WCOM_SENSOR_LINK_OK;

    if (_sensor_link_delegate && _sensor_link_delegate->on_sensor_link_get_manifest)
        result = _sensor_link_delegate->on_sensor_link_get_manifest(
            sensors, WCOM_SENSOR_LINK_MAX_SENSORS, &sensor_count);
    if (sensor_count > WCOM_SENSOR_LINK_MAX_SENSORS)
        sensor_count = WCOM_SENSOR_LINK_MAX_SENSORS; // defensive clamp

    out->sensors_count = (pb_size_t)sensor_count;
    for (size_t i = 0; i < sensor_count; i++) {
        const struct wcom_sensor_descriptor *src = &sensors[i];
        wendy_lite_sensorlink_SensorDescriptor *dst = &out->sensors[i];
        dst->channel_id = src->channel_id;
        dst->input_id = src->input_id;
        dst->name.funcs.encode = _encode_string;
        dst->name.arg = (void *)(src->name ? src->name : "");
        switch (src->format_kind) {
        case WCOM_SENSOR_FORMAT_VIDEO:
            dst->which_format = wendy_lite_sensorlink_SensorDescriptor_video_tag;
            dst->format.video.codec  = src->format.video.codec;
            dst->format.video.width  = src->format.video.width;
            dst->format.video.height = src->format.video.height;
            dst->format.video.fps    = src->format.video.fps;
            dst->format.video.nominal_horizontal_fov_deg = src->format.video.nominal_horizontal_fov_deg;
            break;
        case WCOM_SENSOR_FORMAT_AUDIO:
            dst->which_format = wendy_lite_sensorlink_SensorDescriptor_audio_tag;
            dst->format.audio.codec       = src->format.audio.codec;
            dst->format.audio.sample_rate = src->format.audio.sample_rate;
            dst->format.audio.channels    = src->format.audio.channels;
            break;
        case WCOM_SENSOR_FORMAT_SENSOR:
            dst->which_format = wendy_lite_sensorlink_SensorDescriptor_sensor_tag;
            dst->format.sensor.schema.funcs.encode = _encode_string;
            dst->format.sensor.schema.arg = (void *)(src->format.sensor.schema ? src->format.sensor.schema : "");
            dst->format.sensor.rate_hz      = src->format.sensor.rate_hz;
            dst->format.sensor.sample_bytes = src->format.sensor.sample_bytes;
            break;
        default:
            dst->which_format = 0;
            break;
        }
    }
    return wcom_cmd_sensor_link_result(result);
}

enum wcom_sensor_link_result wcom_cmd_sensor_link_subscribe(
    int client_id, const uint32_t *channel_ids, size_t count, wcom_sensor_link_subscribe_done_t done)
{
    ESP_LOGI(TAG, "SENSOR_LINK_SUBSCRIBE client=%d count=%zu", client_id, count);
    if (_sensor_link_delegate && _sensor_link_delegate->on_sensor_link_subscribe_async)
        return _sensor_link_delegate->on_sensor_link_subscribe_async(client_id, channel_ids, count, done);
    if (_sensor_link_delegate && _sensor_link_delegate->on_sensor_link_subscribe)
        return _sensor_link_delegate->on_sensor_link_subscribe(client_id, channel_ids, count);
    return WCOM_SENSOR_LINK_OK;
}

WendyComResult wcom_cmd_sensor_link_unsubscribe(int client_id, const uint32_t *channel_ids, size_t count)
{
    ESP_LOGI(TAG, "SENSOR_LINK_UNSUBSCRIBE client=%d count=%zu", client_id, count);
    if (_sensor_link_delegate && _sensor_link_delegate->on_sensor_link_unsubscribe)
        return wcom_cmd_sensor_link_result(_sensor_link_delegate->on_sensor_link_unsubscribe(client_id, channel_ids, count));
    return WendyComResult_WENDY_COM_RESULT_OK;
}

void wcom_cmd_set_sensor_link_delegate(const struct wcom_sensor_link_delegate *delegate)
{
    _sensor_link_delegate = delegate;
}
