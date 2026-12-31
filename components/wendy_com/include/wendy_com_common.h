#ifndef WENDY_COM_COMMON_H
#define WENDY_COM_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "wendy_com_msg.pb.h"
#include "sensorlink.pb.h"

#ifdef __cplusplus
extern "C" {
#endif

struct wcom_bluetooth_power_delegate {
    WendyComResult (*get)(WendyComBluetoothPowerStatus *);
    WendyComResult (*set)(const WendyComBluetoothPowerConfig *, WendyComBluetoothPowerStatus *,
                          uint32_t *);
    void (*reply_complete)(uint32_t);
};

struct wcom_net_delegate {
    /* On OK the delegate owns the unary response or subsequent watch events. */
    WendyComResult (*mesh_topology)(int client, uint32_t request, const uint8_t *peer,
                                    const WendyComTopologyRequest *query);
    void (*cancel_topology)(int client, uint32_t request, bool all);
    bool (*confirm_role)(const char *role, uint64_t run, bool *established);
    WendyComResult (*topology)(const WendyComNetTopologyParams *, WendyComNetTopologyPage *);
    /* Releases selected-row public metadata after synchronous response encoding. */
    void (*topology_release)(WendyComNetTopologyPage *);
    WendyComResult (*get)(WendyComNetStatus *);
    /* A changed configuration returns one nonzero receipt token. The delegate
     * defers application until the response crosses its transport barrier. */
    WendyComResult (*set)(const WendyComNetConfig *, WendyComNetStatus *, uint32_t *reply_token);
    void (*reply_complete)(uint32_t reply_token);
};

struct wcom_app_delegate {
    WendyComResult (*on_app_push_begin)(size_t size, WendyComAppType app_type);
    WendyComResult (*on_app_push_data)(size_t offset, const uint8_t *data, size_t size);
    WendyComResult (*on_app_push_end)(void);
    void (*on_app_push_abort)(void);
    WendyComResult (*on_conf_push_begin)(size_t size, WendyComConfPushMode mode, bool wifi_only);
    WendyComResult (*on_conf_push_data)(size_t offset, const uint8_t *data, size_t size);
    WendyComResult (*on_conf_push_end)(void);
    void (*on_conf_push_abort)(void);
    WendyComResult (*on_app_start)(void);
    WendyComResult (*on_app_stop)(void);
    WendyComResult (*on_reboot)(bool app_auto_start, uint32_t app_auto_start_delay_ms);
    void (*on_get_device_identity)(const char **id, const char **name, const char **display_name,
                                   const char **enrolled_device_id);
    void (*on_get_device_info)(const char **os, const char **os_version,
                               const char **cpu_architecture, const char **target,
                               const char **board, bool *wasm_app_support,
                               bool *native_app_support);
    void (*on_get_build_info)(const char **os_version, const char **build_profile,
                              const char **build_tool);
    /* Called on the com task for a new console attachment, not lease renewals.
     * Must not block; may log retained startup diagnostics. */
    void (*on_console_attach)(void);
};

struct wcom_hosted_companion_delegate {
    WendyComResult (*on_get)(WendyComHostedCompanionInfo *out);
    WendyComResult (*on_begin)(size_t size);
    WendyComResult (*on_write)(size_t offset, const uint8_t *data, size_t size);
    WendyComResult (*on_end)(void);
    void (*on_abort)(void);
};

// A single sensor/camera/microphone channel, as reported to the delegate.
// Mirrors wendy.lite.sensorlink.SensorDescriptor without exposing pb_callback_t
// or the oneof union machinery: strings are plain `const char *`, kept alive
// by the caller for at least the duration of the wcom_cmd_sensor_link_get_manifest()
// call (same lifetime contract as on_get_device_identity/on_get_device_info/
// on_get_build_info).
enum wcom_sensor_format_kind {
    WCOM_SENSOR_FORMAT_NONE = 0,
    WCOM_SENSOR_FORMAT_VIDEO,
    WCOM_SENSOR_FORMAT_AUDIO,
    WCOM_SENSOR_FORMAT_SENSOR,
};

struct wcom_sensor_descriptor {
    uint32_t channel_id;
    uint32_t input_id; // only one channel of a given input_id can be used at a time
    const char *name;
    enum wcom_sensor_format_kind format_kind;
    union {
        struct {
            wendy_lite_sensorlink_VideoFormat_Codec codec;
            uint32_t width, height, fps;
            float nominal_horizontal_fov_deg;
        } video;
        struct {
            wendy_lite_sensorlink_AudioFormat_Codec codec;
            uint32_t sample_rate, channels;
        } audio;
        struct {
            const char *schema;
            uint32_t rate_hz, sample_bytes;
        } sensor;
    } format;
};

// Must match the max_count values in components/wendy_com/proto/sensorlink.options
// (nanopb .options can't reference a C macro, so keep these in sync by hand).
#define WCOM_SENSOR_LINK_MAX_SENSORS  16
#define WCOM_SENSOR_LINK_MAX_CHANNELS 16

// What a sensor source reports back. Deliberately not WendyComResult: that is
// the protocol's wire enum, and wendy_com_cmd translates into it.
enum wcom_sensor_link_result {
    WCOM_SENSOR_LINK_OK = 0,
    WCOM_SENSOR_LINK_FAIL,
    WCOM_SENSOR_LINK_BUSY,
    WCOM_SENSOR_LINK_PENDING,
};

typedef void (*wcom_sensor_link_subscribe_done_t)(int client_id, enum wcom_sensor_link_result result);

struct wcom_sensor_link_delegate {
    // Fill up to max_sensors entries of `sensors`; set *sensor_count to how
    // many were written (0 if none / not ready yet). The manifest's asset id
    // is not asked for here — it comes from wendy_conf.
    enum wcom_sensor_link_result (*on_sensor_link_get_manifest)(struct wcom_sensor_descriptor *sensors,
                                                   size_t max_sensors,
                                                   size_t *sensor_count);
    // client_id identifies the requesting link/channel (same id space as
    // wcom_cmd_console_attach's client_id), so the delegate knows who to
    // eventually stream SensorData to / stop streaming to. channel_ids/count
    // come straight from the decoded (bounded) request.
    enum wcom_sensor_link_result (*on_sensor_link_subscribe)(int client_id, const uint32_t *channel_ids, size_t count);
    enum wcom_sensor_link_result (*on_sensor_link_unsubscribe)(int client_id, const uint32_t *channel_ids, size_t count);
    // Called when client_id goes away — its channel closed, or its whole link
    // dropped. The stream is closed by now, and a frame still in flight for
    // it goes no further than the chunk already queued. If the link dropped,
    // that chunk went with its tx queue and the frame's done callback has
    // already run: the link clears its queue before it reports the
    // disconnect. If only the channel closed, done runs once that chunk is
    // out, so the producer must still wait for it before reusing its buffer.
    // Either way this is a cue to stop capturing, not to send anything more.
    void (*on_sensor_link_disconnected)(int client_id);
    // Optional alternative to on_sensor_link_subscribe. On PENDING, copy the
    // request before returning and call done exactly once on the com task.
    // Disconnect may arrive before done, and cancels the pending subscription.
    // Other clients can call this again before done runs.
    enum wcom_sensor_link_result (*on_sensor_link_subscribe_async)(
        int client_id, const uint32_t *channel_ids, size_t count,
        wcom_sensor_link_subscribe_done_t done);
};

// An operation to run on the com task. Set `func`; `next` belongs to the queue
// and is never read from the caller. Once queued, the node is the queue's until
// its `func` starts running: until then, do not modify any part of it, nor any
// payload embedded around it. See wcom_core_exec() in wendy_com_link.h.
struct wcom_operation {
    void(* func)(struct wcom_operation *op);
    struct wcom_operation *next;
};

#ifdef __cplusplus
}
#endif

#endif
