#include <stdbool.h>
#include <stdlib.h>
#include <assert.h>
#include <limits.h>
#include <string.h>
#include <arpa/inet.h>
#include "wendy_com_agent.h"
#include "wendy_com_role.h"
#include "wendy_com_link.h"
#include "wendy_com_usb_mesh.h"
#include "wendy_com_cmd.h"
#include "wendy_pki.h"
#include "wendy_conf.h"
#include "wendy_com_capabilities.h"
#include "wendy_com_msg.pb.h"
#include "esp_log.h"
#include "esp_timer.h"
#include <pb_decode.h>
#include <pb_encode.h>


//--- literals ---//

#define _PROTOCOL_VERSION_MAJOR 2
#define _PROTOCOL_VERSION_MINOR 1

#define _CHANNELS_PER_LINK_COUNT 4

// Sync-time server buffer: "hostname:port" plus NUL. A longer server is
// rejected, never truncated.
#define _SYNC_TIME_SERVER_SIZE 128


//--- types ---//

struct _agent_channel {
    uint32_t channel; // channel number as present in the message header
    int client_id; // identify a specific link and channel
    uint32_t id_gen;
};

struct _agent_link {
    int link_id;
    enum wcom_link_permission permission;
    bool handshake_done;
    uint32_t net_reply_token;
    uint32_t bluetooth_power_reply_token;
    int pending_sensor_client;
    uint32_t pending_sensor_request;
    uint32_t rx_channel; // channel of the inbound message currently being handled
    // When that message's header arrived. Read from esp_timer_get_time()
    // because the producers stamp SensorData.ts_us with it, and a ping
    // reply must be on the clock ts_us is on.
    uint64_t rx_us;
    struct wcom_agent_msg_header header;
    struct wcom_rx_chunk rx_chunk;
    struct wcom_tx_chunk tx_chunks[2];
    char static_buf[256];
    struct wcom_link_buffer_allocator buffer_allocator;
    char *dynamic_buf;
    size_t dynamic_buf_size;
    size_t discard_remaining;
    struct _agent_channel channels[_CHANNELS_PER_LINK_COUNT];
};

struct _span {
    const uint8_t *data;
    size_t size;
};

struct _client_ref {
    struct _agent_link *link;
    struct _agent_channel *channel;
};


//--- globals ---//

static const char *TAG = "wcom_agent";

static struct _agent_link _links[WCOM_LINK_COUNT];


//--- private functions ---//

static void _start_recv_header(struct _agent_link *link);

/// A client_id is an opaque ID, which is always positive and non-zero.
/// Internally, the agent is able to extract the link and channel from the client_id.
/// Even if a channel is closed and reopened, it does not get the same client_id.
static int _generate_client_id(int link_index, int channel_index)
{
    uint32_t id;
    do {
        uint32_t n = ++_links[link_index].channels[channel_index].id_gen;
        id = (n * WCOM_LINK_COUNT + link_index) * _CHANNELS_PER_LINK_COUNT + channel_index;
        id &= 0x7FFFFFFF;
    } while (id == 0);
    assert(id <= INT_MAX);
    return (int)id;
}

static struct _client_ref _get_client_ref(int client_id)
{
    struct _client_ref ref = {0};
    if (client_id <= 0)
        return ref;
    int link_index = (client_id / _CHANNELS_PER_LINK_COUNT) % WCOM_LINK_COUNT;
    int channel_index = client_id % _CHANNELS_PER_LINK_COUNT;
    if (link_index < 0 || link_index >= WCOM_LINK_COUNT || channel_index < 0 || channel_index >= _CHANNELS_PER_LINK_COUNT)
        return ref;
    struct _agent_link *link = &_links[link_index];
    if (link->link_id == 0 || link->channels[channel_index].client_id != client_id)
        return ref;
    ref.link = link;
    ref.channel = &link->channels[channel_index];
    return ref;
}

static struct _agent_link *_get_rx_chunk_link(const struct wcom_rx_chunk *chunk)
{
    for (int i = 0; i < WCOM_LINK_COUNT; i++) {
        struct _agent_link *ch = &_links[i];
        if (&ch->rx_chunk == chunk)
            return ch;
    }
    return NULL;
}

static struct _agent_link *_get_tx_chunk_link(const struct wcom_tx_chunk *chunk)
{
    for (int i = 0; i < WCOM_LINK_COUNT; i++) {
        struct _agent_link *ch = &_links[i];
        if (&ch->tx_chunks[0] == chunk || &ch->tx_chunks[1] == chunk)
            return ch;
    }
    return NULL;
}

static void _free_dynamic_buffer(struct _agent_link *link)
{
    if (link->dynamic_buf) {
        if (link->buffer_allocator.release)
            link->buffer_allocator.release(link->buffer_allocator.context, link->dynamic_buf);
        else
            free(link->dynamic_buf);
    }
    link->dynamic_buf = NULL;
    link->dynamic_buf_size = 0;
}

static void *_get_buffer(struct _agent_link *link, size_t size)
{
    if (size <= sizeof(link->static_buf))
        return link->static_buf;
    if (size > link->dynamic_buf_size) {
        /* Bound the resize peak to one protocol buffer on constrained boards. */
        _free_dynamic_buffer(link);
        link->dynamic_buf =
            link->buffer_allocator.allocate
                ? link->buffer_allocator.allocate(link->buffer_allocator.context, size)
                : malloc(size);
        if (!link->dynamic_buf) {
            ESP_LOGE(TAG, "allocation failed for protocol buffer of size %zu", size);
            return NULL;
        }
        link->dynamic_buf_size = size;
    }
    return link->dynamic_buf;
}

static bool _capture_span(pb_istream_t *stream, const pb_field_t *field, void **arg)
{
    // For a pb_istream_from_buffer stream, state is the current read pointer,
    // so at callback entry it points to the first byte of the field content.
    struct _span *out = *arg;
    out->data = stream->state;
    out->size = stream->bytes_left;
    return pb_read(stream, NULL, stream->bytes_left);
}

// Copy a captured span into out as a NUL-terminated string. A span that
// doesn't fit is refused rather than truncated.
static bool _span_to_string(const struct _span *span, char *out, size_t size)
{
    if (span->size >= size)
        return false;
    if (span->size)
        memcpy(out, span->data, span->size);
    out[span->size] = '\0';
    return true;
}

static void _done_sending_msg(int link_id, const struct wcom_tx_chunk *chunk, bool success)
{
    struct _agent_link *link = _get_tx_chunk_link(chunk);
    assert(link);
    if (link_id != link->link_id)
        return;
    uint32_t token = link->net_reply_token;
    link->net_reply_token = 0;
    if (token) {
        if (success)
            wcom_link_reply_barrier(link_id, token, wcom_cmd_net_reply_complete);
        else
            wcom_cmd_net_reply_complete(token);
    }
    token = link->bluetooth_power_reply_token;
    link->bluetooth_power_reply_token = 0;
    if (token) {
        if (success)
            wcom_link_reply_barrier(link_id, token, wcom_cmd_bluetooth_power_reply_complete);
        else
            wcom_cmd_bluetooth_power_reply_complete(token);
    }
    if (success)
        _start_recv_header(link);
}

static void _start_sending_msg(struct _agent_link *link, void *body, size_t size, uint8_t category)
{
    link->header.magic = WCOM_AGENT_MSG_MAGIC;
    link->header.version = WCOM_AGENT_MSG_VERSION;
    link->header.category = category;
    // Replies go out on the channel of the message they answer. The agent
    // handles one message at a time per link, so rx_channel is still the
    // triggering message's channel here.
    link->header.channel = link->rx_channel;
    link->header.reserved = 0;
    link->header.body_size = htons(size);
    link->tx_chunks[0].data = &link->header;
    link->tx_chunks[0].size = sizeof(link->header);
    if (size > 0) {
        link->tx_chunks[0].done_handler = NULL;
        link->tx_chunks[0].next = &link->tx_chunks[1];
        link->tx_chunks[1].data = body;
        link->tx_chunks[1].size = size;
        link->tx_chunks[1].done_handler = _done_sending_msg;
        link->tx_chunks[1].next = NULL;
    } else {
        link->tx_chunks[0].done_handler = _done_sending_msg;
        link->tx_chunks[0].next = NULL;
    }
    wcom_send(link->link_id, &link->tx_chunks[0]);
}

static void _send_message(struct _agent_link *link, const WendyComMessage *out)
{
    pb_ostream_t sizing = PB_OSTREAM_SIZING;
    if (!pb_encode(&sizing, WendyComMessage_fields, out)) {
        ESP_LOGE(TAG, "link %d pb_encode sizing: %s", link->link_id, PB_GET_ERROR(&sizing));
        wcom_close(link->link_id);
        return;
    }

    void *buf = _get_buffer(link, sizing.bytes_written);
    if (!buf) {
        wcom_close(link->link_id);
        return;
    }
    pb_ostream_t out_stream = pb_ostream_from_buffer(buf, sizing.bytes_written);
    if (!pb_encode(&out_stream, WendyComMessage_fields, out)) {
        ESP_LOGE(TAG, "link %d pb_encode message: %s", link->link_id, PB_GET_ERROR(&out_stream));
        wcom_close(link->link_id);
        return;
    }

    _start_sending_msg(link, buf, out_stream.bytes_written, 0);
}

static void _sensor_subscribe_done(int client_id, enum wcom_sensor_link_result result)
{
    struct _agent_link *link = _get_client_ref(client_id).link;
    if (!link || link->pending_sensor_client != client_id)
        return;

    link->pending_sensor_client = 0;
    WendyComMessage out = WendyComMessage_init_zero;
    out.which_msg = WendyComMessage_response_tag;
    out.msg.response.request_id = link->pending_sensor_request;
    out.msg.response.result = wcom_cmd_sensor_link_result(result);
    _send_message(link, &out);
}

static void _process_handshake(struct _agent_link *link, const WendyComHandshake *hs)
{
    ESP_LOGI(TAG, "link %d handshake (client %u.%u)", link->link_id,
             hs->has_version ? hs->version.major : 0,
             hs->has_version ? hs->version.minor : 0);
    if (!hs->has_version || hs->version.major != _PROTOCOL_VERSION_MAJOR) {
        ESP_LOGE(TAG, "link %d unsupported client protocol version", link->link_id);
        wcom_close(link->link_id);
        return;
    }
    link->handshake_done = true;

    WendyComMessage out = WendyComMessage_init_zero;
    out.which_msg = WendyComMessage_handshake_tag;
    out.msg.handshake.handshake_id = hs->handshake_id;
    out.msg.handshake.has_version = true;
    out.msg.handshake.version.major = _PROTOCOL_VERSION_MAJOR;
    out.msg.handshake.version.minor = _PROTOCOL_VERSION_MINOR;
#if CONFIG_WENDY_NET_USB
    out.msg.handshake.usb_mesh_supported = wcom_link_is_local(link->link_id);
#endif
    _send_message(link, &out);
}

static struct _agent_channel *_find_channel(struct _agent_link *link, uint32_t channel)
{
    for (int i = 0; i < _CHANNELS_PER_LINK_COUNT; i++) {
        if (link->channels[i].client_id != 0 && link->channels[i].channel == channel)
            return &link->channels[i];
    }
    return NULL;
}

// Reply to the message just received with a ChannelState report. The reply
// goes out on link->rx_channel — the channel the message arrived on, which is
// the channel the report is about.
static void _send_channel_state(struct _agent_link *link, pb_size_t which_state,
                                WendyComChannelErrorReason reason)
{
    WendyComMessage out = WendyComMessage_init_zero;
    out.which_msg = WendyComMessage_service_tag;
    out.msg.service.which_cmd = WendyComService_channel_state_tag;
    out.msg.service.cmd.channel_state.which_state = which_state;
    if (which_state == WendyComChannelState_error_tag)
        out.msg.service.cmd.channel_state.state.error.reason = reason;
    _send_message(link, &out);
}

static void _open_channel(struct _agent_link *link, uint8_t channel)
{
    if (_find_channel(link, channel)) {
        // includes channel 0, which is pre-opened at link connect
        ESP_LOGW(TAG, "link %d channel %u already open", link->link_id, channel);
        _send_channel_state(link, WendyComChannelState_error_tag,
                            WendyComChannelErrorReason_WENDY_COM_CHANNEL_ERROR_REASON_REJECTED);
        return;
    }
    int link_index = link - _links;
    for (int i = 0; i < _CHANNELS_PER_LINK_COUNT; i++) {
        if (link->channels[i].client_id == 0) {
            link->channels[i].channel = channel;
            link->channels[i].client_id = _generate_client_id(link_index, i);
            ESP_LOGI(TAG, "link %d channel %u open (client %d)",
                     link->link_id, channel, link->channels[i].client_id);
            _send_channel_state(link, WendyComChannelState_open_tag, 0);
            return;
        }
    }
    ESP_LOGE(TAG, "link %d cannot open channel %u: all %d channels in use",
             link->link_id, channel, _CHANNELS_PER_LINK_COUNT);
    _send_channel_state(link, WendyComChannelState_error_tag,
                        WendyComChannelErrorReason_WENDY_COM_CHANNEL_ERROR_REASON_REJECTED);
}

static void _close_channel(struct _agent_link *link, uint8_t channel)
{
    if (channel == 0) {
        ESP_LOGW(TAG, "link %d close channel 0 rejected (never closed)", link->link_id);
        _send_channel_state(link, WendyComChannelState_error_tag,
                            WendyComChannelErrorReason_WENDY_COM_CHANNEL_ERROR_REASON_REJECTED);
        return;
    }
    struct _agent_channel *entry = _find_channel(link, channel);
    if (!entry) {
        ESP_LOGW(TAG, "link %d close of unopened channel %u rejected", link->link_id, channel);
        _send_channel_state(link, WendyComChannelState_error_tag,
                            WendyComChannelErrorReason_WENDY_COM_CHANNEL_ERROR_REASON_REJECTED);
        return;
    }
    ESP_LOGI(TAG, "link %d channel %u closed (client %d)",
             link->link_id, channel, entry->client_id);
    wcom_cmd_client_disconnected(entry->client_id);
    entry->client_id = 0;
    entry->channel = -1;
    _send_channel_state(link, WendyComChannelState_close_tag, 0);
}

// Channel management is link-level, not session-level: the cloud broker
// opens the first tunnel channel before that tunnel's handshake reaches us,
// so service messages are accepted even before the handshake. Every service
// message is answered with a ChannelState report, whose completion re-arms
// the header read.
static void _process_service_message(struct _agent_link *link, const WendyComService *svc)
{
    switch (svc->which_cmd) {
    case WendyComService_open_channel_tag:
        _open_channel(link, link->rx_channel);
        break;
    case WendyComService_close_channel_tag:
        _close_channel(link, link->rx_channel);
        break;
    default:
        ESP_LOGW(TAG, "link %d disallowed service msg rejected (which_cmd=%d)",
                 link->link_id, svc->which_cmd);
        _send_channel_state(link, WendyComChannelState_error_tag,
                            WendyComChannelErrorReason_WENDY_COM_CHANNEL_ERROR_REASON_REJECTED);
        break;
    }
}

static void _process_command(struct _agent_link *link, const WendyComCommand *cmd, const struct _span *data_span,
                             const struct _span *server_span)
{
    struct _agent_channel *channel = _find_channel(link, link->rx_channel);
    if (!channel) {
        ESP_LOGW(TAG, "link %d cmd id %d on unopened channel %u",
                 link->link_id, cmd->request_id, link->rx_channel);
        _send_channel_state(link, WendyComChannelState_error_tag,
                            WendyComChannelErrorReason_WENDY_COM_CHANNEL_ERROR_REASON_NOT_OPEN);
        return;
    }
    int client_id = channel->client_id;

    /* Command delegates select different response oneof members. Clear their
     * optional fields and callbacks before the selected delegate fills them. */
    WendyComMessage out;
    memset(&out, 0, sizeof out);
    out.which_msg = WendyComMessage_response_tag;
    WendyComResponse *resp = &out.msg.response;
    resp->request_id = cmd->request_id;
    resp->result = WendyComResult_WENDY_COM_RESULT_UNKNOWN_ERROR;

    ESP_LOGI(TAG, "link %d received cmd id %d", link->link_id, cmd->request_id);

    /* Only a routed authenticated device has an identity for peer methods.
     * A SensorLink session cannot use them. No device inherits management. */
    uint8_t peer[16];
    bool mesh = wcom_link_mesh_device(link->link_id, peer);
    if (link->permission != WCOM_LINK_PERMISSION_FULL &&
        !(mesh && (cmd->which_params == WendyComCommand_confirm_role_tag ||
                   cmd->which_params == WendyComCommand_mesh_topology_tag ||
                   cmd->which_params == WendyComCommand_mesh_topology_cancel_tag)) &&
        !((link->permission == WCOM_LINK_PERMISSION_SENSOR_ONLY ||
           link->permission == WCOM_LINK_PERMISSION_MESH_DEVICE) &&
          (cmd->which_params == WendyComCommand_ping_tag ||
           cmd->which_params == WendyComCommand_sensor_link_get_manifest_tag ||
           cmd->which_params == WendyComCommand_sensor_link_subscribe_tag ||
           cmd->which_params == WendyComCommand_sensor_link_unsubscribe_tag))) {
        resp->result = WendyComResult_WENDY_COM_RESULT_BAD_STATE;
        _send_message(link, &out);
        return;
    }

    /* Buffered commands on an existing network session must not survive a
     * physical identity reset, even if its reply or the host reboot is lost. */
    if (!wcom_link_is_local(link->link_id) && wendy_pki_reset_in_progress()) {
        resp->result = WendyComResult_WENDY_COM_RESULT_BAD_STATE;
        _send_message(link, &out);
        return;
    }

    // Network configuration is limited to Wi-Fi-only UPDATE payloads. The
    // application validates the completed protobuf before any flash write.
    // Enrollment, trust replacement, time bootstrap, and radio updates are physical-only.
    if (((cmd->which_params == WendyComCommand_conf_push_begin_tag &&
          cmd->params.conf_push_begin.mode != WendyComConfPushMode_WENDY_COM_CONF_PUSH_MODE_UPDATE) ||
         cmd->which_params == WendyComCommand_get_hosted_companion_tag ||
         cmd->which_params == WendyComCommand_hosted_companion_ota_begin_tag ||
         cmd->which_params == WendyComCommand_hosted_companion_ota_write_tag ||
         cmd->which_params == WendyComCommand_hosted_companion_ota_end_tag ||
         cmd->which_params == WendyComCommand_enrollment_challenge_tag ||
         cmd->which_params == WendyComCommand_enrollment_reset_tag ||
         cmd->which_params == WendyComCommand_sync_time_tag) &&
        !wcom_link_is_local(link->link_id)) {
        resp->result = WendyComResult_WENDY_COM_RESULT_BAD_STATE;
        _send_message(link, &out);
        return;
    }
    switch (cmd->which_params) {
    case WendyComCommand_mesh_topology_tag: {
        const struct wcom_net_delegate *net = wcom_cmd_net_delegate();
        const WendyComTopologyRequest *q = &cmd->params.mesh_topology;
        bool direct = q->which_scope == WendyComTopologyRequest_direct_tag;
        bool full = q->which_scope == WendyComTopologyRequest_full_tag;
        if (!net || !net->mesh_topology || !net->cancel_topology ||
            !((direct && mesh && q->scope.direct.collector_run) ||
              (full && (mesh || link->permission == WCOM_LINK_PERMISSION_FULL)))) {
            resp->result = WendyComResult_WENDY_COM_RESULT_BAD_STATE;
            break;
        }
        resp->result = net->mesh_topology(client_id, cmd->request_id, direct ? peer : NULL, q);
        if (!q->watch && resp->result == WendyComResult_WENDY_COM_RESULT_OK) {
            /* A deferred graph may itself depend on USB exchanges on this
             * link. Keep serving those and other multiplexed channels. */
            _start_recv_header(link);
            return;
        }
        break;
    }
    case WendyComCommand_mesh_topology_cancel_tag: {
        const struct wcom_net_delegate *net = wcom_cmd_net_delegate();
        if (!net || !net->cancel_topology) {
            resp->result = WendyComResult_WENDY_COM_RESULT_BAD_STATE;
            break;
        }
        net->cancel_topology(client_id, cmd->params.mesh_topology_cancel.request_id, false);
        resp->result = WendyComResult_WENDY_COM_RESULT_OK;
        break;
    }
    case WendyComCommand_confirm_role_tag: {
        const struct wcom_net_delegate *net = wcom_cmd_net_delegate();
        const wendy_mesh_roles_v1_ConfirmRoleRequest *q = &cmd->params.confirm_role;
        wcom_role_name role;
        if (!mesh || !net || !net->confirm_role || !q->run || !wcom_read_role(&q->role, role)) {
            resp->result = WendyComResult_WENDY_COM_RESULT_BAD_STATE;
            break;
        }
        resp->which_data = WendyComResponse_confirm_role_tag;
        resp->data.confirm_role.ready =
            net->confirm_role(role, q->run, &resp->data.confirm_role.established);
        resp->result = WendyComResult_WENDY_COM_RESULT_OK;
        break;
    }
    case WendyComCommand_net_topology_tag:
        resp->which_data = WendyComResponse_net_topology_tag;
        resp->result = wcom_cmd_net_topology(&cmd->params.net_topology, &resp->data.net_topology);
        break;
    case WendyComCommand_bluetooth_power_get_tag:
        resp->which_data = WendyComResponse_bluetooth_power_tag;
        resp->result = wcom_cmd_bluetooth_power_get(&resp->data.bluetooth_power);
        break;
    case WendyComCommand_bluetooth_power_set_tag:
        resp->which_data = WendyComResponse_bluetooth_power_tag;
        resp->result = cmd->params.bluetooth_power_set.has_config
                           ? wcom_cmd_bluetooth_power_set(&cmd->params.bluetooth_power_set.config,
                                                          &resp->data.bluetooth_power,
                                                          &link->bluetooth_power_reply_token)
                           : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
        break;
    case WendyComCommand_net_get_tag:
        resp->which_data = WendyComResponse_net_status_tag;
        resp->result = wcom_cmd_net_get(&resp->data.net_status);
        break;
    case WendyComCommand_net_set_tag:
        resp->which_data = WendyComResponse_net_status_tag;
        resp->result = cmd->params.net_set.has_config
                           ? wcom_cmd_net_set(&cmd->params.net_set.config, &resp->data.net_status,
                                              &link->net_reply_token)
                           : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
        break;
    case WendyComCommand_enrollment_challenge_tag:
        resp->which_data = WendyComResponse_enrollment_challenge_tag;
        resp->data.enrollment_challenge.usb_trust_supported = true;
        wendy_pki_builtin_trust(&resp->data.enrollment_challenge.builtin_roots_ready,
                               &resp->data.enrollment_challenge.builtin_tsa_roots_ready);
#if CONFIG_WENDY_PKI
        resp->data.enrollment_challenge.roughtime_supported = false;
#endif
        wcom_enrollment_capabilities(&resp->data.enrollment_challenge);
        wendy_conf_enrollment_identity(resp->data.enrollment_challenge.tenant_id,
                                      resp->data.enrollment_challenge.device_id);
        resp->result = wendy_pki_challenge(cmd->params.enrollment_challenge.status_only, resp->data.enrollment_challenge.nonce_hex,
                         &resp->data.enrollment_challenge.enrolled) == ESP_OK
            ? WendyComResult_WENDY_COM_RESULT_OK : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
        break;
    case WendyComCommand_enrollment_reset_tag:
        resp->result = wendy_pki_reset(cmd->params.enrollment_reset.expected_device_id,
                                     cmd->params.enrollment_reset.nonce_hex) == ESP_OK
            ? WendyComResult_WENDY_COM_RESULT_OK : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
        break;
    case WendyComCommand_sync_time_tag: {
        char server[_SYNC_TIME_SERVER_SIZE];
        resp->which_data = WendyComResponse_sync_time_tag;
        resp->result = _span_to_string(server_span, server, sizeof server) &&
                       wendy_pki_sync_time(server, data_span->data, data_span->size,
                                           &resp->data.sync_time.synchronized,
                                           &resp->data.sync_time.unix_seconds) == ESP_OK
            ? WendyComResult_WENDY_COM_RESULT_OK : WendyComResult_WENDY_COM_RESULT_BAD_STATE;
        break;
    }
    case WendyComCommand_ping_tag:
        resp->result = wcom_cmd_ping();
        resp->which_data = WendyComResponse_ping_tag;
        // tx_us is read last: only the encoding of this reply may follow it.
        resp->data.ping = (wendylite_v1_Ping){
            .has_rx_us = true, .rx_us = link->rx_us,
            .has_tx_us = true, .tx_us = (uint64_t)esp_timer_get_time(),
        };
        break;
    case WendyComCommand_reboot_tag:
        resp->result = wcom_cmd_reboot(
            cmd->params.reboot.has_app_auto_start ? cmd->params.reboot.app_auto_start : true,
            cmd->params.reboot.app_auto_start_delay);
        break;
    case WendyComCommand_app_push_begin_tag:
        resp->result = wcom_cmd_app_push_begin(client_id, cmd->params.app_push_begin.size,
                                               cmd->params.app_push_begin.app_type);
        break;
    case WendyComCommand_get_hosted_companion_tag:
        resp->which_data = WendyComResponse_hosted_companion_tag;
        resp->result = wcom_cmd_get_hosted_companion(&resp->data.hosted_companion);
        break;
    case WendyComCommand_hosted_companion_ota_begin_tag:
        resp->result = wcom_cmd_hosted_companion_ota_begin(client_id, cmd->params.hosted_companion_ota_begin.size);
        break;
    case WendyComCommand_hosted_companion_ota_write_tag:
        if (data_span->data)
            resp->result = wcom_cmd_hosted_companion_ota_write(client_id, cmd->params.hosted_companion_ota_write.offset,
                                                              data_span->data, data_span->size);
        break;
    case WendyComCommand_hosted_companion_ota_end_tag:
        resp->result = wcom_cmd_hosted_companion_ota_end(client_id);
        break;
    case WendyComCommand_app_push_data_tag:
        if (data_span->data)
            resp->result = wcom_cmd_app_push_data(client_id, cmd->params.app_push_data.offset,
                                                  data_span->data, data_span->size);
        else
            resp->result = WendyComResult_WENDY_COM_RESULT_UNKNOWN_ERROR;
        break;
    case WendyComCommand_app_push_end_tag:
        resp->result = wcom_cmd_app_push_end(client_id);
        break;
    case WendyComCommand_conf_push_begin_tag:
        resp->result = wcom_cmd_conf_push_begin(client_id, cmd->params.conf_push_begin.size,
                                                cmd->params.conf_push_begin.mode, !wcom_link_is_local(link->link_id));
        break;
    case WendyComCommand_conf_push_data_tag:
        if (data_span->data)
            resp->result = wcom_cmd_conf_push_data(client_id, cmd->params.conf_push_data.offset,
                                                   data_span->data, data_span->size);
        else
            resp->result = WendyComResult_WENDY_COM_RESULT_UNKNOWN_ERROR;
        break;
    case WendyComCommand_conf_push_end_tag:
        resp->result = wcom_cmd_conf_push_end(client_id);
        break;
    case WendyComCommand_app_start_tag:
        resp->result = wcom_cmd_app_start(client_id);
        break;
    case WendyComCommand_app_stop_tag:
        resp->result = wcom_cmd_app_stop(client_id);
        break;
    case WendyComCommand_get_device_identity_tag:
        resp->which_data = WendyComResponse_device_identity_tag;
        resp->result = wcom_cmd_get_device_identity(&resp->data.device_identity);
        break;
    case WendyComCommand_get_device_info_tag:
        resp->which_data = WendyComResponse_device_info_tag;
        resp->result = wcom_cmd_get_device_info(&resp->data.device_info);
        break;
    case WendyComCommand_get_build_info_tag:
        resp->which_data = WendyComResponse_build_info_tag;
        resp->result = wcom_cmd_get_build_info(&resp->data.build_info);
        break;
    case WendyComCommand_console_attach_tag:
        resp->result = wcom_cmd_console_attach(client_id,
                                               cmd->params.console_attach.event_id,
                                               cmd->params.console_attach.duration,
                                               cmd->params.console_attach.blocking);
        break;
    case WendyComCommand_console_detach_tag:
        resp->result = wcom_cmd_console_detach(client_id,
                                               cmd->params.console_detach.event_id);
        break;
    case WendyComCommand_sensor_link_get_manifest_tag:
        resp->which_data = WendyComResponse_sensor_link_manifest_tag;
        resp->result = wcom_cmd_sensor_link_get_manifest(&resp->data.sensor_link_manifest);
        break;
    case WendyComCommand_sensor_link_subscribe_tag: {
        enum wcom_sensor_link_result result = wcom_cmd_sensor_link_subscribe(client_id,
            cmd->params.sensor_link_subscribe.channel_id,
            cmd->params.sensor_link_subscribe.channel_id_count, _sensor_subscribe_done);
        if (result == WCOM_SENSOR_LINK_PENDING) {
            // RX for this link resumes when the deferred reply is sent.
            // Other links and queued sensor frames can keep progressing.
            link->pending_sensor_client = client_id;
            link->pending_sensor_request = cmd->request_id;
            return;
        }
        resp->result = wcom_cmd_sensor_link_result(result);
        break;
    }
    case WendyComCommand_sensor_link_unsubscribe_tag:
        resp->result = wcom_cmd_sensor_link_unsubscribe(client_id,
            cmd->params.sensor_link_unsubscribe.channel_id,
            cmd->params.sensor_link_unsubscribe.channel_id_count);
        break;
    default:
        ESP_LOGW(TAG, "link %d unknown cmd (which_params=%d)", link->link_id, cmd->which_params);
        resp->result = WendyComResult_WENDY_COM_RESULT_UNKNOWN_ERROR;
        break;
    }

    _send_message(link, &out);
    /* _send_message finishes both protobuf passes before returning, including
     * sizing/allocation/encoding failures. Async transport owns encoded bytes. */
    if (resp->which_data == WendyComResponse_net_topology_tag)
        wcom_cmd_net_topology_release(&resp->data.net_topology);
}

// Host -> device events carry no response, so every non-reply path must
// re-arm the header read itself: the other message kinds get it from
// _done_sending_msg when their reply finishes sending.
static void _process_event(struct _agent_link *link, const WendyComEvent *evt, const struct _span *data_span)
{
    /* Console stdin is an event, so command authorization alone is insufficient. */
    if (link->permission != WCOM_LINK_PERMISSION_FULL ||
        (!wcom_link_is_local(link->link_id) && wendy_pki_reset_in_progress())) {
        _start_recv_header(link);
        return;
    }
    struct _agent_channel *channel = _find_channel(link, link->rx_channel);
    if (!channel) {
        ESP_LOGW(TAG, "link %d event on unopened channel %u", link->link_id, link->rx_channel);
        _send_channel_state(link, WendyComChannelState_error_tag,
                            WendyComChannelErrorReason_WENDY_COM_CHANNEL_ERROR_REASON_NOT_OPEN);
        return;
    }

    if (evt->which_data == WendyComEvent_console_data_tag &&
        evt->data.console_data.io == WendyComConsoleIo_WENDY_COM_CONSOLE_IO_STANDARD_INPUT) {
        if (data_span->data)
            wcom_cmd_console_stdin_data(channel->client_id, data_span->data, data_span->size);
    } else {
        ESP_LOGW(TAG, "link %d unexpected event ignored (which_data=%d)",
                 link->link_id, evt->which_data);
    }
    _start_recv_header(link);
}

static void _process_message(struct _agent_link *link, const uint8_t *body, size_t size)
{
    struct _span data_span = {NULL, 0};
    struct _span server_span = {NULL, 0};
    WendyComMessage req = WendyComMessage_init_zero;
    // First identify the actual oneof members without pre-setting any
    // discriminator. Nanopb skips unknown members; seeding app_push_data here
    // would otherwise turn a future message/command into that known command.
    pb_istream_t stream = pb_istream_from_buffer(body, size);
    if (!pb_decode(&stream, WendyComMessage_fields, &req)) {
        ESP_LOGE(TAG, "link %d pb_decode: %s", link->link_id, PB_GET_ERROR(&stream));
        wcom_close(link->link_id);
        return;
    }

    // Pre-set only the identified upload oneof so nanopb captures the chunk
    // on the second pass without allocating storage for it.
    pb_size_t tag = req.which_msg == WendyComMessage_command_tag ? req.msg.command.which_params : 0;
    if (tag == WendyComCommand_app_push_data_tag || tag == WendyComCommand_conf_push_data_tag ||
        tag == WendyComCommand_hosted_companion_ota_write_tag) {
        req = (WendyComMessage)WendyComMessage_init_zero;
        req.which_msg = WendyComMessage_command_tag;
        req.msg.command.which_params = tag;
        pb_callback_t *payload;
        if (tag == WendyComCommand_app_push_data_tag)
            payload = &req.msg.command.params.app_push_data.data;
        else if (tag == WendyComCommand_conf_push_data_tag)
            payload = &req.msg.command.params.conf_push_data.data;
        else
            payload = &req.msg.command.params.hosted_companion_ota_write.data;
        payload->funcs.decode = _capture_span;
        payload->arg = &data_span;
        stream = pb_istream_from_buffer(body, size);
        if (!pb_decode_noinit(&stream, WendyComMessage_fields, &req)) {
            ESP_LOGE(TAG, "link %d pb_decode: %s", link->link_id, PB_GET_ERROR(&stream));
            wcom_close(link->link_id);
            return;
        }
    }

    // The server is captured as a span too, so that an oversized one gets an
    // error reply instead of failing the decode, which would close the link.
    if (req.which_msg == WendyComMessage_command_tag &&
        req.msg.command.which_params == WendyComCommand_sync_time_tag) {
        data_span = (struct _span){NULL, 0};
        req = (WendyComMessage)WendyComMessage_init_zero;
        req.which_msg = WendyComMessage_command_tag;
        req.msg.command.which_params = WendyComCommand_sync_time_tag;
        req.msg.command.params.sync_time.server.funcs.decode = _capture_span;
        req.msg.command.params.sync_time.server.arg = &server_span;
        req.msg.command.params.sync_time.response.funcs.decode = _capture_span;
        req.msg.command.params.sync_time.response.arg = &data_span;
        stream = pb_istream_from_buffer(body, size);
        if (!pb_decode_noinit(&stream, WendyComMessage_fields, &req)) {
            wcom_close(link->link_id);
            return;
        }
    }

    // Same limitation for an inbound console_data event (host -> device
    // stdin): decode again with the event path pre-set.
    if (req.which_msg == WendyComMessage_event_tag &&
        req.msg.event.which_data == WendyComEvent_console_data_tag) {
        data_span = (struct _span){NULL, 0};
        req = (WendyComMessage)WendyComMessage_init_zero;
        req.which_msg = WendyComMessage_event_tag;
        req.msg.event.which_data = WendyComEvent_console_data_tag;
        req.msg.event.data.console_data.data.funcs.decode = _capture_span;
        req.msg.event.data.console_data.data.arg = &data_span;
        stream = pb_istream_from_buffer(body, size);
        if (!pb_decode_noinit(&stream, WendyComMessage_fields, &req)) {
            ESP_LOGE(TAG, "link %d pb_decode: %s", link->link_id, PB_GET_ERROR(&stream));
            wcom_close(link->link_id);
            return;
        }
    }

    switch (req.which_msg) {
    case WendyComMessage_handshake_tag:
        _process_handshake(link, &req.msg.handshake);
        break;
    case WendyComMessage_command_tag:
        if (!link->handshake_done) {
            ESP_LOGE(TAG, "link %d command received before handshake", link->link_id);
            wcom_close(link->link_id);
            return;
        }
        _process_command(link, &req.msg.command, &data_span, &server_span);
        break;
    case WendyComMessage_service_tag:
        _process_service_message(link, &req.msg.service);
        break;
    case WendyComMessage_event_tag:
        if (!link->handshake_done) {
            ESP_LOGE(TAG, "link %d event received before handshake", link->link_id);
            wcom_close(link->link_id);
            return;
        }
        _process_event(link, &req.msg.event, &data_span);
        break;
    default:
        // The enclosing frame has already bounded and consumed this message.
        // Future message kinds (and known device-to-host kinds) do not change
        // session/channel state or prevent the next supported request.
        ESP_LOGW(TAG, "link %d unsupported message ignored (which_msg=%d)", link->link_id,
                 req.which_msg);
        _start_recv_header(link);
        break;
    }
}

static void _done_recv_body(int link_id, const struct wcom_rx_chunk *chunk, bool success)
{
    if (!success)
        return;
    struct _agent_link *link = _get_rx_chunk_link(chunk);
    assert(link);
    if (link_id != link->link_id)
        return;

#if CONFIG_WENDY_NET_USB
    if (link->header.category == WCOM_USB_CATEGORY) {
        size_t size = wcom_usb_exchange(link_id, chunk->data, chunk->size);
        _start_sending_msg(link, chunk->data, size, WCOM_USB_CATEGORY);
        return;
    }
#endif
    _process_message(link, chunk->data, chunk->size);
}

static void _discard_body(struct _agent_link *link);

static void _done_discard_body(int link_id, const struct wcom_rx_chunk *chunk, bool success)
{
    if (!success)
        return;
    struct _agent_link *link = _get_rx_chunk_link(chunk);
    assert(link);
    if (link_id != link->link_id)
        return;
    link->discard_remaining -= chunk->size;
    _discard_body(link);
}

static void _discard_body(struct _agent_link *link)
{
    if (!link->discard_remaining) {
        _start_recv_header(link);
        return;
    }
    // A future category still uses this version's length framing. Drain it
    // in fixed-size chunks rather than charging an unknown body to the link's
    // protocol allocation budget or interpreting it as WendyCom protobuf.
    link->rx_chunk.data = link->static_buf;
    link->rx_chunk.size = link->discard_remaining < sizeof(link->static_buf)
                              ? link->discard_remaining
                              : sizeof(link->static_buf);
    link->rx_chunk.done_handler = _done_discard_body;
    link->rx_chunk.next = NULL;
    wcom_recv(link->link_id, &link->rx_chunk);
}

static void _start_recv_body(struct _agent_link *link)
{
    size_t body_size = ntohs(link->header.body_size);
    bool mesh = false;
#if CONFIG_WENDY_NET_USB
    mesh = link->header.category == WCOM_USB_CATEGORY && !link->rx_channel &&
           link->handshake_done && wcom_link_is_local(link->link_id);
    if (mesh && body_size > WCOM_USB_BODY) {
        wcom_close(link->link_id);
        return;
    }
#endif
    if (link->header.category != 0 && !mesh) {
        link->discard_remaining = body_size;
        _discard_body(link);
        return;
    }
    if (body_size == 0) {
        // an empty body is not a valid WendyComMessage
        ESP_LOGE(TAG, "link %d empty message body", link->link_id);
        wcom_close(link->link_id);
        return;
    }
    link->rx_chunk.data = _get_buffer(link, mesh ? WCOM_USB_BODY : body_size);
    if (!link->rx_chunk.data) {
        wcom_close(link->link_id);
        return;
    }
    link->rx_chunk.size = body_size;
    link->rx_chunk.done_handler = _done_recv_body;
    link->rx_chunk.next = NULL;
    wcom_recv(link->link_id, &link->rx_chunk);
}

static void _done_recv_header(int link_id, const struct wcom_rx_chunk *chunk, bool success)
{
    uint64_t rx_us = (uint64_t)esp_timer_get_time();
    if (!success)
        return;
    struct _agent_link *link = _get_rx_chunk_link(chunk);
    assert(link);
    if (link_id != link->link_id)
        return;
    link->rx_us = rx_us;

    if (link->header.magic != WCOM_AGENT_MSG_MAGIC ||
        link->header.version != WCOM_AGENT_MSG_VERSION) {
        ESP_LOGE(TAG, "invalid message header received on link %d", link->link_id);
        wcom_close(link_id);
        return;
    }

    link->rx_channel = link->header.channel;

    _start_recv_body(link);
}

static void _start_recv_header(struct _agent_link *link)
{
    link->rx_chunk.data = &link->header;
    link->rx_chunk.size = sizeof(link->header);
    link->rx_chunk.done_handler = _done_recv_header;
    link->rx_chunk.next = NULL;
    wcom_recv(link->link_id, &link->rx_chunk);
}

static void _on_link_state_changed(
    struct wcom_state_change_handler *handler,
    int link_id,
    enum wcom_link_state state)
{
    ESP_LOGI(TAG, "link %d state -> %s", link_id, wcom_link_state_to_str(state));

    if (state == WCOM_LINK_STATE_CONNECTED) {
        for (int i = 0; i < WCOM_LINK_COUNT; i++) {
            struct _agent_link *ch = &_links[i];
            if (ch->link_id == 0) {
                ch->link_id = link_id;
                ch->permission = wcom_link_get_permission(link_id);
                (void)wcom_link_get_buffer_allocator(link_id, &ch->buffer_allocator);
                ch->handshake_done = false;
                ch->discard_remaining = 0;
                ch->net_reply_token = 0;
                ch->bluetooth_power_reply_token = 0;
                ch->pending_sensor_client = 0;
                ch->rx_channel = 0;
                for (int i = 0; i < _CHANNELS_PER_LINK_COUNT; i++) {
                    ch->channels[i].client_id = 0;
                    ch->channels[i].channel = -1;
                }
                ch->channels[0].client_id = _generate_client_id(i, 0);
                ch->channels[0].channel = 0;
                _start_recv_header(ch);
                return;
            }
        }
    } else {
        for (int i = 0; i < WCOM_LINK_COUNT; i++) {
            struct _agent_link *link = &_links[i];
            if (link->link_id == link_id) {
#if CONFIG_WENDY_NET_USB
                wcom_usb_disconnect(link_id);
#endif
                uint32_t token = link->net_reply_token;
                link->net_reply_token = 0;
                if (token)
                    wcom_cmd_net_reply_complete(token);
                token = link->bluetooth_power_reply_token;
                link->bluetooth_power_reply_token = 0;
                if (token)
                    wcom_cmd_bluetooth_power_reply_complete(token);
                link->pending_sensor_client = 0;
                for (int j = 0; j < _CHANNELS_PER_LINK_COUNT; j++) {
                    if (link->channels[j].client_id != 0) {
                        wcom_cmd_client_disconnected(link->channels[j].client_id);
                    }
                    link->channels[j].client_id = 0;
                    link->channels[j].channel = -1;
                }
                link->handshake_done = false;
                link->link_id = 0;
                link->permission = WCOM_LINK_PERMISSION_NONE;
                _free_dynamic_buffer(link);
                link->buffer_allocator = (struct wcom_link_buffer_allocator){0};
                return;
            }
        }
    }
}

static void _add_state_handler(struct wcom_operation *op)
{
    static struct wcom_state_change_handler state_handler = {
        .func = _on_link_state_changed,
    };
    wcom_add_state_change_handler(&state_handler);
}


//--- public functions ---//

void wcom_agent_init(void)
{
    static struct wcom_operation add_handler_op = {
        .func = _add_state_handler,
    };
    wcom_core_exec(&add_handler_op);
}

int wcom_get_link_id(int client_id)
{
    struct _client_ref ref = _get_client_ref(client_id);
    if (!ref.link)
        return -1;
    return ref.link->link_id;
}

int wcom_get_channel(int client_id)
{
    struct _client_ref ref = _get_client_ref(client_id);
    if (!ref.channel)
        return -1;
    return (int)ref.channel->channel;
}
