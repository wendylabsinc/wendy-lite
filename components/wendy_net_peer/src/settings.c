#include "settings.h"
#include "espnow_carrier.h"
#include "wendy_net_espnow_hosted.h"
#include "topology_record.h"
#include "wendy_net_roles.h"
#include "mesh_topology_rpc.h"
#if CONFIG_WENDY_NET_BLE
#include "wendy_ble_mesh.h"
#endif
#include "settings_apply.h"
#include "wendy_net_profile.h"
#include "wendy_com_cmd.h"
#include "esp_heap_caps.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "esp_log.h"
#include "esp_timer.h"
#include <stdatomic.h>
#include <pthread.h>
#include <string.h>

#ifndef CONFIG_WENDY_NET_BLE
#define CONFIG_WENDY_NET_BLE 0
#endif
#ifndef CONFIG_WENDY_WIFI_ENABLED
#define CONFIG_WENDY_WIFI_ENABLED 0
#endif
#ifndef CONFIG_BT_NIMBLE_EXT_ADV_V2
#define CONFIG_BT_NIMBLE_EXT_ADV_V2 0
#endif
#if CONFIG_BT_NIMBLE_EXT_ADV_V2 && (CONFIG_IDF_TARGET_ESP32C5 || CONFIG_IDF_TARGET_ESP32C6)
#define CODED_PROFILES_SUPPORTED 1
#else
#define CODED_PROFILES_SUPPORTED 0
#endif
#ifndef CONFIG_WENDY_NET_BLE_CHANNELS
#define CONFIG_WENDY_NET_BLE_CHANNELS 1
#endif
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static bool loaded, have_saved_policy;
static bool boot_selected, boot_ble, boot_wifi;
static unsigned boot_profile;
static atomic_bool restarting, restart_ready, awaiting_reply;
static struct wnsa apply;
static atomic_uint receipt;
static WendyComNetConfig saved;
/* Own explicit management settings only. Peer material is never persisted. */
struct record {
    uint32_t magic, flags, links, ble, wifi, nan;
};
struct record4 {
    struct record base;
    uint32_t wifi_outgoing, ble_outgoing, espnow_outgoing, espnow_max;
};
#define SETTINGS_MAGIC UINT32_C(0x574e5301)
static bool psram(void)
{
    return heap_caps_get_total_size(MALLOC_CAP_SPIRAM) > 0;
}
static bool same_base(const WendyComNetConfig *a, const WendyComNetConfig *b)
{
    return a->enabled == b->enabled && a->ble == b->ble && a->nan == b->nan &&
           a->infrastructure_wifi == b->infrastructure_wifi && a->max_links == b->max_links &&
           a->ble_links == b->ble_links && a->wifi_links == b->wifi_links &&
           a->nan_links == b->nan_links &&
           a->wifi_limits.outgoing == b->wifi_limits.outgoing &&
           a->ble_limits.outgoing == b->ble_limits.outgoing &&
           a->ble_profile == b->ble_profile;
}
static bool apply_espnow_only;
static bool same_espnow(const WendyComNetConfig *a, const WendyComNetConfig *b)
{
    return a->espnow == b->espnow && a->espnow_channel == b->espnow_channel &&
           a->espnow_limits.outgoing == b->espnow_limits.outgoing &&
           a->espnow_limits.max == b->espnow_limits.max && a->espnow_rate == b->espnow_rate;
}
static unsigned smaller(unsigned a, unsigned b)
{
    return a < b ? a : b;
}

static WendyComNetLinkLimits pair(unsigned outgoing, unsigned max)
{
    return (WendyComNetLinkLimits){.has_outgoing = true, .outgoing = outgoing,
                                   .has_max = true, .max = max};
}

/* Old Go clients can echo unknown new fields alongside an edited legacy
 * projection. Only an actual change to a projection is a legacy write. */
static esp_err_t resolve_limits(WendyComNetLinkLimits *requested, bool *present,
                                bool supported, unsigned ceiling, WendyComNetLinkLimits prior,
                                unsigned legacy, unsigned previous_legacy, bool legacy_outgoing)
{
    if (*present && !supported)
        return ESP_ERR_NOT_SUPPORTED;
    WendyComNetLinkLimits result = prior;
    if (*present && requested->has_outgoing)
        result.outgoing = requested->outgoing;
    if (*present && requested->has_max)
        result.max = requested->max;
    if (legacy != previous_legacy && legacy != 0) {
        if (result.outgoing != prior.outgoing || result.max != prior.max)
            return ESP_ERR_INVALID_ARG;
        result.outgoing = legacy;
        if (!legacy_outgoing)
            result.max = legacy;
    }
    if (!result.max || result.max > ceiling || result.outgoing > result.max)
        return ESP_ERR_INVALID_ARG;
    *requested = result;
    *present = supported;
    return ESP_OK;
}

static esp_err_t normalize(WendyComNetConfig *c, const WendyComNetConfig *previous, bool legacy_record)
{
    if (c->has_ethernet || c->has_ethernet_limits)
        return ESP_ERR_NOT_SUPPORTED;
    if ((unsigned)c->ble_profile > WendyComBleProfile_WENDY_COM_BLE_CODED_S8 ||
        (c->ble_profile && !CODED_PROFILES_SUPPORTED))
        return ESP_ERR_NOT_SUPPORTED;
    c->has_espnow = c->has_espnow_channel = c->has_espnow_links = true;
    c->has_espnow_rate = true;
    if (!c->espnow_rate)
        c->espnow_rate = WendyComEspnowRate_WENDY_COM_ESPNOW_RATE_12_MBPS;
    if (!wn_espnow_rate_valid(c->espnow_rate))
        return ESP_ERR_INVALID_ARG;
    if (!c->espnow_channel)
        c->espnow_channel = 1;
    if (c->espnow_channel > 14)
        return ESP_ERR_INVALID_ARG;
    bool espnow_supported = wn_espnow_supported();
    if (c->espnow && !espnow_supported)
        return ESP_ERR_NOT_SUPPORTED;

    const unsigned capacity = WENDY_NET_NON_TRANSIT ? 1 : CONFIG_WENDY_NET_MAX_LINKS;
    unsigned old_capacity = c->max_links ? c->max_links : capacity;
    unsigned ble_capacity = smaller(capacity, CONFIG_WENDY_NET_BLE_CHANNELS);
    if (old_capacity > capacity || (!legacy_record && old_capacity != capacity) ||
        c->wifi_links > capacity || c->ble_links > ble_capacity || c->nan_links > 1 ||
        c->has_nan_limits)
        return ESP_ERR_INVALID_ARG;

    bool has_psram = psram();
    unsigned wifi_max = has_psram ? smaller(4, capacity) : capacity;
    WendyComNetLinkLimits wifi = pair(has_psram ? smaller(2, wifi_max) : wifi_max, wifi_max);
    WendyComNetLinkLimits ble = pair(smaller(2, ble_capacity), ble_capacity);
    WendyComNetLinkLimits esp = pair(smaller(2, capacity), smaller(3, capacity));
    if (legacy_record) {
        unsigned old_wifi = smaller(c->wifi_links ? c->wifi_links : old_capacity, old_capacity);
        unsigned old_ble = smaller(c->ble_links ? c->ble_links : ble_capacity, old_capacity);
        wifi = pair(old_wifi, old_wifi);
        ble = pair(old_ble, old_ble);
        esp = pair(smaller(c->espnow_links ? c->espnow_links : 3, old_capacity), old_capacity);
    }
    esp_err_t result = resolve_limits(&c->wifi_limits, &c->has_wifi_limits, CONFIG_WENDY_WIFI_ENABLED,
                                      capacity, previous ? previous->wifi_limits : wifi, c->wifi_links,
                                      previous ? previous->wifi_links : c->wifi_links, false);
    if (result != ESP_OK)
        return result;
    result = resolve_limits(&c->ble_limits, &c->has_ble_limits, CONFIG_WENDY_NET_BLE,
                            ble_capacity, previous ? previous->ble_limits : ble, c->ble_links,
                            previous ? previous->ble_links : c->ble_links, false);
    if (result != ESP_OK)
        return result;
    result = resolve_limits(&c->espnow_limits, &c->has_espnow_limits, espnow_supported, capacity,
                            previous ? previous->espnow_limits : esp, c->espnow_links,
                            previous ? previous->espnow_links : c->espnow_links, true);
    if (result != ESP_OK)
        return result;
    c->max_links = capacity;
    c->wifi_links = c->wifi_limits.max;
    c->ble_links = c->ble_limits.max;
    c->nan_links = 1;
    c->espnow_links = c->espnow_limits.outgoing;
    if (WENDY_NET_NON_TRANSIT &&
        (c->max_links != 1 || c->ble_links > 1 || c->wifi_links > 1 || c->nan_links > 1 ||
         (unsigned)c->ble + (unsigned)c->infrastructure_wifi + (unsigned)c->nan + (unsigned)c->espnow > 1))
        return ESP_ERR_NOT_SUPPORTED;
    if ((c->ble && !CONFIG_WENDY_NET_BLE) || c->nan ||
        (c->infrastructure_wifi && !CONFIG_WENDY_WIFI_ENABLED))
        return ESP_ERR_NOT_SUPPORTED;
#if !CONFIG_WENDY_NET_USB
    if (c->enabled && !c->ble && !c->infrastructure_wifi && !c->espnow)
        return ESP_ERR_INVALID_ARG;
#endif
    return ESP_OK;
}
WendyComNetConfig wn_settings_get(void)
{
    pthread_mutex_lock(&lock);
    WendyComNetConfig c = saved;
    pthread_mutex_unlock(&lock);
    return c;
}
static WendyComResult get(WendyComNetStatus *status)
{
    *status = (WendyComNetStatus)WendyComNetStatus_init_zero;
    status->has_desired = true;
    status->desired = wn_settings_get();
    status->ble_supported = CONFIG_WENDY_NET_BLE;
    status->has_espnow_supported = true;
    status->espnow_supported = wn_espnow_supported();
    status->ble_profiles_supported =
        CONFIG_WENDY_NET_BLE ? (CODED_PROFILES_SUPPORTED ? 7u : 1u) : 0u;
    status->wifi_supported = CONFIG_WENDY_WIFI_ENABLED;
    /* NAN runtime has not joined the two-task driver in this delivery. */
    status->nan_supported = false;
    status->psram = psram();
    status->restarting = wn_settings_restarting();
    wn_peer_runtime_status(status);
    return WendyComResult_WENDY_COM_RESULT_OK;
}
esp_err_t wendy_net_peer_get_status(WendyComNetStatus *status)
{
    if (!status)
        return ESP_ERR_INVALID_ARG;
    return get(status) == WendyComResult_WENDY_COM_RESULT_OK ? ESP_OK : ESP_FAIL;
}
static WendyComResult topology(const WendyComNetTopologyParams *params,
                               WendyComNetTopologyPage *page)
{
    page->has_status = true;
    get(&page->status);
    return wn_peer_topology(params, page);
}
static void reply_complete(uint32_t token)
{
    unsigned expected = token << 1;
    (void)atomic_compare_exchange_strong_explicit(&receipt, &expected, expected | 1u,
                                                  memory_order_release, memory_order_relaxed);
}
static WendyComResult set(const WendyComNetConfig *input, WendyComNetStatus *status,
                          uint32_t *token)
{
    *token = 0;
    WendyComNetConfig config = *input;
    get(status);
    if (!config.has_espnow)
        config.espnow = status->desired.espnow;
    if (!config.has_espnow_channel)
        config.espnow_channel = status->desired.espnow_channel;
    if (!config.has_espnow_links)
        config.espnow_links = status->desired.espnow_links;
    if (!config.has_espnow_rate)
        config.espnow_rate = status->desired.espnow_rate;
    WendyComResult rejected = WendyComResult_WENDY_COM_RESULT_OK;
    if (config.infrastructure_wifi && !status->wifi_supported)
        rejected = WendyComResult_WENDY_COM_RESULT_NET_NO_WIFI;
    else if (config.ble && !status->ble_supported)
        rejected = WendyComResult_WENDY_COM_RESULT_NET_NO_BLE;
    else if ((unsigned)config.ble_profile > WendyComBleProfile_WENDY_COM_BLE_CODED_S8 ||
             (config.ble_profile && !CODED_PROFILES_SUPPORTED))
        rejected = WendyComResult_WENDY_COM_RESULT_NET_BLE_PROFILE_UNSUPPORTED;
    else if (config.espnow && !status->espnow_supported)
        rejected = WendyComResult_WENDY_COM_RESULT_NET_NO_ESPNOW;
    else if (config.nan)
        rejected = WendyComResult_WENDY_COM_RESULT_NET_NO_NAN;
    else if (WENDY_NET_NON_TRANSIT &&
             (config.max_links > 1 || config.ble_links > 1 || config.wifi_links > 1 ||
              config.nan_links > 1 ||
              (unsigned)config.ble + (unsigned)config.infrastructure_wifi + (unsigned)config.espnow > 1))
        rejected = WendyComResult_WENDY_COM_RESULT_NET_ONE_CARRIER_ONLY;
    if (rejected != WendyComResult_WENDY_COM_RESULT_OK) {
        status->error_code = ESP_ERR_NOT_SUPPORTED;
        return rejected;
    }
    pthread_mutex_lock(&lock);
    esp_err_t result = normalize(&config, &saved, false);
    if (result != ESP_OK) {
        pthread_mutex_unlock(&lock);
        status->error_code = (uint32_t)result;
        return WendyComResult_WENDY_COM_RESULT_BAD_STATE;
    }
    if (apply.token || atomic_load(&restarting)) {
        pthread_mutex_unlock(&lock);
        get(status);
        return WendyComResult_WENDY_COM_RESULT_BUSY;
    }
    bool unchanged_base = same_base(&config, &saved);
    bool changed = !unchanged_base || !same_espnow(&config, &saved);
    if (changed || !have_saved_policy) {
        struct record4 r = {
            .base = {
                .magic = SETTINGS_MAGIC,
                .flags = (config.enabled ? 1u : 0) | (config.ble ? 2u : 0) |
                         (config.infrastructure_wifi ? 4u : 0) | ((unsigned)config.ble_profile << 4) |
                         (config.espnow ? 64u : 0u) | (config.espnow_channel << 8) |
                         ((uint32_t)config.espnow_rate << 14),
                .links = config.max_links, .ble = config.ble_links,
                .wifi = config.wifi_links, .nan = config.nan_links,
            },
            .wifi_outgoing = config.wifi_limits.outgoing, .ble_outgoing = config.ble_limits.outgoing,
            .espnow_outgoing = config.espnow_limits.outgoing, .espnow_max = config.espnow_limits.max,
        };
        nvs_handle_t h;
        result = nvs_open_from_partition("wendy_pki", "net-settings", NVS_READWRITE, &h);
        if (result == ESP_OK) {
            result = nvs_set_blob(h, "config4", &r, sizeof r);
            if (result == ESP_OK)
                result = nvs_commit(h);
            nvs_close(h);
        }
        if (result == ESP_OK)
            have_saved_policy = true;
        if (result == ESP_OK && changed) {
            apply_espnow_only = unchanged_base;
            saved = config;
            atomic_store(&restarting,
                         boot_selected &&
                             (config.ble != boot_ble || config.infrastructure_wifi != boot_wifi ||
                              (unsigned)config.ble_profile != boot_profile));
            *token = wnsa_begin(&apply, esp_timer_get_time());
            atomic_store(&receipt, *token << 1);
            atomic_store(&awaiting_reply, true);
        }
    }
    pthread_mutex_unlock(&lock);
    get(status);
    status->error_code = (uint32_t)result;
    if (result != ESP_OK)
        return WendyComResult_WENDY_COM_RESULT_UNKNOWN_ERROR;
    return wn_settings_restarting() ? WendyComResult_WENDY_COM_RESULT_APPLIED_RESTARTING
                                    : WendyComResult_WENDY_COM_RESULT_OK;
}
void wn_settings_poll(bool network_drained)
{
    /* The higher-priority actor must never wait behind a management NVS write. */
    if (pthread_mutex_trylock(&lock))
        return;
    int64_t now = esp_timer_get_time();
    if (apply.token &&
        atomic_load_explicit(&receipt, memory_order_acquire) == ((apply.token << 1) | 1u))
        wnsa_reply(&apply, apply.token, now);
    bool live = apply_espnow_only;
    bool ready = wnsa_poll(&apply, now, network_drained);
    if (ready) {
        atomic_store(&receipt, 0);
        atomic_store(&awaiting_reply, false);
        atomic_store(&restart_ready, atomic_load(&restarting));
    }
    pthread_mutex_unlock(&lock);
    if (ready && !live)
        wn_peer_configuration_changed();
}
bool wn_settings_pending(void)
{
    return atomic_load(&awaiting_reply);
}
bool wn_settings_restarting(void)
{
    return atomic_load(&restarting);
}
bool wn_settings_restart_due(void)
{
    return atomic_load(&restart_ready);
}
/* A missing record uses the firmware defaults. An unreadable or incompatible
 * record must not silently enable participation. */
static esp_err_t load_saved(WendyComNetConfig *config)
{
    nvs_handle_t h;
    esp_err_t result = nvs_open_from_partition("wendy_pki", "net-settings", NVS_READONLY, &h);
    if (result != ESP_OK)
        return result;
    struct record4 current = {0};
    size_t size = sizeof current;
    result = nvs_get_blob(h, "config4", &current, &size);
    bool modern = result == ESP_OK;
    struct record r = current.base;
    unsigned valid_flags = 0x7ff7fu;
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        size = sizeof r;
        result = nvs_get_blob(h, "config3", &r, &size);
    }
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        size = sizeof r;
        valid_flags = 0x3f7fu;
        result = nvs_get_blob(h, "config2", &r, &size);
    }
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        size = sizeof r;
        valid_flags = 0x3fu;
        result = nvs_get_blob(h, "config", &r, &size);
    }
    nvs_close(h);
    if (result != ESP_OK)
        return result;
    if (size != (modern ? sizeof current : sizeof r) || r.magic != SETTINGS_MAGIC ||
        (r.flags & ~valid_flags) || r.links > CONFIG_WENDY_NET_MAX_LINKS ||
        r.ble > CONFIG_WENDY_NET_BLE_CHANNELS || r.wifi > CONFIG_WENDY_NET_MAX_LINKS || r.nan > 1 ||
        (modern && (current.wifi_outgoing > r.wifi || current.ble_outgoing > r.ble ||
                    !current.espnow_max || current.espnow_max > CONFIG_WENDY_NET_MAX_LINKS ||
                    current.espnow_outgoing > current.espnow_max)))
        return ESP_ERR_INVALID_ARG;

    WendyComNetConfig c = {.enabled = (r.flags & 1) != 0,
                           .ble = (r.flags & 2) != 0,
                           .infrastructure_wifi = (r.flags & 4) != 0,
                           .nan = (r.flags & 8) != 0,
                           .ble_profile = (WendyComBleProfile)((r.flags >> 4) & 3u),
                           .max_links = r.links,
                           .ble_links = r.ble,
                           .wifi_links = r.wifi,
                           .nan_links = r.nan,
                           .espnow = (r.flags & 64u) != 0,
                           .espnow_channel = (r.flags >> 8) & 15u,
                           .espnow_links = (r.flags >> 12) & 3u,
                           .espnow_rate = (r.flags >> 14) & 31u};
    if (modern) {
        c.has_wifi_limits = CONFIG_WENDY_WIFI_ENABLED;
        c.wifi_limits = pair(current.wifi_outgoing, r.wifi);
        c.has_ble_limits = CONFIG_WENDY_NET_BLE;
        c.ble_limits = pair(current.ble_outgoing, r.ble);
        c.has_espnow_limits = wn_espnow_supported();
        c.espnow_limits = pair(current.espnow_outgoing, current.espnow_max);
    }
    result = normalize(&c, NULL, !modern);
    if (result == ESP_OK)
        *config = c;
    return result;
}

esp_err_t wn_settings_init(void)
{
    esp_err_t ready = nvs_flash_init_partition("wendy_pki");
    if (ready != ESP_OK)
        return ready;
    pthread_mutex_lock(&lock);
    if (!loaded) {
        saved = (WendyComNetConfig){
            .ble = CONFIG_WENDY_NET_BLE && (!WENDY_NET_NON_TRANSIT || !CONFIG_WENDY_WIFI_ENABLED),
            .infrastructure_wifi = CONFIG_WENDY_WIFI_ENABLED,
            .espnow = !WENDY_NET_NON_TRANSIT && wn_espnow_supported(),
        };
        saved.enabled = saved.ble || saved.infrastructure_wifi || saved.espnow;
        (void)normalize(&saved, NULL, false);
        ready = load_saved(&saved);
        have_saved_policy = ready == ESP_OK;
        if (ready != ESP_OK && ready != ESP_ERR_NVS_NOT_FOUND) {
            saved.enabled = false;
            ESP_LOGW("net-settings", "saved policy unavailable (%d); mesh starts disabled", ready);
        }
        static const struct wcom_net_delegate delegate = {
            .get = get,
            .set = set,
            .reply_complete = reply_complete,
            .confirm_role = wn_role_confirm,
            .mesh_topology = wn_topology_request,
            .cancel_topology = wn_topology_cancel,
            .topology = topology,
            .topology_release = wnt_page_release,
        };
        (void)wn_role_observe_os(WN_TOPOLOGY_ROLE);
        wcom_cmd_set_net_delegate(&delegate);
        loaded = true;
    }
    pthread_mutex_unlock(&lock);
    return ESP_OK;
}
esp_err_t wendy_net_peer_boot_radios(bool *ble, bool *wifi)
{
    if (!ble || !wifi)
        return ESP_ERR_INVALID_ARG;
    esp_err_t result = wn_settings_init();
    if (result != ESP_OK)
        return result;
    pthread_mutex_lock(&lock);
    boot_ble = saved.ble;
    boot_wifi = saved.infrastructure_wifi;
    boot_selected = true;
    boot_profile = (unsigned)saved.ble_profile;
#if CONFIG_WENDY_NET_BLE
    wble_mesh_set_profile(boot_profile);
#endif
    *ble = boot_ble;
    /* Management Wi-Fi is independent of its mesh carrier setting. */
    *wifi = CONFIG_WENDY_WIFI_ENABLED;
    pthread_mutex_unlock(&lock);
    return ESP_OK;
}

bool wn_settings_try_espnow(WendyComNetConfig *config)
{
    if (pthread_mutex_trylock(&lock))
        return false;
    bool ready = !apply.token && !atomic_load(&restarting);
    if (ready) {
        config->espnow = saved.espnow;
        config->espnow_channel = saved.espnow_channel;
        config->espnow_links = saved.espnow_links;
        config->espnow_limits = saved.espnow_limits;
        config->has_espnow_limits = saved.has_espnow_limits;
        config->espnow_rate = saved.espnow_rate;
    }
    pthread_mutex_unlock(&lock);
    return ready;
}
