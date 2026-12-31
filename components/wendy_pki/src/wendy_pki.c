#include "cJSON.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "wendy_conf.h"
#include "wendy_cert_bundle.h"
#include "wendy_pki_internal.h"
#include "wendy_pki_der_cache.h"
#include "wendy_peer_identity.h"
#if CONFIG_WENDY_NET_PEER
#include "wendy_pki_native_prepare.h"
#endif
#if (CONFIG_WENDY_NET_PEER && CONFIG_MBEDTLS_SSL_TLS1_3_SIG_MLDSA65) || defined(WENDY_PKI_PEER_CA_HOST_TEST)
#define PKI_REFRESH_PEER_CAS 1
#include <mbedtls/base64.h>
#endif
#if CONFIG_WENDY_NET_PEER
#include "http_parser.h"
#endif
#if CONFIG_WENDY_NET_PEER
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#endif
#include <unistd.h>
#if CONFIG_WENDY_NET_PEER
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netdb.h>
#endif
#include "wendy_pki_verify.h"
#include "wendy_pki_operator.h"
#include "wendy_net_alloc.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <mbedtls/pk.h>
#include "wendy_pki_crypto.h"
#include "wendy_pki_clock_observation.h"
#include <mbedtls/x509_csr.h>

static const char *TAG = "wendy_pki";
/* Share the preferred receive capacity for device and operator handshakes.
 * It is an optional allocation: mandatory trust snapshots take precedence.
 * TLS record and handshake limits remain independently configured. */
#define NATIVE_TLS_INPUT_RESERVE PKI_TLS_INPUT_RESERVE
/* Shared signed-time anchor for this boot. A verified nonce-bound reply sets
 * it under identity_lock. The saved NVS floor is a separate bootstrap bound. */
static time_t verified_time_seconds;
static int64_t verified_time_monotonic_us;
static uint64_t verified_time_generation;
static struct wendy_pki_certificate_time lan_certificate_clock;

/* Called under identity_lock after applying a verified reply. Keep the raw
 * proof for freshness checks. A delayed reply can refresh that proof while
 * the LAN clock continues from its earlier anchor. */
static void record_verified_time(time_t when, uint64_t generation)
{
    int64_t received_us = esp_timer_get_time();
    verified_time_seconds = when;
    verified_time_monotonic_us = received_us;
    verified_time_generation = generation;

    time_t lan_now = wendy_pki_certificate_now(&lan_certificate_clock, received_us, 0);
    if (!lan_certificate_clock.seconds || lan_certificate_clock.generation != generation ||
        (lan_now > 0 && when > lan_now)) {
        lan_certificate_clock = (struct wendy_pki_certificate_time){
            .seconds = when,
            .monotonic_us = received_us,
            .generation = generation,
        };
    }
    wendy_pki_certificate_mark_certain(generation);
    pki_clock_observation_publish_proof(generation, when, received_us);
}

static bool verified_time_is_recent(void)
{
    int64_t age = esp_timer_get_time() - verified_time_monotonic_us;
    return verified_time_seconds > 0 && age >= 0 && age < INT64_C(300000000) &&
           wendy_conf_snapshot_current(verified_time_generation);
}

/* Wendy Net can use this certificate clock before signed time is available. */
static struct wendy_pki_certificate_time mesh_certificate_clock;
static uint64_t mesh_certificate_generation;

/* A direct LAN certificate check only needs the verified clock for this boot
 * and enrollment. The monotonic timer advances it between signed replies. */
static bool native_accept_clock_ready(bool direct_lan, struct wendy_pki_certificate_time *clock)
{
    if (!direct_lan)
        return verified_time_is_recent();
    *clock = lan_certificate_clock;
    return wendy_pki_certificate_now(clock, esp_timer_get_time(), 0) > 0 &&
           wendy_conf_snapshot_current(clock->generation);
}

static void select_peer_device_roots(const WendyConfEnrollment *cfg,
                                     struct wendy_conf_enrollment_data *data)
{
    /* A mesh trust update is independent of the original provisioning source. */
    if (!cfg->provision_trust && !data->device_roots.size)
        data->device_roots = (struct wendy_conf_span){wendy_pki_device_roots_start, ROOT_SIZE(device)};
}

#if CONFIG_WENDY_NET_PEER
/* Under identity_lock. Cache only a complete successful bundle-policy check;
 * every call hashes its exact bytes and binds the configuration generation.
 * TLS still parses/verifies its selected path and session dates each time. */
static struct {
    uint8_t hash[32];
    uint64_t generation;
    bool valid;
} checked_device_roots;
static bool device_roots_checked(const struct wendy_conf_enrollment_data *data, uint8_t hash[32])
{
    return data->device_roots.data && data->device_roots.size &&
           !wendy_pki_sha256(data->device_roots.data, data->device_roots.size, hash) &&
           checked_device_roots.valid && checked_device_roots.generation == data->generation &&
           !memcmp(hash, checked_device_roots.hash, 32);
}
static int check_device_roots(const struct wendy_conf_enrollment_data *data)
{
    uint8_t hash[32];
    if (device_roots_checked(data, hash))
        return 0;
    if (wendy_pki_verify_roots(data->device_roots.data, data->device_roots.size) ||
        wendy_pki_sha256(data->device_roots.data, data->device_roots.size, hash))
        return -1;
    memcpy(checked_device_roots.hash, hash, 32);
    checked_device_roots.generation = data->generation;
    checked_device_roots.valid = true;
    return 0;
}
#endif
static pthread_once_t identity_once = PTHREAD_ONCE_INIT;
static esp_err_t identity_ready = ESP_FAIL;
/* Serialize issuance, status, and recovery so an in-flight enrollment cannot
 * restore a key or certificate after reset has erased it. */
static pthread_mutex_t identity_lock = PTHREAD_MUTEX_INITIALIZER;
static bool identity_use_allowed(void);
static int validate_config_and_trust(const WendyConfEnrollment *cfg,
    struct wendy_conf_enrollment_data *data);
#if CONFIG_WENDY_NET_PEER || CONFIG_WENDY_NET_NAN
static int select_time_trust(const WendyConfEnrollment *cfg,
                             struct wendy_conf_enrollment_data *data, bool https);
#endif
static atomic_bool identity_resetting;
/* These survive mesh shutdown and certificate renewal. Only a reboot may
 * reserve another range or persist another verified clock high-water. */
#define MESH_REVISION_BOOT_RANGE (UINT64_C(1) << 32)
static pthread_mutex_t revision_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    bool attempted, ready;
    uint64_t next, limit;
} boot_revisions;
/* Persist at most one verified time-floor advance per boot. Later replies
 * advance the RAM high-water. Route announcements never advance this floor. */
static struct {
    bool loaded, write_attempted, write_failed;
    int64_t high_water;
} signed_time_floor_cache;
bool wendy_pki_reset_in_progress(void) { return atomic_load(&identity_resetting); }
static void init_identity(void)
{
    // Identity loss requires operator recovery. Never erase this partition automatically.
    identity_ready = nvs_flash_init_partition("wendy_pki");
}
static esp_err_t open_identity(nvs_handle_t *handle)
{
    pthread_once(&identity_once, init_identity);
    if (identity_ready != ESP_OK)
        return identity_ready;
    return nvs_open_from_partition("wendy_pki", "identity", NVS_READWRITE, handle);
}
/* Only the identity/bootstrap worker calls this, under identity_lock. The
 * durable key is retained across enrollment reset as well as renewal. */
#if CONFIG_WENDY_NET_PEER || defined(WENDY_PKI_BOOT_PERSISTENCE_HOST_TEST)
static int reserve_boot_revisions(nvs_handle_t handle)
{
    pthread_mutex_lock(&revision_lock);
    if (!boot_revisions.attempted) {
        boot_revisions.attempted = true;
        uint64_t reserved = 0;
        size_t size = sizeof reserved;
        esp_err_t status = nvs_get_blob(handle, "mesh_revision", &reserved, &size);
        if ((status == ESP_ERR_NVS_NOT_FOUND || (status == ESP_OK && size == sizeof reserved)) &&
            reserved < UINT64_MAX - MESH_REVISION_BOOT_RANGE) {
            uint64_t next = reserved + MESH_REVISION_BOOT_RANGE;
            if (nvs_set_blob(handle, "mesh_revision", &next, sizeof next) == ESP_OK &&
                nvs_commit(handle) == ESP_OK) {
                boot_revisions.next = reserved + 1;
                boot_revisions.limit = next + 1;
                boot_revisions.ready = true;
            }
        }
    }
    int result = boot_revisions.ready ? 0 : -1;
    pthread_mutex_unlock(&revision_lock);
    return result;
}
#endif
esp_err_t wendy_pki_mesh_revision_next(uint64_t *out)
{
    if (!out)
        return ESP_ERR_INVALID_ARG;
    if (wendy_pki_reset_in_progress() || !wendy_conf_is_current())
        return ESP_ERR_INVALID_STATE;
    if (pthread_mutex_trylock(&revision_lock))
        return ESP_ERR_TIMEOUT;
    esp_err_t result = ESP_ERR_INVALID_STATE;
    if (boot_revisions.ready && boot_revisions.next < boot_revisions.limit) {
        *out = boot_revisions.next++;
        result = ESP_OK;
    }
    pthread_mutex_unlock(&revision_lock);
    return result;
}
static void erase(void *p, size_t n)
{
    volatile uint8_t *q = p;
    while (n--)
        *q++ = 0;
}
static int load_blob(nvs_handle_t h, const char *name, uint8_t **out, size_t *n)
{
    *out = NULL;
    *n = 0;
    if (nvs_get_blob(h, name, NULL, n) != ESP_OK || !*n || *n > PKI_MAX_RESPONSE)
        return -1;
    *out = calloc(1, *n + 1);
    if (!*out)
        return -1;
    if (nvs_get_blob(h, name, *out, n) != ESP_OK)
    {
        free(*out);
        *out = NULL;
        return -1;
    }
    return 0;
}
/* Existing provisioning/issuance records may be PEM. Runtime consumers only
 * receive DER. Import in place, then shrink; never produce PEM for TLS. */
static int import_certificate(uint8_t **bytes, size_t *size)
{
    size_t decoded = 0;
    if (!*bytes || wendy_cert_bundle_measure(*bytes, *size, &decoded) ||
        wendy_cert_bundle_import(*bytes, *size, *bytes, *size, &decoded))
        return -1;
    uint8_t *compact = realloc(*bytes, decoded + 1);
    if (compact)
        *bytes = compact;
    (*bytes)[decoded] = 0;
    *size = decoded;
    return 0;
}
static int load_certificate(nvs_handle_t h, const char *name, uint8_t **bytes, size_t *size)
{
    return load_blob(h, name, bytes, size) || import_certificate(bytes, size) ? -1 : 0;
}
#if CONFIG_WENDY_NET_PEER
struct public_der_context {
    struct pki_der_source source;
    uint64_t generation;
    uint32_t certificate_epoch;
};
static int public_der_metadata(void *context, struct wendy_pki_mesh_public_index *out)
{
    const struct public_der_context *source = context;
    *out = (struct wendy_pki_mesh_public_index){.count = source->source.count,
                                                .config_generation = source->generation,
                                                .certificate_epoch = source->certificate_epoch};
    memcpy(out->hashes, source->source.hashes, sizeof out->hashes);
    memcpy(out->sizes, source->source.sizes, sizeof out->sizes);
    return 0;
}
static int public_trust_load(void *context, uint8_t **bytes, size_t *size)
{
    struct public_der_context *source = context;
    *bytes = NULL;
    *size = 0;
    WendyConfEnrollment cfg = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data data = {0};
    int result = -1;
    pthread_mutex_lock(&identity_lock);
    if (!identity_use_allowed() || !wendy_conf_is_current() ||
        wendy_conf_copy_device_trust(&cfg, &data) != ESP_OK ||
        data.generation != source->generation)
        goto done;
    select_peer_device_roots(&cfg, &data);
    if (!data.device_roots.size)
        goto done;
    if (!data.storage)
        data.storage = malloc(data.device_roots.size + 1);
    if (!data.storage)
        goto done;
    memmove(data.storage, data.device_roots.data, data.device_roots.size);
    data.storage[data.device_roots.size] = 0;
    *bytes = data.storage;
    *size = data.device_roots.size;
    data.storage = NULL;
    result = 0;
done:
    free(data.storage);
    erase(cfg.token, sizeof cfg.token);
    pthread_mutex_unlock(&identity_lock);
    return result;
}
static void public_der_destroy(void *context)
{
    struct public_der_context *source = context;
    nvs_close(source->source.handle);
    pki_owned_free(source);
}
static int public_der_read(void *context, unsigned index, uint8_t **bytes, size_t *size)
{
    struct pki_der_source *source = &((struct public_der_context *)context)->source, current;
    *bytes = NULL;
    *size = 0;
    if (pthread_mutex_trylock(&identity_lock))
        return -2;
    /* Renewal/reset cannot interleave metadata and part reads. A retired
     * pinned source fails without invalidating a newer valid derived cache. */
    int r = -1;
    if (!pki_der_cache_open(source->handle, &current) && current.count == source->count &&
        !memcmp(current.hashes, source->hashes, sizeof source->hashes))
        r = pki_der_cache_read(source, index, bytes, size);
    pthread_mutex_unlock(&identity_lock);
    return r;
}
static struct pki_public_chain *public_der_source(const struct pki_der_source *source,
                                                  uint64_t generation)
{
    struct pki_public_chain *public = pki_owned_calloc(1, sizeof *public);
    struct public_der_context *copy = pki_owned_malloc(sizeof *copy);
    if (!public || !copy) {
        pki_owned_free(public);
        pki_owned_free(copy);
        return NULL;
    }
    copy->source = *source;
    copy->generation = generation;
    copy->certificate_epoch = pki_public_certificate_epoch();
    if (open_identity(&copy->source.handle) != ESP_OK) {
        pki_owned_free(copy);
        pki_owned_free(public);
        return NULL;
    }
    public->count = source->count;
    memcpy(public->hashes, source->hashes, sizeof public->hashes);
    public->context = copy;
    public->sizes = copy->source.sizes;
    public->metadata = public_der_metadata;
    public->read = public_der_read;
    public->destroy = public_der_destroy;
    public->load_trust = public_trust_load;
    return public;
}
static int load_native_certificate(nvs_handle_t h, uint8_t **pem, size_t *size,
                                   struct pki_der_source *source)
{
    static bool attempted;
    static uint8_t attempted_certificate[32];
    if (!pki_der_cache_open(h, source)) {
        (void)pki_der_cache_prepare_ranges(source);
        return 0;
    }
    if (load_certificate(h, "certificate", pem, size))
        return -1;
    uint8_t hash[32];
    if (wendy_pki_sha256(*pem, *size, hash) ||
        (attempted && !memcmp(hash, attempted_certificate, sizeof hash)))
        return 0;
    memcpy(attempted_certificate, hash, sizeof hash);
    attempted = true;
    /* A best-effort derived cache removes the full PEM copy from subsequent
     * handshakes. Storage pressure preserves the original parsing path. */
    if (pki_der_cache_build(h, *pem, *size) || pki_der_cache_open(h, source))
        return 0;
    free(*pem);
    *pem = NULL;
    *size = 0;
    (void)pki_der_cache_prepare_ranges(source);
    return 0;
}
#endif
void wendy_pki_builtin_trust(bool *ready, bool *tsa_ready)
{
    *ready = ROOT_SIZE(device) > 0 && ROOT_SIZE(https) > 0;
    *tsa_ready = ROOT_SIZE(tsa) > 0;
}
static esp_err_t identity_challenge(bool status_only, char nonce_hex[65], bool *enrolled)
{
    nvs_handle_t h;
    if (open_identity(&h) != ESP_OK)
        return ESP_FAIL;
    size_t size = 0;
    esp_err_t cert_status = nvs_get_blob(h, "certificate", NULL, &size);
    int64_t pending = 0;
    esp_err_t reset_status = nvs_get_i64(h, "reset_pending", &pending);
    if ((cert_status != ESP_OK && cert_status != ESP_ERR_NVS_NOT_FOUND) ||
        (reset_status != ESP_OK && reset_status != ESP_ERR_NVS_NOT_FOUND)) {
        nvs_close(h);
        return ESP_FAIL;
    }
    /* Incomplete reset is not a usable unprovisioned state. */
    *enrolled = (cert_status == ESP_OK && size > 0) || pending != 0;
    if (status_only)
    {
        nonce_hex[0] = 0;
        nvs_close(h);
        return ESP_OK;
    }
    uint8_t nonce[32];
    esp_fill_random(nonce, sizeof nonce);
    nonce[0] = (nonce[0] & 0x7f) | 1;
    esp_err_t r = nvs_set_blob(h, "nonce", nonce, sizeof nonce);
    if (r == ESP_OK)
        r = nvs_commit(h);
    nvs_close(h);
    if (r != ESP_OK)
        return r;
    for (int i = 0; i < 32; i++)
        snprintf(nonce_hex + i * 2, 3, "%02x", nonce[i]);
    return ESP_OK;
}
esp_err_t wendy_pki_challenge(bool status_only, char nonce_hex[65], bool *enrolled)
{
    /* NVS serializes its own accesses. Status must remain responsive while
     * cloud connection/issuance is waiting on the network. Physical commands
     * share the WendyCom dispatch task, so reset and challenges do not race. */
    return identity_challenge(status_only, nonce_hex, enrolled);
}

/* This marker survives interruption between clearing configuration and keys. */
static bool identity_use_allowed(void)
{
    if (identity_resetting) return false;
    nvs_handle_t h;
    if (open_identity(&h) != ESP_OK) return false;
    int64_t pending = 0;
    esp_err_t result = nvs_get_i64(h, "reset_pending", &pending);
    nvs_close(h);
    return result == ESP_ERR_NVS_NOT_FOUND || (result == ESP_OK && pending == 0);
}

esp_err_t wendy_pki_reset(const char *expected_device_id, const char *nonce_hex)
{
    if (!expected_device_id || !nonce_hex || strlen(nonce_hex) != 64 ||
        strcmp(expected_device_id, wendy_conf_get_device_id()))
        return ESP_ERR_INVALID_ARG;
    uint8_t provided[32];
    for (size_t i = 0; i < sizeof provided; i++) {
        unsigned byte = 0;
        for (size_t j = 0; j < 2; j++) {
            char c = nonce_hex[i * 2 + j];
            if (c >= '0' && c <= '9') byte = (byte << 4) | (c - '0');
            else if (c >= 'a' && c <= 'f') byte = (byte << 4) | (c - 'a' + 10);
            else return ESP_ERR_INVALID_ARG;
        }
        provided[i] = (uint8_t)byte;
    }
    pthread_mutex_lock(&identity_lock);
    nvs_handle_t h;
    esp_err_t result = open_identity(&h);
    if (result != ESP_OK) goto unlock;
    uint8_t expected[32];
    size_t size = sizeof expected;
    result = nvs_get_blob(h, "nonce", expected, &size);
    unsigned mismatch = 0;
    if (result != ESP_OK || size != sizeof expected) {
        result = ESP_ERR_INVALID_STATE;
        goto done;
    }
    for (size_t i = 0; i < size; i++) mismatch |= expected[i] ^ provided[i];
    if (mismatch) {
        result = ESP_ERR_INVALID_ARG;
        goto done;
    }
    identity_resetting = true;
    pki_clock_observation_reset();
    wendy_pki_certificate_reset_certainty();
    memset(&mesh_certificate_clock, 0, sizeof mesh_certificate_clock);
    mesh_certificate_generation = 0;
    verified_time_seconds = 0;
    verified_time_monotonic_us = 0;
    verified_time_generation = 0;
    lan_certificate_clock = (struct wendy_pki_certificate_time){0};
    pki_public_certificate_changed();
    result = nvs_set_i64(h, "reset_pending", 1);
    if (result == ESP_OK) result = nvs_commit(h);
    if (result != ESP_OK) goto done;
    /* Never erase keys while the old bootstrap token can still be used. */
    result = wendy_conf_clear_enrollment();
    if (result != ESP_OK) goto done;
    const char *keys[] = {"key", "certificate", "pending", "lite_ca", "pending_ca",
                          "pending_roots", "pending_issuers",
                          "tenant",    "device",      "nonce",     "net_der_meta", "net_der_ranges",
                          "net_der_0", "net_der_1",   "net_der_2", "net_der_3",    "net_der_4",
                          "net_der_5", "net_der_6",   "net_der_7"};
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
        result = nvs_erase_key(h, keys[i]);
        if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
        if (result != ESP_OK) goto done;
    }
    result = nvs_commit(h);
    if (result != ESP_OK) goto done;
    result = nvs_erase_key(h, "reset_pending");
    if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
    if (result == ESP_OK) result = nvs_commit(h);
    /* The signed clock floor intentionally survives local identity reset. */
done:
    nvs_close(h);
unlock:
    pthread_mutex_unlock(&identity_lock);
    erase(provided, sizeof provided);
    return result;
}

static int read_signed_time_floor(nvs_handle_t h, int64_t *out)
{
    if (signed_time_floor_cache.write_failed)
        return -1;
    if (!signed_time_floor_cache.loaded) {
        int64_t floor = 0;
        esp_err_t r = nvs_get_i64(h, "floor", &floor);
        if (r != ESP_OK && r != ESP_ERR_NVS_NOT_FOUND)
            return -1;
        signed_time_floor_cache.high_water = floor;
        signed_time_floor_cache.loaded = true;
    }
    *out = signed_time_floor_cache.high_water;
    return 0;
}
/* Called only under identity_lock on the existing setup worker. The own
 * certificate floor is added by its normal parsed-path verification. */
static int mesh_certificate_prepare(nvs_handle_t h, uint64_t generation,
                                     struct wendy_pki_certificate_time *out)
{
    int64_t saved;
    if (!out || read_signed_time_floor(h, &saved) || saved < 0)
        return -1;
    int64_t monotonic = esp_timer_get_time();
    time_t wall = time(NULL), floor = (time_t)saved;
    if (mesh_certificate_generation == generation) {
        time_t prior = wendy_pki_certificate_now(&mesh_certificate_clock, monotonic, wall);
        if (prior > floor)
            floor = prior;
    }
    if (wall < floor)
        wall = floor;
    if (wall <= 0)
        wall = 1; /* The parsed own certificate supplies the authenticated floor. */
    *out = (struct wendy_pki_certificate_time){.seconds = wall, .floor = floor,
        .monotonic_us = monotonic,
        .uncertain = wendy_pki_certificate_generation_uncertain(generation),
        .follow_certainty = true, .generation = generation};
    return 0;
}
static void mesh_certificate_remember(uint64_t generation,
                                       const struct wendy_pki_certificate_time *clock)
{
    mesh_certificate_clock = *clock;
    mesh_certificate_generation = generation;
    pki_clock_observation_publish_clock(generation, clock);
}
static int mesh_certificate_sync(struct wendy_pki_mesh_identity *identity, time_t when,
                                  int64_t monotonic)
{
    time_t previous = wendy_pki_certificate_now(&identity->certificate_time, monotonic, time(NULL));
    if (previous <= 0 || when <= 0)
        return -1;
    if (when > previous)
        previous = when;
    identity->certificate_time.seconds = previous;
    identity->certificate_time.floor = previous;
    identity->certificate_time.monotonic_us = monotonic;
    identity->certificate_time.uncertain = false;
    mesh_certificate_remember(identity->config_generation, &identity->certificate_time);
    return 0;
}
static int apply_signed_time_floor(nvs_handle_t h, time_t value)
{
    int64_t floor;
    if (read_signed_time_floor(h, &floor) || value < floor)
        return -1;
    if (value > floor && !signed_time_floor_cache.write_attempted) {
        signed_time_floor_cache.write_attempted = true;
        if (nvs_set_i64(h, "floor", value) != ESP_OK || nvs_commit(h) != ESP_OK) {
            signed_time_floor_cache.write_failed = true;
            return -1;
        }
    }
    signed_time_floor_cache.high_water = value;
    time_t current = time(NULL);
    if (value < current)
        value = current;
    struct timeval tv = {.tv_sec = value};
    return settimeofday(&tv, NULL);
}
esp_err_t wendy_pki_sync_time(const char *server, const uint8_t *reply, size_t size,
                              bool *synchronized, int64_t *seconds)
{
    (void)server; (void)reply; (void)size;
    *synchronized = false; *seconds = 0;
    return ESP_ERR_NOT_SUPPORTED;
}
static int seed_clock_from_saved_time(nvs_handle_t h, struct wendy_conf_span seed,
                                      struct wendy_conf_span roots)
{
    int64_t floor = 0;
    if (read_signed_time_floor(h, &floor))
        return -1;
    if (seed.size)
    {
        uint8_t nonce[32];
        size_t n = sizeof nonce;
        time_t when;
        if (nvs_get_blob(h, "nonce", nonce, &n) == ESP_OK && n == sizeof nonce &&
            !wendy_pki_verify_time(seed.data, seed.size, nonce, roots.data,
                                   roots.size, floor, &when))
        {
            if (apply_signed_time_floor(h, when))
                return -1;
            if (nvs_erase_key(h, "nonce") != ESP_OK || nvs_commit(h) != ESP_OK)
                return -1;
            floor = when;
        }
    }
    if (floor <= 0)
        return -1;
    /* Seed the wall clock for bootstrap. A fresh reply establishes the
     * signed-time anchor for this boot. */
    return apply_signed_time_floor(h, floor);
}
/* Bounded radio bootstrap. The carrier is untrusted; only the existing TSA
 * signature, nonce and persistent floor authorize a clock update. */
static int mesh_raw(const struct wendy_pki_stream* stream, void* buffer, size_t size,
    bool writing, int64_t deadline)
{
    uint8_t* p = buffer;
    while (size) {
        if (wendy_pki_reset_in_progress() || esp_timer_get_time() >= deadline) return -1;
        ssize_t n = writing ? stream->write(stream->context, p, size)
                            : stream->read(stream->context, p, size);
        if (n > 0 && (size_t)n <= size) { p += n; size -= n; }
        else if ((n != -2 && n != -3) || stream->wait(stream->context, n == -3, deadline) < 0)
            return -1;
    }
    return 0;
}
static int mesh_time_exchange(const struct wendy_pki_stream *stream, const uint8_t *request,
                              size_t size, uint8_t **response, size_t *response_size,
    const char magic[4])
{
    if (!size || size > 128) return -1;
    uint8_t header[8] = {0, 0, 0, 0, 0, 0, 0, (uint8_t)size};
    memcpy(header, magic, 4);
    int64_t deadline = esp_timer_get_time() + INT64_C(30000000);
    if (mesh_raw(stream, header, 8, true, deadline)
        || mesh_raw(stream, (void*)request, size, true, deadline)
        || mesh_raw(stream, header, 4, false, deadline)) return -1;
    size_t n = ((uint32_t)header[0] << 24) | ((uint32_t)header[1] << 16)
        | ((uint32_t)header[2] << 8) | header[3];
    if (!n || n > 65536) return -1;
    uint8_t* bytes = malloc(n);
    if (!bytes) return -1;
    if (mesh_raw(stream, bytes, n, false, deadline)) { free(bytes); return -1; }
    *response = bytes;
    *response_size = n;
    return 0;
}
#if CONFIG_WENDY_NET_PEER
static int mesh_time_serve(const struct wendy_pki_stream *stream, const char *url,
                           struct wendy_conf_span roots, const char magic[4])
{
    uint8_t header[8], request[128], *response = NULL;
    size_t size = 0;
    int result = -1;
    int64_t deadline = esp_timer_get_time() + INT64_C(30000000);
    if (mesh_raw(stream, header, 8, false, deadline) || memcmp(header, magic, 4) || header[4] ||
        header[5] || header[6] || !header[7] || header[7] > 128)
        return -1;
    if (mesh_raw(stream, request, header[7], false, deadline) ||
        pki_http_post(url, "application/timestamp-query", NULL, request, header[7], NULL, 0,
                      (struct wendy_conf_span){0}, roots, &response, &size))
        goto done;
    if (!size || size > 65536) goto done;
    for (unsigned i = 0; i < 4; ++i) header[i] = size >> (24 - i * 8);
    result = mesh_raw(stream, header, 4, true, deadline)
        || mesh_raw(stream, response, size, true, deadline) ? -1 : 0;
done:
    free(response);
    return result;
}
#endif
static int refresh_time_source(nvs_handle_t h, const char *url,
                        const struct wendy_conf_enrollment_data *data,
                               const struct wendy_pki_stream *stream, const char magic[4],
                               bool yield_identity)
{
    uint8_t nonce[32], request[128], *response = NULL;
    size_t response_size = 0;
    esp_fill_random(nonce, sizeof nonce);
    nonce[0] = (nonce[0] & 0x7f) | 1;
    size_t n = wendy_pki_time_request(request, nonce);
    if (!n)
        return -1;
    int64_t started = esp_timer_get_time();
    /* Background mesh refresh owns an immutable trust/configuration snapshot
     * and a private NVS handle. Its WAN wait must not hold up native identity
     * preparation or DER reads. No storage or clock state is accessed until
     * the lock is reacquired; the current generation and floor are then read
     * again before applying the reply. Enrollment/bootstrap keep their
     * existing serialization by passing false. */
    if (yield_identity)
        pthread_mutex_unlock(&identity_lock);
    int exchanged =
        stream && magic ? mesh_time_exchange(stream, request, n, &response, &response_size, magic)
        : stream        ? pki_http_post_stream(url, "application/timestamp-query", request, n,
                                               data->https_roots, stream, &response, &response_size)
                 : pki_http_post(url, "application/timestamp-query", NULL, request, n, NULL, 0,
                                 (struct wendy_conf_span){0}, data->https_roots, &response,
                                 &response_size);
    if (yield_identity)
        pthread_mutex_lock(&identity_lock);
    if (exchanged)
        return -1;
    int64_t floor = 0;
    time_t when = 0;
    int result = -1;
    bool direct_https = !stream && !magic;
    struct pki_clock_observation_raw before = {0}, after = {0};
    if ((!yield_identity || identity_use_allowed()) &&
        esp_timer_get_time() - started <= 30000000 &&
        wendy_conf_snapshot_current(data->generation) && !read_signed_time_floor(h, &floor) &&
        !wendy_pki_verify_time(response, response_size, nonce, data->tsa_roots.data,
                               data->tsa_roots.size, floor, &when)) {
        if (direct_https)
            before = pki_clock_observation_read_raw();
        result = apply_signed_time_floor(h, when);
        if (direct_https && !result)
            after = pki_clock_observation_read_raw();
    }
    if (!result) {
        record_verified_time(when, data->generation);
        if (direct_https) {
            bool sufficient = before.valid && when > 0 && when <= INT64_MAX / INT64_C(1000000) &&
                before.utc_us >= (int64_t)when * INT64_C(1000000);
            pki_clock_observation_direct_apply(before, after, data->generation, sufficient);
        }
    }
    free(response);
    return result;
}
static int refresh_time_via(nvs_handle_t h, const char *url,
                            const struct wendy_conf_enrollment_data *data,
                            const struct wendy_pki_stream *stream)
{
    return refresh_time_source(h, url, data, stream, NULL, false);
}
#if CONFIG_WENDY_NET_PEER
static ssize_t time_recv(void *context, void *bytes, size_t size)
{
    int n = recv(*(int *)context, bytes, size, 0);
    return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? -2 : n;
}
static ssize_t time_send(void *context, const void *bytes, size_t size)
{
    int n = send(*(int *)context, bytes, size, 0);
    return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ENOMEM ||
                     errno == ENOBUFS)
               ? -3
               : n;
}
static int time_wait(void *context, bool writing, int64_t deadline)
{
    int fd = *(int *)context;
    int64_t left = deadline - esp_timer_get_time();
    if (fd < 0 || fd >= FD_SETSIZE || left <= 0)
        return -1;
    fd_set set;
    FD_ZERO(&set);
    FD_SET(fd, &set);
    struct timeval timeout = {.tv_sec = left / 1000000, .tv_usec = left % 1000000};
    return select(fd + 1, writing ? NULL : &set, writing ? &set : NULL, NULL, &timeout) > 0 ? 0
                                                                                            : -1;
}
#endif
#if CONFIG_WENDY_NET_NAN
static int refresh_time_peer(nvs_handle_t h, const char *url,
                             const struct wendy_conf_enrollment_data *data, const char *host,
                             unsigned port)
{
    if (!port || port > 65535)
        return -1;
    char service[6];
    snprintf(service, sizeof service, "%u", port);
    struct addrinfo hints = {.ai_family = AF_UNSPEC,
                             .ai_socktype = SOCK_STREAM,
                             .ai_flags = AI_NUMERICHOST},
                    *address = NULL;
    int resolution = getaddrinfo(host, service, &hints, &address);
    if (resolution || !address) {
        ESP_LOGW(TAG, "signed-time peer resolve failed: host=%s code=%d", host, resolution);
        return -1;
    }
    int fd = socket(address->ai_family, SOCK_STREAM, 0), result = -1;
    if (fd < 0) {
        freeaddrinfo(address);
        return -1;
    }
    if (fd >= FD_SETSIZE || fcntl(fd, F_SETFL, O_NONBLOCK) < 0)
        goto done;
    if (connect(fd, address->ai_addr, address->ai_addrlen) < 0) {
        int error = 0;
        socklen_t size = sizeof error;
        if (errno != EINPROGRESS || time_wait(&fd, true, esp_timer_get_time() + INT64_C(5000000)) ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) {
            ESP_LOGW(TAG, "signed-time peer connect failed: host=%s errno=%d socket=%d", host,
                     errno, error);
            goto done;
        }
    }
    struct wendy_pki_stream stream = {
        .context = &fd, .read = time_recv, .write = time_send, .wait = time_wait};
    result = refresh_time_source(h, url, data, &stream, "WNT1", false);
done:
    close(fd);
    freeaddrinfo(address);
    return result;
}
esp_err_t wendy_pki_net_sync_time(const char *host, unsigned port)
{
    if (!host)
        return ESP_ERR_INVALID_ARG;
    pthread_mutex_lock(&identity_lock);
    WendyConfEnrollment cfg = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data data = {0};
    nvs_handle_t h = 0;
    bool opened = false;
    esp_err_t result = ESP_FAIL;
    const char *stage = "trust selection";
    if (!identity_use_allowed() || !wendy_conf_is_current() ||
        wendy_conf_copy_time_trust(&cfg, &data, true, false) != ESP_OK ||
        select_time_trust(&cfg, &data, false) || open_identity(&h) != ESP_OK)
        goto done;
    opened = true;
    stage = "clock floor";
    if (seed_clock_from_saved_time(h, data.signed_time, data.tsa_roots))
        goto done;
    stage = "peer timestamp exchange";
    if (refresh_time_peer(h, cfg.time_url, &data, host, port) || !wendy_conf_is_current() ||
        wendy_pki_reset_in_progress())
        goto done;
    result = ESP_OK;
done:
    if (result != ESP_OK)
        ESP_LOGW(TAG, "signed-time peer bootstrap failed at %s", stage);
    if (opened)
        nvs_close(h);
    free(data.storage);
    erase(cfg.token, sizeof cfg.token);
    pthread_mutex_unlock(&identity_lock);
    return result;
}
#endif
static int refresh_time(nvs_handle_t h, const char* url,
    const struct wendy_conf_enrollment_data* data)
{
    return refresh_time_via(h, url, data, NULL);
}
static int identity_key(nvs_handle_t h, const WendyConfEnrollment *cfg, uint8_t **key, size_t *size)
{
    char tenant[37], device[65];
    size_t tn = sizeof tenant, dn = sizeof device;
    esp_err_t t = nvs_get_str(h, "tenant", tenant, &tn), d = nvs_get_str(h, "device", device, &dn);
    if (t == ESP_OK || d == ESP_OK)
    {
        if (t != ESP_OK || d != ESP_OK || strcmp(tenant, cfg->tenant_id) ||
            strcmp(device, cfg->device_id))
            return -1;
        return load_blob(h, "key", key, size);
    }
    if (t != ESP_ERR_NVS_NOT_FOUND || d != ESP_ERR_NVS_NOT_FOUND)
        return -1;
    int result = -1;
    *key = malloc(256);
    if (!*key) goto done;
    int n = wendy_pki_generate_key_der(*key, 256);
    if (n <= 0) goto done;
    memmove(*key, *key+256-n, n);
    *size = n;
    if (nvs_set_blob(h, "key", *key, *size) != ESP_OK ||
        nvs_set_str(h, "tenant", cfg->tenant_id) != ESP_OK ||
        nvs_set_str(h, "device", cfg->device_id) != ESP_OK || nvs_commit(h) != ESP_OK) goto done;
    result = 0;
done:
    if (result && *key) { erase(*key, 256); free(*key); *key = NULL; }
    return result;
}
static char *make_csr(const uint8_t *key, size_t key_size, const char *device)
{
    mbedtls_pk_context k;
    mbedtls_x509write_csr csr;
    mbedtls_pk_init(&k); mbedtls_x509write_csr_init(&csr);
    char *pem = calloc(1, 4096), subject[80];
    // Device IDs are restricted by provisioning to this DN-safe alphabet.
    if (!pem || !device || !*device || strlen(device)>64 ||
        strspn(device, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != strlen(device)) goto fail;
    snprintf(subject, sizeof subject, "CN=%s", device);
    if (mbedtls_pk_parse_key(&k, key, key_size, NULL, 0) ||
        mbedtls_x509write_csr_set_subject_name(&csr, subject)) goto fail;
    mbedtls_x509write_csr_set_key(&csr, &k);
    mbedtls_x509write_csr_set_md_alg(&csr, MBEDTLS_MD_SHA256);
    if (mbedtls_x509write_csr_pem(&csr, (unsigned char *)pem, 4096)) goto fail;
    goto done;
fail:
    free(pem); pem = NULL;
done:
    mbedtls_x509write_csr_free(&csr); mbedtls_pk_free(&k);
    return pem;
}
#define PEER_CA_REFRESH_US (INT64_C(3600) * 1000000)
#define PEER_CA_RETRY_US (INT64_C(60) * 1000000)
#if PKI_REFRESH_PEER_CAS
/* Accessed under identity_lock. */
static int64_t peer_ca_refresh_at;

static void peer_ca_heap(const char *stage)
{
#ifdef ESP_PLATFORM
    unsigned caps = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
    ESP_LOGI(TAG, "EST refresh %s: internal free=%u largest=%u minimum=%u", stage,
             (unsigned)heap_caps_get_free_size(caps),
             (unsigned)heap_caps_get_largest_free_block(caps),
             (unsigned)heap_caps_get_minimum_free_size(caps));
#else
    (void)stage;
#endif
}

static int fetch_peer_ca_snapshot(const WendyConfEnrollment *cfg,
                                  const struct wendy_conf_enrollment_data *data,
                                  struct wendy_conf_span chain, bool classical)
{
    struct pki_est_cert own = {0}, signed_lite = {0};
    struct pki_est_classical_scope scope = {0};
    struct pki_est_stream stream = {0};
    uint8_t *snapshot = NULL;
    char url[321];
    int result = -1;

    if (classical) {
        const uint8_t *part;
        size_t offset = 0;
        if (wendy_cert_der_next(chain.data, chain.size, &offset, &part, &own.size) != 1 ||
            wendy_cert_der_next(chain.data, chain.size, &offset, &part, &own.size) != 1 ||
            offset != chain.size)
            return -1;
        own.der = (uint8_t *)part; /* Borrow the validated local identity's anchor. */
    }
    if (pki_est_url(url, sizeof url, cfg->est_url, cfg->csr_url, cfg->tenant_id, true))
        return -1;
    peer_ca_heap("before download");
    if (pki_http_get_est(url, true, data->https_roots, &stream))
        goto done;
    peer_ca_heap("after Lite download");
    if (pki_est_lite_order(&stream, cfg->tenant_id, classical ? &own : NULL,
                           classical ? &scope : NULL))
        goto done;

    if (classical) {
        /* Retain just the signed Lite CA to verify its published parent
         * against the separately streamed regular tenant bundle. */
        signed_lite = stream.certs[0];
        stream.certs[0].der = NULL;
        pki_est_free(&stream);
        stream.keep = pki_est_keep_regular;
        stream.context = &scope;
        if (pki_est_url(url, sizeof url, cfg->est_url, cfg->csr_url, cfg->tenant_id, false) ||
            pki_http_get_est(url, false, data->https_roots, &stream))
            goto done;
        peer_ca_heap("after regular download");
        if (pki_est_regular_pins(&stream, &signed_lite, &scope, time(NULL)))
            goto done;
        free(signed_lite.der);
        signed_lite.der = NULL;
    }

    if (stream.count >= WENDY_CERT_BUNDLE_MAX_CERTS ||
        own.size + stream.stored > WENDY_CONF_MAX_DEVICE_TRUST_BUNDLE)
        goto done;
    size_t size = own.size + stream.stored, offset = own.size, count = stream.count;
    snapshot = malloc(size);
    if (!snapshot)
        goto done;
    if (own.size)
        memcpy(snapshot, own.der, own.size);
    for (size_t i = 0; i < stream.count; i++) {
        memcpy(snapshot + offset, stream.certs[i].der, stream.certs[i].size);
        offset += stream.certs[i].size;
        free(stream.certs[i].der);
        stream.certs[i].der = NULL;
    }
    pki_est_free(&stream);
    if (!classical && wendy_pki_verify_lite_issuers(snapshot, size, data->device_roots.data,
                                                   data->device_roots.size, cfg->tenant_id, time(NULL)))
        goto done;
    peer_ca_heap("before persistence");
    if (wendy_conf_store_mesh_trust(data->generation, !classical, snapshot, size) != ESP_OK)
        goto done;
    ESP_LOGI(TAG, "EST peer CA snapshot current: %u certs, %u DER bytes",
             (unsigned)count, (unsigned)size);
    result = 0;
done:
    free(signed_lite.der);
    free(snapshot);
    pki_est_free(&stream);
    peer_ca_heap(result ? "deferred" : "committed");
    return result;
}

static void refresh_peer_cas(const WendyConfEnrollment *cfg, const struct wendy_conf_enrollment_data *data,
                             struct wendy_conf_span chain, bool classical, bool renewed)
{
    if (!renewed && esp_timer_get_time() < peer_ca_refresh_at)
        return;
    char url[321];
    if (pki_est_url(url, sizeof url, cfg->est_url, cfg->csr_url, cfg->tenant_id, true)) {
        /* An old self-hosted enrollment may lack an explicit EST address. */
        peer_ca_refresh_at = esp_timer_get_time() + PEER_CA_REFRESH_US;
        return;
    }
    int result = fetch_peer_ca_snapshot(cfg, data, chain, classical);
    peer_ca_refresh_at = esp_timer_get_time() + (result ? PEER_CA_RETRY_US : PEER_CA_REFRESH_US);
    if (result)
        ESP_LOGW(TAG, "EST peer CA refresh deferred; keeping existing peer certificates");
}
#endif

static int issue(nvs_handle_t h, const WendyConfEnrollment *cfg,
                 const struct wendy_conf_enrollment_data *data, const uint8_t *key, size_t key_size,
                 struct wendy_conf_span old, const char *principal, struct wendy_conf_span *issued,
                 time_t *expires, struct wendy_pki_validity *leaf)
{
    char *csr = make_csr(key, key_size, cfg->device_id), *json = NULL;
    uint8_t *response = NULL;
    size_t response_size = 0;
    int result = -1;
    cJSON *body = NULL, *reply = NULL;
    char url[280];
    uint8_t *pending = NULL, *pending_authority = NULL;
    size_t pending_size = 0, pending_authority_size = 0;
    char *authority_header = NULL;
    uint8_t *authority_der = NULL, *certificate_der = NULL;
    size_t authority_size = 0, der_size = 0;
    const char *certificate = NULL;
    esp_err_t pending_status = nvs_get_blob(h, "pending", NULL, &pending_size);
    if (pending_status != ESP_ERR_NVS_NOT_FOUND)
    {
        /* Replay an authenticated response before trying to spend its token or
         * renewal predecessor again. A NUL blob marks a header omitted on renewal. */
        if (pending_status != ESP_OK || load_blob(h, "pending", &pending, &pending_size) ||
            load_blob(h, "pending_ca", &pending_authority, &pending_authority_size))
        {
            ESP_LOGE(TAG, "incomplete pending issuance; operator recovery required");
            goto done;
        }
        bool omitted_on_renewal = old.data && pending_authority_size == 1 && !pending_authority[0];
        if (!omitted_on_renewal &&
            (strlen((char *)pending_authority) != pending_authority_size ||
             wendy_pki_lite_authority_from_header((char *)pending_authority, &authority_der,
                                                  &authority_size))) {
            ESP_LOGE(TAG, "pending issuance has no valid Lite operator authority");
            goto done;
        }
        certificate = (char *)pending;
        goto verify;
    }
    if (nvs_get_blob(h, "pending_ca", NULL, &pending_authority_size) != ESP_ERR_NVS_NOT_FOUND)
    {
        ESP_LOGE(TAG, "incomplete pending issuance; operator recovery required");
        goto done;
    }
    if (!csr || (!old.data && !cfg->token[0]))
        goto done;
    body = cJSON_CreateObject();
    if (!body || !cJSON_AddStringToObject(body, "csr", csr) ||
        !cJSON_AddStringToObject(body, "device_id", cfg->device_id) ||
        !cJSON_AddStringToObject(body, "tier", "C"))
        goto done;
    json = cJSON_PrintUnformatted(body);
    if (!json)
        goto done;
    free(csr);
    csr = NULL;
    cJSON_Delete(body);
    body = NULL;
    snprintf(url, sizeof url, "%s/%s", cfg->csr_url, old.data ? "renew" : "enroll");
    if (pki_http_post_enrollment(url, "application/json", old.data ? NULL : cfg->token, json,
                                 strlen(json), old.data ? key : NULL, old.data ? key_size : 0, old,
                                 data->https_roots, &response, &response_size, &authority_header))
        goto done;
    free(json); json = NULL;
    reply = cJSON_ParseWithLength((char *)response, response_size);
    /* cJSON owns its decoded strings; the raw HTTP response is no longer used. */
    free(response); response = NULL;
    if (!reply)
    {
        ESP_LOGE(TAG, "invalid issuance JSON (%zu bytes)", response_size);
        goto done;
    }
    cJSON *cert = cJSON_GetObjectItemCaseSensitive(reply, "certificate");
    if (!cJSON_IsString(cert) || !cert->valuestring)
    {
        ESP_LOGE(TAG, "issuance response has no certificate");
        goto done;
    }
    certificate = cert->valuestring;
    /* Keep the public response separate from the usable identity. A consumed
     * token or renewal predecessor cannot fetch it again after a failure.
     * Retain invalid or missing authority responses too, so retries fail closed
     * without attempting to spend that token a second time. */
    {
        static const uint8_t omitted_authority = 0;
        /* Attempt and commit both writes even if one fails. Either retained
         * piece prevents a retry from spending the credential again. */
        esp_err_t pending_saved = nvs_set_blob(h, "pending", certificate, strlen(certificate));
        esp_err_t authority_saved =
            authority_header
                ? nvs_set_blob(h, "pending_ca", authority_header, strlen(authority_header))
            : old.data ? nvs_set_blob(h, "pending_ca", &omitted_authority, sizeof omitted_authority)
                       : nvs_erase_key(h, "pending_ca");
        esp_err_t committed = nvs_commit(h);
        if (pending_saved != ESP_OK || committed != ESP_OK ||
            (authority_saved != ESP_OK &&
             (authority_header || old.data || authority_saved != ESP_ERR_NVS_NOT_FOUND))) {
            ESP_LOGE(TAG, "could not retain pending issuance response");
            goto done;
        }
    }
    if (authority_header)
    {
        if (wendy_pki_lite_authority_from_header(authority_header, &authority_der,
                                                 &authority_size)) {
            ESP_LOGE(TAG, "issuance returned an invalid Lite operator authority");
            goto done;
        }
    } else if (!old.data) {
        ESP_LOGE(TAG, "initial enrollment has no Lite operator authority");
        goto done;
    }
verify:;
    size_t n = pending ? pending_size : strlen(certificate);
    if (wendy_cert_bundle_measure((const uint8_t *)certificate, n, &der_size))
        goto done;
    certificate_der = malloc(der_size);
    if (!certificate_der || wendy_cert_bundle_import((const uint8_t *)certificate, n,
                                                     certificate_der, der_size, &der_size))
        goto done;
    /* Keep only DER and the decoded authority through the next TLS request.
     * A pending replay also allocated a CSR before discovering its response. */
    free(csr);
    csr = NULL;
    free(authority_header);
    authority_header = NULL;
    free(pending_authority);
    pending_authority = NULL;
    free(pending);
    pending = NULL;
    cJSON_Delete(reply);
    reply = NULL;
    certificate = NULL;
    /* Fresh authenticated time must follow issuance; never relax notBefore. */
    if (refresh_time(h, cfg->time_url, data))
    {
        ESP_LOGE(TAG, "verified post-issuance time unavailable; response retained");
        goto done;
    }
    if (wendy_pki_verify_identity(certificate_der, der_size, data->device_roots.data,
                                  data->device_roots.size, key, key_size, principal, time(NULL),
                                  expires, leaf))
        goto done;
    /* Only an authenticated response with a valid identity may replace the
     * operator pin. Renewal without the header preserves the existing pin. */
    /* Every certificate installer retires derived metadata first, including
     * baseline issuance before native service activation in a later layer. */
    if (pki_der_cache_invalidate(h))
        goto done;
    esp_err_t saved =
        authority_der ? nvs_set_blob(h, "lite_ca", authority_der, authority_size) : ESP_OK;
    if (saved == ESP_OK)
        saved = nvs_set_blob(h, "certificate", certificate_der, der_size);
    if (saved == ESP_OK)
        saved = nvs_commit(h);
    if (saved != ESP_OK)
    {
        ESP_LOGE(TAG, "saving issued certificate: %s", esp_err_to_name(saved));
        goto done;
    }
    nvs_erase_key(h, "pending");
    nvs_erase_key(h, "pending_ca");
    nvs_commit(h);
    *issued = (struct wendy_conf_span){certificate_der, der_size};
    certificate_der = NULL;
    result = 0;
done:
    free(authority_der);
    free(certificate_der);
    free(authority_header);
    free(pending_authority);
    free(pending);
    free(csr);
    free(json);
    free(response);
    cJSON_Delete(body);
    cJSON_Delete(reply);
    return result;
}
/* Canonical lowercase 8-4-4-4-12 UUID, the only form tenant and device ids take. */
static int canonical_uuid(const char *id)
{
    if (strlen(id) != 36)
        return 0;
    for (int i = 0; i < 36; i++)
        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (id[i] != '-')
                return 0;
        }
        else if (!strchr("0123456789abcdef", id[i]))
            return 0;
    return 1;
}
static int valid_config(const WendyConfEnrollment *c)
{
    /* The device id is the device's one id (WDY-3919): the CLI-minted UUID in
     * the certificate's SAN, also its cloud asset id. */
    if (!canonical_uuid(c->tenant_id) || !canonical_uuid(c->device_id) || !c->broker_host[0] ||
        !c->broker_port || c->broker_port > 65535)
        return 0;
    char suffix[48];
    snprintf(suffix, sizeof suffix, "/v1/%s", c->tenant_id);
    size_t n = strlen(c->csr_url), s = strlen(suffix);
    return n > s && !strcmp(c->csr_url + n - s, suffix) && !strncmp(c->csr_url, "https://", 8) &&
           !strncmp(c->time_url, "https://", 8);
}
/* Device, timestamp and HTTPS roots come only from USB-authorized configuration
 * or the build. The separate Lite operator pin never replaces these roots. */
static int select_trust(const WendyConfEnrollment *cfg, struct wendy_conf_enrollment_data *data)
{
    if (!cfg->provision_trust)
    {
        if (data->device_roots.size || data->tsa_roots.size || data->https_roots.size) {
            ESP_LOGE(TAG, "Runtime CA bundles require USB trust provisioning");
            return -1;
        }
        data->device_roots = (struct wendy_conf_span){wendy_pki_device_roots_start, ROOT_SIZE(device)};
        data->tsa_roots = (struct wendy_conf_span){wendy_pki_tsa_roots_start, ROOT_SIZE(tsa)};
        data->https_roots = (struct wendy_conf_span){wendy_pki_https_roots_start, ROOT_SIZE(https)};
    }
    const struct wendy_conf_span roots[] = {data->device_roots, data->tsa_roots, data->https_roots};
    const char *names[] = {"device", "timestamp", "HTTPS"};
    for (size_t i = 0; i < sizeof roots / sizeof roots[0]; i++) {
#if CONFIG_WENDY_NET_PEER
        int checked = i == 0 ? check_device_roots(data)
                             : wendy_pki_verify_roots(roots[i].data, roots[i].size);
#else
        int checked = wendy_pki_verify_roots(roots[i].data, roots[i].size);
#endif
        if (checked) {
            ESP_LOGE(TAG, "Invalid or missing %s CA bundle (%zu bytes); provision compatible trust roots over USB",
                     names[i], roots[i].size);
            return -1;
        }
    }
    return 0;
}
static int validate_config_and_trust(const WendyConfEnrollment *cfg,
                                   struct wendy_conf_enrollment_data *data)
{
    if (!valid_config(cfg)) {
        ESP_LOGE(TAG, "Invalid enrollment configuration; check tenant/device IDs, broker address/port, and HTTPS enrollment/time endpoints");
        return -1;
    }
    return select_trust(cfg, data);
}
#if CONFIG_WENDY_NET_PEER || CONFIG_WENDY_NET_NAN
static int select_time_trust(const WendyConfEnrollment *cfg,
                             struct wendy_conf_enrollment_data *data, bool https)
{
    if (!valid_config(cfg))
        return -1;
    if (!cfg->provision_trust) {
        if (data->device_roots.size || data->tsa_roots.size || data->https_roots.size)
            return -1;
        data->tsa_roots = (struct wendy_conf_span){wendy_pki_tsa_roots_start, ROOT_SIZE(tsa)};
        if (https)
            data->https_roots =
                (struct wendy_conf_span){wendy_pki_https_roots_start, ROOT_SIZE(https)};
    }
    return wendy_pki_verify_roots(data->tsa_roots.data, data->tsa_roots.size) ||
                   (https && wendy_pki_verify_roots(data->https_roots.data, data->https_roots.size))
               ? -1
               : 0;
}
#endif
/* One decimal without floating-point formatting: "12.5 days", "3.2 h", "42 min". */
static void format_lifetime(char out[24], time_t seconds)
{
    if (seconds < 0)
        seconds = 0;
    if (seconds >= 86400)
        snprintf(out, 24, "%d.%d days", (int)(seconds / 86400),
                 (int)(seconds % 86400 * 10 / 86400));
    else if (seconds >= 3600)
        snprintf(out, 24, "%d.%d h", (int)(seconds / 3600), (int)(seconds % 3600 * 10 / 3600));
    else
        snprintf(out, 24, "%d min", (int)(seconds / 60));
}
/* Report the stored identity on every connection: its remaining lifetime and
 * renewal schedule, or how long ago it expired. */
static void log_identity_lifetime(bool valid, time_t now, const struct wendy_pki_validity *leaf,
                                  time_t expires, time_t renew_at)
{
    char left[24], renew[24];
    if (!valid)
    {
        if (leaf->not_after && leaf->not_after <= now)
        {
            format_lifetime(left, now - leaf->not_after);
            ESP_LOGE(TAG, "device identity expired %s ago", left);
        }
        return;
    }
    format_lifetime(left, expires - now);
    if (now >= renew_at)
    {
        ESP_LOGI(TAG, "device identity expires in %s; renewing now", left);
        return;
    }
    format_lifetime(renew, renew_at - now);
    ESP_LOGI(TAG, "device identity expires in %s; renewal in %s", left, renew);
}
/* Stop the control connection this long after the renewal date. The stop fetches
 * the time again and uses the exact date check: this margin makes sure that the
 * check passes, so that a voluntary stop leads to a renewal. */
#define RENEW_STOP_MARGIN_S 3600
/* After a failed renewal, stay connected this long before the next try. */
#define RENEW_RETRY_S 3600
/* Stop the control connection this long after the broker chain ends. The next
 * handshake then refuses that chain, and timer drift cannot cause repeated
 * reconnects: a stop before the end date only leads to one more short connection. */
#define BROKER_CHAIN_STOP_MARGIN_S 60
/* Renew at half the validity window, so failed renewals have time to retry
 * before the identity expires. */
static time_t renewal_date(const struct wendy_pki_validity *leaf, time_t expires)
{
    return leaf->not_before + (expires - leaf->not_before) / 2;
}
/* Under identity_lock. A due refresh that could not start gets the retry
 * delay, rather than making the cloud task loop on a busy identity. */
static int64_t maintenance_wait_us(void)
{
#if PKI_REFRESH_PEER_CAS
    if (peer_ca_refresh_at) {
        int64_t remaining = peer_ca_refresh_at - esp_timer_get_time();
        if (remaining <= 0)
            return PEER_CA_RETRY_US;
        if (remaining < PEER_CA_REFRESH_US)
            return remaining;
    }
#endif
    return PEER_CA_REFRESH_US;
}

/* The relay grant check tolerates a clock up to 60 seconds slow when checking
 * issuance time and applies no tolerance at expiry. A long control connection
 * still needs a correct clock. The cloud task calls this between heartbeats. A
 * recent signed timestamp can be reused for a due CA refresh. Skip while another
 * identity user is active to limit parallel sockets. */
static int64_t control_refresh_time(void)
{
    if (pthread_mutex_trylock(&identity_lock))
        return PEER_CA_RETRY_US;
    bool proof_recent = verified_time_is_recent();
    bool peer_ca_due = false;
#if PKI_REFRESH_PEER_CAS
    peer_ca_due = esp_timer_get_time() >= peer_ca_refresh_at;
#endif
    if (identity_use_allowed() && (!proof_recent || peer_ca_due)) {
        WendyConfEnrollment cfg = WendyConfEnrollment_init_zero;
        struct wendy_conf_enrollment_data data = {0};
        nvs_handle_t h;
        if (wendy_conf_copy_enrollment(&cfg, &data) == ESP_OK) {
            if (!validate_config_and_trust(&cfg, &data) && open_identity(&h) == ESP_OK) {
                int64_t started = esp_timer_get_time();
                bool reuse_time = proof_recent && data.generation == verified_time_generation;
                int failed = reuse_time ? 0 : refresh_time(h, cfg.time_url, &data);
#if PKI_REFRESH_PEER_CAS
                if (!failed && peer_ca_due) {
                    uint8_t *key = NULL, *cert = NULL;
                    size_t key_size = 0, cert_size = 0;
                    char principal[160];
                    snprintf(principal, sizeof principal, "spiffe://wendy.sh/tenant/%s/device/%s",
                             cfg.tenant_id, cfg.device_id);
                    struct wendy_pki_validity leaf = {0};
                    time_t expires;
                    if (!load_certificate(h, "certificate", &cert, &cert_size) &&
                        !load_blob(h, "key", &key, &key_size) &&
                        !wendy_pki_verify_identity(cert, cert_size, data.device_roots.data,
                                                   data.device_roots.size, key, key_size, principal,
                                                   time(NULL), &expires, &leaf))
                        refresh_peer_cas(&cfg, &data, (struct wendy_conf_span){cert, cert_size},
                                         leaf.classical_lite, false);
                    if (key)
                        erase(key, key_size);
                    free(key);
                    free(cert);
                }
#endif
                nvs_close(h);
                if (!reuse_time)
                    ESP_LOGI(TAG, "hourly time fetch %s: ms=%u free=%u largest=%u minimum=%u",
                             failed ? "failed" : "done",
                             (unsigned)((esp_timer_get_time() - started) / 1000),
                             (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT),
                             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),
                             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));
            }
            free(data.storage);
        }
        erase(cfg.token, sizeof cfg.token);
    }
    int64_t delay = maintenance_wait_us();
    pthread_mutex_unlock(&identity_lock);
    return delay;
}
static esp_err_t connect_identity(wendy_pki_connection **connection)
{
    if (wendy_pki_crypto_init())
        return ESP_FAIL;
    WendyConfEnrollment cfg = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data data;
    esp_err_t copy_result = wendy_conf_copy_enrollment(&cfg, &data);
    if (copy_result != ESP_OK)
    {
        erase(cfg.token, sizeof cfg.token);
        return copy_result;
    }
    if (validate_config_and_trust(&cfg, &data))
    {
        free(data.storage);
        erase(cfg.token, sizeof cfg.token);
        return ESP_ERR_INVALID_ARG;
    }
    nvs_handle_t h;
    if (open_identity(&h) != ESP_OK)
    {
        free(data.storage);
        erase(cfg.token, sizeof cfg.token);
        return ESP_FAIL;
    }
    uint8_t *key = NULL, *stored = NULL;
    size_t key_size = 0, stored_size = 0;
    struct wendy_conf_span fresh = {0};
    esp_err_t result = ESP_FAIL;
    time_t expires = 0, renew_at = 0;
    struct wendy_pki_validity leaf = {0};
    char principal[160];
    snprintf(principal, sizeof principal, "spiffe://wendy.sh/tenant/%s/device/%s", cfg.tenant_id,
             cfg.device_id);
    if (seed_clock_from_saved_time(h, data.signed_time, data.tsa_roots) ||
        refresh_time(h, cfg.time_url, &data))
    {
        ESP_LOGE(TAG, "verified current PKI time unavailable; cloud connection held");
        goto done;
    }

    if (identity_key(h, &cfg, &key, &key_size))
    {
        ESP_LOGE(TAG, "identity key unavailable or enrollment binding changed");
        goto done;
    }
    esp_err_t cert_status = nvs_get_blob(h, "certificate", NULL, &stored_size);
    if (cert_status != ESP_ERR_NVS_NOT_FOUND &&
        (cert_status != ESP_OK || load_certificate(h, "certificate", &stored, &stored_size)))
        goto done;
    size_t pending_size = 0;
    esp_err_t pending_status = nvs_get_blob(h, "pending", NULL, &pending_size);
    if (pending_status != ESP_OK && pending_status != ESP_ERR_NVS_NOT_FOUND)
        goto done;
    bool have_pending = pending_status == ESP_OK;
    if (stored)
    {
        time_t now = time(NULL);
        bool stored_valid = !wendy_pki_verify_identity(stored, stored_size, data.device_roots.data,
                                                       data.device_roots.size, key, key_size,
                                                       principal, now, &expires, &leaf);
        if (stored_valid)
            renew_at = renewal_date(&leaf, expires);
        log_identity_lifetime(stored_valid, now, &leaf, expires, renew_at);
        if (!stored_valid && !have_pending)
        {
            ESP_LOGE(TAG, "stored identity invalid or expired; operator recovery required");
            goto done;
        }
    }
    size_t authority_size = 0;
    esp_err_t authority_status = nvs_get_blob(h, "lite_ca", NULL, &authority_size);
    if (authority_status != ESP_OK && authority_status != ESP_ERR_NVS_NOT_FOUND)
        goto done;
    /* Existing installations predate the separately pinned Lite authority.
     * Renew their still-valid identity to obtain it through authenticated PKI.
     * Only the tunnel uses this pin, so maintenance does not renew for it. */
    bool have_authority = authority_status == ESP_OK && authority_size > 0 &&
                          authority_size <= PKI_MAX_RESPONSE;
    bool renew_due = have_pending || !stored || (connection && !have_authority) ||
                     time(NULL) >= renew_at;
    if (renew_due)
    {
        struct wendy_pki_validity issued_leaf = {0};
        if (issue(h, &cfg, &data, key, key_size, (struct wendy_conf_span){stored, stored_size},
                  principal, &fresh, &expires, &issued_leaf)) {
            /* Renewal can fail transiently. Recheck the stored identity after
             * the request, since it may have expired while the request ran. */
            if (!stored ||
                wendy_pki_verify_identity(stored, stored_size, data.device_roots.data,
                                          data.device_roots.size, key, key_size, principal,
                                          time(NULL), &expires, NULL))
            {
                ESP_LOGE(TAG, "pki-core issuance failed; no valid stored identity");
                goto done;
            }
            ESP_LOGW(TAG, "pki-core renewal failed; using still-valid stored identity");
        } else {
            ESP_LOGI(TAG, "pki-core issued identity for %s", cfg.device_id);
            renew_at = renewal_date(&issued_leaf, expires);
            leaf = issued_leaf;
            /* A renewal without the authority header installs no pin. */
            have_authority = nvs_get_blob(h, "lite_ca", NULL, &authority_size) == ESP_OK &&
                             authority_size > 0 && authority_size <= PKI_MAX_RESPONSE;
        }
    }
#if PKI_REFRESH_PEER_CAS
    if (fresh.data || !have_pending) {
        struct wendy_conf_span active = fresh.data ? fresh : (struct wendy_conf_span){stored, stored_size};
        refresh_peer_cas(&cfg, &data, active, leaf.classical_lite, fresh.data != NULL);
    }
#endif
    /* Maintenance ends here: the time is verified and the identity is valid. */
    if (!connection)
    {
        result = ESP_OK;
        goto done;
    }
    ESP_LOGI(TAG, "connecting to broker %s:%u", cfg.broker_host, (unsigned)cfg.broker_port);
    /* The clock is verified above, so this connection can check certificate dates. */
    if (pki_tls_connect_dated(cfg.broker_host, cfg.broker_port, key, key_size,
                              fresh.data ? fresh : (struct wendy_conf_span){stored, stored_size},
                              data.https_roots, connection)) {
        ESP_LOGW(TAG, "broker TLS connection failed");
        goto done;
    }
    /* The chain can end during the handshake. This also refuses a connection with
     * no recorded date. The result is a normal failed connection with its retry delay. */
    time_t chain_left = (*connection)->peer_chain_expires - time(NULL);
    if (chain_left <= 0) {
        ESP_LOGW(TAG, "broker certificate chain ended during the handshake");
        wendy_pki_close(*connection);
        *connection = NULL;
        goto done;
    }
    ESP_LOGI(TAG, "broker TLS authenticated; awaiting control handshake");
    /* Keep the connection open until the renewal is due. A stop always leaves
     * time to run, and a failed renewal retries after the retry delay. */
    time_t stop_in = renew_at + RENEW_STOP_MARGIN_S - time(NULL);
    if ((renew_due && !fresh.data) || !have_authority || stop_in <= 0)
        stop_in = RENEW_RETRY_S;
    /* A fake broker never closes the connection, so the device must not stay
     * connected past the date on which a new handshake refuses this chain. */
    const char *stop_reason = "renewal";
    if (chain_left + BROKER_CHAIN_STOP_MARGIN_S < stop_in) {
        stop_in = chain_left + BROKER_CHAIN_STOP_MARGIN_S;
        stop_reason = "broker certificate end date";
    }
    (*connection)->renew_deadline_us = esp_timer_get_time() + stop_in * INT64_C(1000000);
    (*connection)->refresh_time = control_refresh_time;
    (*connection)->refresh_deadline_us = esp_timer_get_time() + maintenance_wait_us();
    char stop_text[24];
    format_lifetime(stop_text, stop_in);
    ESP_LOGI(TAG, "broker control connection: planned stop in %s (%s)", stop_text, stop_reason);
    result = ESP_OK;
done:
    if (key)
    {
        erase(key, key_size);
        free(key);
    }
    erase(cfg.token, sizeof cfg.token);
    free(data.storage);
    free(stored);
    free((void *)fresh.data);
    nvs_close(h);
    return result;
}


esp_err_t wendy_pki_connect(wendy_pki_connection **connection)
{
    pthread_mutex_lock(&identity_lock);
    esp_err_t result = identity_use_allowed() ? connect_identity(connection) : ESP_ERR_INVALID_STATE;
    pthread_mutex_unlock(&identity_lock);
    return result;
}

esp_err_t wendy_pki_maintain(void)
{
    pthread_mutex_lock(&identity_lock);
    int64_t started = esp_timer_get_time();
    esp_err_t result = identity_use_allowed() ? connect_identity(NULL) : ESP_ERR_INVALID_STATE;
    ESP_LOGI(TAG, "cloud check %s: ms=%u free=%u largest=%u minimum=%u",
             result == ESP_OK ? "done" : "failed",
             (unsigned)((esp_timer_get_time() - started) / 1000),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),
             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));
    pthread_mutex_unlock(&identity_lock);
    return result;
}

uint32_t wendy_pki_maintenance_wait_ms(void)
{
    pthread_mutex_lock(&identity_lock);
    uint32_t delay = (uint32_t)((maintenance_wait_us() + 999) / 1000);
    pthread_mutex_unlock(&identity_lock);
    return delay;
}

#if CONFIG_WENDY_NET_PEER
struct wendy_pki_agent_setup {
    wendy_pki_connection *connection;
    struct pki_der_source source;
    uint64_t generation;
    int64_t deadline;
    bool source_open, complete, started;
};
#endif
static esp_err_t accept_identity_peer(int fd, wendy_pki_connection **connection,
    const struct wendy_lite_trust *trust, bool allow_device,
                                      const struct wendy_pki_stream *stream,
                                      struct wendy_pki_agent_setup *async, bool mesh_scope)
{
    struct wendy_pki_certificate_time certificate_clock = {0};
    const char *stage = "crypto/configuration";
    int crypto_status = wendy_pki_crypto_init();
    WendyConfEnrollment cfg = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data data = {0};
    nvs_handle_t h = 0;
    bool opened = false;
    uint8_t *key = NULL, *cert = NULL, *lite_ca = NULL;
    size_t key_size = 0, cert_size = 0, lite_ca_size = 0;
    time_t expires = 0;
    esp_err_t result = ESP_FAIL;
#if CONFIG_WENDY_NET_PEER
    struct pki_der_source local_source = {0};
    struct pki_der_source *certificate_source = async ? &async->source : &local_source;
    uint8_t *input_reservation = NULL;
    uint8_t preparation_cookie = 0;
    bool preparation_held = false;
    int64_t preparation_deadline = 0;
#else
    (void)async;
#endif
#if CONFIG_WENDY_NET_PEER
    bool consume_native = !trust && (allow_device || stream);
#else
    bool consume_native = false;
#endif
    bool direct_lan = consume_native && !mesh_scope && !stream;
    if (consume_native && !mesh_scope) {
        stage = "trusted clock";
        bool clock_ready = native_accept_clock_ready(direct_lan, &certificate_clock);
        if (async && !clock_ready) {
            result = ESP_ERR_TIMEOUT;
            goto done;
        }
        if (!clock_ready) {
            /* A standalone enrolled device may have neither Cloud nor a mesh
             * attachment to initialize its clock. Obtain the same nonce-bound
             * proof before validating management certificates, then release
             * the time/HTTPS snapshot before loading the device identity. */
            if (wendy_conf_copy_enrollment(&cfg, &data) != ESP_OK ||
                validate_config_and_trust(&cfg, &data) || open_identity(&h) != ESP_OK)
                goto done;
            opened = true;
            if (seed_clock_from_saved_time(h, data.signed_time, data.tsa_roots) ||
                refresh_time(h, cfg.time_url, &data) || !wendy_conf_is_current() ||
                wendy_pki_reset_in_progress())
                goto done;
            free(data.storage);
            data = (struct wendy_conf_enrollment_data){0};
            nvs_close(h);
            opened = false;
        }
    }
#if CONFIG_WENDY_NET_PEER
    if (consume_native && !async) {
        stage = "native workspace admission";
        /* A readiness sample in the accept loop is not admission. The actor
         * may have claimed its input/workspace meanwhile. Wait here, after
         * optional HTTPS time bootstrap, before any native trust/input/key
         * preparation can overlap that live actor handshake. */
        preparation_deadline = esp_timer_get_time() + INT64_C(60000000);
        if (!pki_native_prepare_with_identity(&preparation_cookie, &identity_lock,
                                              preparation_deadline)) {
            result = ESP_ERR_TIMEOUT;
            goto done;
        }
        preparation_held = true;
        /* Reset/configuration may have changed while identity was unlocked.
         * Do not start another HTTPS bootstrap while holding this workspace. */
        if (!identity_use_allowed() ||
            !native_accept_clock_ready(direct_lan, &certificate_clock)) {
            result = ESP_ERR_TIMEOUT;
            goto done;
        }
    }
#endif
    stage = "trust snapshot";
    esp_err_t copied = consume_native ? wendy_conf_copy_device_trust(&cfg, &data)
                                      : wendy_conf_copy_enrollment(&cfg, &data);
    if (crypto_status || copied != ESP_OK || !valid_config(&cfg))
        goto done;
    if (consume_native) {
        select_peer_device_roots(&cfg, &data);
        stage = "CA validation";
#if CONFIG_WENDY_NET_PEER
        if (check_device_roots(&data))
            goto done;
#else
        if (wendy_pki_verify_roots(data.device_roots.data, data.device_roots.size))
            goto done;
#endif
#if CONFIG_WENDY_NET_PEER
        /* Root parsing needs temporary workspace too. Reserve only after that
         * verification, releasing the snapshot when roots are immutable flash
         * bytes; the smaller owned root copy is made below after the pin. */
        if (data.device_roots.data == wendy_pki_device_roots_start) {
            struct wendy_conf_span roots = data.device_roots;
            uint64_t generation = data.generation;
            free(data.storage);
            data = (struct wendy_conf_enrollment_data){.device_roots = roots,
                                                       .generation = generation};
        }
        input_reservation = pki_tls_input_take(NATIVE_TLS_INPUT_RESERVE);
#endif
    } else if (validate_config_and_trust(&cfg, &data))
        goto done;
    stage = "identity storage";
    if (open_identity(&h) != ESP_OK)
        goto done;
    opened = true;
#if !CONFIG_MBEDTLS_SSL_TLS1_3_SIG_MLDSA65
    /* Direct management uses the Lite pin only on classical-only firmware. */
    if (!trust && load_certificate(h, "lite_ca", &lite_ca, &lite_ca_size)) {
        free(lite_ca);
        lite_ca = NULL;
        lite_ca_size = 0;
        ESP_LOGD(TAG, "no Lite operator authority; primary operators only");
    }
#endif
    char principal[160];
    snprintf(principal, sizeof principal, "spiffe://wendy.sh/tenant/%s/device/%s",
             cfg.tenant_id, cfg.device_id);
#if CONFIG_WENDY_NET_PEER
    if (consume_native) {
        /* Drop issuance/time-only data before allocating the stored PEM chain. */
        size_t roots_size = data.device_roots.size;
        if (data.device_roots.data != data.storage) {
            uint8_t *copy = malloc(roots_size + 1);
            if (!copy)
                goto done;
            memcpy(copy, data.device_roots.data, roots_size);
            free(data.storage);
            data.storage = copy;
        }
        data.storage[roots_size] = 0;
        data.device_roots = (struct wendy_conf_span){data.storage, roots_size};
        data.signed_time = data.tsa_roots = data.https_roots = (struct wendy_conf_span){0};
    }
#endif
    stage = "stored key/certificate";
    if (identity_key(h, &cfg, &key, &key_size) ||
#if CONFIG_WENDY_NET_PEER
        (consume_native ? load_native_certificate(h, &cert, &cert_size, certificate_source)
                        : load_certificate(h, "certificate", &cert, &cert_size))) {
#else
        load_certificate(h, "certificate", &cert, &cert_size)) {
#endif
        ESP_LOGE(TAG, "accepted identity key/certificate allocation or storage read failed");
        goto done;
    }
    if (mesh_scope && mesh_certificate_prepare(h, data.generation, &certificate_clock))
        goto done;
    if (!consume_native &&
        wendy_pki_verify_identity(cert, cert_size, data.device_roots.data, data.device_roots.size,
                                  key, key_size, principal, time(NULL), &expires, NULL))
        goto done;
    /* An authorized relay stream can traverse a BLE mesh. Keep a bounded
     * setup window for the device chain, operator TLS and signed grant. Grant
     * and certificate expiry are still verified independently below. */
    /* Native agent TCP may arrive through BLE just like the app endpoint.
     * Certificate flights need a finite radio budget, independently of the
     * physical address used by an operator or loopback app relay. */
    int64_t deadline =
        esp_timer_get_time() + (trust || consume_native ? INT64_C(60000000) : INT64_C(15000000));
#if CONFIG_WENDY_NET_PEER
    if (preparation_held)
        deadline = preparation_deadline;
#endif
    stage = "TLS/session setup";
    int accepted;
#if CONFIG_WENDY_NET_PEER
    if (consume_native) {
        time_t verify_at = mesh_scope ? certificate_clock.seconds : time(NULL);
        if (direct_lan) {
            if (certificate_clock.generation != data.generation ||
                !wendy_conf_snapshot_current(data.generation))
                goto done;
            verify_at = wendy_pki_certificate_now(&certificate_clock, esp_timer_get_time(), 0);
            if (verify_at <= 0)
                goto done;
        }
        /* Legacy PEM input uses ordinary TLS setup; only the indexed DER
         * constructor can take ownership of this preferred allocation. */
        if (!certificate_source->count) {
            pki_tls_input_return(input_reservation, NATIVE_TLS_INPUT_RESERVE);
            input_reservation = NULL;
            pki_tls_input_discard_cached();
        }
        size_t roots_size = data.device_roots.size;
        struct pki_tls_owned_identity owned = {
            .key = key,
            .key_size = key_size,
            .certificate = (char *)cert,
            .certificate_size = cert_size,
            .verify_at = verify_at,
            .lan_certificate_clock = direct_lan ? &certificate_clock : NULL,
            .certificate_floor = certificate_clock.floor,
            .mesh_certificate_policy = mesh_scope,
            .boot_uncertain = certificate_clock.uncertain,
            .certificate_generation = data.generation,
            .trust = data.storage,
            .trust_capacity = roots_size + 1,
            .read_der = certificate_source->count ? pki_der_cache_read : NULL,
            .hash_der = certificate_source->count ? pki_der_cache_hash : NULL,
            .read_der_range = certificate_source->count ? pki_der_cache_read_range : NULL,
            .der_context = certificate_source,
            /* Operator paths are larger than device paths. Preserve their
             * input hole before local parsing to avoid a simultaneous 24KiB
             * old buffer and its larger Certificate-message replacement. */
            .input_reserve = NATIVE_TLS_INPUT_RESERVE,
            .input_reservation = input_reservation,
            .reserve_records_first = true,
            .preparation_owner = preparation_held ? &preparation_cookie : NULL,
            .lite_authority = lite_ca,
            .lite_authority_size = lite_ca_size};
        if (wendy_conf_copy_lite_intermediates(data.generation, &owned.lite_issuer_der,
                                               &owned.lite_issuer_size) != ESP_OK &&
            !wendy_conf_snapshot_current(data.generation))
            goto done;
        data.device_roots = (struct wendy_conf_span){data.storage, roots_size};
        data.storage = NULL;
        key = NULL;
        cert = NULL;
        input_reservation = NULL;
        accepted =
            async    ? pki_tls_agent_begin(stream, cfg.tenant_id, cfg.device_id, &owned,
                                           data.device_roots, connection)
            : stream ? pki_tls_accept_owned_stream(stream, &owned, data.device_roots, cfg.tenant_id,
                                                   cfg.device_id, connection, deadline)
                     : pki_tls_accept_owned(&fd, &owned, data.device_roots, cfg.tenant_id,
                                            cfg.device_id, connection, deadline);
        if (async && !accepted) {
            if (!wendy_conf_snapshot_current(data.generation) || wendy_pki_reset_in_progress()) {
                wendy_pki_close(*connection);
                *connection = NULL;
                goto done;
            }
            mesh_certificate_remember(data.generation, &(*connection)->certificate_time);
            async->generation = data.generation;
            async->deadline = deadline;
            if (certificate_source->count) {
                async->source_open = true;
                opened = false;
        }
            result = ESP_OK;
            goto done;
        }
        if (!accepted)
            expires = (*connection)->device_expires;
    } else
#endif
    if (stream)
        accepted =
            pki_tls_accept_stream(stream, key, key_size, (struct wendy_conf_span){cert, cert_size},
                                  data.device_roots, (struct wendy_conf_span){lite_ca, lite_ca_size},
                                  cfg.tenant_id, connection, deadline);
    else if (trust)
    {
        if (load_certificate(h, "lite_ca", &lite_ca, &lite_ca_size)) {
            ESP_LOGE(TAG, "Lite operator authority unavailable; authenticated renewal required");
            goto done;
        }
        accepted = pki_tls_accept_lite(fd, key, key_size, (struct wendy_conf_span){cert, cert_size},
                                      (struct wendy_conf_span){lite_ca, lite_ca_size},
                                      cfg.tenant_id, connection, deadline);
    }
    else if (allow_device)
        accepted = pki_tls_accept_lan(fd, key, key_size, (struct wendy_conf_span){cert, cert_size},
                                     data.device_roots,
                                     (struct wendy_conf_span){lite_ca, lite_ca_size},
                                     cfg.tenant_id, connection, deadline);
    else
        accepted = pki_tls_accept(fd, key, key_size, (struct wendy_conf_span){cert, cert_size},
                                 data.device_roots, (struct wendy_conf_span){lite_ca, lite_ca_size},
                                 cfg.tenant_id, connection, deadline);
    fd = -1; /* pki_tls_accept owns the socket, including failures. */
    if (!accepted) {
        (*connection)->device_expires = expires;
        int64_t now_us = esp_timer_get_time();
        time_t now = direct_lan ? wendy_pki_certificate_now(&certificate_clock, now_us, 0)
                               : time(NULL);
        if ((!direct_lan || (now > 0 && wendy_conf_snapshot_current(data.generation))) &&
            !pki_limit_session(*connection, now, now_us) &&
            (!trust || (!wendy_pki_sha256((uint8_t *)principal, strlen(principal),
                                          (*connection)->device_hash) &&
                       !pki_relay_grant(*connection, trust, deadline)))) {
            result = ESP_OK;
        } else {
            wendy_pki_close(*connection);
            *connection = NULL;
        }
    }
done:
    if (result != ESP_OK)
        ESP_LOGW(TAG, "accepted identity failed at %s: free=%u largest=%u minimum=%u", stage,
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT),
            (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),
            (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));
    if (fd >= 0) close(fd);
#if CONFIG_WENDY_NET_PEER
    pki_tls_input_return(input_reservation, NATIVE_TLS_INPUT_RESERVE);
#endif
    if (key) { erase(key, key_size); free(key); }
    free(lite_ca);
    free(cert);
    free(data.storage);
    erase(cfg.token, sizeof cfg.token);
    if (opened) nvs_close(h);
#if CONFIG_WENDY_NET_PEER
    if (preparation_held)
        wendy_pki_handshake_release(&preparation_cookie);
#endif
    return result;
}

#if CONFIG_WENDY_NET_PEER
esp_err_t wendy_pki_agent_begin(const struct wendy_pki_stream *stream,
                                struct wendy_pki_agent_setup **out)
{
    if (!out || !stream || !stream->read || !stream->write || !stream->wait)
        return ESP_ERR_INVALID_ARG;
    *out = NULL;
    if (pthread_mutex_trylock(&identity_lock))
        return ESP_ERR_TIMEOUT;
    struct wendy_pki_agent_setup *op = pki_owned_calloc(1, sizeof *op);
    esp_err_t r = op ? ESP_ERR_INVALID_STATE : ESP_ERR_NO_MEM;
    if (op && identity_use_allowed())
        r = accept_identity_peer(-1, &op->connection, NULL, true, stream, op, true);
    pthread_mutex_unlock(&identity_lock);
    if (r != ESP_OK) {
        wendy_pki_agent_dispose(op);
        return r;
    }
    *out = op;
    return ESP_OK;
}
void wendy_pki_agent_add_issuers(struct wendy_pki_agent_setup *op,
                                 struct wendy_pki_net_issuers *snapshot)
{
    if (!op || op->started) {
        wendy_pki_net_release_issuers(snapshot);
        return;
    }
    pki_tls_net_add_issuers(op->connection, snapshot);
}
int wendy_pki_agent_step(struct wendy_pki_agent_setup *op)
{
    if (!op || !op->connection || op->complete || wendy_pki_reset_in_progress() ||
        !wendy_conf_snapshot_current(op->generation) || esp_timer_get_time() >= op->deadline)
        return -1;
    op->started = true;
    int r = pki_tls_agent_advance(op->connection);
    if (!wendy_conf_snapshot_current(op->generation) || wendy_pki_reset_in_progress() ||
        esp_timer_get_time() >= op->deadline)
        return -1;
    if (!r) {
        op->complete = true;
        /* The worker finished all certificate presentation before the actor
         * takes this context. Keep even read-handle teardown off the actor. */
        if (op->source_open) {
            nvs_close(op->source.handle);
            op->source_open = false;
        }
    }
    return r;
}
wendy_pki_connection *wendy_pki_agent_take(struct wendy_pki_agent_setup *op,
                                           struct wendy_pki_agent_info *info)
{
    if (!op || !op->complete || !info || wendy_pki_reset_in_progress() ||
        !wendy_conf_snapshot_current(op->generation) || esp_timer_get_time() >= op->deadline ||
        esp_timer_get_time() >= op->connection->session_deadline_us)
        return NULL;
    *info =
        (struct wendy_pki_agent_info){.role = op->connection->peer_role,
                                      .config_generation = op->generation,
                                      .session_deadline_us = op->connection->session_deadline_us};
    wendy_pki_connection *connection = op->connection;
    if (info->role == WENDY_PEER_ROLE_DEVICE && connection->mesh_peer[0]) {
        /* The URI parser has already checked UUID length and lowercase hex. */
        unsigned nibble = 0;
        for (unsigned i = 0; i < 36; i++) {
            char c = connection->mesh_peer[i];
            if (c == '-')
                continue;
            uint8_t v = c >= 'a' ? c - 'a' + 10 : c - '0';
            info->device[nibble / 2] |= (nibble & 1) ? v : (v << 4);
            nibble++;
        }
        info->has_device = true;
    }
    op->connection = NULL;
    wendy_pki_agent_dispose(op);
    return connection;
}
void wendy_pki_agent_dispose(struct wendy_pki_agent_setup *op)
{
    if (!op)
        return;
    wendy_pki_close(op->connection);
    if (op->source_open)
        nvs_close(op->source.handle);
    pki_owned_free(op);
}
#endif

/* Read/verify effects are inert until called by an outer protocol worker. */
int wendy_pki_mesh_local_part(const struct wendy_pki_mesh_identity *clock, const uint8_t hash[32],
                              size_t offset, uint8_t out[1024], size_t *total)
{
    if (!clock || !hash || !total)
        return -1;
    *total = 0;
    if (pthread_mutex_trylock(&identity_lock))
        return -2;
    char tenant[37], device[65];
    int result = -1;
    nvs_handle_t handle;
    wendy_conf_enrollment_identity(tenant, device);
    if (identity_use_allowed() && wendy_conf_snapshot_current(clock->config_generation) &&
        !strcmp(tenant, clock->tenant) && !strcmp(device, clock->device) &&
        open_identity(&handle) == ESP_OK) {
        struct pki_der_source source;
        if (!pki_der_cache_open(handle, &source))
            result = pki_der_cache_part(&source, hash, offset, out, total);
        nvs_close(handle);
    }
    pthread_mutex_unlock(&identity_lock);
    return result;
}
int wendy_pki_net_mesh_status(void)
{
    if (pthread_mutex_trylock(&identity_lock))
        return -1;
    char tenant[37], device[65];
    wendy_conf_enrollment_identity(tenant, device);
    bool available = identity_use_allowed() && wendy_conf_is_current() &&
        wendy_identity_uuid((const unsigned char *)tenant, strlen(tenant)) &&
        wendy_identity_uuid((const unsigned char *)device, strlen(device));
    pthread_mutex_unlock(&identity_lock);
    return available ? 1 : 0;
}
time_t wendy_pki_mesh_identity_time(const struct wendy_pki_mesh_identity *identity,
                                    int64_t now_us)
{
    return identity ? wendy_pki_certificate_now(&identity->certificate_time, now_us, time(NULL)) : 0;
}
bool wendy_pki_mesh_identity_current(const struct wendy_pki_mesh_identity *identity,
                                     int64_t now_us)
{
    if (!identity || wendy_pki_reset_in_progress() ||
        !wendy_conf_snapshot_current(identity->config_generation))
        return false;
    time_t now = wendy_pki_mesh_identity_time(identity, now_us);
    return now > 0 && identity->certificate_expires > now;
}
bool wendy_pki_operator_snapshot_current(const struct wendy_pki_mesh_identity *clock)
{
    return wendy_pki_mesh_identity_current(clock, esp_timer_get_time());
}
static int verify_provisioned_lite_path(const uint8_t *leaf, size_t leaf_size,
    struct wendy_conf_span issuers, struct wendy_conf_span roots, const char *tenant, time_t now,
    const struct wendy_pki_certificate_time *policy, struct wendy_pki_mesh_peer *peer)
{
    const uint8_t *parts[WENDY_CERT_BUNDLE_MAX_CERTS] = {leaf};
    size_t lengths[WENDY_CERT_BUNDLE_MAX_CERTS] = {leaf_size};
    size_t offset = 0, count = 1;
    while (offset < issuers.size) {
        if (count == WENDY_CERT_BUNDLE_MAX_CERTS ||
            wendy_cert_der_next(issuers.data, issuers.size, &offset, &parts[count], &lengths[count]) != 1)
            return -1;
        count++;
    }
    return wendy_pki_mesh_chain_policy(parts, lengths, count, roots.data, roots.size,
                                      tenant, now, policy, peer);
}

static int public_verify_snapshot(const struct wendy_pki_mesh_identity *clock,
                                  const uint8_t *const *der, const size_t *sizes, size_t count,
                                  void *peer, bool operator)
{
    if (!clock || !der || !sizes || !count || !peer || !wendy_conf_is_current() ||
        wendy_pki_reset_in_progress())
        return -1;
    int64_t monotonic = esp_timer_get_time();
    if (!wendy_pki_mesh_identity_current(clock, monotonic))
        return -1;
    WendyConfEnrollment config = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data trust = {0};
    uint8_t hash[32];
    int result = -1;
    if (wendy_conf_copy_device_trust(&config, &trust) != ESP_OK)
        goto done;
    select_peer_device_roots(&config, &trust);
    if (trust.generation != clock->config_generation || strcmp(config.tenant_id, clock->tenant) ||
        strcmp(config.device_id, clock->device) ||
        wendy_pki_sha256(trust.device_roots.data, trust.device_roots.size, hash) ||
        memcmp(hash, clock->trust_hash, 32))
        goto done;
    time_t now = wendy_pki_mesh_identity_time(clock, monotonic);
    struct wendy_pki_certificate_time policy = clock->certificate_time;
    result = operator ? wendy_pki_operator_chain_policy(der, sizes, count, trust.device_roots.data,
                        trust.device_roots.size, clock->tenant, now, &policy, peer)
                      : wendy_pki_mesh_chain_policy(der, sizes, count, trust.device_roots.data,
                        trust.device_roots.size, clock->tenant, now, &policy, peer);
    if (result && !operator) {
        uint8_t *issuers;
        size_t issuer_size;
        if (wendy_conf_copy_lite_intermediates(trust.generation, &issuers, &issuer_size) == ESP_OK && issuer_size)
            result = verify_provisioned_lite_path(der[0], sizes[0],
                (struct wendy_conf_span){issuers, issuer_size}, trust.device_roots, clock->tenant,
                now, &policy, peer);
        free(issuers);
    }
    if (!wendy_conf_snapshot_current(trust.generation) || wendy_pki_reset_in_progress())
        result = -1;
done:
    free(trust.storage);
    return result;
}
int wendy_pki_mesh_verify_snapshot(const struct wendy_pki_mesh_identity *clock,
                                   const uint8_t *const *der, const size_t *sizes, size_t count,
                                   struct wendy_pki_mesh_peer *peer)
{
    return public_verify_snapshot(clock, der, sizes, count, peer, false);
}
int wendy_pki_operator_verify_snapshot(const struct wendy_pki_mesh_identity *clock,
                                       const uint8_t *const *der, const size_t *sizes, size_t count,
                                       struct wendy_pki_operator_peer *peer)
{
    return public_verify_snapshot(clock, der, sizes, count, peer, true);
}

#if CONFIG_WENDY_NET_PEER
struct wendy_pki_net_setup {
    wendy_pki_connection *connection;
    struct wendy_pki_mesh_identity identity;
    struct pki_der_source source;
    bool source_open, application, complete, started;
    char expected[37];
};
static esp_err_t mesh_connect(const char *host, unsigned port, const char *router,
                              wendy_pki_connection **connection,
                              struct wendy_pki_mesh_identity *identity,
                              const struct wendy_pki_stream *stream, bool server,
                              const char *protocol, int accepted_fd, char accepted_peer[37],
                              struct wendy_pki_net_setup *async)
{
    bool incoming = accepted_fd >= 0;

    bool application = protocol && !strcmp(protocol, "wendy-app-mesh-tls/1");
    bool native_stream =
        stream && protocol && (async || !strcmp(protocol, "wendy-local-mesh-ble/2"));
    if (!protocol || !connection || !identity || (!incoming && !native_stream && !router) ||
        (native_stream && (!stream->read || !stream->write || !stream->wait || !accepted_peer)) ||
        (incoming && (!server || !protocol || !accepted_peer)) ||
        (router && !wendy_identity_uuid((const unsigned char *)router, strlen(router)))) {
        if (accepted_fd >= 0)
            close(accepted_fd);
        return ESP_ERR_INVALID_ARG;
    }
    if (accepted_peer)
        accepted_peer[0] = 0;
    *connection = NULL;
    memset(identity, 0, sizeof *identity);
    if (async) {
        if (pthread_mutex_trylock(&identity_lock))
            return ESP_ERR_TIMEOUT;
    } else
        pthread_mutex_lock(&identity_lock);
    WendyConfEnrollment cfg = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data data = { 0 };
    nvs_handle_t h = 0;
    bool opened = false;
    uint8_t *key = NULL, *cert = NULL;
    size_t key_size = 0, cert_size = 0;
    esp_err_t result = ESP_FAIL;
    time_t expires = 0;
    struct wendy_pki_certificate_time certificate_clock = {0};
    const char *stage = "configuration";
#if CONFIG_WENDY_NET_PEER
    struct pki_der_source certificate_source = {0};
    uint8_t *input_reservation = NULL;
    bool device_only = protocol != NULL;
#endif
    if (!identity_use_allowed() || !wendy_conf_is_current() || wendy_pki_crypto_init())
        goto done;
#if CONFIG_WENDY_NET_PEER
    if (device_only) {
        /* Pin the final receive hole before a trust snapshot can divide the
         * largest free block. A warm connection needs only device roots;
         * the trusted clock remains bound to this exact configuration. */
        input_reservation = pki_tls_input_take(NATIVE_TLS_INPUT_RESERVE);
        esp_err_t snapshot = wendy_conf_copy_device_trust(&cfg, &data);
        /* The preferred receive hole is optional. Under concurrent app work
         * it must not prevent the mandatory, generation-bound trust snapshot.
         * Release it and retry that ordinary allocation before TLS setup. */
        if (snapshot == ESP_ERR_NO_MEM && input_reservation) {
            pki_tls_input_return(input_reservation, NATIVE_TLS_INPUT_RESERVE);
            input_reservation = NULL;
            pki_tls_input_discard_cached();
            snapshot = wendy_conf_copy_device_trust(&cfg, &data);
        }
        if (snapshot != ESP_OK || !valid_config(&cfg) ||
            !wendy_conf_snapshot_current(data.generation))
            goto done;
        select_peer_device_roots(&cfg, &data);
        /* Prime the complete bundle-policy check before app flows occupy the
         * heap. Return the optional record hole while doing this once; later
         * management handshakes reuse only the exact generation/hash match.
         * TLS path/peer verification still runs for every connection. */
        uint8_t root_hash[32];
        if (!device_roots_checked(&data, root_hash)) {
            pki_tls_input_return(input_reservation, NATIVE_TLS_INPUT_RESERVE);
            input_reservation = NULL;
            pki_tls_input_discard_cached();
            if (check_device_roots(&data))
                goto done;
            input_reservation = pki_tls_input_take(NATIVE_TLS_INPUT_RESERVE);
        }
    } else
#endif
        if (wendy_conf_copy_enrollment(&cfg, &data) != ESP_OK ||
            validate_config_and_trust(&cfg, &data))
        goto done;
    if (!wendy_identity_uuid((const unsigned char *)cfg.device_id, strlen(cfg.device_id)) ||
        (router && !strcmp(cfg.device_id, router)) || open_identity(&h) != ESP_OK)
        goto done;
    opened = true;
    stage = "local certificate clock";
    if (mesh_certificate_prepare(h, data.generation, &certificate_clock))
        goto done;
#if CONFIG_WENDY_NET_PEER
    if (protocol) {
        /* Signed time and both service trust bundles have served their purpose.
         * Keep only the exact device trust snapshot through this connection.
         * No configuration-cache pointer escapes its lock. */
        if (wendy_pki_sha256(data.device_roots.data, data.device_roots.size, identity->trust_hash))
            goto done;
        size_t roots_size = data.device_roots.size;
        size_t storage_size = data.signed_time.size + data.device_roots.size + data.tsa_roots.size +
                              data.https_roots.size;
        if (data.device_roots.data != data.storage && !cfg.provision_trust) {
            uint8_t *copy = malloc(roots_size + 1);
            if (!copy)
                goto done;
            memcpy(copy, data.device_roots.data, roots_size);
            free(data.storage);
            data.storage = copy;
        } else if (!device_only) {
            memmove(data.storage, data.device_roots.data, roots_size);
            uint8_t *compact = realloc(data.storage, roots_size + 1);
            if (compact)
                data.storage = compact;
            else if (storage_size <= roots_size)
                goto done;
        }
        data.storage[roots_size] = 0;
        data.device_roots = (struct wendy_conf_span){data.storage, roots_size};
        data.signed_time = data.tsa_roots = data.https_roots = (struct wendy_conf_span){0};
    }
#endif
    char principal[106];
    snprintf(principal, sizeof principal, "spiffe://wendy.sh/tenant/%.36s/device/%.36s",
        cfg.tenant_id, cfg.device_id);
    stage = "stored key/certificate";
    if (identity_key(h, &cfg, &key, &key_size) ||
#if CONFIG_WENDY_NET_PEER
        (protocol ? load_native_certificate(h, &cert, &cert_size, &certificate_source)
                  : load_certificate(h, "certificate", &cert, &cert_size)))
#else
        load_certificate(h, "certificate", &cert, &cert_size))
#endif
        goto done;
    stage = "local certificate verification";
#if CONFIG_WENDY_NET_PEER
    if (protocol && !certificate_source.count) {
        /* The optional DER cache may be absent. Preserve the complete PEM
         * constructor path instead of requiring an early DER reservation. */
        pki_tls_input_return(input_reservation, NATIVE_TLS_INPUT_RESERVE);
        input_reservation = NULL;
        pki_tls_input_discard_cached();
    }
#endif
    stage = "mesh TLS";
    int tls_result;
#if CONFIG_WENDY_NET_PEER
    if (protocol) {
        struct pki_tls_owned_identity owned = {
            .key = key,
            .key_size = key_size,
            .certificate = (char *)cert,
            .certificate_size = cert_size,
            .verify_at = certificate_clock.seconds,
            .certificate_floor = certificate_clock.floor,
            .mesh_certificate_policy = true,
            .boot_uncertain = certificate_clock.uncertain,
            .certificate_generation = data.generation,
            .trust = data.storage,
            .trust_capacity = data.device_roots.size + 1,
            /* Preserve a receive-buffer hole while placing identity objects,
             * then lend it to local-path verification before TLS starts.
             * Native carriers need this just as app sessions do when a
             * sibling encrypted carrier already occupies the heap. */
            .reserve_records_first = true,
            .input_reserve = NATIVE_TLS_INPUT_RESERVE,
            .input_reservation = input_reservation,
            .read_der = certificate_source.count ? pki_der_cache_read : NULL,
            .hash_der = certificate_source.count ? pki_der_cache_hash : NULL,
            .read_der_range = certificate_source.count ? pki_der_cache_read_range : NULL,
            .der_context = &certificate_source};
        if (certificate_source.count && !strcmp(protocol, "wendy-local-mesh-ble/2")) {
            owned.public_chain = public_der_source(&certificate_source, data.generation);
            if (!owned.public_chain)
                goto done;
        }
        if (async && certificate_source.count) {
            async->source = certificate_source;
            owned.der_context = &async->source;
        }
        if (wendy_conf_copy_lite_intermediates(data.generation, &owned.lite_issuer_der,
                                               &owned.lite_issuer_size) != ESP_OK &&
            !wendy_conf_snapshot_current(data.generation)) {
            pki_public_chain_free(owned.public_chain);
            goto done;
        }
        data.storage = NULL;
        key = NULL;
        cert = NULL;
        input_reservation = NULL;
        tls_result =
            async      ? pki_tls_net_begin(stream, server, cfg.tenant_id, cfg.device_id, &owned,
                                           data.device_roots, application, connection)
            : incoming ? pki_tls_net_accept(&accepted_fd, cfg.tenant_id, cfg.device_id, &owned,
                                            data.device_roots, protocol, connection)
            : native_stream ? pki_tls_net_stream(stream, server, cfg.tenant_id, cfg.device_id,
                                                 router, &owned, data.device_roots, connection)
                            : pki_tls_net_connect(host, port, cfg.tenant_id, cfg.device_id, router,
                                                  &owned, data.device_roots, protocol, connection);
    } else
        tls_result = -1;
#endif
    if (tls_result)
        goto done;
    if (!expires)
        expires = (*connection)->device_expires;
    if (!async && (*connection)->operator_expires < expires)
        expires = (*connection)->operator_expires;
    if (!wendy_conf_is_current() || !wendy_conf_snapshot_current(data.generation) ||
        wendy_pki_reset_in_progress() ||
        expires <= wendy_pki_certificate_now(&(*connection)->certificate_time,
                                              esp_timer_get_time(), time(NULL))) {
        wendy_pki_close(*connection);
        *connection = NULL;
        goto done;
    }
    memcpy(identity->journal_trust_hash,
           cfg.provision_trust ? data.device_roots_source_hash : identity->trust_hash, 32);
    stage = "route revision reservation";
    if (!application) {
        if (reserve_boot_revisions(h))
            goto done;
    }
    memcpy(identity->tenant, cfg.tenant_id, 37);
    memcpy(identity->device, cfg.device_id, 37);
    memcpy(identity->peer, (*connection)->mesh_peer, sizeof identity->peer);
    identity->certificate_not_before = (*connection)->device_signing_not_before;
    identity->certificate_expires = expires;
    identity->certificate_time = (*connection)->certificate_time;
    mesh_certificate_remember(data.generation, &identity->certificate_time);
    if (verified_time_generation == data.generation) {
        identity->verified_seconds = verified_time_seconds;
        identity->verified_monotonic_us = verified_time_monotonic_us;
    }
    identity->config_generation = data.generation;
    (*connection)->device_expires = expires;
    int64_t admitted_us = esp_timer_get_time();
    int64_t lifetime = expires - wendy_pki_mesh_identity_time(identity, admitted_us);
    if (lifetime <= 0 || lifetime > (INT64_MAX - admitted_us) / INT64_C(1000000))
        goto done;
    (*connection)->mesh_deadline_us =
        application ? 0 : admitted_us + lifetime * INT64_C(1000000);
    if (accepted_peer)
        memcpy(accepted_peer, (*connection)->mesh_peer, 37);
#if CONFIG_WENDY_NET_PEER
    if (async && certificate_source.count) {
        async->source_open = true;
        opened = false;
    }
#endif
    result = ESP_OK;
done:
    if (accepted_fd >= 0)
        close(accepted_fd);
#if CONFIG_WENDY_NET_PEER
    pki_tls_input_return(input_reservation, NATIVE_TLS_INPUT_RESERVE);
#endif
    if (result != ESP_OK)
        ESP_LOGW(TAG, "native attachment failed at %s", stage);
    if (result != ESP_OK && *connection)
    {
        wendy_pki_close(*connection);
        *connection = NULL;
    }
    if (key)
    {
        erase(key, key_size);
        free(key);
    }
    free(cert);
    free(data.storage);
    erase(cfg.token, sizeof cfg.token);
    if (opened)
        nvs_close(h);
    pthread_mutex_unlock(&identity_lock);
    return result;
}
#if CONFIG_WENDY_NET_PEER
esp_err_t wendy_pki_net_begin(const struct wendy_pki_stream *stream, bool server,
                              const char *expected, bool application,
                              struct wendy_pki_net_setup **out)
{
    if (!out || !stream || !stream->read || !stream->write)
        return ESP_ERR_INVALID_ARG;
    *out = NULL;
    struct wendy_pki_net_setup *op = pki_owned_calloc(1, sizeof *op);
    if (!op)
        return ESP_ERR_NO_MEM;
    if (expected) {
        if (strlen(expected) != 36) {
            pki_owned_free(op);
            return ESP_ERR_INVALID_ARG;
        }
        memcpy(op->expected, expected, 37);
    }
    op->application = application;
    char peer[37];
    esp_err_t r =
        mesh_connect(NULL, 0, expected, &op->connection, &op->identity, stream, server,
                     application ? "wendy-app-mesh-tls/1" : "wendy-local-mesh-ble/2", -1, peer, op);
    if (r != ESP_OK) {
        wendy_pki_net_dispose(op);
        return r;
    }
    *out = op;
    return ESP_OK;
}
esp_err_t wendy_pki_net_allow_operator_routers(struct wendy_pki_net_setup *op)
{
    if (!op || op->complete || op->started || op->application || op->expected[0])
        return ESP_ERR_INVALID_STATE;
#if !CONFIG_WENDY_NET_ROUTER || CONFIG_WENDY_NET_CONSTRAINED_PROFILE ||                            \
    CONFIG_WENDY_NET_ENDPOINT_GATEWAY
    return ESP_ERR_NOT_SUPPORTED;
#else
    wendy_net_memory_snapshot_t memory;
    wendy_net_runtime_memory_snapshot(&memory);
    if (!memory.accepting || !memory.external_enabled)
        return ESP_ERR_NOT_SUPPORTED;
    return pki_tls_net_allow_operators(op->connection) ? ESP_FAIL : ESP_OK;
#endif
}
void wendy_pki_net_add_issuers(struct wendy_pki_net_setup *op,
                               struct wendy_pki_net_issuers *snapshot)
{
    if (!op || op->complete || op->started) {
        wendy_pki_net_release_issuers(snapshot);
        return;
    }
    pki_tls_net_add_issuers(op->connection, snapshot);
}
int wendy_pki_net_step(struct wendy_pki_net_setup *op)
{
    if (!op || op->complete || !op->connection)
        return -1;
    op->started = true;
    if (!wendy_conf_snapshot_current(op->identity.config_generation) ||
        wendy_pki_reset_in_progress())
        return -1;
    int r =
        pki_tls_net_advance(op->connection, op->application, op->expected[0] ? op->expected : NULL);
    if (r)
        return r;
    wendy_pki_connection *c = op->connection;
    if (!wendy_conf_snapshot_current(op->identity.config_generation) ||
        wendy_pki_reset_in_progress() ||
        !wendy_pki_mesh_identity_current(&op->identity, esp_timer_get_time()) ||
        c->operator_expires <= wendy_pki_mesh_identity_time(&op->identity, esp_timer_get_time()))
        return -1;
    if (c->peer_role == WENDY_PEER_ROLE_OPERATOR) {
        const uint8_t *der[8];
        size_t sizes[8], count = 0;
        for (const mbedtls_x509_crt *cert = mbedtls_ssl_get_peer_cert(&c->ssl);
             cert && cert->raw.len; cert = cert->next) {
            if (count == 8)
                return -1;
            der[count] = cert->raw.p;
            sizes[count++] = cert->raw.len;
        }
        c->authenticated_operator = pki_owned_calloc(1, sizeof *c->authenticated_operator);
        if (!c->authenticated_operator ||
            wendy_pki_operator_verify_snapshot(&op->identity, der, sizes, count,
                                               c->authenticated_operator))
            return -1;
        if (c->authenticated_operator->expires < c->operator_expires)
            c->operator_expires = c->authenticated_operator->expires;
        if (pki_limit_session(c, wendy_pki_mesh_identity_time(&op->identity, esp_timer_get_time()),
                              esp_timer_get_time()))
            return -1;
        pki_tls_net_operator_verified(c);
    }
    if (c->operator_expires < op->identity.certificate_expires)
        op->identity.certificate_expires = c->operator_expires;
    memcpy(op->identity.peer, c->mesh_peer, 37);
    c->device_expires = op->identity.certificate_expires;
    c->mesh_deadline_us = op->application ? 0 : c->session_deadline_us;
    op->complete = true;
    /* Certificate presentation has finished on this worker. Taking the ready
     * TLS context on the actor must never close even a read-only NVS handle. */
    if (op->source_open) {
        nvs_close(op->source.handle);
        op->source_open = false;
    }
    return 0;
}
wendy_pki_connection *wendy_pki_net_take(struct wendy_pki_net_setup *op,
                                         struct wendy_pki_mesh_identity *identity)
{
    if (!op || !op->complete)
        return NULL;
    wendy_pki_connection *c = op->connection;
    op->connection = NULL;
    *identity = op->identity;
    wendy_pki_net_dispose(op);
    return c;
}
void wendy_pki_net_dispose(struct wendy_pki_net_setup *op)
{
    if (!op)
        return;
    wendy_pki_close(op->connection);
    if (op->source_open)
        nvs_close(op->source.handle);
    pki_owned_free(op);
}

esp_err_t wendy_pki_net_router_connect(const char *host, unsigned port, const char *peer,
                                       wendy_pki_connection **connection,
                                       struct wendy_pki_mesh_identity *identity)
{
    return mesh_connect(host, port, peer, connection, identity, NULL, false,
                        "wendy-local-mesh-ble/2", -1, NULL, NULL);
}
esp_err_t wendy_pki_net_router_accept(int fd, wendy_pki_connection **connection,
                                      struct wendy_pki_mesh_identity *identity, char peer[37])
{
    return mesh_connect(NULL, 0, NULL, connection, identity, NULL, true, "wendy-local-mesh-ble/2",
                        fd, peer, NULL);
}
esp_err_t wendy_pki_net_router_stream(const struct wendy_pki_stream *stream, bool server,
                                      const char *expected_peer, wendy_pki_connection **connection,
                                      struct wendy_pki_mesh_identity *identity, char peer[37])
{
    if (!stream)
        return ESP_ERR_INVALID_ARG;
    return mesh_connect(NULL, 0, expected_peer, connection, identity, stream, server,
                        "wendy-local-mesh-ble/2", -1, peer, NULL);
}
esp_err_t wendy_pki_app_accept(int fd, wendy_pki_connection **connection,
                               struct wendy_pki_mesh_identity *identity, char peer[37])
{
    return mesh_connect(NULL, 0, NULL, connection, identity, NULL, true, "wendy-app-mesh-tls/1", fd,
                        peer, NULL);
}
esp_err_t wendy_pki_app_connect(const char *host, unsigned port, const char *peer,
                                wendy_pki_connection **connection,
                                struct wendy_pki_mesh_identity *identity)
{
    return mesh_connect(host, port, peer, connection, identity, NULL, false, "wendy-app-mesh-tls/1",
                        -1, NULL, NULL);
}
#if CONFIG_WENDY_NET_PEER
int wendy_pki_net_time_status(void)
{
    if (pthread_mutex_trylock(&identity_lock))
        return -1;
    int proof_recent = !wendy_pki_reset_in_progress() && verified_time_is_recent();
    pthread_mutex_unlock(&identity_lock);
    return proof_recent;
}
esp_err_t wendy_pki_net_bootstrap_time(const struct wendy_pki_stream *stream)
{
    pthread_mutex_lock(&identity_lock);
    WendyConfEnrollment config = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data trust = {0};
    nvs_handle_t handle = 0;
    bool opened = false;
    esp_err_t result = ESP_FAIL;
    if (!identity_use_allowed() || !wendy_conf_is_current() ||
        wendy_conf_copy_time_trust(&config, &trust, true, true) != ESP_OK ||
        select_time_trust(&config, &trust, true) || open_identity(&handle) != ESP_OK)
        goto done;
    opened = true;
    if (seed_clock_from_saved_time(handle, trust.signed_time, trust.tsa_roots) ||
        refresh_time_source(handle, config.time_url, &trust, stream, NULL, false) ||
        !wendy_conf_snapshot_current(trust.generation) || wendy_pki_reset_in_progress())
        goto done;
    result = ESP_OK;
done:
    if (opened)
        nvs_close(handle);
    free(trust.storage);
    erase(config.token, sizeof config.token);
    pthread_mutex_unlock(&identity_lock);
    return result;
}
/* A fixed-destination ciphertext relay, not an IP gateway. Both TLS and the
 * nonce-bound timestamp proof are verified by the requesting device. The
 * relay never receives a destination, key, token or plaintext HTTP request. */
esp_err_t wendy_pki_net_time_tunnel(const struct wendy_pki_stream *stream)
{
    struct tunnel {
        WendyConfEnrollment config;
        uint8_t up[512], down[512];
        char host[254];
    } *t = pki_owned_calloc(1, sizeof *t);
    if (!t)
        return ESP_ERR_NO_MEM;
    struct wendy_conf_enrollment_data trust = {0};
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *addresses = NULL;
    int fd = -1;
    esp_err_t result = ESP_FAIL;
    uint64_t generation = 0;
    if (!stream || !stream->read || !stream->write || !stream->wait || !wendy_conf_is_current() ||
        wendy_pki_reset_in_progress() ||
        wendy_conf_copy_time_trust(&t->config, &trust, false, false) != ESP_OK)
        goto done;
    generation = trust.generation;
    free(trust.storage);
    trust.storage = NULL;
    struct http_parser_url url;
    http_parser_url_init(&url);
    const char *endpoint = t->config.time_url;
    if (strncmp(endpoint, "https://", 8) ||
        http_parser_parse_url(endpoint, strlen(endpoint), 0, &url) ||
        !(url.field_set & (1 << UF_HOST)) || !url.field_data[UF_HOST].len ||
        url.field_data[UF_HOST].len >= sizeof t->host ||
        ((url.field_set & (1 << UF_PORT)) && url.port != 443))
        goto done;
    memcpy(t->host, endpoint + url.field_data[UF_HOST].off, url.field_data[UF_HOST].len);
    erase(t->config.token, sizeof t->config.token);
    int64_t deadline = esp_timer_get_time() + INT64_C(30000000);
    if (getaddrinfo(t->host, "443", &hints, &addresses) || !addresses)
        goto done;
    for (struct addrinfo *a = addresses; a; a = a->ai_next) {
        fd = socket(a->ai_family, SOCK_STREAM, 0);
        if (fd < 0)
            continue;
        if (fd >= FD_SETSIZE || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
            close(fd);
            fd = -1;
            continue;
        }
        if (connect(fd, a->ai_addr, a->ai_addrlen) < 0) {
            int error = 0;
            socklen_t size = sizeof error;
            int64_t until = esp_timer_get_time() + INT64_C(5000000);
            if (until > deadline)
                until = deadline;
            if (errno != EINPROGRESS || time_wait(&fd, true, until) ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) {
                close(fd);
                fd = -1;
                continue;
            }
        }
        break;
    }
    if (fd < 0)
        goto done;
    size_t up_size = 0, up_at = 0, down_size = 0, down_at = 0;
    bool up_eof = false, down_eof = false;
    while (esp_timer_get_time() < deadline && wendy_conf_snapshot_current(generation) &&
           !wendy_pki_reset_in_progress()) {
        bool progress = false;
        ssize_t n;
        if (!up_size && !up_eof) {
            n = stream->read(stream->context, t->up, sizeof t->up);
            if (n > 0) {
                up_size = n;
                up_at = 0;
                progress = true;
            } else if (!n)
                up_eof = true;
            else if (n != -2 && n != -3)
                goto done;
        }
        if (up_size) {
            n = time_send(&fd, t->up + up_at, up_size);
            if (n > 0) {
                up_at += n;
                up_size -= n;
                progress = true;
            } else if (n != -2 && n != -3)
                goto done;
        }
        if (!down_size && !down_eof) {
            n = time_recv(&fd, t->down, sizeof t->down);
            if (n > 0) {
                down_size = n;
                down_at = 0;
                progress = true;
            } else if (!n)
                down_eof = true;
            else if (n != -2 && n != -3)
                goto done;
        }
        if (down_size) {
            n = stream->write(stream->context, t->down + down_at, down_size);
            if (n > 0) {
                down_at += n;
                down_size -= n;
                progress = true;
            } else if (n != -2 && n != -3)
                goto done;
        }
        /* A BLE write only queues its final SDU. Authority EOF must not
         * release the channel while that SDU is waiting for credits. Keep
         * the pipe alive until the requester has read its complete HTTPS
         * response and closed; the same overall deadline bounds this wait. */
        if (up_eof && !up_size && !down_size) {
            result = ESP_OK;
            break;
        }
        if (!progress)
            vTaskDelay(1);
    }
done:
    if (fd >= 0)
        close(fd);
    if (addresses)
        freeaddrinfo(addresses);
    free(trust.storage);
    erase(t, sizeof *t);
    pki_owned_free(t);
    return result;
}
esp_err_t wendy_pki_time_query(const uint8_t *query, size_t size, uint8_t **reply,
                               size_t *reply_size)
{
    if (!query || !size || size > 128 || !reply || !reply_size)
        return ESP_ERR_INVALID_ARG;
    *reply = NULL;
    *reply_size = 0;
    WendyConfEnrollment config = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data trust = {0};
    esp_err_t result = ESP_FAIL;
    if (wendy_conf_is_current() && !wendy_pki_reset_in_progress() &&
        wendy_conf_copy_time_trust(&config, &trust, false, true) == ESP_OK &&
        !select_time_trust(&config, &trust, true) &&
        !pki_http_post(config.time_url, "application/timestamp-query", NULL, query, size, NULL, 0,
                       (struct wendy_conf_span){0}, trust.https_roots, reply, reply_size) &&
        *reply_size && *reply_size <= 65536 && wendy_conf_snapshot_current(trust.generation))
        result = ESP_OK;
    if (result != ESP_OK) {
        free(*reply);
        *reply = NULL;
        *reply_size = 0;
    }
    free(trust.storage);
    erase(config.token, sizeof config.token);
    return result;
}
void wendy_pki_net_time_relay(int fd)
{
    WendyConfEnrollment config = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data trust = {0};
    if (fd >= 0 && fd < FD_SETSIZE && fcntl(fd, F_SETFL, O_NONBLOCK) >= 0 &&
       wendy_conf_is_current() && !wendy_pki_reset_in_progress() &&
        wendy_conf_copy_time_trust(&config, &trust, false, true) == ESP_OK &&
        !select_time_trust(&config, &trust, true)) {
        struct wendy_pki_stream stream = {
            .context = &fd, .read = time_recv, .write = time_send, .wait = time_wait};
        int result = mesh_time_serve(&stream, config.time_url, trust.https_roots, "WNT1");
        ESP_LOGI(TAG, "authenticated app time backend finished: result=%d", result);
    }
    free(trust.storage);
    erase(config.token, sizeof config.token);
    if (fd >= 0)
        close(fd);
}
esp_err_t wendy_pki_net_time_reply(struct wendy_pki_mesh_identity *identity,
                                   const uint8_t nonce[32], const uint8_t *reply, size_t size,
                                   int64_t started)
{
    int64_t now = esp_timer_get_time();
    if (!identity || !nonce || !reply || !size || size > 65536 || started <= 0 || now < started ||
        now - started > INT64_C(30000000))
        return ESP_ERR_INVALID_ARG;
    pthread_mutex_lock(&identity_lock);
    WendyConfEnrollment config = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data trust = {0};
    nvs_handle_t handle = 0;
    bool opened = false;
    esp_err_t result = ESP_FAIL;
    int64_t floor = 0;
    time_t when = 0;
    if (!identity_use_allowed() || !wendy_conf_is_current() ||
        wendy_conf_copy_time_trust(&config, &trust, false, false) != ESP_OK ||
        trust.generation != identity->config_generation ||
        strcmp(config.tenant_id, identity->tenant) || strcmp(config.device_id, identity->device) ||
        select_time_trust(&config, &trust, false) || open_identity(&handle) != ESP_OK)
        goto done;
    opened = true;
    if (read_signed_time_floor(handle, &floor) ||
        wendy_pki_verify_time(reply, size, nonce, trust.tsa_roots.data, trust.tsa_roots.size, floor,
                              &when) ||
        identity->certificate_expires <= when + 30 ||
        !wendy_conf_snapshot_current(trust.generation) ||
        esp_timer_get_time() - started > INT64_C(30000000) || apply_signed_time_floor(handle, when))
        goto done;
    record_verified_time(when, trust.generation);
    identity->verified_seconds = when;
    identity->verified_monotonic_us = verified_time_monotonic_us;
    if (mesh_certificate_sync(identity, when, verified_time_monotonic_us))
        goto done;
    result = ESP_OK;
done:
    if (opened)
        nvs_close(handle);
    free(trust.storage);
    erase(config.token, sizeof config.token);
    pthread_mutex_unlock(&identity_lock);
    return result;
}
#endif
esp_err_t wendy_pki_net_refresh_time(struct wendy_pki_mesh_identity *identity,
                                    const char *relay_host)
{
    if (!identity)
        return ESP_ERR_INVALID_ARG;
    pthread_mutex_lock(&identity_lock);
    WendyConfEnrollment cfg = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data data = {0};
    nvs_handle_t h = 0;
    bool opened = false;
    esp_err_t result = ESP_FAIL;
    if (!identity_use_allowed() || !wendy_conf_is_current() ||
        wendy_conf_copy_time_trust(&cfg, &data, false, 1) != ESP_OK ||
        data.generation != identity->config_generation || select_time_trust(&cfg, &data, 1) ||
        strcmp(cfg.tenant_id, identity->tenant) || strcmp(cfg.device_id, identity->device) ||
        open_identity(&h) != ESP_OK)
        goto done;
    opened = true;
    /* Two carriers usually renew together. Reuse a newer already verified
     * proof from this same generation rather than issuing duplicate HTTPS
     * requests; each carrier still applies its own original lifetime bound. */
    bool newer_proof = verified_time_is_recent() &&
                       verified_time_generation == data.generation &&
                       verified_time_monotonic_us > identity->verified_monotonic_us;
    if (!newer_proof) {
        (void)relay_host;
        if (refresh_time_source(h, cfg.time_url, &data, NULL, NULL, true))
            goto done;
    }
    if (!wendy_conf_is_current() || wendy_pki_reset_in_progress() ||
        identity->certificate_expires <= verified_time_seconds + 30)
        goto done;
    identity->verified_seconds = verified_time_seconds;
    identity->verified_monotonic_us = verified_time_monotonic_us;
    if (mesh_certificate_sync(identity, verified_time_seconds, verified_time_monotonic_us))
        goto done;
    result = ESP_OK;
done:
    if (opened)
        nvs_close(h);
    free(data.storage);
    erase(cfg.token, sizeof cfg.token);
    pthread_mutex_unlock(&identity_lock);
    return result;
}
esp_err_t wendy_pki_net_apply_time(wendy_pki_connection *connection,
                                  const struct wendy_pki_mesh_identity *identity)
{
    if (!connection || !identity)
        return ESP_ERR_INVALID_ARG;
    /* The packet actor must never wait for a network handshake holding this
     * mutex. Its existing time/certificate limits keep running on a retry. */
    if (pthread_mutex_trylock(&identity_lock))
        return ESP_ERR_TIMEOUT;
    int64_t now = esp_timer_get_time();
    esp_err_t result = ESP_FAIL;
    if (identity_use_allowed() && wendy_conf_snapshot_current(identity->config_generation) &&
        identity->config_generation == verified_time_generation &&
        identity->verified_seconds == verified_time_seconds &&
        identity->verified_monotonic_us == verified_time_monotonic_us &&
        !pki_net_apply_time(connection, identity, now))
        result = ESP_OK;
    pthread_mutex_unlock(&identity_lock);
    return result;
}
esp_err_t wendy_pki_net_refresh(wendy_pki_connection *connection,
                               struct wendy_pki_mesh_identity *identity)
{
    if (!connection || !identity || !connection->mesh_deadline_us)
        return ESP_ERR_INVALID_ARG;
    const char *relay = NULL;
    struct wendy_pki_mesh_identity fresh = *identity;
    esp_err_t result = wendy_pki_net_refresh_time(&fresh, relay);
    if (result == ESP_OK)
        result = wendy_pki_net_apply_time(connection, &fresh);
    if (result == ESP_OK)
        *identity = fresh;
    return result;
}
#endif

#endif

static esp_err_t accept_peer(int fd, wendy_pki_connection **connection,
                              const struct wendy_lite_trust *trust, bool allow_device)
{
    pthread_mutex_lock(&identity_lock);
    esp_err_t result = ESP_ERR_INVALID_STATE;
    if (identity_use_allowed())
        result = accept_identity_peer(fd, connection, trust, allow_device, NULL, NULL, false);
    else close(fd);
    pthread_mutex_unlock(&identity_lock);
    return result;
}

esp_err_t wendy_pki_accept(int fd, wendy_pki_connection **connection)
{
    return accept_peer(fd, connection, NULL, false);
}

esp_err_t wendy_pki_accept_stream(const struct wendy_pki_stream *stream,
                                wendy_pki_connection **connection)
{
    if (connection) *connection = NULL;
    if (!stream || !stream->read || !stream->write || !stream->wait || !connection)
        return ESP_ERR_INVALID_ARG;
    pthread_mutex_lock(&identity_lock);
    esp_err_t result = ESP_ERR_INVALID_STATE;
    if (identity_use_allowed())
        result = accept_identity_peer(-1, connection, NULL, false, stream, NULL, false);
    pthread_mutex_unlock(&identity_lock);
    return result;
}
esp_err_t wendy_pki_accept_lan(int fd, wendy_pki_connection **connection)
{
    return accept_peer(fd, connection, NULL, true);
}
esp_err_t wendy_pki_accept_relay(int fd, const struct wendy_lite_trust *trust,
                                  wendy_pki_connection **connection)
{
    if (!trust) { close(fd); return ESP_ERR_INVALID_ARG; }
    return accept_peer(fd, connection, trust, false);
}
