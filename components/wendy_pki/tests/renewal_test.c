/* Orchestration tests use opaque identity markers and mock the certificate
 * import boundary as well as identity verification. Real DER is tested by the
 * TLS/cache/snapshot interoperability fixtures. */
#include "wendy_cert_bundle.h"
#include <string.h>
static const char legacy_classical_pem[] =
    "-----BEGIN CERTIFICATE-----\nMAEB\n-----END CERTIFICATE-----\n"
    "-----BEGIN CERTIFICATE-----\nMAEC\n-----END CERTIFICATE-----\n";
static const uint8_t fake_classical_chain[] = {0x30, 1, 1, 0x30, 1, 2};
static int test_bundle_measure(const uint8_t *p, size_t n, size_t *out)
{
    if (!p || !n)
        return -1;
    *out = n == sizeof legacy_classical_pem - 1 && !memcmp(p, legacy_classical_pem, n)
        ? sizeof fake_classical_chain : n;
    return 0;
}
static int test_bundle_import(const uint8_t *p, size_t n, uint8_t *out, size_t cap, size_t *written)
{
    if (!p || !out || n > cap)
        return -1;
    if (n == sizeof legacy_classical_pem - 1 && !memcmp(p, legacy_classical_pem, n)) {
        memcpy(out, fake_classical_chain, sizeof fake_classical_chain);
        *written = sizeof fake_classical_chain;
        return 0;
    }
    memmove(out, p, n);
    *written = n;
    return 0;
}
#define wendy_cert_bundle_measure test_bundle_measure
#define wendy_cert_bundle_import test_bundle_import
/* Exercise the production connection flow with in-memory NVS and failed HTTP
 * renewal. Cryptographic validation itself is covered by verify_test. */
#include "wendy_pki_internal.h"
#undef ROOT_SIZE
#define ROOT_SIZE(kind) build_roots_size
static size_t build_roots_size = 1;
#include "../src/wendy_pki.c"
#include <assert.h>
#include <errno.h>

/* The separate cache fixture covers storage; this flow verifies that every
 * certificate install passes its invalidation boundary before replacing it. */
static bool cache_invalidated;
int pki_der_cache_invalidate(nvs_handle_t h)
{
    (void)h;
    cache_invalidated = true;
    return 0;
}
void pki_public_certificate_changed(void)
{
}
const uint8_t wendy_pki_device_roots_start[] = {0};
const uint8_t wendy_pki_tsa_roots_start[] = {0};
const uint8_t wendy_pki_https_roots_start[] = {0};
static struct wendy_conf_enrollment_data usb_data;
static const uint8_t usb_roots[] = {1};
#if PKI_REFRESH_PEER_CAS
static int peer_ca_reply, peer_ca_fetches, mesh_issuer_validation, mesh_store_attempts;
static esp_err_t mesh_store_error;
static bool issued_classical, have_legacy_classical_pem;
static size_t stored_peer_ca_size;
#endif
static int bad_roots;
int wendy_pki_verify_roots(const uint8_t *pem, size_t size)
{
    return !pem || !size || bad_roots ? -1 : 0;
}
static const time_t signed_now = 1800000000;
static int64_t durable_floor;
static unsigned floor_writes, revision_writes;
static time_t reply_seconds, verifier_floor;
static time_t clock_now, stored_not_before, stored_expiry;
static bool have_certificate, invalid_certificate, expire_during_renewal;
static int renewal_calls, broker_calls, identity_checks;
static bool pending_certificate, issuance_success;
static char lite_authority[64], pending_authority[64];
static size_t pending_authority_size;
static bool distinct_issued_certificate, stored_is_issued, pending_is_issued;
static bool issuance_received, fail_post_issue_time;
static time_t issued_not_before, issued_expiry;
static time_t broker_chain_end;
static int timestamp_calls;
static void (*timestamp_exchange)(void);
static bool reject_radio_time;
static uint64_t mesh_reserved;
static int mesh_connect_calls;
static bool mesh_tls_failure;
static int64_t monotonic_us, mesh_connect_delay;
static const char *response_authority;
static const char *fail_set;
static int authority_writes, lite_accepts, operator_accepts, lan_accepts;
static int stream_accepts;
static wendy_pki_connection stream_connection, broker_connection;
static bool have_key, have_binding, have_nonce, config_cleared, fail_clear;
static uint64_t snapshot_generation;
static int64_t reset_pending;
static uint8_t stored_nonce[32], random_counter;
static const char *fail_erase;
static int commit_calls, fail_commit;
static int clear_calls, erase_calls;
static uint8_t key_der[256];
static size_t key_der_size;
static WendyConfEnrollment config = {
    .tenant_id = "2558fd76-afc7-466e-9613-6b715296a526",
    .device_id = "00000000-0000-4000-8000-000000000004",
    .token = "test-token",
    .csr_url = "https://csr.example/v1/2558fd76-afc7-466e-9613-6b715296a526",
    .est_url = "https://est.example/.well-known/est/2558fd76-afc7-466e-9613-6b715296a526/cacerts",
    .time_url = "https://time.example",
    .broker_host = "broker.example",
    .broker_port = 5055,
};

static void check_identity_lock_held(void)
{
    int lock_result = pthread_mutex_trylock(&identity_lock);
    assert(lock_result == EBUSY);
}

time_t time(time_t *out)
{
    if (out)
        *out = clock_now;
    return clock_now;
}
int settimeofday(const struct timeval *tv, const struct timezone *tz)
{
    (void)tz;
    clock_now = tv->tv_sec;
    return 0;
}
int64_t esp_timer_get_time(void) { return monotonic_us; }
void esp_fill_random(void *out, size_t size) { memset(out, ++random_counter, size); }
esp_err_t nvs_flash_init_partition(const char *p) { return ESP_OK; }
esp_err_t nvs_open_from_partition(const char *p, const char *n, int mode, nvs_handle_t *h)
{
    *h = 1;
    return ESP_OK;
}
void nvs_close(nvs_handle_t h) {}
esp_err_t nvs_get_i64(nvs_handle_t h, const char *name, int64_t *out)
{
    if (!strcmp(name, "reset_pending")) {
        if (!reset_pending) return ESP_ERR_NVS_NOT_FOUND;
        *out = reset_pending;
    } else {
        assert(!strcmp(name, "floor"));
        *out = durable_floor;
    }
    return ESP_OK;
}
esp_err_t nvs_set_i64(nvs_handle_t h, const char *name, int64_t value)
{
    if (!strcmp(name, "reset_pending")) reset_pending = value;
    else {
        assert(!strcmp(name, "floor"));
        durable_floor = value;
        floor_writes++;
    }
    return ESP_OK;
}
esp_err_t nvs_commit(nvs_handle_t h)
{
    return ++commit_calls == fail_commit ? ESP_FAIL : ESP_OK;
}
esp_err_t nvs_erase_key(nvs_handle_t h, const char *name)
{
    if (identity_resetting) {
        assert(config_cleared);
        erase_calls++;
    }
    if (fail_erase && !strcmp(name, fail_erase)) return ESP_FAIL;
    if (!strncmp(name, "net_der_", 8))
        return ESP_ERR_NVS_NOT_FOUND;
    if (!strcmp(name, "pending")) pending_certificate = false;
    else if (!strcmp(name, "lite_ca")) lite_authority[0] = 0;
    else if (!strcmp(name, "pending_ca")) { pending_authority[0] = 0; pending_authority_size = 0; }
    else if (!strcmp(name, "pending_roots") || !strcmp(name, "pending_issuers")) return ESP_ERR_NVS_NOT_FOUND;
    else if (!strcmp(name, "certificate")) have_certificate = false;
    else if (!strcmp(name, "key")) have_key = false;
    else if (!strcmp(name, "tenant") || !strcmp(name, "device")) have_binding = false;
    else if (!strcmp(name, "nonce")) have_nonce = false;
    else if (!strcmp(name, "reset_pending")) reset_pending = 0;
    else assert(0 && "unexpected erased key, signed clock floor must survive");
    return ESP_OK;
}
esp_err_t nvs_get_blob(nvs_handle_t h, const char *name, void *out, size_t *size)
{
    const void *data;
    size_t n;
    if (!strcmp(name, "mesh_revision") && mesh_reserved) { data=&mesh_reserved; n=sizeof mesh_reserved; }
    else if (!strcmp(name, "nonce") && have_nonce) { data = stored_nonce; n = sizeof stored_nonce; }
    else if (!strcmp(name, "key") && have_key)
    {
        data = key_der;
        n = key_der_size;
    }
#if PKI_REFRESH_PEER_CAS
    else if (!strcmp(name, "certificate") && have_certificate && have_legacy_classical_pem) {
        data = legacy_classical_pem;
        n = sizeof legacy_classical_pem - 1;
    }
#endif
    else if ((!strcmp(name, "certificate") && have_certificate) ||
             (!strcmp(name, "pending") && pending_certificate))
    {
        data = (!strcmp(name, "certificate") ? stored_is_issued : pending_is_issued) ? "issued" : "stored";
        n = 6;
    }
    else if (!strcmp(name, "lite_ca") && lite_authority[0])
    {
        data = lite_authority;
        n = strlen(lite_authority);
    }
    else if (!strcmp(name, "pending_ca") && pending_authority_size)
    {
        data = pending_authority;
        n = pending_authority_size;
    }
    else
        return ESP_ERR_NVS_NOT_FOUND;
    if (out)
    {
        assert(*size >= n);
        memcpy(out, data, n);
    }
    *size = n;
    return ESP_OK;
}
esp_err_t nvs_set_blob(nvs_handle_t h, const char *name, const void *data, size_t size)
{
    if (fail_set && !strcmp(name, fail_set)) return ESP_FAIL;
    if (!strcmp(name, "mesh_revision")) {
        assert(size==sizeof mesh_reserved);
        memcpy(&mesh_reserved,data,size);
        revision_writes++;
    }
    if (!strcmp(name, "nonce")) {
        assert(size == sizeof stored_nonce);
        memcpy(stored_nonce, data, size);
        have_nonce = true;
    }
    if (!strcmp(name, "key")) have_key = true;
    if (!strcmp(name, "pending")) {
        pending_certificate = true;
        pending_is_issued = size == 6 && !memcmp(data, "issued", 6);
    }
    if (!strcmp(name, "lite_ca") || !strcmp(name, "pending_ca"))
    {
        char *out = !strcmp(name, "lite_ca") ? lite_authority : pending_authority;
        assert(size < sizeof lite_authority);
        memcpy(out, data, size);
        out[size] = 0;
        if (out == lite_authority) authority_writes++;
        else pending_authority_size = size;
    }
    if (!strcmp(name, "certificate"))
    {
        assert(issuance_success && !invalid_certificate && cache_invalidated);
        cache_invalidated = false;
        have_certificate = true;
        stored_is_issued = size == 6 && !memcmp(data, "issued", 6);
    }
    return ESP_OK;
}
esp_err_t nvs_get_str(nvs_handle_t h, const char *name, char *out, size_t *size)
{
    if (!have_binding) return ESP_ERR_NVS_NOT_FOUND;
    const char *value = !strcmp(name, "tenant") ? config.tenant_id : config.device_id;
    assert(*size >= strlen(value) + 1);
    strcpy(out, value);
    *size = strlen(value) + 1;
    return ESP_OK;
}
esp_err_t nvs_set_str(nvs_handle_t h, const char *name, const char *value) { have_binding = true; return ESP_OK; }
esp_err_t wendy_conf_copy_enrollment(WendyConfEnrollment *out,
                                     struct wendy_conf_enrollment_data *data)
{
    if (config_cleared) return ESP_ERR_INVALID_STATE;
    *out = config;
    *data = usb_data;
    data->generation = snapshot_generation;
    return ESP_OK;
}

esp_err_t wendy_conf_copy_device_trust(WendyConfEnrollment *out,
    struct wendy_conf_enrollment_data *data)
{
    return wendy_conf_copy_enrollment(out, data);
}

esp_err_t wendy_conf_copy_lite_intermediates(uint64_t generation, uint8_t **der, size_t *size)
{
    *der = NULL;
    *size = 0;
    return ESP_OK;
}

const char *wendy_conf_get_device_id(void) { return "441bf6804824"; }
bool wendy_conf_is_current(void) { return !config_cleared; }
bool wendy_conf_snapshot_current(uint64_t generation)
{
    return !config_cleared && generation == snapshot_generation;
}
#if PKI_REFRESH_PEER_CAS
int wendy_pki_verify_lite_issuers(const uint8_t *der, size_t size, const uint8_t *roots,
    size_t roots_size, const char *tenant, time_t now)
{
    assert(size == 3 && der[0] == 0x30 && roots && roots_size && !strcmp(config.tenant_id, tenant));
    return mesh_issuer_validation;
}

esp_err_t wendy_conf_store_mesh_trust(uint64_t generation, bool intermediates,
    const uint8_t *der, size_t size)
{
    assert(generation == snapshot_generation && intermediates != issued_classical);
    assert((size && der && der[0] == 0x30) || (!size && !der && intermediates));
    mesh_store_attempts++;
    if (mesh_store_error != ESP_OK)
        return mesh_store_error;
    snapshot_generation++;
    stored_peer_ca_size = size;
    return ESP_OK;
}
#endif
esp_err_t wendy_conf_clear_enrollment(void)
{
    clear_calls++;
    assert(reset_pending && identity_resetting);
    assert(pthread_mutex_trylock(&identity_lock) != 0);
    if (fail_clear) return ESP_FAIL;
    config_cleared = true;
    return ESP_OK;
}

size_t wendy_pki_time_request(uint8_t out[128], const uint8_t nonce[32]) { return 1; }
int wendy_pki_verify_time(const uint8_t *input, size_t size, const uint8_t nonce[32],
                          const uint8_t *roots, size_t roots_size, time_t floor, time_t *out)
{
    if (timestamp_exchange) check_identity_lock_held();
    if (reject_radio_time && input && size == 3 && !memcmp(input, "tsa", 3)) return -1;
    assert(roots == (config.provision_trust ? usb_roots : wendy_pki_tsa_roots_start));
    verifier_floor = floor;
    *out = reply_seconds                                      ? reply_seconds
           : issuance_received && distinct_issued_certificate ? issued_not_before
                                                              : signed_now;
    return 0;
}
int wendy_pki_verify_identity(const uint8_t *pem, size_t size, const uint8_t *roots,
                              size_t roots_size, const uint8_t *key, size_t key_size,
                              const char *principal, time_t now, time_t *expires,
                              struct wendy_pki_validity *leaf)
{
    identity_checks++;
    assert(roots == (config.provision_trust ? usb_roots : wendy_pki_device_roots_start)
#if PKI_REFRESH_PEER_CAS
           || (issued_classical && (roots_size == 3 || roots_size == 6) && roots[0] == 0x30)
#endif
    );
    assert(size == 6);
    if (!memcmp(pem, "issued", 6)
#if PKI_REFRESH_PEER_CAS
        || !memcmp(pem, fake_classical_chain, sizeof fake_classical_chain)
#endif
    ) {
        if (leaf) {
            *leaf = (struct wendy_pki_validity){issued_not_before, issued_expiry};
#if PKI_REFRESH_PEER_CAS
            leaf->classical_lite = issued_classical;
#endif
        }
        *expires = issued_expiry;
        return invalid_certificate || now < issued_not_before || now >= issued_expiry ? -1 : 0;
    }
    assert(!memcmp(pem, "stored", 6));
    /* Like the real verifier, report the leaf dates even when they fail. */
    if (leaf)
        *leaf = (struct wendy_pki_validity){stored_not_before, stored_expiry};
    *expires = stored_expiry;
    return invalid_certificate || now >= stored_expiry ? -1 : 0;
}
static bool certificate_is(struct wendy_conf_span certificate, const char *marker)
{
    size_t size = strlen(marker);
    return certificate.data && certificate.size == size && !memcmp(certificate.data, marker, size);
}
int pki_http_post(const char *url, const char *type, const char *token, const void *body,
                  size_t body_size, const uint8_t *key, size_t key_size,
                  struct wendy_conf_span cert, struct wendy_conf_span roots, uint8_t **response,
                  size_t *response_size)
{
    if (!strcmp(type, "application/timestamp-query"))
    {
        timestamp_calls++;
        if (timestamp_exchange) timestamp_exchange();
        if (issuance_received && fail_post_issue_time) return -1;
        *response = malloc(1);
        *response_size = 1;
        return 0;
    }
    renewal_calls++;
    if (have_certificate)
    {
        assert((certificate_is(cert, "stored") || certificate_is(cert, "issued")) && key && !token);
    }
    else
    {
        assert(!cert.data && !key && token);
    }
    if (issuance_success)
    {
        issuance_received = true;
        *response = (uint8_t *)strdup("issued");
        *response_size = 6;
        return 0;
    }
    if (expire_during_renewal)
        clock_now = stored_expiry;
    return -1;
}
int pki_http_post_stream(const char *url, const char *type, const void *body, size_t size,
                         struct wendy_conf_span roots, const struct wendy_pki_stream *stream,
                         uint8_t **reply, size_t *reply_size)
{
    (void)url;
    (void)type;
    (void)body;
    (void)size;
    (void)roots;
    (void)stream;
    *reply = NULL;
    *reply_size = 0;
    return -1;
}
int pki_http_post_enrollment(const char *url, const char *type, const char *token, const void *body,
                             size_t body_size, const uint8_t *key, size_t key_size,
                             struct wendy_conf_span cert, struct wendy_conf_span roots,
                             uint8_t **response, size_t *response_size,
                             char **lite_authority_header)
{
    *lite_authority_header = NULL;
    int result = pki_http_post(url, type, token, body, body_size, key, key_size, cert,
                               roots, response, response_size);
    if (!result && response_authority)
        *lite_authority_header = strdup(response_authority);
    return result;
}
/* The real check parses DER; verify and authority tests cover it. */
bool wendy_pki_lite_authority_usable(const uint8_t *der, size_t size)
{
    return size && strcmp((const char *)der, "self-signed-authority");
}
int wendy_pki_lite_authority_from_header(const char *header, uint8_t **pem, size_t *pem_size)
{
    *pem = NULL;
    if (strcmp(header, "valid-new-authority")) return -1;
    *pem = (uint8_t *)strdup("new-authority-pem");
    *pem_size = strlen((char *)*pem);
    return *pem ? 0 : -1;
}
int pki_tls_connect_dated(const char *host, unsigned port, const uint8_t *key, size_t key_size,
                          struct wendy_conf_span cert, struct wendy_conf_span roots,
                          wendy_pki_connection **out)
{
    broker_calls++;
    assert(roots.data == (config.provision_trust ? usb_roots : wendy_pki_https_roots_start));
    assert((certificate_is(cert, "stored") || certificate_is(cert, "issued")));
    assert(clock_now < (certificate_is(cert, "issued") ? issued_expiry : stored_expiry) &&
           !invalid_certificate);
    memset(&broker_connection, 0, sizeof broker_connection);
    broker_connection.peer_chain_expires = broker_chain_end;
    *out = &broker_connection;
    return 0;
}
cJSON *cJSON_CreateObject(void) { return calloc(1, sizeof(cJSON)); }
cJSON *cJSON_AddStringToObject(cJSON *o, const char *k, const char *v) { return o; }
char *cJSON_PrintUnformatted(const cJSON *o) { return strdup("{}"); }
cJSON *cJSON_ParseWithLength(const char *s, size_t n)
{
    cJSON *o = calloc(1, sizeof *o);
    o->valuestring = distinct_issued_certificate ? "issued" : "stored";
    return o;
}
cJSON *cJSON_GetObjectItemCaseSensitive(const cJSON *o, const char *k)
{
    if (!strcmp(k, "certificate"))
        return (cJSON *)o;
    return NULL;
}
int cJSON_IsString(const cJSON *o) { return o && o->valuestring; }
int cJSON_IsArray(const cJSON *o) { return o && o->array; }
int cJSON_GetArraySize(const cJSON *o) { return o && o->child ? 1 : 0; }
void cJSON_Delete(cJSON *o) { free(o); }

static void reset(void)
{
    memset(&boot_revisions, 0, sizeof boot_revisions);
    memset(&signed_time_floor_cache, 0, sizeof signed_time_floor_cache);
    memset(&mesh_certificate_clock, 0, sizeof mesh_certificate_clock);
    mesh_certificate_generation = 0;
    lan_certificate_clock = (struct wendy_pki_certificate_time){0};
    verified_time_seconds = 0;
    verified_time_monotonic_us = 0;
    verified_time_generation = 0;
    wendy_pki_certificate_reset_certainty();
    durable_floor = signed_now;
    floor_writes = revision_writes = 0;
    reply_seconds = verifier_floor = 0;
    snapshot_generation = 0;
    mesh_reserved=0;mesh_connect_calls=0;monotonic_us=mesh_connect_delay=0;mesh_tls_failure=false;
    pending_certificate = issuance_success = false;
    strcpy(lite_authority, "old-authority-pem");
    pending_authority[0] = 0;
    pending_authority_size = 0;
#if PKI_REFRESH_PEER_CAS
    peer_ca_reply = peer_ca_fetches = mesh_issuer_validation = mesh_store_attempts = 0;
    peer_ca_refresh_at = INT64_MAX;
    stored_peer_ca_size = 0;
    mesh_store_error = ESP_OK;
    issued_classical = have_legacy_classical_pem = false;
#endif
    distinct_issued_certificate = stored_is_issued = pending_is_issued = false;
    issuance_received = fail_post_issue_time = false;
    issued_not_before = signed_now + 10;
    issued_expiry = signed_now + 172800;
    /* Far enough that only the identity sets the stop date. */
    broker_chain_end = signed_now + 3650 * 86400;
    timestamp_calls = 0;
    timestamp_exchange = NULL;
    response_authority = "valid-new-authority";
    fail_set = NULL;
    authority_writes = lite_accepts = operator_accepts = lan_accepts = 0;
    stream_accepts = 0;
    have_key = have_binding = true;
    have_nonce = config_cleared = fail_clear = identity_resetting = false;
    reset_pending = 0;
    fail_erase = NULL;
    commit_calls = fail_commit = clear_calls = erase_calls = 0;
    clock_now = signed_now;
    config.provision_trust = false;
    usb_data = (struct wendy_conf_enrollment_data){0};
    bad_roots = 0;
    build_roots_size = 1;
    /* Past half its lifetime, so a default connection renews. */
    stored_not_before = signed_now - 7200;
    stored_expiry = signed_now + 3600;
    have_certificate = true;
    invalid_certificate = expire_during_renewal = false;
    renewal_calls = broker_calls = identity_checks = 0;
}

static void test_enrollment_reset(void)
{
    char nonce[65], stale[65];
    bool enrolled;
    wendy_pki_connection *connection = NULL;
    reset();
    pending_certificate = true;
    strcpy(pending_authority, "valid-new-authority");
    pending_authority_size = strlen(pending_authority);
    assert(wendy_pki_challenge(false, nonce, &enrolled) == ESP_OK && enrolled);
    /* Background issuance may own the lock during a slow network operation. */
    pthread_mutex_lock(&identity_lock);
    assert(wendy_pki_challenge(true, stale, &enrolled) == ESP_OK && enrolled);
    pthread_mutex_unlock(&identity_lock);
    strcpy(stale, nonce);
    assert(wendy_pki_challenge(false, nonce, &enrolled) == ESP_OK);
    assert(wendy_pki_reset("other-board", nonce) != ESP_OK);
    assert(wendy_pki_reset("441bf6804824", stale) != ESP_OK);
    assert(wendy_pki_reset("441bf6804824", "invalid") != ESP_OK);
    memset(stale, 'z', 64); stale[64] = 0;
    assert(wendy_pki_reset("441bf6804824", stale) != ESP_OK);
    assert(clear_calls == 0 && erase_calls == 0 && have_key && have_certificate);

    fail_clear = true;
    assert(wendy_pki_reset("441bf6804824", nonce) != ESP_OK);
    assert(reset_pending && have_key && have_certificate && erase_calls == 0);
    /* Simulate reboot: the durable marker must still block old issuance. */
    identity_resetting = false;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(broker_calls == 0 && renewal_calls == 0);
    assert(wendy_pki_challenge(true, stale, &enrolled) == ESP_OK && enrolled);
    fail_clear = false;
    fail_erase = "certificate";
    assert(wendy_pki_reset("441bf6804824", nonce) != ESP_OK);
    assert(config_cleared && !have_key && have_certificate && reset_pending);
    fail_erase = NULL;
    fail_commit = commit_calls + 2; /* Fail after the key deletion phase. */
    assert(wendy_pki_reset("441bf6804824", nonce) != ESP_OK);
    assert(!have_certificate && reset_pending);
    assert(wendy_pki_challenge(true, stale, &enrolled) == ESP_OK && enrolled);
    fail_commit = 0;
    assert(wendy_pki_challenge(false, nonce, &enrolled) == ESP_OK && enrolled);
    assert(wendy_pki_reset("441bf6804824", nonce) == ESP_OK);
    assert(!have_key && !have_binding && !have_certificate && !have_nonce && !reset_pending);
    assert(!lite_authority[0] && !pending_authority[0]);
    assert(wendy_pki_challenge(true, stale, &enrolled) == ESP_OK && !enrolled);
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(broker_calls == 0 && renewal_calls == 0);
    int64_t floor;
    assert(nvs_get_i64(1, "floor", &floor) == ESP_OK && floor == signed_now);
    /* A lost success reply can be retried with a new challenge. */
    assert(wendy_pki_challenge(false, nonce, &enrolled) == ESP_OK && !enrolled);
    assert(wendy_pki_reset("441bf6804824", nonce) == ESP_OK);

    reset();
    assert(wendy_pki_challenge(false, nonce, &enrolled) == ESP_OK);
    fail_commit = commit_calls + 1;
    assert(wendy_pki_reset("441bf6804824", nonce) != ESP_OK);
    assert(clear_calls == 0 && erase_calls == 0 && have_key && have_certificate);
}

static void test_lite_authority_lifecycle(void)
{
    wendy_pki_connection *connection = NULL;
    reset();
    have_certificate = false;
    lite_authority[0] = 0;
    issuance_success = true;
    response_authority = NULL;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(!have_certificate && !lite_authority[0] && pending_certificate);
    assert(authority_writes == 0 && identity_checks == 0 && broker_calls == 0);
    assert(wendy_pki_connect(&connection) != ESP_OK && renewal_calls == 1);

    reset();
    have_certificate = false;
    lite_authority[0] = 0;
    issuance_success = true;
    response_authority = "invalid-authority";
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(!have_certificate && !lite_authority[0] && authority_writes == 0);
    assert(pending_certificate && !strcmp(pending_authority, "invalid-authority"));
    assert(wendy_pki_connect(&connection) != ESP_OK && renewal_calls == 1);

    reset();
    have_certificate = false;
    lite_authority[0] = 0;
    issuance_success = true;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(have_certificate && !strcmp(lite_authority, "new-authority-pem"));
    assert(!pending_certificate && !pending_authority[0] && authority_writes == 1);

    /* The authority and certificate remain paired if activation cannot save
     * the certificate after consuming the one-use enrollment token. */
    reset();
    have_certificate = false;
    lite_authority[0] = 0;
    issuance_success = true;
    fail_set = "certificate";
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(pending_certificate && !strcmp(pending_authority, "valid-new-authority"));
    assert(!have_certificate && renewal_calls == 1);
    fail_set = NULL;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(have_certificate && !pending_certificate && !pending_authority[0]);
    assert(!strcmp(lite_authority, "new-authority-pem") && renewal_calls == 1);

    /* Incomplete legacy pending enrollment cannot invent operator trust or
     * spend the consumed token again. */
    reset();
    have_certificate = false;
    lite_authority[0] = 0;
    pending_certificate = true;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(!have_certificate && !lite_authority[0] && renewal_calls == 0);
    strcpy(pending_authority, "invalid-authority");
    pending_authority_size = strlen(pending_authority);
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(!have_certificate && !lite_authority[0] && renewal_calls == 0);
    pending_certificate = false;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(!have_certificate && !lite_authority[0] && renewal_calls == 0);

    reset();
    have_certificate = false;
    lite_authority[0] = 0;
    issuance_success = true;
    fail_set = "lite_ca";
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(pending_certificate && pending_authority[0] && !have_certificate);
    assert(!lite_authority[0] && renewal_calls == 1);
    fail_set = NULL;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(!strcmp(lite_authority, "new-authority-pem") && renewal_calls == 1);

    reset();
    issuance_success = true;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(!strcmp(lite_authority, "new-authority-pem") && authority_writes == 1);

    reset();
    issuance_success = true;
    response_authority = NULL;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(!strcmp(lite_authority, "old-authority-pem") && authority_writes == 0);

    reset();
    issuance_success = true;
    response_authority = "invalid-authority";
    assert(wendy_pki_connect(&connection) == ESP_OK); /* Valid stored fallback. */
    assert(!strcmp(lite_authority, "old-authority-pem") && authority_writes == 0);
    assert(identity_checks == 2 && broker_calls == 1);

    /* A newly supplied authority cannot overwrite the pin if the accompanying
     * device identity does not verify. */
    reset();
    issuance_success = invalid_certificate = true;
    struct wendy_conf_enrollment_data data = {
        .device_roots = {wendy_pki_device_roots_start, 1},
        .https_roots = {wendy_pki_https_roots_start, 1},
        .tsa_roots = {wendy_pki_tsa_roots_start, 1},
    };
    struct wendy_conf_span fresh = {0};
    time_t expires;
    assert(issue(1, &config, &data, key_der, key_der_size, (struct wendy_conf_span){"stored", 6},
                 "principal", &fresh, &expires, NULL) != 0);
    assert(!fresh.data && !strcmp(lite_authority, "old-authority-pem") && authority_writes == 0);

    /* Migration renews a valid long-lived device identity immediately. If the
     * service omits the header, control still works and the next connect retries. */
    reset();
    lite_authority[0] = 0;
    stored_expiry = signed_now + 172800;
    issuance_success = true;
    response_authority = NULL;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && !lite_authority[0]);
    response_authority = "valid-new-authority";
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 2 && !strcmp(lite_authority, "new-authority-pem"));
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 2);

    /* A self-signed pin from before issued-only firmware counts as missing:
     * connecting renews until the issued form replaces it. */
    reset();
    strcpy(lite_authority, "self-signed-authority");
    stored_expiry = signed_now + 172800;
    issuance_success = true;
    response_authority = "valid-new-authority";
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && !strcmp(lite_authority, "new-authority-pem"));

    reset();
    struct wendy_lite_trust trust = {0};
    assert(wendy_pki_accept_relay(-1, &trust, &connection) != ESP_OK);
    assert(lite_accepts == 1 && operator_accepts == 0 && lan_accepts == 0);
    lite_authority[0] = 0;
    assert(wendy_pki_accept_relay(-1, &trust, &connection) != ESP_OK);
    assert(lite_accepts == 1); /* No fallback to device roots. */
    assert(wendy_pki_accept(-1, &connection) != ESP_OK);
    assert(wendy_pki_accept_lan(-1, &connection) != ESP_OK);
    assert(operator_accepts == 1 && lan_accepts == 1); /* No pin: primary trust only. */
    strcpy(lite_authority, "old-authority-pem");
    assert(wendy_pki_accept(-1, &connection) != ESP_OK);
    assert(wendy_pki_accept_lan(-1, &connection) != ESP_OK);
    assert(operator_accepts == 2 && lan_accepts == 2 && lite_accepts == 1); /* Pin passed. */
}

static void test_post_issuance_time_and_recovery(void)
{
    wendy_pki_connection *connection = NULL;
    reset();
    distinct_issued_certificate = issuance_success = true;
    /* The timestamp obtained before issuance is behind the new notBefore.
     * Validation would fail until the post-response signed-time request. */
    assert(clock_now < issued_not_before);
    time_t expires;
    assert(wendy_pki_verify_identity((uint8_t *)"issued", 6, wendy_pki_device_roots_start,
        1, key_der, key_der_size, "principal", clock_now, &expires, NULL) != 0);
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(timestamp_calls == 2 && clock_now == issued_not_before);
    assert(stored_is_issued && !pending_certificate && renewal_calls == 1);

    reset();
    distinct_issued_certificate = issuance_success = fail_post_issue_time = true;
    assert(wendy_pki_connect(&connection) == ESP_OK); /* Stored identity fallback. */
    assert(pending_certificate && pending_is_issued && !stored_is_issued);
    assert(!strcmp(lite_authority, "old-authority-pem") && authority_writes == 0);
    assert(timestamp_calls == 2 && renewal_calls == 1 && broker_calls == 1);
    /* The response remains usable even after its predecessor expires. It is
     * verified locally, without a second request using the consumed identity. */
    stored_expiry = signed_now - 1;
    fail_post_issue_time = false;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(stored_is_issued && !pending_certificate && !pending_authority_size);
    assert(renewal_calls == 1 && broker_calls == 2 && timestamp_calls == 4);
    assert(!strcmp(lite_authority, "new-authority-pem"));

    reset();
    distinct_issued_certificate = issuance_success = fail_post_issue_time = true;
    response_authority = NULL;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(pending_certificate && pending_authority_size == 1 && !pending_authority[0]);
    assert(!stored_is_issued && authority_writes == 0);
    fail_post_issue_time = false;
    stored_expiry = signed_now + 259200; /* Replay even without near expiry. */
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(stored_is_issued && !pending_certificate && !pending_authority_size);
    assert(renewal_calls == 1 && !strcmp(lite_authority, "old-authority-pem"));

    reset();
    have_certificate = false;
    pending_certificate = true;
    pending_authority[0] = 0;
    pending_authority_size = 1;
    lite_authority[0] = 0;
    assert(wendy_pki_connect(&connection) != ESP_OK); /* Marker cannot authorize initial enrollment. */
    assert(renewal_calls == 0 && !have_certificate && !lite_authority[0]);

    reset();
    issuance_success = true;
    response_authority = "invalid-authority";
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && pending_certificate && authority_writes == 0);
    assert(!strcmp(lite_authority, "old-authority-pem"));

    for (int fail_authority = 0; fail_authority < 2; fail_authority++) {
        reset();
        issuance_success = true;
        fail_set = fail_authority ? "pending_ca" : "pending";
        assert(wendy_pki_connect(&connection) == ESP_OK); /* Stored fallback. */
        assert(pending_certificate || pending_authority_size);
        assert(pending_certificate == (bool)fail_authority);
        assert((pending_authority_size != 0) == !fail_authority);
        assert(authority_writes == 0 && renewal_calls == 1);
        fail_set = NULL;
        assert(wendy_pki_connect(&connection) == ESP_OK);
        assert(renewal_calls == 1); /* Incomplete retained pair prevents resubmission. */
    }
}

static ssize_t unused_stream_read(void *context, void *data, size_t size)
{
    assert(0 && "the connection-flow test must not perform transport I/O");
    return -1;
}
static ssize_t unused_stream_write(void *context, const void *data, size_t size)
{
    assert(0 && "the connection-flow test must not perform transport I/O");
    return -1;
}
static int unused_stream_wait(void *context, bool writing, int64_t deadline)
{
    assert(0 && "the connection-flow test must not perform transport I/O");
    return -1;
}
static void test_stream_stored_identity(void)
{
    const struct wendy_pki_stream stream = {
        .context = &stream_connection,
        .read = unused_stream_read, .write = unused_stream_write, .wait = unused_stream_wait,
    };
    wendy_pki_connection *connection = NULL;
    reset();
    assert(wendy_pki_accept_stream(&stream, &connection) == ESP_OK);
    assert(connection == &stream_connection && connection->device_expires == stored_expiry);
    assert(stream_accepts == 1 && identity_checks == 1);
    assert(!renewal_calls && !broker_calls && !timestamp_calls);
    assert(!lite_accepts && !operator_accepts && !lan_accepts);

    /* Local BLE authentication uses existing enrollment. It must fail closed
     * before opening TLS when identity recovery or validation prevents use. */
    reset();
    have_certificate = false;
    assert(wendy_pki_accept_stream(&stream, &connection) != ESP_OK && !connection);
    assert(!stream_accepts && !renewal_calls && !timestamp_calls);
    reset();
    stored_expiry = signed_now - 1;
    assert(wendy_pki_accept_stream(&stream, &connection) != ESP_OK && !connection);
    assert(!stream_accepts && !renewal_calls && !timestamp_calls);
    reset();
    invalid_certificate = true;
    assert(wendy_pki_accept_stream(&stream, &connection) != ESP_OK && !connection);
    assert(!stream_accepts);
    reset();
    reset_pending = 1;
    assert(wendy_pki_accept_stream(&stream, &connection) != ESP_OK && !connection);
    assert(!stream_accepts && !renewal_calls && !timestamp_calls);
    reset();
    struct wendy_pki_stream incomplete = stream;
    incomplete.wait = NULL;
    assert(wendy_pki_accept_stream(&incomplete, &connection) != ESP_OK && !connection);
    assert(wendy_pki_accept_stream(NULL, &connection) != ESP_OK && !connection);
    assert(wendy_pki_accept_stream(&stream, NULL) != ESP_OK);
    assert(!stream_accepts);
}

static void test_half_life_renewal(void)
{
    wendy_pki_connection *connection = NULL;
    /* Before half its lifetime the stored identity is used as is. */
    reset();
    stored_not_before = signed_now - 1000;
    stored_expiry = signed_now + 3000;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 0 && broker_calls == 1 && identity_checks == 1);

    /* Renewal starts exactly at half its lifetime. */
    reset();
    stored_not_before = signed_now - 2000;
    stored_expiry = signed_now + 2000;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && broker_calls == 1);

    /* A 30-day identity renews with 10 days left, not only on its last day. */
    reset();
    stored_not_before = signed_now - 20 * 86400;
    stored_expiry = signed_now + 10 * 86400;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && broker_calls == 1);

    /* A 2-hour identity is not renewed on every connection of its only day. */
    reset();
    stored_not_before = signed_now - 1800;
    stored_expiry = signed_now + 5400;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 0 && broker_calls == 1);
}

/* A 30-day identity whose renewal date is 1000 s after signed_now. */
static void stored_renews_in_1000_s(void)
{
    stored_not_before = signed_now + 1000 - 15 * 86400;
    stored_expiry = stored_not_before + 30 * 86400;
}
static int64_t control_stop_in(void)
{
    return (broker_connection.renew_deadline_us - monotonic_us) / 1000000;
}

static void test_control_stop(void)
{
    wendy_pki_connection *connection = NULL;
    const time_t stop_time = signed_now + 1000 + 3600;

    /* Before the renewal date: no renewal, and the stop is one hour after it. */
    reset();
    monotonic_us = 5000000;
    stored_renews_in_1000_s();
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 0 && control_stop_in() == 1000 + 3600);
    assert(broker_connection.refresh_time == control_refresh_time);

    /* At that stop the exact date check passes, so the renewal happens. The
     * next stop comes from the new certificate. */
    reset();
    stored_renews_in_1000_s();
    reply_seconds = stop_time;
    distinct_issued_certificate = issuance_success = true;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && stored_is_issued && clock_now == stop_time);
    assert(control_stop_in() ==
           issued_not_before + (issued_expiry - issued_not_before) / 2 + 3600 - stop_time);

    /* A failed renewal keeps the stored identity and retries after one hour. */
    reset();
    stored_renews_in_1000_s();
    reply_seconds = stop_time;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && !stored_is_issued && control_stop_in() == 3600);

    /* A renewal that installs no Lite authority pin also retries after one hour. */
    reset();
    stored_renews_in_1000_s();
    lite_authority[0] = 0;
    distinct_issued_certificate = issuance_success = true;
    response_authority = NULL;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && stored_is_issued && !lite_authority[0]);
    assert(control_stop_in() == 3600);

    /* A stop date already in the past cannot cause a tight loop. */
    reset();
    stored_renews_in_1000_s();
    reply_seconds = stop_time;
    distinct_issued_certificate = issuance_success = true;
    issued_not_before = signed_now - 20000;
    issued_expiry = signed_now + 8000;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && stored_is_issued && control_stop_in() == 3600);

    /* The broker chain ends before the renewal stop: the chain sets the stop. */
    reset();
    monotonic_us = 5000000;
    stored_renews_in_1000_s();
    broker_chain_end = signed_now + 500;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 0 && control_stop_in() == 500 + 60);

    /* A chain that ends after the renewal stop does not move that stop. */
    reset();
    stored_renews_in_1000_s();
    broker_chain_end = signed_now + 1000 + 3600;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(control_stop_in() == 1000 + 3600);

    /* The chain also caps the delay after a failed renewal. */
    reset();
    stored_renews_in_1000_s();
    reply_seconds = stop_time;
    broker_chain_end = stop_time + 500;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && !stored_is_issued && control_stop_in() == 500 + 60);

    /* A chain that ends during the handshake, or no recorded date, is a failed
     * connection. The cloud task then uses its retry delay, so no tight loop. */
    const time_t ended[] = {signed_now, signed_now - 1, 0};
    for (size_t i = 0; i < sizeof ended / sizeof *ended; i++) {
        reset();
        stored_renews_in_1000_s();
        broker_chain_end = ended[i];
        connection = &broker_connection;
        assert(wendy_pki_connect(&connection) == ESP_FAIL);
        assert(!connection && broker_calls == 1);
    }
}

static void test_control_time_fetch(void)
{
    wendy_pki_connection *connection = NULL;
    reset();
    monotonic_us = 1000000;
    stored_renews_in_1000_s();
    assert(wendy_pki_connect(&connection) == ESP_OK && timestamp_calls == 1);
    int64_t (*fetch)(void) = broker_connection.refresh_time;

    /* The connect path has just verified the time. */
    fetch();
    monotonic_us += 299000000;
    fetch();
    assert(timestamp_calls == 1);
    monotonic_us += 2000000;
    fetch();
    assert(timestamp_calls == 2);

    /* Another identity user is active: skip. The next call fetches. */
    monotonic_us += INT64_C(3600000000);
    pthread_mutex_lock(&identity_lock);
    fetch();
    pthread_mutex_unlock(&identity_lock);
    assert(timestamp_calls == 2);
    fetch();
    assert(timestamp_calls == 3);

    /* A failed fetch has no other effect, and it releases the lock. */
    monotonic_us += INT64_C(3600000000);
    issuance_received = fail_post_issue_time = true;
    fetch();
    assert(timestamp_calls == 4);
    assert(!pthread_mutex_trylock(&identity_lock));
    pthread_mutex_unlock(&identity_lock);

    /* No fetch during an enrollment reset. */
    identity_resetting = true;
    fetch();
    identity_resetting = false;
    assert(timestamp_calls == 4);
}

/* Tunnel off: the same work as a connection, up to the broker socket. */
static void test_maintain(void)
{
    const time_t renewal_time = signed_now + 1000;

    /* The time is fetched and the identity is checked, and nothing else happens. */
    reset();
    stored_renews_in_1000_s();
    assert(wendy_pki_maintain() == ESP_OK);
    assert(timestamp_calls == 1 && identity_checks == 1 && !renewal_calls && !broker_calls);

    /* The renewal starts exactly at its date, after the time fetch. */
    reset();
    stored_renews_in_1000_s();
    reply_seconds = renewal_time;
    distinct_issued_certificate = issuance_success = true;
    assert(wendy_pki_maintain() == ESP_OK);
    assert(renewal_calls == 1 && stored_is_issued && clock_now == renewal_time && !broker_calls);

    /* A failed renewal keeps the valid identity. The next check retries. */
    reset();
    stored_renews_in_1000_s();
    reply_seconds = renewal_time;
    assert(wendy_pki_maintain() == ESP_OK);
    assert(renewal_calls == 1 && !stored_is_issued && !broker_calls);
    assert(wendy_pki_maintain() == ESP_OK);
    assert(renewal_calls == 2 && !broker_calls);

    /* Only the tunnel uses the Lite authority pin, so a missing pin causes no
     * renewal. After a renewal with no pin, there is no new issuance either. */
    reset();
    stored_renews_in_1000_s();
    lite_authority[0] = 0;
    assert(wendy_pki_maintain() == ESP_OK);
    assert(!renewal_calls && !broker_calls);
    reply_seconds = renewal_time;
    distinct_issued_certificate = issuance_success = true;
    response_authority = NULL;
    assert(wendy_pki_maintain() == ESP_OK);
    assert(renewal_calls == 1 && stored_is_issued && !lite_authority[0]);
    assert(wendy_pki_maintain() == ESP_OK);
    assert(renewal_calls == 1 && !broker_calls);

    /* A first enrollment works without the tunnel. */
    reset();
    have_certificate = false;
    lite_authority[0] = 0;
    issuance_success = true;
    assert(wendy_pki_maintain() == ESP_OK);
    assert(have_certificate && renewal_calls == 1 && !broker_calls);
    assert(!strcmp(lite_authority, "new-authority-pem"));

    /* A failed time fetch is a failure, and no renewal follows it. */
    reset();
    stored_renews_in_1000_s();
    issuance_received = fail_post_issue_time = true;
    assert(wendy_pki_maintain() != ESP_OK);
    assert(timestamp_calls == 1 && !identity_checks && !renewal_calls && !broker_calls);

    /* An invalid identity is a failure. */
    reset();
    invalid_certificate = true;
    assert(wendy_pki_maintain() != ESP_OK);
    assert(!renewal_calls && !broker_calls);

    /* No check during an enrollment reset, and the lock is released. */
    reset();
    identity_resetting = true;
    assert(wendy_pki_maintain() == ESP_ERR_INVALID_STATE);
    identity_resetting = false;
    assert(!timestamp_calls && !broker_calls);
    assert(!pthread_mutex_trylock(&identity_lock));
    pthread_mutex_unlock(&identity_lock);
}

static void test_format_lifetime(void)
{
    char text[24];
    format_lifetime(text, 12 * 86400 + 43200);
    assert(!strcmp(text, "12.5 days"));
    format_lifetime(text, 86400);
    assert(!strcmp(text, "1.0 days"));
    format_lifetime(text, 3 * 3600 + 720);
    assert(!strcmp(text, "3.2 h"));
    format_lifetime(text, 42 * 60 + 59);
    assert(!strcmp(text, "42 min"));
    format_lifetime(text, -5);
    assert(!strcmp(text, "0 min"));
}

static void test_mesh_certificate_clock(void)
{
    reset();
    snapshot_generation = 7;
    clock_now = 1;
    struct wendy_pki_certificate_time local;
    assert(!mesh_certificate_prepare(1, 7, &local));
    assert(local.seconds == signed_now && local.uncertain);
    assert(clock_now == 1 && !timestamp_calls && !floor_writes && !verified_time_seconds);
    mesh_certificate_remember(7, &local);
    monotonic_us = INT64_C(600000000);
    assert(!mesh_certificate_prepare(1, 7, &local));
    assert(local.seconds == signed_now + 600 && local.uncertain);
    struct wendy_pki_mesh_identity identity = {.certificate_time = local,
        .config_generation = 7, .certificate_expires = signed_now + 1000};
    assert(wendy_pki_mesh_identity_current(&identity, monotonic_us));
    assert(wendy_pki_mesh_identity_time(&identity, monotonic_us) == signed_now + 600);
    assert(!mesh_certificate_sync(&identity, signed_now + 5, monotonic_us));
    assert(identity.certificate_time.seconds == signed_now + 600);
    assert(!identity.certificate_time.uncertain && clock_now == 1);
    clock_now = signed_now + 1000;
    assert(!wendy_pki_mesh_identity_current(&identity, monotonic_us));
    clock_now = 1;
    snapshot_generation = 8;
    assert(!wendy_pki_mesh_identity_current(&identity, monotonic_us));
    assert(!mesh_certificate_prepare(1, 8, &local) && local.uncertain);
    assert(local.seconds == signed_now); /* No other generation's progressing clock. */
    verified_time_generation = 8;
    verified_time_seconds = signed_now;
    verified_time_monotonic_us = 0;
    wendy_pki_certificate_mark_certain(8);
    assert(!verified_time_is_recent());
    assert(!mesh_certificate_prepare(1, 8, &local) && !local.uncertain);
    verified_time_generation = 7;
    assert(!mesh_certificate_prepare(1, 8, &local) && !local.uncertain);
    wendy_pki_certificate_reset_certainty();
    assert(!mesh_certificate_prepare(1, 8, &local) && local.uncertain);
    verified_time_seconds = 0;
    verified_time_generation = 0;
    reset();
}

static void test_signed_clock_generation(void)
{
    reset();
    struct wendy_pki_certificate_time lan_clock = {0};
    snapshot_generation = 7;
    assert(!native_accept_clock_ready(true, &lan_clock)); /* Flash floor alone. */
    pthread_mutex_lock(&identity_lock);
    record_verified_time(signed_now, snapshot_generation);
    pthread_mutex_unlock(&identity_lock);
    assert(verified_time_is_recent());
    assert(native_accept_clock_ready(true, &lan_clock));
    monotonic_us = INT64_C(300000000);
    assert(!verified_time_is_recent());
    assert(!native_accept_clock_ready(false, &lan_clock));
    assert(native_accept_clock_ready(true, &lan_clock));
    assert(wendy_pki_certificate_now(&lan_clock, monotonic_us, 0) == signed_now + 300);
    monotonic_us = 0;
    snapshot_generation = 8;
    assert(!verified_time_is_recent());
    assert(!native_accept_clock_ready(true, &lan_clock));
    snapshot_generation = 7;
    config_cleared = true;
    assert(!verified_time_is_recent());
    assert(!native_accept_clock_ready(true, &lan_clock));
    config_cleared = false;
    monotonic_us = -1;
    assert(!verified_time_is_recent());
    assert(!native_accept_clock_ready(true, &lan_clock));
    reset();
}

static void check_time_exchange_unlocked(void)
{
    /* Try the same mutex another identity user would need during the wait. */
    int lock_result = pthread_mutex_trylock(&identity_lock);
    assert(lock_result == 0);
    pthread_mutex_unlock(&identity_lock);
}

static void time_exchange_with_reenrollment(void)
{
    check_time_exchange_unlocked();
    snapshot_generation++;
}

static int run_background_time_refresh(const struct wendy_conf_enrollment_data *data)
{
    pthread_mutex_lock(&identity_lock);
    int result = refresh_time_source(1, config.time_url, data, NULL, NULL, true);
    check_identity_lock_held();
    pthread_mutex_unlock(&identity_lock);
    return result;
}

static void test_background_time_refresh(void)
{
    reset();
    snapshot_generation = 7;
    reply_seconds = signed_now + 10;
    const struct wendy_conf_enrollment_data data = {
        .generation = snapshot_generation,
        .tsa_roots = {wendy_pki_tsa_roots_start, 1},
        .https_roots = {wendy_pki_https_roots_start, 1},
    };
    timestamp_exchange = check_time_exchange_unlocked;
    assert(!run_background_time_refresh(&data));
    assert(floor_writes == 1 && durable_floor == reply_seconds);
    assert(verified_time_seconds == reply_seconds && verified_time_generation == 7);

    timestamp_exchange = check_identity_lock_held;
    pthread_mutex_lock(&identity_lock);
    assert(!refresh_time_via(1, config.time_url, &data, NULL));
    pthread_mutex_unlock(&identity_lock);

    timestamp_exchange = check_time_exchange_unlocked;
    reply_seconds += 10;
    issuance_received = fail_post_issue_time = true;
    assert(run_background_time_refresh(&data) != 0);
    issuance_received = fail_post_issue_time = false;

    timestamp_exchange = time_exchange_with_reenrollment;
    assert(run_background_time_refresh(&data) != 0);
    assert(timestamp_calls == 4 && snapshot_generation == 8);
    assert(clock_now == signed_now + 10 && verified_time_seconds == clock_now);
    assert(verified_time_generation == 7);
    reset();
}

static void test_lan_clock_refresh(void)
{
    reset();
    snapshot_generation = 7;
    struct wendy_conf_enrollment_data data = {
        .generation = snapshot_generation,
        .tsa_roots = {wendy_pki_tsa_roots_start, 1},
        .https_roots = {wendy_pki_https_roots_start, 1},
    };
    reply_seconds = signed_now;
    assert(!run_background_time_refresh(&data));

    struct wendy_pki_certificate_time clock;
    monotonic_us = INT64_C(600500000);
    clock_now = signed_now + 600;
    assert(native_accept_clock_ready(true, &clock));
    assert(wendy_pki_certificate_now(&clock, monotonic_us, 0) == clock_now);

    reply_seconds = signed_now + 590;
    assert(!run_background_time_refresh(&data));
    assert(verified_time_seconds == reply_seconds && verified_time_is_recent());
    assert(native_accept_clock_ready(true, &clock));
    assert(wendy_pki_certificate_now(&clock, monotonic_us, 0) == clock_now);

    /* An equal second must also retain elapsed subsecond time. */
    reply_seconds = clock_now;
    assert(!run_background_time_refresh(&data));
    assert(native_accept_clock_ready(true, &clock));
    monotonic_us = INT64_C(601000000);
    assert(wendy_pki_certificate_now(&clock, monotonic_us, 0) == signed_now + 601);

    reply_seconds = signed_now + 610;
    assert(!run_background_time_refresh(&data));
    assert(native_accept_clock_ready(true, &clock));
    assert(wendy_pki_certificate_now(&clock, monotonic_us, 0) == reply_seconds);

    monotonic_us = INT64_C(650000000);
    data.generation = ++snapshot_generation;
    assert(!native_accept_clock_ready(true, &clock));
    reply_seconds = signed_now + 630;
    assert(!run_background_time_refresh(&data));
    assert(native_accept_clock_ready(true, &clock));
    assert(wendy_pki_certificate_now(&clock, monotonic_us, 0) == reply_seconds);
    reset();
}

#if defined(WENDY_PKI_BOOT_PERSISTENCE_HOST_TEST)
static void test_normal_boot_persistence(void)
{
    reset();
    assert(!reserve_boot_revisions(1));
    assert(mesh_reserved == MESH_REVISION_BOOT_RANGE && revision_writes == 1);
    int commits = commit_calls;
    uint64_t value;
    assert(wendy_pki_mesh_revision_next(&value) == ESP_OK && value == 1);
    /* Reconnect/off/on and certificate replacement reuse this boot range. */
    assert(!reserve_boot_revisions(1));
    assert(wendy_pki_mesh_revision_next(&value) == ESP_OK && value == 2);
    snapshot_generation++;
    assert(!reserve_boot_revisions(1));
    assert(wendy_pki_mesh_revision_next(&value) == ESP_OK && value == 3);
    assert(commit_calls == commits && revision_writes == 1);
    /* Verified refreshes use the RAM high-water even though only the first
     * advancement is durable. Normal clock refresh makes no subsequent NVS
     * writes, and the wall clock continues to advance. */
    struct wendy_conf_enrollment_data trust = {.generation = snapshot_generation,
                                               .tsa_roots = {wendy_pki_tsa_roots_start, 1}};
    reply_seconds = signed_now + 10;
    assert(!refresh_time_via(1, config.time_url, &trust, NULL));
    assert(verifier_floor == signed_now && floor_writes == 1 && durable_floor == signed_now + 10);
    reply_seconds = signed_now + 20;
    assert(!refresh_time_via(1, config.time_url, &trust, NULL));
    assert(verifier_floor == signed_now + 10 && floor_writes == 1 &&
           durable_floor == signed_now + 10);
    reply_seconds = signed_now + 30;
    assert(!refresh_time_via(1, config.time_url, &trust, NULL));
    assert(verifier_floor == signed_now + 20 && clock_now == signed_now + 30 && floor_writes == 1);
    assert(commit_calls == commits + 1);

    /* Simulated reboot retains NVS but not process globals. Its new range
     * starts beyond every value that could have been issued last boot. */
    memset(&boot_revisions, 0, sizeof boot_revisions);
    memset(&signed_time_floor_cache, 0, sizeof signed_time_floor_cache);
    pthread_mutex_lock(&identity_lock);
    assert(!reserve_boot_revisions(1));
    pthread_mutex_unlock(&identity_lock);
    assert(wendy_pki_mesh_revision_next(&value) == ESP_OK && value == MESH_REVISION_BOOT_RANGE + 1);
    assert(mesh_reserved == 2 * MESH_REVISION_BOOT_RANGE && revision_writes == 2);
    reply_seconds = signed_now + 40;
    assert(!refresh_time_via(1, config.time_url, &trust, NULL));
    assert(verifier_floor == signed_now + 10 && durable_floor == signed_now + 40 &&
           floor_writes == 2);
    puts(
        "normal carrier reconnect, certificate change, boot revision and clock persistence passed");
}
#endif
static void test_peer_roots_selection(void)
{
    WendyConfEnrollment cfg = WendyConfEnrollment_init_zero;
    struct wendy_conf_enrollment_data data = {0};
    select_peer_device_roots(&cfg, &data);
    assert(data.device_roots.data == wendy_pki_device_roots_start);
    assert(data.device_roots.size == build_roots_size);

    /* The physical or PKI update overrides peer trust even on a board whose
     * enrollment continues to use its original compiled bundle. */
    data.device_roots = (struct wendy_conf_span){usb_roots, sizeof usb_roots};
    select_peer_device_roots(&cfg, &data);
    assert(data.device_roots.data == usb_roots);
    assert(data.device_roots.size == sizeof usb_roots);

    cfg.provision_trust = true;
    data.device_roots = (struct wendy_conf_span){0};
    select_peer_device_roots(&cfg, &data);
    assert(!data.device_roots.data && !data.device_roots.size);
}

#if PKI_REFRESH_PEER_CAS
int pki_http_get_est(const char *url, bool lite, struct wendy_conf_span roots,
                     struct pki_est_stream *stream)
{
    if (!peer_ca_reply)
        return -1;
    assert(strstr(url, "/cacerts") && roots.data);
    assert((strstr(url, "?chain_algorithm=ECDSA_P256&full_chain=true") != NULL) == lite);
    peer_ca_fetches++;
    if (peer_ca_reply == 4)
        return -1;
    unsigned count = lite ? 1 : 4;
    for (unsigned i = 0; i < count; i++) {
        uint8_t *cert = malloc(3);
        assert(cert);
        memcpy(cert, (unsigned char[]){0x30, 1, (uint8_t)(i + 1)}, 3);
        stream->certs[stream->count++] = (struct pki_est_cert){cert, 3};
        stream->stored += 3;
    }
    return 0;
}

int pki_est_lite_order(struct pki_est_stream *stream, const char *tenant,
                       const struct pki_est_cert *own, struct pki_est_classical_scope *scope)
{
    assert(stream->count && !strcmp(tenant, config.tenant_id));
    assert((own != NULL) == (scope != NULL));
    return 0;
}
int pki_est_keep_regular(const uint8_t *der, size_t size, void *context) { return 1; }
int pki_est_regular_pins(struct pki_est_stream *stream, const struct pki_est_cert *signed_lite,
                         const struct pki_est_classical_scope *scope, time_t now)
{
    assert(stream->count == 4 && signed_lite->size == 3 && scope);
    return 0;
}

static void test_peer_ca_refresh(void)
{
    wendy_pki_connection *connection = NULL;
    reset();
    peer_ca_reply = 2;
    peer_ca_refresh_at = 0;
    distinct_issued_certificate = issuance_success = true;
    snapshot_generation = 7;
    mesh_store_error = ESP_ERR_NO_MEM;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(stored_is_issued && !pending_certificate);
    assert(renewal_calls == 1 && peer_ca_fetches == 1 && mesh_store_attempts == 1);
    assert(connection->refresh_deadline_us == monotonic_us + PEER_CA_RETRY_US);
    assert(wendy_pki_maintenance_wait_ms() == PEER_CA_RETRY_US / 1000);
    assert(connection->renew_deadline_us > RENEW_RETRY_S * INT64_C(1000000));

    mesh_store_error = ESP_OK;
    assert(wendy_pki_maintain() == ESP_OK && peer_ca_fetches == 1);
    monotonic_us += PEER_CA_RETRY_US;
    assert(wendy_pki_maintain() == ESP_OK && peer_ca_fetches == 2);
    assert(renewal_calls == 1 && mesh_store_attempts == 2 && stored_peer_ca_size == 3);

    peer_ca_reply = 4;
    monotonic_us += PEER_CA_REFRESH_US;
    assert(wendy_pki_maintain() == ESP_OK && peer_ca_fetches == 3);
    assert(renewal_calls == 1 && mesh_store_attempts == 2 && stored_peer_ca_size == 3);

    peer_ca_reply = 2;
    monotonic_us += PEER_CA_RETRY_US;
    assert(wendy_pki_maintain() == ESP_OK && peer_ca_fetches == 4);
    assert(renewal_calls == 1 && mesh_store_attempts == 3 && stored_peer_ca_size == 3);

    reset();
    snapshot_generation = usb_data.generation = 7;
    issued_classical = true;
    usb_data.https_roots = (struct wendy_conf_span){usb_roots, sizeof usb_roots};
    struct wendy_conf_span chain = {fake_classical_chain, sizeof fake_classical_chain};
    peer_ca_reply = 1;
    clock_now = signed_now + 20;
    assert(!fetch_peer_ca_snapshot(&config, &usb_data, chain, true));
    assert(peer_ca_fetches == 2 && stored_peer_ca_size == 15);
}

static void test_control_peer_ca_refresh_with_recent_signed_time(void)
{
    reset();
    snapshot_generation = 7;
    issued_classical = have_legacy_classical_pem = true;
    clock_now = signed_now + 20;
    verified_time_seconds = clock_now;
    verified_time_generation = snapshot_generation;
    verified_time_monotonic_us = 0;
    monotonic_us = INT64_C(60000000);
    peer_ca_refresh_at = monotonic_us;
    peer_ca_reply = 4;
    assert(control_refresh_time() == PEER_CA_RETRY_US);
    assert(peer_ca_fetches == 1 && !timestamp_calls && !mesh_store_attempts);
    peer_ca_reply = 1;
    monotonic_us += PEER_CA_RETRY_US;
    assert(control_refresh_time() == PEER_CA_REFRESH_US);
    assert(peer_ca_fetches == 3 && !timestamp_calls && stored_peer_ca_size == 15);
}
#endif

int main(int argc, char **argv)
{
#if defined(WENDY_PKI_BOOT_PERSISTENCE_HOST_TEST)
    if (argc == 3 && !strcmp(argv[2], "--normal-boot-persistence")) {
        FILE *key = fopen(argv[1], "rb");
        assert(key);
        key_der_size = fread(key_der, 1, sizeof key_der, key);
        fclose(key);
        assert(key_der_size);
        test_normal_boot_persistence();
        return 0;
    }
#endif
    test_signed_clock_generation();
    test_background_time_refresh();
    test_lan_clock_refresh();
    test_mesh_certificate_clock();
    test_peer_roots_selection();
    assert(argc == 2);
    FILE *f = fopen(argv[1], "rb");
    assert(f);
    key_der_size = fread(key_der, 1, sizeof key_der, f);
    fclose(f);
    assert(key_der_size > 0);
    wendy_pki_connection *connection = NULL;
#if PKI_REFRESH_PEER_CAS
    test_peer_ca_refresh();
    test_control_peer_ca_refresh_with_recent_signed_time();
#endif

    reset();
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 1 && broker_calls == 1 && identity_checks == 2);
    /* The next connection retries renewal instead of disabling it. */
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 2 && broker_calls == 2 && identity_checks == 4);

    reset();
    expire_during_renewal = true;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(renewal_calls == 1 && broker_calls == 0 && identity_checks == 2);

    reset();
    stored_expiry = signed_now;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(renewal_calls == 0 && broker_calls == 0);

    reset();
    invalid_certificate = true;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(renewal_calls == 0 && broker_calls == 0);

    reset();
    have_certificate = false;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(renewal_calls == 1 && broker_calls == 0 && identity_checks == 0);

    reset();
    stored_expiry = signed_now + 172800;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(renewal_calls == 0 && broker_calls == 1 && identity_checks == 1);
    reset();
    config.provision_trust = true;
    usb_data.device_roots = usb_data.tsa_roots = usb_data.https_roots =
        (struct wendy_conf_span){usb_roots, sizeof usb_roots};
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(broker_calls == 1);
    config.provision_trust = false;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(broker_calls == 1);
    config.provision_trust = true;
    usb_data.tsa_roots.size = 0;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(broker_calls == 1);
    usb_data.tsa_roots.size = sizeof usb_roots;
    bad_roots = 1;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(broker_calls == 1);
    reset();
    build_roots_size = 0;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(broker_calls == 0 && renewal_calls == 0);
    /* The device id is the canonical lowercase UUID the CLI minted (WDY-3919);
     * hardware-derived, upper-case or malformed ids are refused before use. */
    const char *bad_ids[] = {"lite-441bf6804824", "441bf6804824",
        "00000000-0000-4000-8000-00000000000A", "00000000-0000-4000-8000-0000000000044",
        "00000000_0000-4000-8000-000000000004"};
    for (size_t i = 0; i < sizeof bad_ids / sizeof *bad_ids; i++) {
        reset();
        strcpy(config.device_id, bad_ids[i]);
        assert(wendy_pki_connect(&connection) != ESP_OK);
        assert(broker_calls == 0 && renewal_calls == 0);
    }
    strcpy(config.device_id, "00000000-0000-4000-8000-000000000004");
    /* A failed verification retains only a pending response. The retry must
     * verify again and must not spend the one-use enrollment token twice. */
    reset();
    have_certificate = false;
    lite_authority[0] = 0;
    issuance_success = invalid_certificate = true;
    stored_expiry = signed_now + 172800;
    assert(wendy_pki_connect(&connection) != ESP_OK);
    assert(pending_certificate && !have_certificate && broker_calls == 0);
    assert(!strcmp(pending_authority, "valid-new-authority") && !lite_authority[0]);
    assert(renewal_calls == 1 && identity_checks == 1);
    invalid_certificate = false;
    assert(wendy_pki_connect(&connection) == ESP_OK);
    assert(!pending_certificate && have_certificate && broker_calls == 1);
    assert(!pending_authority[0] && !strcmp(lite_authority, "new-authority-pem"));
    assert(renewal_calls == 1 && identity_checks == 2);
    test_lite_authority_lifecycle();
    test_post_issuance_time_and_recovery();
    test_enrollment_reset();
    test_stream_stored_identity();
    test_half_life_renewal();
    test_control_stop();
    test_control_time_fetch();
    test_maintain();
    test_format_lifetime();
    puts("renewal fallback, half-life renewal, control stop and time fetch, Lite authority "
         "lifecycle and local enrollment reset tests passed");
}

/* Operator paths other than the relay receive the stored Lite pin, if any. */
static void assert_lite_pin(struct wendy_conf_span pin)
{
#if CONFIG_MBEDTLS_SSL_TLS1_3_SIG_MLDSA65
    assert(!pin.data && !pin.size);
#else
    if (lite_authority[0])
        assert(pin.data && pin.size == strlen(lite_authority) &&
               !memcmp(pin.data, lite_authority, pin.size));
    else
        assert(!pin.data && !pin.size);
#endif
}
int pki_tls_accept(int fd, const uint8_t *key, size_t key_size, struct wendy_conf_span cert,
                   struct wendy_conf_span roots, struct wendy_conf_span lite_pin,
                   const char *tenant, wendy_pki_connection **out, int64_t deadline)
{
    operator_accepts++;
    assert(roots.data == wendy_pki_device_roots_start);
    assert_lite_pin(lite_pin);
    return -1;
}
int pki_tls_accept_lan(int fd, const uint8_t *key, size_t key_size, struct wendy_conf_span cert,
                       struct wendy_conf_span roots, struct wendy_conf_span lite_pin,
                       const char *tenant, wendy_pki_connection **out, int64_t deadline)
{
    lan_accepts++;
    assert(roots.data == wendy_pki_device_roots_start);
    assert_lite_pin(lite_pin);
    return -1;
}
int pki_tls_accept_lite(int fd, const uint8_t *key, size_t key_size, struct wendy_conf_span cert,
                        struct wendy_conf_span roots, const char *tenant,
                        wendy_pki_connection **out, int64_t deadline)
{
    lite_accepts++;
    assert(lite_authority[0] && roots.size == strlen(lite_authority));
    assert(!memcmp(roots.data, lite_authority, roots.size));
    return -1;
}
int pki_tls_accept_stream(const struct wendy_pki_stream *stream, const uint8_t *key,
                          size_t key_size, struct wendy_conf_span cert,
                          struct wendy_conf_span roots, struct wendy_conf_span lite_pin,
                          const char *tenant, wendy_pki_connection **out, int64_t deadline)
{
    stream_accepts++;
    assert_lite_pin(lite_pin); /* reset() stores a pin; BLE must receive it. */
    assert(stream->context == &stream_connection && stream->read && stream->write && stream->wait);
    assert(key && key_size == key_der_size && !memcmp(key, key_der, key_size));
    assert(certificate_is(cert, "stored") && !strcmp(tenant, config.tenant_id));
    assert(roots.data == wendy_pki_device_roots_start && roots.size == build_roots_size);
    assert(deadline > esp_timer_get_time());
    *out = &stream_connection;
    return 0;
}

int pki_relay_grant(wendy_pki_connection *c, const struct wendy_lite_trust *t, int64_t d) { (void)c; (void)t; (void)d; return -1; }

void wendy_pki_close(wendy_pki_connection *c) { (void)c; }

/* These outer-worker effects are outside renewal orchestration. Keep their
 * link boundary explicit, and fail if this fixture unexpectedly calls one. */
void wendy_conf_enrollment_identity(char tenant[37], char device[65])
{
    (void)tenant;
    (void)device;
    abort();
}
int pki_der_cache_open(nvs_handle_t handle, struct pki_der_source *source)
{
    (void)handle;
    (void)source;
    abort();
}
int pki_der_cache_part(struct pki_der_source *source, const uint8_t hash[32], size_t offset,
                       uint8_t out[1024], size_t *total)
{
    (void)source;
    (void)hash;
    (void)offset;
    (void)out;
    (void)total;
    abort();
}
int wendy_pki_mesh_chain(const uint8_t *const *der, const size_t *sizes, size_t count,
                         const uint8_t *roots, size_t roots_size, const char *tenant, time_t now,
                         struct wendy_pki_mesh_peer *peer)
{
    (void)der;
    (void)sizes;
    (void)count;
    (void)roots;
    (void)roots_size;
    (void)tenant;
    (void)now;
    (void)peer;
    abort();
}

int wendy_pki_operator_chain(const uint8_t *const *der, const size_t *sizes, size_t count,
                             const uint8_t *roots, size_t roots_size, const char *tenant,
                             time_t now, struct wendy_pki_operator_peer *peer)
{
    (void)der;
    (void)sizes;
    (void)count;
    (void)roots;
    (void)roots_size;
    (void)tenant;
    (void)now;
    (void)peer;
    abort();
}

int wendy_pki_mesh_chain_policy(const uint8_t *const *der, const size_t *sizes, size_t count,
    const uint8_t *roots, size_t roots_size, const char *tenant, time_t now,
    const struct wendy_pki_certificate_time *policy, struct wendy_pki_mesh_peer *peer)
{
    (void)policy;
    return wendy_pki_mesh_chain(der, sizes, count, roots, roots_size, tenant, now, peer);
}
int wendy_pki_operator_chain_policy(const uint8_t *const *der, const size_t *sizes, size_t count,
    const uint8_t *roots, size_t roots_size, const char *tenant, time_t now,
    const struct wendy_pki_certificate_time *policy, struct wendy_pki_operator_peer *peer)
{
    (void)policy;
    return wendy_pki_operator_chain(der, sizes, count, roots, roots_size, tenant, now, peer);
}
