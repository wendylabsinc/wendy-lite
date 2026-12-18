// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include "esp_heap_caps.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_csr.h"
#include "psa/crypto.h"
#include "wendy_lite_grant.h"
#include "wendy_pki_crypto.h"
#include "wendy_pki_operator.h"
#include "fixtures.h"

// Stop immediately on any unexpected status. A reset starts a new run.
#define CHECK(expr)                                                                                \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            printf("ECC FAIL line %d: %s\n", __LINE__, #expr);                                     \
            return false;                                                                          \
        }                                                                                          \
    } while (0)
#define OK(expr)                                                                                   \
    do {                                                                                           \
        int rc_ = (expr);                                                                          \
        if (rc_) {                                                                                 \
            printf("ECC FAIL line %d: %s = %d\n", __LINE__, #expr, rc_);                           \
            return false;                                                                          \
        }                                                                                          \
    } while (0)
#define TENANT "spiffe://wendy.sh/tenant/00000000-0000-4000-8000-000000000001/"
#define DEVICE_ID "00000000-0000-4000-8000-000000000004"
#define DEVICE TENANT "device/" DEVICE_ID
#define OPERATOR TENANT "operator/00000000-0000-4000-8000-000000000002"
#define BODY "\xa1\x61v\x01"
#define MANIFEST "wendy-local-mesh/manifest/4\0\0\0\0"
#define SPACES "                "
#define STACK_BYTES 10240
#define REPEATS 100

typedef struct {
    const uint8_t *p;
    size_t n;
} bytes;
#define BYTES(x) {x, sizeof(x)}
typedef struct {
    unsigned bits;
    psa_algorithm_t hash;
    mbedtls_md_type_t md;
    bytes root, leaf, proof, cloud, grant;
} suite;
#define SUITE(b)                                                                                   \
    {b,                                                                                            \
     PSA_ALG_SHA_##b,                                                                              \
     MBEDTLS_MD_SHA##b,                                                                            \
     BYTES(root##b),                                                                               \
     BYTES(leaf##b),                                                                               \
     BYTES(proof##b),                                                                              \
     BYTES(cloud##b),                                                                              \
     BYTES(grant##b)}
static const suite cases[] = {SUITE(256), SUITE(384)};

static void emit(const suite *s, const char *label, const uint8_t *p, size_t n)
{
    printf("DATA %u %s ", s->bits, label);
    for (size_t i = 0; i < n; ++i)
        printf("%02x", p[i]);
    printf("\n");
}

static bool digest(const suite *s, const void *p, size_t n, uint8_t out[48])
{
    size_t used;
    OK(psa_hash_compute(s->hash, p, n, out, 48, &used));
    CHECK(used == s->bits / 8);
    return true;
}

// Mirror wendy_pki_generate_key_der with a wider PSA profile for the candidate.
static bool identity(const suite *s, mbedtls_pk_context *key)
{
    uint8_t der[256];
    uint8_t original[97];
    size_t point_size = 0;
    int n;
    int64_t start = esp_timer_get_time();
    if (s->bits == 256) {
        n = wendy_pki_generate_key_der(der, sizeof der);
    } else {
        psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
        mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
        mbedtls_pk_context temp;
        mbedtls_pk_init(&temp);
        psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&a, s->bits);
        psa_set_key_usage_flags(&a, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_SIGN_HASH);
        psa_set_key_algorithm(&a, PSA_ALG_ECDSA(s->hash));
        OK(psa_generate_key(&a, &id));
        OK(psa_export_public_key(id, original, sizeof original, &point_size));
        OK(mbedtls_pk_copy_from_psa(id, &temp));
        n = mbedtls_pk_write_key_der(&temp, der, sizeof der);
        mbedtls_pk_free(&temp);
        OK(psa_destroy_key(id));
        psa_reset_key_attributes(&a);
    }
    int64_t key_us = esp_timer_get_time() - start;
    CHECK(n > 0 && n <= sizeof der);
    OK(mbedtls_pk_parse_key(key, der + sizeof der - n, n, NULL, 0));
    mbedtls_platform_zeroize(der, sizeof der);
    CHECK(mbedtls_pk_get_bitlen(key) == s->bits);
    CHECK(mbedtls_pk_get_key_type(key) == PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));

    if (s->bits == 384) {
        uint8_t spki[120];
        CHECK(mbedtls_pk_write_pubkey_der(key, spki, sizeof spki) == sizeof spki);
        CHECK(point_size == sizeof original &&
              !memcmp(original, spki + sizeof spki - point_size, point_size));
    }

    mbedtls_x509write_csr writer;
    mbedtls_x509_csr csr;
    mbedtls_x509write_csr_init(&writer);
    mbedtls_x509_csr_init(&csr);
    static uint8_t pem[4096];
    start = esp_timer_get_time();
    OK(mbedtls_x509write_csr_set_subject_name(&writer, "CN=lite-demo"));
    mbedtls_x509write_csr_set_key(&writer, key);
    mbedtls_x509write_csr_set_md_alg(&writer, s->md);
    OK(mbedtls_x509write_csr_pem(&writer, pem, sizeof pem));
    int64_t csr_us = esp_timer_get_time() - start;
    OK(mbedtls_x509_csr_parse(&csr, pem, strlen((char *)pem) + 1));
    OK(mbedtls_pk_check_pair(&csr.pk, key));
    uint8_t h[48];
    CHECK(csr.MBEDTLS_PRIVATE(sig_md) == s->md);
    CHECK(digest(s, csr.cri.p, csr.cri.len, h));
    OK(mbedtls_pk_verify(&csr.pk, s->md, h, s->bits / 8, csr.MBEDTLS_PRIVATE(sig).p,
                         csr.MBEDTLS_PRIVATE(sig).len));
    printf("identity key_der=%d csr_der=%zu key_export_us=%lld csr_us=%lld\n", n, csr.raw.len,
           key_us, csr_us);
    emit(s, "csr", csr.raw.p, csr.raw.len);
    mbedtls_x509_csr_free(&csr);
    mbedtls_x509write_csr_free(&writer);
    return true;
}

static bool certificates(const suite *s)
{
    mbedtls_x509_crt root, leaf, other;
    mbedtls_x509_crt_init(&root);
    mbedtls_x509_crt_init(&leaf);
    mbedtls_x509_crt_init(&other);
    const bytes wrong = s->bits == 256 ? cases[1].root : cases[0].root;
    OK(mbedtls_x509_crt_parse_der(&other, wrong.p, wrong.n));
    OK(mbedtls_x509_crt_parse_der(&root, s->root.p, s->root.n));
    OK(mbedtls_x509_crt_parse_der(&leaf, s->leaf.p, s->leaf.n));
    CHECK(mbedtls_pk_get_bitlen(&leaf.pk) == s->bits && leaf.MBEDTLS_PRIVATE(sig_md) == s->md);
    uint32_t flags;
    int64_t start = esp_timer_get_time();
    OK(mbedtls_x509_crt_verify(&leaf, &root, NULL, NULL, &flags, NULL, NULL));
    printf("chain leaf=%zu root=%zu verify_us=%lld\n", s->leaf.n, s->root.n,
           esp_timer_get_time() - start);
    CHECK(mbedtls_x509_crt_verify(&leaf, &other, NULL, NULL, &flags, NULL, NULL) != 0 &&
          (flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED));
    // Big-endian principal length, including the domain's terminating NUL before it.
    static const uint8_t message[] = MANIFEST "\x6b" OPERATOR BODY;
    _Static_assert(sizeof(OPERATOR) - 1 == 107, "operator URI length");
    uint8_t h[48];
    CHECK(digest(s, message, sizeof message - 1, h));
    OK(mbedtls_pk_verify(&leaf.pk, s->md, h, s->bits / 8, s->proof.p, s->proof.n));
    CHECK(mbedtls_pk_verify(&root.pk, s->md, h, s->bits / 8, s->proof.p, s->proof.n) != 0);
    if (s->bits == 256) {
        static struct wendy_pki_operator_peer peer = {.principal = OPERATOR};
        peer.spki_size = leaf.pk_raw.len;
        CHECK(peer.spki_size <= sizeof peer.spki);
        memcpy(peer.spki, leaf.pk_raw.p, peer.spki_size);
        OK(wendy_pki_operator_manifest_verify(&peer, BODY, sizeof BODY - 1, s->proof.p,
                                              s->proof.n));
    }
    mbedtls_x509_crt_free(&other);
    mbedtls_x509_crt_free(&leaf);
    mbedtls_x509_crt_free(&root);
    return true;
}

static bool grant(const suite *s)
{
    size_t width = s->bits / 8;
    // Magic, one-byte ID length and ID, two timestamps, three UUIDs and five bindings.
    const size_t payload = 4 + 2 + 16 + 3 * 16 + 5 * 32;
    CHECK(s->cloud.n == 1 + 2 * width && s->grant.n == payload + 2 * width);
    const uint8_t *r = s->grant.p;
    if (s->bits == 256) {
        struct wendy_lite_trust trust = {.count = 1, .keys = {{.id_size = 1, .id = {'k'}}}};
        memcpy(trust.keys[0].public_key, s->cloud.p, WENDY_LITE_KEY_BYTES);
        const uint8_t *fields = r + 6;
        memcpy(trust.session, fields + 16, sizeof trust.session);
        OK(wendy_pki_sha256(r, s->grant.n, trust.grant_hash));
        uint64_t expires;
        OK(wendy_lite_verify_grant(r, s->grant.n, &trust, fields + 64, fields + 96, fields + 128,
                                   1700000001, &expires));
        CHECK(expires == 1700001800);
    }
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&a, s->bits);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&a, PSA_ALG_ECDSA(s->hash));
    OK(psa_import_key(&a, s->cloud.p, s->cloud.n, &id));
    uint8_t h[48];
    CHECK(digest(s, r, payload, h));
    OK(psa_verify_hash(id, PSA_ALG_ECDSA(s->hash), h, width, r + payload, 2 * width));
    h[0] ^= 1;
    CHECK(psa_verify_hash(id, PSA_ALG_ECDSA(s->hash), h, width, r + payload, 2 * width) ==
          PSA_ERROR_INVALID_SIGNATURE);
    OK(psa_destroy_key(id));
    psa_reset_key_attributes(&a);
    printf("grant point=%zu raw_signature=%zu\n", s->cloud.n, 2 * width);
    return true;
}

static int compare_time(const void *a, const void *b)
{
    const int32_t x = *(const int32_t *)a, y = *(const int32_t *)b;
    return (x > y) - (x < y);
}

static bool benchmark(const suite *s, mbedtls_pk_context *key, mbedtls_pk_context *pub)
{
    int32_t sign[REPEATS], verify[REPEATS];
    uint8_t sig[104], h[48];
    size_t n, min = sizeof sig, max = 0;
    unsigned width = s->bits / 8;
    // The functional tests already warmed up the signer and verifier.
    const size_t before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    for (unsigned i = 0; i < REPEATS; ++i) {
        // Use a different digest even when the signer is deterministic.
        CHECK(digest(s, &i, sizeof i, h));
        int64_t start = esp_timer_get_time();
        OK(mbedtls_pk_sign(key, s->md, h, width, sig, sizeof sig, &n));
        int64_t middle = esp_timer_get_time();
        OK(mbedtls_pk_verify(pub, s->md, h, width, sig, n));
        verify[i] = esp_timer_get_time() - middle;
        sign[i] = middle - start;
        if (n > max)
            max = n;
        if (n < min)
            min = n;
        vTaskDelay(1);
    }
    const size_t after = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    const size_t p50 = REPEATS / 2 - 1, p95 = REPEATS * 95 / 100 - 1;
    qsort(sign, REPEATS, sizeof *sign, compare_time);
    qsort(verify, REPEATS, sizeof *verify, compare_time);
    printf("bench n=%u sign_us_p50=%ld p95=%ld verify_us_p50=%ld p95=%ld "
           "sig_der=%zu..%zu free_delta=%ld\n",
           REPEATS, (long)sign[p50], (long)sign[p95], (long)verify[p50], (long)verify[p95], min,
           max, (long)after - (long)before);
    CHECK(after >= before);
    return true;
}

static bool messages(const suite *s, mbedtls_pk_context *key)
{
    uint8_t spki[128], sig[104], h[48];
    int n = mbedtls_pk_write_pubkey_der(key, spki, sizeof spki);
    CHECK(n == (s->bits == 256 ? 91 : 120));
    mbedtls_pk_context pub;
    mbedtls_pk_init(&pub);
    OK(mbedtls_pk_parse_public_key(&pub, spki + sizeof spki - n, n));
    static const uint8_t manifest[] = MANIFEST "\x69" DEVICE BODY;
    static const uint8_t service[] = "wendy-mesh-service/record/1\0" BODY;
    static const uint8_t inventory[] = "wendy-mesh-service/inventory/1\0" BODY;
    // TLS transcript hash follows the simulated cipher suite, independently of ECDSA.
    static const char context[] = SPACES SPACES SPACES SPACES "TLS 1.3, client CertificateVerify";
    uint8_t tls[sizeof context + 32];
    memcpy(tls, context, sizeof context);
    OK(wendy_pki_sha256((const uint8_t *)"demo transcript", sizeof("demo transcript") - 1,
                        tls + sizeof context));
    const bytes inputs[] = {{manifest, sizeof manifest - 1},
                            {service, sizeof service - 1},
                            {inventory, sizeof inventory - 1},
                            BYTES(tls)};
    const char *labels[] = {"manifest", "service", "inventory", "tls"};
    for (unsigned i = 0; i < 4; ++i) {
        size_t used;
        CHECK(digest(s, inputs[i].p, inputs[i].n, h));
        OK(mbedtls_pk_sign(key, s->md, h, s->bits / 8, sig, sizeof sig, &used));
        OK(mbedtls_pk_verify(&pub, s->md, h, s->bits / 8, sig, used));
        CHECK(mbedtls_pk_verify(&pub, s->md, h, s->bits / 8, sig, used - 1) != 0);
        h[0] ^= 1;
        CHECK(mbedtls_pk_verify(&pub, s->md, h, s->bits / 8, sig, used) != 0);
        h[0] ^= 1;
        if (s->bits == 256 && i < 3) {
            struct wendy_pki_mesh_key peer = {
                .device = DEVICE_ID, .spki = spki + sizeof spki - n, .spki_size = n};
            if (i == 0)
                OK(wendy_pki_mesh_verify_key(&peer, DEVICE, BODY, sizeof BODY - 1, sig, used));
            else if (i == 1)
                OK(wendy_pki_service_verify_key(&peer, BODY, sizeof BODY - 1, sig, used));
            else
                OK(wendy_pki_inventory_verify_key(&peer, BODY, sizeof BODY - 1, sig, used));
        }
        emit(s, labels[i], sig, used);
    }
    CHECK(benchmark(s, key, &pub));
    mbedtls_pk_free(&pub);
    return true;
}

static bool ecdh(const suite *s)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&a, s->bits);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&a, PSA_ALG_ECDH);
    mbedtls_svc_key_id_t id[2];
    uint8_t point[2][97], secret[2][48];
    size_t n, width = s->bits / 8;
    for (unsigned i = 0; i < 2; ++i) {
        OK(psa_generate_key(&a, &id[i]));
        OK(psa_export_public_key(id[i], point[i], sizeof point[i], &n));
        CHECK(n == 2 * width + 1);
    }
    CHECK(memcmp(point[0], point[1], n) != 0);
    int64_t start = esp_timer_get_time();
    for (unsigned i = 0; i < 2; ++i) {
        OK(psa_raw_key_agreement(PSA_ALG_ECDH, id[i], point[1 - i], 2 * width + 1, secret[i],
                                 sizeof secret[i], &n));
        CHECK(n == width);
    }
    printf("ecdh_us_two_derivations=%lld\n", esp_timer_get_time() - start);
    CHECK(!memcmp(secret[0], secret[1], n));
    mbedtls_platform_zeroize(secret, sizeof secret);
    OK(psa_destroy_key(id[0]));
    OK(psa_destroy_key(id[1]));
    psa_reset_key_attributes(&a);
    return true;
}

static bool run(const suite *s)
{
    printf("P-%u SHA-%u\n", s->bits, s->bits);
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    const unsigned ram = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
    size_t in = heap_caps_get_free_size(ram);
    size_t out = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    OK(heap_caps_monitor_local_minimum_free_size_start());
    bool success = identity(s, &key) && certificates(s) && grant(s) && messages(s, &key) && ecdh(s);
    mbedtls_pk_free(&key);
    size_t used_in = in - heap_caps_get_minimum_free_size(ram);
    size_t used_out = out - heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM);
    OK(heap_caps_monitor_local_minimum_free_size_stop());
    CHECK(heap_caps_check_integrity_all(true));
    printf("peak_internal=%zu peak_psram=%zu stack_used=%u\n", used_in, used_out,
           (unsigned)(STACK_BYTES - uxTaskGetStackHighWaterMark(NULL)));
    return success;
}

static TaskHandle_t parent;
static void worker(void *arg)
{
    bool passed = run(arg);
    xTaskNotify(parent, passed ? 1 : 2, eSetValueWithOverwrite);
    vTaskDelete(NULL);
}

void app_main(void)
{
    // Allow a USB serial reader to attach after reset. No radio or storage initialization.
    vTaskDelay(pdMS_TO_TICKS(3000));
    printf("ECC BEGIN\n");
    printf("%s %s %dMHz\n", CONFIG_IDF_TARGET, esp_get_idf_version(),
           CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
    const struct timeval fixture_time = {.tv_sec = 1700000001};
    if (wendy_pki_crypto_init() || settimeofday(&fixture_time, NULL)) {
        printf("ECC FAIL initialization\n");
        return;
    }
    parent = xTaskGetCurrentTaskHandle();
    for (size_t i = 0; i < 2; ++i) {
        uint32_t result;
        if (xTaskCreate(worker, "ecc", STACK_BYTES, (void *)&cases[i], 3, NULL) != pdPASS ||
            !xTaskNotifyWait(0, UINT32_MAX, &result, portMAX_DELAY) || result != 1) {
            printf("ECC FAIL P-%u\n", cases[i].bits);
            return;
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    printf("ECC PASS\n");
}
