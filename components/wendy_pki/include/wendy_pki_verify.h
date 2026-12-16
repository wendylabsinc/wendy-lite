#ifndef WENDY_PKI_VERIFY_H
#define WENDY_PKI_VERIFY_H
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include "wendy_peer_role.h"
#if ESP_PLATFORM
#include "sdkconfig.h"
#endif
/* Classical-only firmware trusts a Lite Device or Operator CA only in the form
 * issued by the tenant's Lite parent, never self-signed. */
#if CONFIG_MBEDTLS_SSL_TLS1_3_SIG_MLDSA65
#define WENDY_PKI_LITE_ISSUED_ONLY 0
#else
#define WENDY_PKI_LITE_ISSUED_ONLY 1
#endif
#define WENDY_LITE_AUTHORITY_HEADER_MAX 4096
/* Decode the authenticated enrollment header into one P-256 CA with pathLen 0,
 * signed ECDSA-SHA256 by the tenant's Lite parent (X-Wendy-Lite-Anchor: issued),
 * whose signature cannot be checked. ML-DSA-capable firmware also accepts the
 * self-signed form, checking its self-signature.
 * This establishes only the Lite operator pin, never device/TSA/HTTPS trust.
 * On success the caller owns size bytes of DER and releases them with free(). */
int wendy_pki_lite_authority_from_header(const char *header, uint8_t **der, size_t *size);
/* Whether a stored Lite operator pin (one DER certificate) is still trusted:
 * classical-only firmware refuses one that is self-signed. */
bool wendy_pki_lite_authority_usable(const uint8_t *der, size_t size);
/* After TLS verification against the isolated Lite operator CA, enforce the
 * exact Lite operator profile and the locally enrolled tenant. */
int wendy_pki_verify_lite_operator(const uint8_t *der, size_t size, const char *tenant);
/* Strict, bounded PEM CA bundle validation, independent of the boot clock. */
int wendy_pki_verify_roots(const uint8_t *pem, size_t size);
/* Distinguish a busy verifier or reported allocation failure from bad input. */
#define WENDY_PKI_VERIFY_RETRY -2
int wendy_pki_verify_lite_issuers(const uint8_t *der, size_t size,
    const uint8_t *roots, size_t roots_size, const char *tenant, time_t now);
/* Verify a nonce-bound RFC 3161 response. Nothing changes the system clock here.
 * The trust bundle must be pinned before enrollment. Returns 0 on success. */
int wendy_pki_verify_time(const uint8_t *der, size_t size, const uint8_t nonce[32],
                          const uint8_t *roots, size_t roots_size, time_t floor,
                          time_t *verified_time);
/* Leaf validity dates. They are authentic only when verification succeeds. */
struct wendy_pki_validity {
    time_t not_before, not_after;
    bool classical_lite;
};
/* Verify a leaf-first PEM chain, exact SPIFFE URI, and its P-256 private key.
 * *expires is set only on success. An optional *leaf receives the leaf dates
 * once the chain parses, also on failure, so callers can report an expiry. */
int wendy_pki_verify_identity(const uint8_t *pem, size_t size, const uint8_t *roots,
                              size_t roots_size, const uint8_t *key, size_t key_size,
                              const char *principal, time_t now, time_t *expires,
                              struct wendy_pki_validity *leaf);
#endif

/* RFC 3161 request for a positive, nonzero 32-byte device nonce. */
size_t wendy_pki_time_request(uint8_t out[128], const uint8_t nonce[32]);

/* After TLS chain verification: require one same-tenant operator URI and clientAuth. */
int wendy_pki_verify_operator(const uint8_t *der, size_t size, const char *tenant);

/* Same leaf policy as verify_operator, returning its operator/device role.
 * The caller must also verify the TLS chain before authorizing the role. */
enum wendy_peer_role wendy_pki_verify_peer(const uint8_t *der, size_t size,
                                           const char *tenant);
