#include "wendy_pki_verify.h"
#include "wendy_pki_alloc.h"
#include "wendy_operator_auth.h"
#include <stdlib.h>
#include <string.h>
#include <mbedtls/asn1.h>
#include <mbedtls/base64.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include "wendy_pki_crypto.h"
#include "wendy_pki_parsed_identity.h"
#include <mbedtls/x509_crt.h>

static int p256(const mbedtls_x509_crt *cert)
{
    return mbedtls_pk_get_key_type(&cert->pk) == PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1) &&
           mbedtls_pk_get_bitlen(&cert->pk) == 256;
}

int wendy_pki_lite_authority_from_header(const char *header, uint8_t **out, size_t *out_size)
{
    if (!out || !out_size)
        return -1;
    *out = NULL;
    *out_size = 0;
    if (!header || wendy_pki_crypto_init()) return -1;
    size_t size = strnlen(header, WENDY_LITE_AUTHORITY_HEADER_MAX + 1);
    if (!size || size > WENDY_LITE_AUTHORITY_HEADER_MAX) return -1;
    /* Public import outputs retain libc ownership for enrollment cleanup. */
    uint8_t *der = malloc(size);
    unsigned char *encoded = pki_owned_malloc(size + 1);
    mbedtls_x509_crt cert;
    mbedtls_x509_crt_init(&cert);
    int result = -1;
    size_t der_size = 0, encoded_size = 0;
    if (!der || !encoded ||
        mbedtls_base64_decode(der, size, &der_size, (const unsigned char *)header, size) ||
        !der_size ||
        mbedtls_base64_encode(encoded, size + 1, &encoded_size, der, der_size) ||
        encoded_size != size || memcmp(encoded, header, size) ||
        mbedtls_x509_crt_parse_der(&cert, der, der_size) ||
        cert.raw.len != der_size || cert.next || !p256(&cert) ||
        !cert.MBEDTLS_PRIVATE(ca_istrue) ||
        cert.MBEDTLS_PRIVATE(max_pathlen) != 1 || /* RFC 5280 pathLen = 0. */
        !(cert.MBEDTLS_PRIVATE(key_usage) & MBEDTLS_X509_KU_KEY_CERT_SIGN) ||
        cert.MBEDTLS_PRIVATE(sig_md) != MBEDTLS_MD_SHA256 ||
        cert.MBEDTLS_PRIVATE(sig_pk) != MBEDTLS_PK_SIGALG_ECDSA)
        goto done;
    /* The CA issued by the tenant's Lite parent never reaches the board with
     * that parent, so it is trusted only as a pin from this authenticated
     * response. Classical-only firmware refuses the self-signed form. */
#if WENDY_PKI_LITE_ISSUED_ONLY
    if (pki_certificate_self_issued(&cert))
        goto done;
#else
    {
        uint8_t hash[32];
        if (pki_certificate_self_issued(&cert) &&
            (wendy_pki_sha256(cert.tbs.p, cert.tbs.len, hash) ||
             mbedtls_pk_verify(&cert.pk, MBEDTLS_MD_SHA256, hash, sizeof hash,
                               cert.MBEDTLS_PRIVATE(sig).p, cert.MBEDTLS_PRIVATE(sig).len)))
            goto done;
    }
#endif
    /* Trust bootstrap does not depend on the device's initial wall clock.
     * Normal TLS validation still checks this CA's lifetime when it is used. */
    *out = der;
    *out_size = der_size;
    der = NULL;
    result = 0;
done:
    pki_owned_free(encoded);
    free(der);
    mbedtls_x509_crt_free(&cert);
    return result;
}

bool wendy_pki_lite_authority_usable(const uint8_t *der, size_t size)
{
    if (!der || !size) return false;
    if (!WENDY_PKI_LITE_ISSUED_ONLY) return true;
    if (wendy_pki_crypto_init()) return false;
    mbedtls_x509_crt cert;
    mbedtls_x509_crt_init(&cert);
    bool usable = !mbedtls_x509_crt_parse_der(&cert, der, size) && cert.raw.len == size &&
                  !pki_certificate_self_issued(&cert);
    mbedtls_x509_crt_free(&cert);
    return usable;
}

/* mbedTLS exposes the decoded keyUsage bits but not its critical flag. Read
 * that flag from the already parsed, bounded DER extensions. */
static int critical_key_usage(const mbedtls_x509_crt *cert)
{
    if (!cert->v3_ext.p || !cert->v3_ext.len) return -1;
    unsigned char *p = cert->v3_ext.p;
    const unsigned char *end = p + cert->v3_ext.len;
    size_t size;
    if (mbedtls_asn1_get_tag(&p, end, &size, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) ||
        size != (size_t)(end - p)) return -1;
    int found = 0;
    while (p < end) {
        if (mbedtls_asn1_get_tag(&p, end, &size, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE))
            return -1;
        const unsigned char *extension_end = p + size;
        mbedtls_asn1_buf oid = {0};
        if (mbedtls_asn1_get_tag(&p, extension_end, &oid.len, MBEDTLS_ASN1_OID)) return -1;
        oid.p = p;
        p += oid.len;
        int critical = 0;
        int result = mbedtls_asn1_get_bool(&p, extension_end, &critical);
        if (result && result != MBEDTLS_ERR_ASN1_UNEXPECTED_TAG) return -1;
        if (mbedtls_asn1_get_tag(&p, extension_end, &size, MBEDTLS_ASN1_OCTET_STRING) ||
            size != (size_t)(extension_end - p)) return -1;
        if (MBEDTLS_OID_CMP(MBEDTLS_OID_KEY_USAGE, &oid) == 0) {
            if (!critical || found++) return -1;
        }
        p = (unsigned char *)extension_end;
    }
    return found == 1 ? 0 : -1;
}

int wendy_pki_verify_lite_operator(const uint8_t *der, size_t size, const char *tenant)
{
    /* id-kp-wendyLiteOperator: 1.3.6.1.4.1.65441.1.9 */
    static const unsigned char lite_eku[] = {0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xff, 0x21, 0x01, 0x09};
    if (!der || !size || size > 65536 || wendy_pki_crypto_init()) return -1;
    mbedtls_x509_crt cert;
    mbedtls_x509_crt_init(&cert);
    int result = -1;
    if (mbedtls_x509_crt_parse_der(&cert, der, size) || cert.raw.len != size || cert.next ||
        !p256(&cert) || wendy_operator_auth_check_lite(&cert, tenant) ||
        cert.MBEDTLS_PRIVATE(key_usage) != MBEDTLS_X509_KU_DIGITAL_SIGNATURE ||
        critical_key_usage(&cert)) goto done;
    int client = 0, lite = 0;
    for (const mbedtls_x509_sequence *eku = &cert.ext_key_usage; eku && eku->buf.p; eku = eku->next) {
        if (MBEDTLS_OID_CMP(MBEDTLS_OID_CLIENT_AUTH, &eku->buf) == 0) client++;
        else if (eku->buf.len == sizeof lite_eku && !memcmp(eku->buf.p, lite_eku, sizeof lite_eku)) lite++;
        else goto done;
    }
    if (client == 1 && lite == 1) result = 0;
done:
    mbedtls_x509_crt_free(&cert);
    return result;
}
