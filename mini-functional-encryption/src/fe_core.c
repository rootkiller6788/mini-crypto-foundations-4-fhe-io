
#include "fe_core.h"
#include "fe_mp.h"
#include <stdio.h>
#include <string.h>

/* ---- L1: Core FE algorithm stubs (instantiated by specific schemes) ---- */

fe_status_t fe_setup(uint32_t lambda, fe_scheme_type_t scheme_type,
                     fe_mpk_t *mpk, fe_msk_t *msk) {
    if (!mpk || !msk) return FE_ERR_PARAM;
    memset(mpk, 0, sizeof(*mpk));
    memset(msk, 0, sizeof(*msk));
    mpk->scheme_type = scheme_type;
    mpk->security_param = lambda;
    msk->scheme_type = scheme_type;
    /* Scheme-specific setup deferred to sub-modules (fe_ibe_setup, etc.) */
    return FE_ERR_NOT_IMPL;
}

fe_status_t fe_keygen(const fe_msk_t *msk, const uint8_t *func_desc,
                      size_t func_len, fe_sk_t *sk) {
    if (!msk || !sk) return FE_ERR_PARAM;
    memset(sk, 0, sizeof(*sk));
    sk->scheme_type = msk->scheme_type;
    if (func_desc && func_len > 0 && func_len <= FE_MAX_FUNC_DESC_LEN) {
        memcpy(sk->func_desc, func_desc, func_len);
        sk->func_len = func_len;
    }
    /* Deferred to scheme-specific KeyGen */
    return FE_ERR_NOT_IMPL;
}

fe_status_t fe_encrypt(const fe_mpk_t *mpk, const fe_message_t *msg,
                       const uint8_t *aux_info, size_t aux_len, fe_ct_t *ct) {
    if (!mpk || !msg || !ct) return FE_ERR_PARAM;
    (void)aux_info; (void)aux_len;
    memset(ct, 0, sizeof(*ct));
    ct->scheme_type = mpk->scheme_type;
    /* Deferred to scheme-specific Encrypt */
    return FE_ERR_NOT_IMPL;
}

fe_status_t fe_decrypt(const fe_sk_t *sk, const fe_ct_t *ct, fe_result_t *result) {
    if (!sk || !ct || !result) return FE_ERR_PARAM;
    memset(result, 0, sizeof(*result));
    /* Deferred to scheme-specific Decrypt */
    return FE_ERR_NOT_IMPL;
}

/* ---- L2: Check if key applies to ciphertext ---- */
int fe_is_applicable(const fe_sk_t *sk, const fe_ct_t *ct) {
    if (!sk || !ct) return 0;
    return (sk->scheme_type == ct->scheme_type);
}

/* ---- L1: Clear/serialization ops ---- */

void fe_mpk_clear(fe_mpk_t *mpk) {
    if (mpk) memset(mpk, 0, sizeof(*mpk));
}

void fe_msk_clear(fe_msk_t *msk) {
    if (msk) memset(msk, 0, sizeof(*msk));
}

void fe_sk_clear(fe_sk_t *sk) {
    if (sk) memset(sk, 0, sizeof(*sk));
}

void fe_ct_clear(fe_ct_t *ct) {
    if (ct) memset(ct, 0, sizeof(*ct));
}

size_t fe_mpk_serialize(const fe_mpk_t *mpk, uint8_t *buf, size_t buf_len) {
    if (!mpk || !buf || buf_len < sizeof(*mpk)) return 0;
    memcpy(buf, mpk, sizeof(*mpk));
    return sizeof(*mpk);
}

size_t fe_msk_serialize(const fe_msk_t *msk, uint8_t *buf, size_t buf_len) {
    if (!msk || !buf || buf_len < sizeof(*msk)) return 0;
    memcpy(buf, msk, sizeof(*msk));
    return sizeof(*msk);
}

size_t fe_sk_serialize(const fe_sk_t *sk, uint8_t *buf, size_t buf_len) {
    if (!sk || !buf || buf_len < sizeof(*sk)) return 0;
    memcpy(buf, sk, sizeof(*sk));
    return sizeof(*sk);
}

size_t fe_ct_serialize(const fe_ct_t *ct, uint8_t *buf, size_t buf_len) {
    if (!ct || !buf || buf_len < sizeof(*ct)) return 0;
    memcpy(buf, ct, sizeof(*ct));
    return sizeof(*ct);
}

fe_status_t fe_mpk_deserialize(const uint8_t *buf, size_t buf_len, fe_mpk_t *mpk) {
    if (!buf || !mpk || buf_len < sizeof(*mpk)) return FE_ERR_PARAM;
    memcpy(mpk, buf, sizeof(*mpk));
    return FE_OK;
}

fe_status_t fe_sk_deserialize(const uint8_t *buf, size_t buf_len, fe_sk_t *sk) {
    if (!buf || !sk || buf_len < sizeof(*sk)) return FE_ERR_PARAM;
    memcpy(sk, buf, sizeof(*sk));
    return FE_OK;
}

fe_status_t fe_ct_deserialize(const uint8_t *buf, size_t buf_len, fe_ct_t *ct) {
    if (!buf || !ct || buf_len < sizeof(*ct)) return FE_ERR_PARAM;
    memcpy(ct, buf, sizeof(*ct));
    return FE_OK;
}

const char *fe_status_string(fe_status_t status) {
    switch (status) {
        case FE_OK:              return "FE_OK";
        case FE_ERR_PARAM:       return "FE_ERR_PARAM";
        case FE_ERR_MEMORY:      return "FE_ERR_MEMORY";
        case FE_ERR_KEY_GEN:     return "FE_ERR_KEY_GEN";
        case FE_ERR_ENCRYPTION:  return "FE_ERR_ENCRYPTION";
        case FE_ERR_DECRYPTION:  return "FE_ERR_DECRYPTION";
        case FE_ERR_NOT_SATISFIED: return "FE_ERR_NOT_SATISFIED";
        case FE_ERR_SECURITY:    return "FE_ERR_SECURITY";
        case FE_ERR_NOT_IMPL:    return "FE_ERR_NOT_IMPL";
        default:                 return "FE_UNKNOWN";
    }
}
