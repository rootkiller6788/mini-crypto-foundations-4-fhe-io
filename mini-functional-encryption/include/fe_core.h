/**
 * fe_core.h — Functional Encryption Core Definitions
 *
 * Functional Encryption (FE) generalizes public-key encryption:
 *   Dec(KeyGen(msk, f), Enc(mpk, x)) = f(x)
 *
 * An FE scheme reveals f(x) and nothing else about x.
 * This is formalized via simulation-based or indistinguishability-based security.
 *
 * Reference:
 *   Boneh, Sahai, Waters (2011) "Functional Encryption: Definitions and Challenges"
 *   O'Neill (2010) "Definitional Issues in Functional Encryption"
 *
 * Knowledge Mapping:
 *   L1: FE scheme definition, Setup/KeyGen/Encrypt/Decrypt
 *   L2: IND-CPA for FE, simulation-based security, function privacy
 *   L3: Message space X, function space F, key space K
 */

#ifndef FE_CORE_H
#define FE_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------------
 * L1: Core type definitions for Functional Encryption
 * --------------------------------------------------------------------------- */

/** Security parameter λ (in bits). Default: 128 for classical, 256 for post-quantum. */
#define FE_SECURITY_PARAM      128
#define FE_MAX_MSG_LEN          256
#define FE_MAX_FUNC_DESC_LEN   1024
#define FE_MAX_KEY_LEN          512
#define FE_MAX_CT_LEN          2048

/** Error codes for all FE operations. */
typedef enum {
    FE_OK = 0,
    FE_ERR_PARAM = -1,
    FE_ERR_MEMORY = -2,
    FE_ERR_KEY_GEN = -3,
    FE_ERR_ENCRYPTION = -4,
    FE_ERR_DECRYPTION = -5,
    FE_ERR_NOT_SATISFIED = -6,
    FE_ERR_SECURITY = -7,
    FE_ERR_NOT_IMPL = -8,
} fe_status_t;

/**
 * L1: FE scheme types
 *
 * The landscape of FE schemes:
 *   - Public-Key FE: mpk is public, anyone can encrypt
 *   - Secret-Key FE: encryption requires a secret key (weaker model)
 *   - Ciphertext-Policy FE (CP-FE): policy embedded in ciphertext
 *   - Key-Policy FE (KP-FE): policy embedded in key
 */
typedef enum {
    FE_TYPE_PUBLIC_KEY = 0,
    FE_TYPE_SECRET_KEY = 1,
    FE_TYPE_IBE = 2,
    FE_TYPE_ABE_KP = 3,
    FE_TYPE_ABE_CP = 4,
    FE_TYPE_IPE = 5,
    FE_TYPE_HVE = 6,
    FE_TYPE_PE = 7,
    FE_TYPE_MIFE = 8,
    FE_TYPE_LWE = 9,
} fe_scheme_type_t;

/**
 * L1: Master Public Key — published by the trusted authority.
 * In pairing-based FE: mpk includes g, g^α, g^β, etc.
 */
typedef struct fe_mpk {
    fe_scheme_type_t scheme_type;
    uint32_t security_param;
    uint8_t public_params[FE_MAX_KEY_LEN];
    size_t params_len;
} fe_mpk_t;

/**
 * L1: Master Secret Key — held by the trusted authority.
 */
typedef struct fe_msk {
    fe_scheme_type_t scheme_type;
    uint8_t secret_data[FE_MAX_KEY_LEN];
    size_t secret_len;
} fe_msk_t;

/**
 * L1: Function-specific secret key.
 *
 * sk_f ← KeyGen(msk, f)
 *
 * Security property: sk_f reveals f(x) from Enc(mpk, x) but leaks nothing
 * else about x.
 */
typedef struct fe_sk {
    fe_scheme_type_t scheme_type;
    uint8_t key_data[FE_MAX_KEY_LEN];
    size_t key_len;
    uint8_t func_desc[FE_MAX_FUNC_DESC_LEN];
    size_t func_len;
} fe_sk_t;

/**
 * L1: Ciphertext — encryption of message x under mpk.
 */
typedef struct fe_ct {
    fe_scheme_type_t scheme_type;
    uint8_t ct_data[FE_MAX_CT_LEN];
    size_t ct_len;
    uint8_t aux_info[FE_MAX_CT_LEN];
    size_t aux_len;
} fe_ct_t;

/**
 * L2: Message and function result types.
 */
typedef struct fe_message {
    uint8_t data[FE_MAX_MSG_LEN];
    size_t len;
} fe_message_t;

typedef struct fe_result {
    uint8_t data[FE_MAX_MSG_LEN];
    size_t len;
} fe_result_t;

/**
 * L1: Core FE Algorithm Signatures.
 *
 * An FE scheme Π = (Setup, KeyGen, Encrypt, Decrypt) is correct if:
 *   ∀ λ, ∀ x ∈ X_{λ}, ∀ f ∈ F_{λ}:
 *     Pr[Decrypt(KeyGen(msk, f), Encrypt(mpk, x)) = f(x)] = 1
 *
 * IND-based security:
 *   Adv^{IND}_{A,Π}(λ) negligible for all PPT adversaries A.
 */

fe_status_t fe_setup(uint32_t lambda, fe_scheme_type_t scheme_type,
                     fe_mpk_t *mpk, fe_msk_t *msk);

fe_status_t fe_keygen(const fe_msk_t *msk,
                      const uint8_t *func_desc, size_t func_len,
                      fe_sk_t *sk);

fe_status_t fe_encrypt(const fe_mpk_t *mpk,
                       const fe_message_t *msg,
                       const uint8_t *aux_info, size_t aux_len,
                       fe_ct_t *ct);

fe_status_t fe_decrypt(const fe_sk_t *sk, const fe_ct_t *ct,
                       fe_result_t *result);

int fe_is_applicable(const fe_sk_t *sk, const fe_ct_t *ct);

void fe_mpk_clear(fe_mpk_t *mpk);
void fe_msk_clear(fe_msk_t *msk);
void fe_sk_clear(fe_sk_t *sk);
void fe_ct_clear(fe_ct_t *ct);

size_t fe_mpk_serialize(const fe_mpk_t *mpk, uint8_t *buf, size_t buf_len);
size_t fe_msk_serialize(const fe_msk_t *msk, uint8_t *buf, size_t buf_len);
size_t fe_sk_serialize(const fe_sk_t *sk, uint8_t *buf, size_t buf_len);
size_t fe_ct_serialize(const fe_ct_t *ct, uint8_t *buf, size_t buf_len);

fe_status_t fe_mpk_deserialize(const uint8_t *buf, size_t buf_len, fe_mpk_t *mpk);
fe_status_t fe_sk_deserialize(const uint8_t *buf, size_t buf_len, fe_sk_t *sk);
fe_status_t fe_ct_deserialize(const uint8_t *buf, size_t buf_len, fe_ct_t *ct);

const char *fe_status_string(fe_status_t status);

#endif /* FE_CORE_H */
