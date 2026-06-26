/**
 * rlwe.h - Ring Learning With Errors (Ring-LWE) Cryptographic Primitives
 *
 * Implements the Ring-LWE public-key encryption scheme following
 * Lyubashevsky, Peikert, Regev (2013) "A Toolkit for Ring-LWE Cryptography."
 *
 * Scheme overview:
 *   - Secret key: s in R_q (small norm, ternary or Gaussian)
 *   - Public key: (a, b = a*s + e) where a <- R_q uniform, e <- chi
 *   - Encryption:  (c0 = a*r + e0, c1 = b*r + e1 + encode(m))
 *       where r <- chi (small), e0,e1 <- chi (error)
 *   - Decryption:  decode(c1 - c0*s)
 *
 * Security: IND-CPA under the Ring-LWE hardness assumption,
 * which reduces from worst-case SVP on ideal lattices
 * (Lyubashevsky-Peikert-Regev, Eurocrypt 2013).
 *
 * Knowledge coverage:
 *   L1 - RLWE secret/public keys, ciphertext, error distribution chi
 *   L2 - Ring-LWE computational assumption (search/decision)
 *   L4 - Correctness: noise < q/4 implies decryption succeeds
 *        Security: reduction from Ideal-SVP to RLWE
 *   L5 - KeyGen, Encrypt, Decrypt algorithms
 *   L7 - Additive homomorphism for FHE building block
 *   L8 - Noise growth analysis and capacity estimation
 */

#ifndef RLWE_H
#define RLWE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "polynomial.h"

/* ---------- RLWE parameter set ---------- */

/** RLWE security level in bits (post-quantum security target). */
typedef enum {
    RLWE_SEC_128 = 128,
    RLWE_SEC_192 = 192,
    RLWE_SEC_256 = 256
} RLWE_SecLevel;

/** Error distribution types for RLWE secrets and noise. */
typedef enum {
    RLWE_ERR_UNIFORM   = 0,
    RLWE_ERR_TERNARY   = 1,
    RLWE_ERR_GAUSSIAN  = 2,
    RLWE_ERR_BINOMIAL  = 3,
    RLWE_ERR_FIXED_HW  = 4
} RLWE_ErrorDist;

/**
 * RLWE system parameters.
 * Choose n, q, and chi to achieve target security level.
 */
typedef struct {
    size_t         n;
    uint64_t       q;
    double         sigma;
    size_t         h;
    uint8_t        k_binomial;
    RLWE_ErrorDist secret_dist;
    RLWE_ErrorDist error_dist;
    RLWE_SecLevel  sec_level;
    double         noise_bound;
} RLWEParams;

/* ---------- RLWE Key Types ---------- */

/** Ring-LWE secret key: polynomial s in R_q with small coefficients. */
typedef struct {
    Polynomial *s;
    RLWEParams  params;
} RLWE_SecretKey;

/** Ring-LWE public key: (a, b) where b = a*s + e. */
typedef struct {
    Polynomial *a;
    Polynomial *b;
    RLWEParams  params;
} RLWE_PublicKey;

/**
 * Ring-LWE ciphertext: (c0, c1).
 * c0 = a*r + e0,  c1 = b*r + e1 + encode(m)
 */
typedef struct {
    Polynomial *c0;
    Polynomial *c1;
    size_t      message_bits;
    RLWEParams  params;
} RLWE_Ciphertext;

/* =================================================================
 * Key Generation (L5)
 * ================================================================= */

/**
 * Generate RLWE key pair.
 * Algorithm (LPR 2013, Scheme 5.1):
 *   1. Sample a <- R_q uniform
 *   2. Sample s, e <- chi (small secret + error)
 *   3. Compute b = a*s + e mod (q, x^n+1)
 * Returns two fresh polynomials in sk and pk.
 * O(n log n) with NTT multiplication.
 */
int rlwe_keygen(RLWE_SecretKey *sk, RLWE_PublicKey *pk, const RLWEParams *params);

/** Free RLWE secret key. Safe on NULL. */
void rlwe_sk_free(RLWE_SecretKey *sk);

/** Free RLWE public key. Safe on NULL. */
void rlwe_pk_free(RLWE_PublicKey *pk);

/** Free RLWE ciphertext. Safe on NULL. */
void rlwe_ct_free(RLWE_Ciphertext *ct);

/* =================================================================
 * Encryption / Decryption (L5)
 * ================================================================= */

/**
 * Encrypt a message under RLWE public key.
 * Algorithm:
 *   1. Encode message: m_i in {0,1} -> floor(q/2)*m_i mod q
 *   2. Sample r, e0, e1 <- chi
 *   3. c0 = a*r + e0
 *   4. c1 = b*r + e1 + encode(m)
 *
 * Theorem: Scheme is IND-CPA secure assuming RLWE_{n,q,chi} is hard.
 *   (LPR 2013, Theorem 5.1)
 * O(n log n).
 */
int rlwe_encrypt(RLWE_Ciphertext *ct, const RLWE_PublicKey *pk,
                 const uint8_t *message, size_t msg_bits);

/**
 * Decrypt an RLWE ciphertext.
 * Algorithm:
 *   1. Compute v = c1 - c0*s mod (q, x^n+1)
 *   2. For each coefficient v_i:
 *        if |v_i - floor(q/2)| < |v_i| then bit = 1 else bit = 0
 *      equivalently: decode(v_i) = round(2*v_i/q) mod 2
 *
 * Theorem (Correctness):
 *   v = encode(m) + r*e + e1 - s*e0
 *   Decryption succeeds if ||r*e + e1 - s*e0||_inf < q/4
 *   (LPR 2013, Lemma 5.2)
 * O(n log n).
 */
int rlwe_decrypt(uint8_t *message, const RLWE_SecretKey *sk,
                 const RLWE_Ciphertext *ct);

/* =================================================================
 * Homomorphic operations (L7)
 * ================================================================= */

/**
 * Homomorphic addition of two ciphertexts.
 * ct_sum[i] = ct_a[i] + ct_b[i] mod q for i = 0,1.
 *
 * Theorem (Additive Homomorphism):
 *   Dec(ct_a + ct_b) = Dec(ct_a) + Dec(ct_b)  (mod message space)
 * Noise grows additively: e_sum = e_a + e_b.
 * O(n).
 */
int rlwe_hom_add(RLWE_Ciphertext *ct_sum, const RLWE_Ciphertext *ct_a,
                 const RLWE_Ciphertext *ct_b);

/**
 * Estimate noise inf-norm in a ciphertext.
 * Computes ||c1 - c0*s||_inf without decoding.
 * O(n log n).
 */
uint64_t rlwe_noise_estimate(const RLWE_Ciphertext *ct, const RLWE_SecretKey *sk);

/**
 * Check if ciphertext noise exceeds safe decryption bound.
 * Returns true if noise > q/4. O(n log n).
 */
bool rlwe_ct_at_limit(const RLWE_Ciphertext *ct, const RLWE_SecretKey *sk);

/* =================================================================
 * Parameter management (L6)
 * ================================================================= */

/** Get recommended RLWE parameters for given security level.
 *  Based on Albrecht et al. "Estimate All the LWE!" methodology.
 *  Returns static reference, do not free. */
const RLWEParams* rlwe_params_get_recommended(RLWE_SecLevel level);

/** Estimate bit security of RLWE parameters via uSVP/BKZ model.
 *  Returns estimated bit security, or -1 on error. */
int rlwe_estimate_security(const RLWEParams *params);

/** List all recommended parameter presets into buffer.
 *  Returns number of presets written (<= max_entries). */
size_t rlwe_params_list_presets(RLWEParams *buf, size_t max_entries);

#endif /* RLWE_H */
