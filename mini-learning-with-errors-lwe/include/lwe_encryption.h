/**
 * lwe_encryption.h — LWE-based Public-Key Encryption (Regev's Scheme)
 *
 * Covers L5 (Algorithms/Methods), L2 (Core Concepts)
 *
 * Regev's PKE scheme (2005) was the first construction of public-key encryption
 * from the LWE assumption. It encrypts a single bit at a time.
 *
 * KeyGen(1^n):
 *   1. Sample secret key s ← Z_q^n uniformly
 *   2. Sample A ← Z_q^{m×n} uniformly
 *   3. Sample error e ← χ^m (discrete Gaussian)
 *   4. Compute b = A·s + e (mod q)
 *   5. Public key pk = (A, b), Secret key sk = s
 *
 * Enc(pk, μ ∈ {0,1}):
 *   1. Sample r ← {0,1}^m uniformly
 *   2. c1 = r^T · A  (mod q)       [vector in Z_q^n]
 *   3. c2 = r^T · b + μ·⌊q/2⌋  (mod q)  [scalar in Z_q]
 *   4. Output ciphertext ct = (c1, c2)
 *
 * Dec(sk, ct):
 *   1. Compute d = c2 - ⟨c1, s⟩ (mod q)
 *   2. Output μ' = 0 if |d| < q/4, else μ' = 1
 *      (interpreting d in centered representation [-q/2, q/2))
 *
 * Correctness:
 *   c2 - ⟨c1, s⟩ = (r^T·b + μ·⌊q/2⌋) - r^T·A·s
 *                 = r^T·(A·s + e) + μ·⌊q/2⌋ - r^T·A·s
 *                 = r^T·e + μ·⌊q/2⌋
 *   Since r ∈ {0,1}^m and |e_i| ≤ B, we have |r^T·e| ≤ m·B.
 *   If m·B < q/4, then μ' = μ with certainty.
 *
 * Reference: Regev, O. "On lattices, learning with errors, random linear codes,
 *            and cryptography." J. ACM 56(6), 2009.
 */

#ifndef LWE_ENCRYPTION_H
#define LWE_ENCRYPTION_H

#include "lwe_core.h"
#include "lwe_distributions.h"

/**
 * LWE_KeyPair — A public/secret key pair for Regev's encryption scheme.
 */
typedef struct {
    LWE_PublicKey  pk;
    LWE_SecretKey  sk;
    LWE_Params     params;
} LWE_KeyPair;

/* ── Key Generation ─────────────────────────────────────────────────── */

/**
 * Generate an LWE key pair (pk, sk).
 *
 * @param kp      Output key pair (allocated by caller)
 * @param params  LWE parameters
 * @param rng     PRNG state
 * @param dg      Discrete Gaussian parameters for error sampling
 * @return 0 on success, -1 on error
 */
int lwe_keygen(LWE_KeyPair *kp, const LWE_Params *params,
               LWE_PRNG *rng, const DiscreteGaussianParams *dg);

/**
 * Free all memory associated with a key pair.
 */
void lwe_keypair_free(LWE_KeyPair *kp);

/* ── Encryption / Decryption ────────────────────────────────────────── */

/**
 * Encrypt a single bit μ ∈ {0,1} under the LWE public key.
 *
 * @param ct   Output ciphertext (must be pre-allocated with dimension n)
 * @param pk   Public key
 * @param mu   Plaintext bit (0 or 1)
 * @param rng  PRNG state
 * @return 0 on success, -1 on error
 */
int lwe_encrypt_bit(LWE_Ciphertext *ct, const LWE_PublicKey *pk,
                    int mu, LWE_PRNG *rng);

/**
 * Decrypt an LWE ciphertext to recover the plaintext bit.
 *
 * Algorithm:
 *   1. Compute d = ct.c2 - ⟨ct.c1, sk.s⟩ (mod q)
 *   2. Center d to [-q/2, q/2)
 *   3. If |d| < q/4 output 0, else output 1
 *
 * @param ct  Ciphertext
 * @param sk  Secret key
 * @return 0 or 1 (the decrypted bit), or -1 on error
 */
int lwe_decrypt_bit(const LWE_Ciphertext *ct, const LWE_SecretKey *sk);

/* ── Homomorphic Operations ─────────────────────────────────────────── */

/**
 * Homomorphically add two ciphertexts: ct_sum = ct1 ⊕ ct2.
 *
 * Under LWE encryption, ciphertext addition corresponds to plaintext XOR
 * (since plaintexts are bits, addition mod 2 = XOR).
 *
 * ct1  encrypts μ₁: c1₁ = r₁ᵀ·A,        c2₁ = r₁ᵀ·b + μ₁·⌊q/2⌋
 * ct2  encrypts μ₂: c1₂ = r₂ᵀ·A,        c2₂ = r₂ᵀ·b + μ₂·⌊q/2⌋
 * sum  encrypts μ₁⊕μ₂: c1 = c1₁+c1₂,   c2 = c2₁+c2₂
 *
 * Noise growth: e_sum = e₁ + e₂ (additive)
 *
 * @param ct_sum  Output ciphertext (must be allocated)
 * @param ct1     First ciphertext
 * @param ct2     Second ciphertext
 * @return 0 on success, -1 on error
 */
int lwe_homomorphic_add(LWE_Ciphertext *ct_sum,
                         const LWE_Ciphertext *ct1,
                         const LWE_Ciphertext *ct2);

/**
 * Homomorphically add a constant plaintext bit to a ciphertext.
 *
 * Encrypts ct ⊕ μ where ct encrypts ct_pt.
 *
 * Implementation: add μ·⌊q/2⌋ to c2 (no noise growth from plaintext).
 */
int lwe_homomorphic_xor_plain(LWE_Ciphertext *ct, int mu, lwe_mod_t q);

/**
 * Compute the current noise level in a ciphertext.
 *
 * noise = |c2 - ⟨c1, s⟩| in centered representation, minus μ·⌊q/2⌋.
 *
 * This estimates how close the ciphertext is to decryption failure.
 *
 * @param ct  Ciphertext
 * @param sk  Secret key (to compute the inner product)
 * @return Estimated noise magnitude, or -1 on error
 */
double lwe_ciphertext_noise(const LWE_Ciphertext *ct, const LWE_SecretKey *sk);

/* ── Multi-bit message encryption ───────────────────────────────────── */

/**
 * LWE_MultiCiphertext — Encrypts a multi-bit message by encrypting each bit
 * independently using the same public key.
 *
 * For a k-bit message, we need k LWE ciphertexts (one per bit).
 */
typedef struct {
    LWE_Ciphertext *bits;  /**< Array of k ciphertexts, one per bit      */
    size_t          k;     /**< Number of bits                           */
    LWE_Params      params;
} LWE_MultiCiphertext;

/**
 * Allocate a multi-bit ciphertext structure.
 */
LWE_MultiCiphertext lwe_multict_alloc(size_t k, const LWE_Params *params);
void                lwe_multict_free(LWE_MultiCiphertext *mct);

/**
 * Encrypt a k-bit message (least significant bit in bits[0]).
 *
 * @param mct  Output multi-ciphertext
 * @param pk   Public key
 * @param msg  Message as unsigned integer (bits 0..k-1)
 * @param rng  PRNG state
 * @return 0 on success, -1 on error
 */
int lwe_encrypt_message(LWE_MultiCiphertext *mct, const LWE_PublicKey *pk,
                         uint64_t msg, LWE_PRNG *rng);

/**
 * Decrypt a multi-bit ciphertext to recover the message.
 *
 * @param mct  Multi-ciphertext
 * @param sk   Secret key
 * @return Decrypted message as uint64_t
 */
uint64_t lwe_decrypt_message(const LWE_MultiCiphertext *mct, const LWE_SecretKey *sk);

/* ── Module LWE (MLWE) ──────────────────────────────────────────────── */

/**
 * MLWE_Params — Parameters for Module-LWE, the basis of Kyber (NIST PQC).
 *
 * Module-LWE generalizes LWE by replacing Z_q with a rank-k module
 * over the ring R_q = Z_q[x]/(x^n+1). This provides a trade-off between
 * the efficiency of Ring-LWE and the security of standard LWE.
 *
 * In simplified form (k=1), MLWE reduces to Ring-LWE.
 */
typedef struct {
    size_t    k;       /**< Module rank (typically 2, 3, or 4)           */
    size_t    n;       /**< Ring dimension (power of 2, typically 256)   */
    lwe_mod_t q;       /**< Modulus                                     */
    double    sigma;   /**< Error standard deviation                    */
} MLWE_Params;

#endif /* LWE_ENCRYPTION_H */
