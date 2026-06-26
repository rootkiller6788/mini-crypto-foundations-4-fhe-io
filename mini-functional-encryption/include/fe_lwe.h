/**
 * fe_lwe.h — Lattice-Based Functional Encryption (LWE)
 *
 * Learning With Errors (LWE) provides a post-quantum foundation for FE.
 * Gorbunov-Vaikuntanathan-Wee (STOC 2015) showed that FE for all circuits
 * can be constructed from LWE via a "predicate encryption" framework.
 *
 * Key insight: use lattice trapdoors to embed a function f into a key sk_f
 * such that decrypting ct_x with sk_f reveals f(x) and nothing else.
 *
 * The construction proceeds in three steps:
 *   1. Single-key FE for circuits from LWE (Goldwasser et al. 2014)
 *   2. Collusion-resistant FE via "two-to-one recoding" (Wee 2014, 2020)
 *   3. Full FE for all P/poly from LWE (Gorbunov-Vaikuntanathan-Wee 2015)
 *
 * Knowledge Mapping:
 *   L1: LWE problem definition, FE from lattices
 *   L2: Selective vs adaptive security for LWE-FE
 *   L3: Lattice trapdoors, Gaussian sampling, Z_q^n
 *   L4: Reduction from LWE to FE security (GVW 2015)
 *   L5: GVW single-key FE construction
 *   L8: Collusion-resistant FE via two-to-one recoding
 *   L9: Post-quantum FE, obfuscation from FE
 */

#ifndef FE_LWE_H
#define FE_LWE_H

#include "fe_core.h"
#include "fe_mp.h"

#define FE_LWE_DIM             256
#define FE_LWE_MODULUS_BITS     16
#define FE_LWE_NOISE_BITS       4
#define FE_LWE_MAX_DEPTH        32

/**
 * L1: LWE sample (a, b) where a in Z_q^n, b = <a, s> + e mod q.
 *
 * The LWE assumption (Regev 2005): given polynomially many samples,
 * it is hard to distinguish (a_i, <a_i, s> + e_i) from uniform (a_i, b_i).
 */
typedef struct fe_lwe_sample {
    uint16_t a[FE_LWE_DIM];
    uint16_t b;
} fe_lwe_sample_t;

/**
 * L3: LWE secret vector s in Z_q^n.
 */
typedef struct fe_lwe_secret {
    uint16_t s[FE_LWE_DIM];
} fe_lwe_secret_t;

/**
 * L3: LWE public matrix A of size m x n over Z_q.
 * For educational testing: m = n * log q.
 */
typedef struct fe_lwe_matrix {
    uint16_t **data;          /* m x n matrix */
    size_t rows;
    size_t cols;
    uint16_t modulus;
} fe_lwe_matrix_t;

/**
 * L1: Generate LWE parameters (secret s, samples).
 *
 * LWE samples: for each row i of public matrix A,
 *   b_i = <A_i, s> + e_i (mod q) where e_i is small discrete Gaussian.
 *
 * This implements the search-LWE generation for educational sizes.
 */
fe_status_t fe_lwe_setup(uint32_t lambda,
                          fe_lwe_secret_t *s,
                          fe_lwe_matrix_t *A,
                          uint16_t *b, size_t num_samples);

/**
 * L3: Discrete Gaussian sampler over Z with standard deviation sigma.
 *
 * Used in LWE-based FE for generating noise and trapdoor sampling.
 * For educational purposes, uses a rounded Gaussian approximation.
 * Returns small integer (typically |e| < 4*sigma).
 */
int fe_lwe_sample_gaussian(double sigma);

/**
 * L5: Single-key FE for a linear function f(x) = <w, x> mod q.
 *
 * GVW-style construction:
 *   - Encryption of x: A * s + x * G + noise (where G is the gadget matrix)
 *   - Key for w: trapdoor-based vector encoding w
 *   - Decryption: compute <w, x> by solving a bounded-distance decoding
 *
 * This provides an educational implementation of the simplest non-trivial
 * FE from LWE.
 */
fe_status_t fe_lwe_fe_linear_encrypt(const fe_lwe_secret_t *s,
                                      const fe_lwe_matrix_t *A,
                                      const uint16_t *x, size_t x_len,
                                      fe_ct_t *ct);

fe_status_t fe_lwe_fe_linear_keygen(const fe_lwe_secret_t *s,
                                     const uint16_t *w, size_t w_len,
                                     fe_sk_t *sk);

fe_status_t fe_lwe_fe_linear_decrypt(const fe_sk_t *sk,
                                      const fe_ct_t *ct,
                                      uint16_t *result, size_t result_len);

/**
 * L8: Collusion resistance via two-to-one recoding.
 *
 * A collusion occurs when an adversary obtains keys sk_{f1}, ..., sk_{fk}
 * and can learn more than the union of f1(x), ..., fk(x).
 *
 * Two-to-one recoding (Wee 2014): any two-key collusion can simulate
 * a single key for some "recoded" function. Extending to k keys requires
 * a recursive application: k-key collusion = 2-key via divide-and-conquer.
 *
 * This function demonstrates the 2-key recoding operation.
 */
int fe_lwe_recoding_2to1(const fe_sk_t *sk1, const fe_sk_t *sk2,
                          fe_sk_t *sk_combined);

/**
 * L4: Verify LWE sample correctness.
 * Given (A, s, e), verify that b = A * s + e (mod q).
 * Returns the noise magnitude ||b - A*s||.
 */
int fe_lwe_verify_noise(const fe_lwe_sample_t *sample,
                         const fe_lwe_secret_t *s,
                         uint16_t modulus);

#endif /* FE_LWE_H */
