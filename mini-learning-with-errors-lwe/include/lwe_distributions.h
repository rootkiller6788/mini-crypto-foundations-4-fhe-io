/**
 * lwe_distributions.h — Discrete Gaussian and Error Distributions for LWE
 *
 * Covers L1 (Definitions), L3 (Mathematical Structures)
 *
 * The security of LWE relies on the "smallness" of the error vector e.
 * The canonical error distribution is the discrete Gaussian distribution
 * over Z, denoted D_{Z, σ}, with standard deviation σ.
 *
 * D_{Z, σ}(x) ∝ exp(-π·x²/σ²)  for x ∈ Z
 *
 * Key property: samples from D_{Z, σ} have |x| ≤ σ·√log(n) with overwhelming
 * probability (by Gaussian tail bounds).
 *
 * Reference: Micciancio, D., Regev, O. "Worst-case to average-case reductions
 *            based on Gaussian measures." SIAM J. Comput. 2007.
 */

#ifndef LWE_DISTRIBUTIONS_H
#define LWE_DISTRIBUTIONS_H

#include "lwe_core.h"
#include <stdint.h>

/* ── Randomness source ──────────────────────────────────────────────── */

/**
 * LWE_PRNG — A simple deterministic PRNG for reproducible LWE operations.
 *
 * Uses a 64-bit linear congruential generator (Knuth's parameters).
 * For production use, replace with cryptographic PRNG.
 *
 * State is explicitly passed to enable reproducibility of tests.
 */
typedef struct {
    uint64_t state;
} LWE_PRNG;

/**
 * Seed the PRNG with a 64-bit seed value.
 */
void lwe_prng_seed(LWE_PRNG *rng, uint64_t seed);

/**
 * Generate a random 64-bit integer.
 */
uint64_t lwe_prng_next64(LWE_PRNG *rng);

/**
 * Generate a double uniformly in [0, 1).
 */
double lwe_prng_uniform(LWE_PRNG *rng);

/* ── Uniform distribution over Z_q ──────────────────────────────────── */

/**
 * Sample uniformly from Z_q: return x ∈ [0, q-1].
 */
lwe_coeff_t lwe_sample_uniform_zq(LWE_PRNG *rng, lwe_mod_t q);

/**
 * Fill a vector with uniform random elements from Z_q.
 */
void lwe_vector_uniform(LWE_Vector *v, LWE_PRNG *rng);

/**
 * Fill a matrix with uniform random elements from Z_q.
 */
void lwe_matrix_uniform(LWE_Matrix *M, LWE_PRNG *rng);

/* ── Binary distribution ────────────────────────────────────────────── */

/**
 * Sample uniformly from {0,1}.
 */
int lwe_sample_binary(LWE_PRNG *rng);

/**
 * Fill a vector with uniform random bits {0,1}.
 * Used for the encryption randomness r ∈ {0,1}^m in Regev's scheme.
 */
void lwe_vector_binary(LWE_Vector *v, LWE_PRNG *rng);

/* ── Discrete Gaussian distribution ─────────────────────────────────── */

/**
 * DiscreteGaussianParams — Parameters for discrete Gaussian D_{Z, σ}.
 *
 * sigma: standard deviation
 * tail_bound: max |x| to consider (x ≥ tail_bound has negligible probability)
 * center: mean value (typically 0 for LWE error)
 */
typedef struct {
    double      sigma;
    double      tail_bound;
    lwe_coeff_t center;
} DiscreteGaussianParams;

/**
 * Create a discrete Gaussian parameter set.
 *
 * sigma     : standard deviation (typical LWE values: 3.2, 6.4, ...)
 * tail_cut : multiplier for tail cut-off (typically 6.0 for 2^{-36} bound)
 * center   : mean of the distribution
 */
DiscreteGaussianParams dg_params_create(double sigma, double tail_cut, lwe_coeff_t center);

/**
 * Sample from the discrete Gaussian distribution D_{Z, σ}.
 *
 * Uses rejection sampling on the continuous Gaussian pdf:
 *   ρ_σ(x) = exp(-π·x²/σ²)
 *
 * Algorithm: (approximate Knuth-Yao / rejection sampling)
 *   1. Sample candidate x in [-tail_bound, tail_bound]
 *   2. Accept with probability ρ_σ(x) / ρ_σ(0)
 *   3. Repeat until acceptance
 *
 * Complexity: O(tail_bound) expected time.
 */
lwe_coeff_t lwe_sample_discrete_gaussian(LWE_PRNG *rng, const DiscreteGaussianParams *dg);

/**
 * Fill a vector with discrete Gaussian samples.
 */
void lwe_vector_gaussian(LWE_Vector *v, LWE_PRNG *rng, const DiscreteGaussianParams *dg);

/**
 * Probability mass function of discrete Gaussian at integer x.
 * ρ_σ(x) = exp(-π·x²/σ²) / Σ_{y∈Z} exp(-π·y²/σ²)
 *
 * Note: returns unnormalized value ρ_σ(x), not the true PMF.
 */
double lwe_dg_pdf_unnormalized(lwe_coeff_t x, const DiscreteGaussianParams *dg);

/* ── Error vector generation for LWE ────────────────────────────────── */

/**
 * Generate an error vector e ∈ Z_q^m from the discrete Gaussian distribution.
 *
 * This is the "small" error in b = A·s + e.
 *
 * The variance σ of the Gaussian controls the LWE security/efficiency trade-off:
 *   - larger σ → stronger security (harder to distinguish from uniform)
 *   - larger σ → more noise → fewer homomorphic operations before decryption fails
 *
 * @param e    Output error vector (must be allocated with dim=m)
 * @param rng  PRNG state
 * @param dg   Gaussian parameters
 */
void lwe_error_vector_generate(LWE_Vector *e, LWE_PRNG *rng, const DiscreteGaussianParams *dg);

/**
 * Generate a secret key vector s ∈ Z_q^n.
 *
 * Two modes:
 *   mode = 0 : uniform sampling (standard LWE)
 *   mode = 1 : Gaussian sampling ("normal-form" LWE, equivalently hard)
 *
 * @param sk   Output secret key (must be allocated with dim=n)
 * @param rng  PRNG state
 * @param mode Sampling mode (0=uniform, 1=Gaussian)
 * @param dg   Gaussian parameters (only used if mode=1)
 */
void lwe_secretkey_generate(LWE_SecretKey *sk, LWE_PRNG *rng, int mode,
                            const DiscreteGaussianParams *dg);

/**
 * Generate an LWE instance (A, b = A·s + e) from a secret key.
 *
 * Steps:
 *   1. Sample A ∈ Z_q^{m×n} uniformly
 *   2. Sample error e ∈ Z_q^m from discrete Gaussian
 *   3. Compute b = A·s + e (mod q)
 *
 * This simulates the "public data" an adversary would see.
 *
 * Complexity: O(m·n) for the matrix-vector product + O(m) for error sampling.
 */
int lwe_instance_generate(LWE_Instance *inst, const LWE_SecretKey *sk,
                           LWE_PRNG *rng, const DiscreteGaussianParams *dg);

/**
 * Generate a random binary vector r ∈ {0,1}^m for encryption.
 *
 * @param r   Output vector (must be allocated with dim=m)
 * @param rng PRNG state
 */
void lwe_randomness_generate(LWE_Vector *r, LWE_PRNG *rng);

/* ── Statistical utilities ──────────────────────────────────────────── */

/**
 * Compute the L1 norm of a vector (sum of absolute values, interpreted in Z).
 *
 * L1 norm ||v||₁ = Σ_i |v_i|  (where v_i is in centered representation [-q/2, q/2)).
 */
double lwe_vector_l1_norm_centered(const LWE_Vector *v);

/**
 * Compute the L2 (Euclidean) norm of a vector in centered representation.
 *
 * L2 norm ||v||₂ = √(Σ_i v_i²)  (v_i in centered representation).
 */
double lwe_vector_l2_norm_centered(const LWE_Vector *v);

/**
 * Compute the L∞ (max) norm of a vector in centered representation.
 *
 * L∞ norm ||v||_∞ = max_i |v_i|.
 */
double lwe_vector_linf_norm_centered(const LWE_Vector *v);

#endif /* LWE_DISTRIBUTIONS_H */
