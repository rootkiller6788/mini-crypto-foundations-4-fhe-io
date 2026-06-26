/**
 * gsw_lwe.h — Learning With Errors (LWE) Problem
 *
 * The LWE problem is the computational hardness assumption underlying
 * the GSW scheme. Introduced by Regev (2005), it states that given a
 * random matrix A and vector b = A·s + e (mod q), recovering s is
 * computationally hard when e is drawn from a discrete Gaussian.
 *
 * Reference: Regev — "On Lattices, Learning with Errors, Random Linear
 * Codes, and Cryptography" (JACM 2009)
 *
 * Knowledge Coverage:
 *   L1: LWE distribution definition, search/decision LWE
 *   L2: Hardness assumption, reduction from worst-case lattice problems
 *   L3: Discrete Gaussian distribution over Z_q
 *   L4: Regev's reduction: GapSVP -> LWE (quantum), Peikert's classical reduction
 */

#ifndef GSW_LWE_H
#define GSW_LWE_H

#include "gsw_core.h"
#include <stdint.h>
#include <stddef.h>

/* =========================================================================
 * L1 Definition: LWE Sample
 *
 * An LWE sample is a pair (a, b) where:
 *   a ← Z_q^n  (uniformly random)
 *   b = <a, s> + e (mod q)  (inner product + Gaussian error)
 * The secret s ∈ Z_q^n is fixed across all samples.
 *
 * Decision-LWE: distinguish (A, b) from uniform random.
 * Search-LWE: recover s given (A, b).
 * ========================================================================= */
typedef struct {
    gsw_zq_t *a;    /* Random vector in Z_q^n (length n) */
    gsw_zq_t  b;    /* Noisy inner product b = <a,s> + e mod q */
} gsw_lwe_sample_t;

/**
 * L1 Definition: LWE instance — collection of m LWE samples
 *
 * A = [a_1 | a_2 | ... | a_m] ∈ Z_q^{n×m}
 * b = (b_1, ..., b_m)^T ∈ Z_q^m
 *
 * The GSW public key is exactly such an LWE instance.
 */
typedef struct {
    gsw_matrix_t *A;     /* n×m matrix of random vectors */
    gsw_zq_t     *b;     /* length-m vector of noisy inner products */
    size_t        n;     /* Dimension */
    size_t        m;     /* Number of samples */
} gsw_lwe_instance_t;

/**
 * L3 Definition: Discrete Gaussian sampler state
 *
 * Maintains the state for generating discrete Gaussian samples
 * using rejection sampling (accept-reject on rounded continuous Gaussian)
 * or the cumulative distribution table (CDT) method.
 */
typedef struct {
    double sigma;        /* Standard deviation */
    double c;            /* Center (typically 0) */
    int    tail_bound;   /* Cutoff: |x| <= tail_bound * sigma */
    /* Pre-computed CDT for efficient sampling */
    double *cdt;         /* Cumulative distribution table */
    size_t  cdt_size;    /* Table size = 2 * tail_bound * sigma + 1 */
} gsw_gaussian_sampler_t;

/* =========================================================================
 * L2/L3: Discrete Gaussian Sampling
 *
 * The discrete Gaussian distribution D_{Z,sigma} over Z with standard
 * deviation sigma has probability mass function:
 *   Pr[X = x] = rho_sigma(x) / rho_sigma(Z)
 * where rho_sigma(x) = exp(-pi * x^2 / sigma^2).
 *
 * This is the error distribution for LWE. Correct sampling is critical
 * for both security proofs and correctness.
 * ========================================================================= */

/**
 * Initialize a discrete Gaussian sampler.
 *
 * Pre-computes the cumulative distribution table for O(1) sampling
 * using the CDT method (alias method variant).
 *
 * @param sigma Standard deviation (must be > 0)
 * @return Initialized sampler, or NULL on failure
 */
gsw_gaussian_sampler_t *gsw_gaussian_sampler_init(double sigma);

/**
 * Free Gaussian sampler resources.
 */
void gsw_gaussian_sampler_free(gsw_gaussian_sampler_t *sampler);

/**
 * Sample an integer from the discrete Gaussian distribution D_{Z, sigma}.
 *
 * Uses the cumulative distribution table method for O(log(tail_bound)) sampling,
 * then rejection sampling to correct any approximation error.
 *
 * Complexity: O(log(sigma * tail_bound)) expected.
 */
int64_t gsw_gaussian_sample(const gsw_gaussian_sampler_t *sampler);

/**
 * Sample an integer from discrete Gaussian and reduce modulo q.
 *
 * Result is in [0, q-1]. This is the standard LWE error distribution.
 */
gsw_zq_t gsw_gaussian_sample_mod_q(const gsw_gaussian_sampler_t *sampler);

/**
 * Compute the Gaussian PDF value: rho_{sigma}(x) = exp(-pi * x^2 / sigma^2).
 * Used for analysis and verification.
 */
double gsw_gaussian_rho(double x, double sigma);

/**
 * Compute the discrete Gaussian normalization constant R = sum_{x in Z} rho_sigma(x).
 * Truncated to [-tail_bound·sigma, tail_bound·sigma].
 * Used to verify the sampling distribution is properly normalized.
 */
double gsw_gaussian_R(double sigma, int tail_bound);

/* =========================================================================
 * L1/L2: LWE Sample Generation
 * ========================================================================= */

/**
 * Generate a single LWE sample (a, b = <a,s> + e mod q).
 *
 * a ← Z_q^n uniformly random
 * e ← D_{Z, sigma} (discrete Gaussian)
 * b = <a, s> + e mod q
 *
 * Complexity: O(n) for the inner product.
 *
 * @param s       Secret vector of length n
 * @param n       Dimension
 * @param sampler Gaussian error sampler
 * @param sample  Output LWE sample (caller allocates a[] of length n)
 */
void gsw_lwe_sample_generate(const gsw_zq_t *s, size_t n,
                              const gsw_gaussian_sampler_t *sampler,
                              gsw_lwe_sample_t *sample);

/**
 * Generate m LWE samples with the same secret, forming a full LWE instance.
 *
 * Complexity: O(n * m).
 */
gsw_lwe_instance_t *gsw_lwe_instance_generate(const gsw_zq_t *s, size_t n,
                                               size_t m,
                                               const gsw_gaussian_sampler_t *sampler);

/**
 * Free an LWE instance.
 */
void gsw_lwe_instance_free(gsw_lwe_instance_t *instance);

/* =========================================================================
 * L4: LWE Decision Test / Hardness Heuristic
 *
 * The decision-LWE problem asks: given (A, b), determine whether b = A·s + e
 * or b is uniformly random. The hardness of this problem is the foundation
 * of GSW security.
 * ========================================================================= */

/**
 * Check if a vector b is consistent with LWE secret s on matrix A.
 *
 * Computes the residual r = b - A^T·s and checks if |r| <= bound.
 * This is NOT the decision-LWE solver (which is hard) but a verification
 * for correctness testing.
 *
 * @param A     n×m matrix
 * @param b     length-m vector
 * @param s     length-n secret
 * @param bound Maximum allowed error magnitude
 * @return 1 if LWE-consistent, 0 otherwise
 */
int gsw_lwe_verify_consistency(const gsw_matrix_t *A, const gsw_zq_t *b,
                                const gsw_zq_t *s, size_t n, size_t m,
                                int64_t bound);

/**
 * Estimate the distinguishing advantage for decision-LWE.
 *
 * For error magnitude bound B and modulus q, the statistical distance
 * between LWE and uniform is approximately exp(-pi * B^2 / q^2).
 *
 * This gives a heuristic for parameter selection: to achieve security,
 * the error must be large enough relative to q that the statistical
 * distance is negligible.
 *
 * @param sigma  Gaussian width
 * @param bound  Error tail bound
 * @param q      Modulus
 * @return Estimated log-advantage (more negative = harder to distinguish)
 */
double gsw_lwe_estimate_advantage(double sigma, int bound, gsw_zq_t q);

/**
 * Compute the LWE error magnitude for a given sample.
 *
 * error = b - <a, s> mod q, taken in the range [-q/2, q/2].
 */
int64_t gsw_lwe_error_magnitude(const gsw_lwe_sample_t *sample,
                                 const gsw_zq_t *s, size_t n);

#endif /* GSW_LWE_H */
