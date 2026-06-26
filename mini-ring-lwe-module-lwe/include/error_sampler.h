/**
 * error_sampler.h - Error Distribution Sampling for Ring/Module LWE
 *
 * Implements sampling from noise distributions used in lattice-based
 * cryptography. Error distributions:
 *   1. Uniform over Z_q - for public random elements (a, A)
 *   2. Discrete Gaussian D_{Z,sigma} - standard theoretical choice
 *   3. Centered Binomial psi_k - efficient exact sampling (Kyber/NewHope)
 *   4. Ternary {-1,0,1} with Hamming weight - sparse secrets
 *
 * Reference: Ducas et al., "CRYSTALS-Kyber Algorithm Specs" (NIST PQC)
 *            Lyubashevsky, "Lattice Signatures Without Trapdoors" (2012)
 *
 * Knowledge coverage:
 *   L1 - Error distributions for Ring/Module LWE
 *   L3 - Discrete Gaussian, Centered Binomial, Ternary distributions
 *   L5 - Sampling: CDT inversion, rejection, binomial
 */

#ifndef ERROR_SAMPLER_H
#define ERROR_SAMPLER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "polynomial.h"

/**
 * PRNG state. Uses 256-bit xorshift generator for deterministic
 * test repeatability. Production use requires AES-CTR-DRBG or SHAKE-256.
 */
typedef struct {
    uint64_t state[4];
    uint64_t counter;
} PRNGState;

/** Seed PRNG with 32 bytes of entropy. */
void prng_seed(PRNGState *prng, const uint8_t seed[32]);

/** Generate uniformly random 64-bit value. O(1). */
uint64_t prng_u64(PRNGState *prng);

/** Generate uniform random value in [0, range-1]. O(1). */
uint64_t prng_uniform_range(PRNGState *prng, uint64_t range);

/**
 * Cumulative Distribution Table (CDT) for discrete Gaussian.
 * Stores precomputed cumulative probabilities for fast inversion sampling.
 */
typedef struct {
    double   *table;
    uint64_t *prob_int;
    size_t    tailcut;
    double    sigma;
    size_t    table_len;
} GaussianCDT;

/** Build CDT for discrete Gaussian D_{Z,sigma}. O(sigma * tailcut). */
GaussianCDT* gaussian_cdt_create(double sigma, size_t tailcut);

/** Free CDT table. O(1). */
void gaussian_cdt_free(GaussianCDT *cdt);

/** Sample from discrete Gaussian using CDT binary search.
 *  O(log tailcut). */
int64_t gaussian_sample_cdt(const GaussianCDT *cdt, PRNGState *prng);

/** Sample from discrete Gaussian using rejection (Knuth-Yao).
 *  O(1) expected, not constant-time. */
int64_t gaussian_sample_rejection(double sigma, PRNGState *prng);

/**
 * Centered binomial distribution psi_k:
 *   sum_{i=1}^{k} (b_i - b_i')  where b_i, b_i' uniform bits.
 * Range [-k, k], variance k/2.
 * O(k) per sample.
 */
int16_t binomial_sample_eta(PRNGState *prng, size_t eta);

/** Sample all polynomial coefficients from centered binomial psi_k.
 *  O(n * k). */
int poly_binomial(Polynomial *p, size_t eta, PRNGState *prng);

/** Sample polynomial with coefficients in {-1,0,1} and Hamming weight h.
 *  O(n). */
int poly_ternary_weighted(Polynomial *p, size_t weight, PRNGState *prng);

/** Sample polynomial uniformly in R_q. O(n). */
int poly_uniform_random(Polynomial *p, PRNGState *prng);

/** Sample polynomial from discrete Gaussian D_{Z,sigma} over ring.
 *  O(n * log tailcut). */
int poly_gaussian(Polynomial *p, const GaussianCDT *cdt, PRNGState *prng);

/** Sample polynomial with exactly h non-zero coefficients in {+1,-1}.
 *  O(n). */
int poly_fixed_hw(Polynomial *p, size_t h, PRNGState *prng);

/** Generate random bytes for seed. */
void prng_random_bytes(PRNGState *prng, uint8_t *buf, size_t len);

#endif /* ERROR_SAMPLER_H */
