/*
 * lattice_crypto.h — Ideal Lattice and Ring Learning With Errors (RLWE) Primitives
 *
 * Provides the underlying algebraic structures for Gentry's FHE blueprint.
 * Uses polynomial rings R = Z[x]/(x^n + 1) with coefficients modulo q.
 *
 * Knowledge coverage:
 *   L1: Ideal lattice, ring element, RLWE distribution
 *   L2: Computational hardness of RLWE, ring structure
 *   L3: Polynomial ring Z[x]/(x^n+1), modular arithmetic, conv(X)
 *   L4: RLWE hardness reduction from ideal-SVP (Lyubashevsky-Peikert-Regev 2010)
 *   L5: Discrete Gaussian sampling, FFT-based polynomial multiplication
 *
 * The RLWE problem (Lyubashevsky-Peikert-Regev, EUROCRYPT 2010):
 *   Given (a, b = a·s + e) where a ← R_q uniform, s ← χ (small secret),
 *   e ← χ (small error), distinguish (a, b) from uniform (a, u).
 *
 * Hardness: RLWE is as hard as approximating the Shortest Vector Problem
 * in ideal lattices, in the worst case (quantum reduction).
 *
 * Reference:
 *   Lyubashevsky, Peikert, Regev (EUROCRYPT 2010) — "On Ideal Lattices and LWE"
 *   Regev (JACM 2009) — "On Lattices, LWE, and Cryptography"
 *   Gentry (STOC 2009) — "Fully Homomorphic Encryption Using Ideal Lattices"
 *
 * Courses: MIT 6.875, Berkeley CS294, Stanford CS355
 */

#ifndef LATTICE_CRYPTO_H
#define LATTICE_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * L1: Polynomial over Ring Z_q[x]/(x^n + 1)
 * ================================================================ */

/*
 * PolyRingElement: An element of R_q = Z_q[x]/(x^n + 1)
 *
 * Represented as an array of n coefficients modulo q.
 * The polynomial is Σ_{i=0}^{n-1} coeff[i] · x^i
 * with reduction rule x^n = -1.
 *
 * n must be a power of 2 for the ring to be a cyclotomic ring
 * (2n-th cyclotomic polynomial Φ_{2n}(x) = x^n + 1 is irreducible over Q).
 */
typedef struct {
    int64_t* coeff;       /* Coefficient array, values in [-q/2, q/2) */
    int      n;           /* Ring dimension (power of 2) */
    int64_t  modulus;     /* Modulus q */
    int      is_reduced;  /* Whether coefficients are in canonical range */
    double   norm_l2;     /* Cached L2 norm (for noise tracking) */
    int      norm_dirty;  /* L2 norm needs recalc */
} PolyRingElement;

/* ================================================================
 * L1: Discrete Gaussian Distribution
 * ================================================================ */

/*
 * DiscreteGaussian: Sampler for error/noise generation.
 *
 * The discrete Gaussian with parameter s > 0 over Z:
 *   Pr[x] ∝ exp(-π·x²/s²) for x ∈ Z
 *
 * Used to generate "small" secret keys and error terms.
 * Critical parameter: tail bound Pr[|x| > t·s] ≤ 2·exp(-π·t²).
 */
typedef struct {
    double sigma;           /* Standard deviation parameter s */
    double tail_bound;      /* Maximum absolute value (e.g., 6σ) */
    int    max_sample;      /* Precomputed max integer value */
    int    precomputed;     /* Whether CDF table exists */
    double* cdf_table;      /* Precomputed CDF for efficient sampling */
    int    table_size;
} DiscreteGaussian;

/* ================================================================
 * L3: Ring Operations
 * ================================================================ */

/* Create a new ring element (all zeros) */
PolyRingElement* ring_create(int n, int64_t modulus);

/* Deep copy */
PolyRingElement* ring_copy(const PolyRingElement* a);

/* Free */
void ring_free(PolyRingElement* a);

/* a = b (deep copy with allocation) */
int ring_set(PolyRingElement* a, const PolyRingElement* b);

/* a = 0 (set all coefficients to zero) */
void ring_zero(PolyRingElement* a);

/* a = val (set constant coefficient to val, rest zero) */
void ring_set_constant(PolyRingElement* a, int64_t val);

/* Sample uniformly random element from R_q */
int ring_random_uniform(PolyRingElement* a);

/* Reduce coefficients modulo q to canonical range [-q/2, q/2) */
void ring_reduce(PolyRingElement* a);

/* ================================================================
 * L3: Ring Arithmetic (mod x^n + 1, mod q)
 * ================================================================ */

/* c = a + b (mod q) */
int ring_add(PolyRingElement* c, const PolyRingElement* a,
              const PolyRingElement* b);

/* c = a - b (mod q) */
int ring_sub(PolyRingElement* c, const PolyRingElement* a,
              const PolyRingElement* b);

/* c = a * b mod (x^n + 1, q) — negacyclic convolution */
int ring_mul(PolyRingElement* c, const PolyRingElement* a,
              const PolyRingElement* b);

/* c = c + a*b mod (x^n + 1, q) (accumulating multiply for efficiency) */
int ring_mul_add(PolyRingElement* c, const PolyRingElement* a,
                  const PolyRingElement* b);

/* c = a * x^k mod (x^n + 1, q) — monomial shift (O(n)) */
int ring_mul_xk(PolyRingElement* c, const PolyRingElement* a, int k);

/* ================================================================
 * L5: Noise Sampling
 * ================================================================ */

/* Initialize discrete Gaussian sampler */
DiscreteGaussian* dg_init(double sigma, int tail_factor);

/* Free sampler */
void dg_free(DiscreteGaussian* dg);

/* Sample a single integer from discrete Gaussian */
int64_t dg_sample(const DiscreteGaussian* dg);

/* Sample a ring element with each coefficient from discrete Gaussian */
int ring_sample_gaussian(PolyRingElement* a, const DiscreteGaussian* dg);

/* Sample from bounded uniform distribution {-B, ..., B} */
int ring_sample_bounded_uniform(PolyRingElement* a, int bound);

/* ================================================================
 * L2: RLWE Problem Instance (Key Switching Key / Encryption Support)
 * ================================================================ */

/*
 * RLWEInstance: An RLWE sample (a, b = a·s + e).
 * Used for public key encryption, key switching keys,
 * and the circular security encapsulation of secret keys.
 */
typedef struct {
    PolyRingElement* a;       /* Random public element */
    PolyRingElement* b;       /* "Encrypted" message component */
    double           noise;    /* Estimated noise level of e */
} RLWEInstance;

/* Create an RLWE sample: b = a·s + e */
RLWEInstance* rlwe_sample_create(const PolyRingElement* secret,
                                   const DiscreteGaussian* dg);

/* Create multiple RLWE samples (for key switching key) */
RLWEInstance** rlwe_sample_create_many(const PolyRingElement* secret,
                                          const DiscreteGaussian* dg,
                                          int count);

/* Reconstruct: b - a·s ≈ message (removes mask if noise is small) */
int rlwe_decapsulate(PolyRingElement* out, const RLWEInstance* inst,
                       const PolyRingElement* secret);

/* Free RLWE instance */
void rlwe_instance_free(RLWEInstance* inst);

/* ================================================================
 * L3: Norms and Noise Estimation
 * ================================================================ */

/* Compute L2 norm of ring element */
double ring_norm_l2(const PolyRingElement* a);

/* Compute L∞ norm (max absolute coefficient) */
double ring_norm_linf(const PolyRingElement* a);

/* Compute canonical embedding norm (for tight noise bounds) */
double ring_norm_canonical(const PolyRingElement* a);

/* Estimate noise growth from a sequence of operations */
double ring_estimate_add_noise(double noise_a, double noise_b);

double ring_estimate_mul_noise(double noise_a, double noise_b,
                                 int ring_dim, double fresh_noise);

/* ================================================================
 * L5: Number Theoretic Transform (NTT) for Efficient Multiplication
 * ================================================================ */

/*
 * NTT context for O(n log n) polynomial multiplication in Z_q[x]/(x^n+1).
 *
 * Requires q ≡ 1 mod 2n for full primitive 2n-th roots of unity.
 * Uses Cooley-Tukey FFT structure on the cyclotomic ring.
 */
typedef struct {
    int      n;            /* Ring dimension */
    int64_t  modulus;      /* Modulus q */
    int64_t* roots;        /* Precomputed powers of primitive root */
    int64_t* inv_roots;    /* Inverse roots for INTT */
    int64_t  inv_n;        /* n^{-1} mod q */
    int      initialized;
} NTTContext;

/* Initialize NTT context for ring of dimension n modulo q */
NTTContext* ntt_init(int n, int64_t modulus);

/* Forward NTT: a -> NTT(a) in-place */
int ntt_forward(NTTContext* ctx, PolyRingElement* a);

/* Inverse NTT: NTT(a) -> a in-place */
int ntt_inverse(NTTContext* ctx, PolyRingElement* a);

/* Multiply in NTT domain (pointwise) */
int ntt_mul(NTTContext* ctx, PolyRingElement* c,
              const PolyRingElement* a, const PolyRingElement* b);

/* Free NTT context */
void ntt_free(NTTContext* ctx);

/* ================================================================
 * Utilities
 * ================================================================ */

void ring_print(const PolyRingElement* a, const char* name);
void dg_print(const DiscreteGaussian* dg);

#endif /* LATTICE_CRYPTO_H */
