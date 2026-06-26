
/**
 * error_sampler.c - Error Distribution Sampling for Ring/Module LWE
 *
 * Implements pseudo-random number generation and sampling from
 * noise distributions used in lattice-based cryptography:
 *   1. Uniform distribution over Z_q
 *   2. Centered Binomial psi_k (Kyber/NewHope style)
 *   3. Discrete Gaussian D_{Z,sigma} (via CDT and rejection)
 *   4. Ternary {-1,0,1} with Hamming weight constraints
 *   5. Fixed Hamming weight sparse polynomials
 *
 * PRNG: 256-bit xorshift generator (xoshiro256** variant) for
 * deterministic test repeatability.
 *
 * Reference: Ducas et al., "CRYSTALS-Kyber" (NIST PQC Round 3)
 *            Micciancio & Walter, "Gaussian Sampling over the Integers"
 *            (2017) for CDT sampling
 *
 * Knowledge coverage:
 *   L1 - Error distributions for Ring/Module LWE
 *   L3 - Discrete Gaussian, Centered Binomial, Ternary probability measures
 *   L5 - Sampling algorithms: CDT inversion, binomial, rejection
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>
#include "error_sampler.h"
#include "polynomial.h"

/* ---- Xoshiro256** PRNG (L3) ---- */

/* SplitMix64 seed expansion */
static uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

void prng_seed(PRNGState *prng, const uint8_t seed[32]) {
    if (!prng || !seed) return;
    uint64_t s = 0;
    memcpy(&s, seed, 8);
    prng->state[0] = splitmix64(&s);
    prng->state[1] = splitmix64(&s);
    prng->state[2] = splitmix64(&s);
    prng->state[3] = splitmix64(&s);
    prng->counter = 0;
}

/* Xoshiro256** rotation helper */
static inline uint64_t rotl(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

uint64_t prng_u64(PRNGState *prng) {
    if (!prng) return 0;
    uint64_t *s = prng->state;
    uint64_t result = rotl(s[1] * 5, 7) * 9;
    uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl(s[3], 45);
    prng->counter++;
    return result;
}

uint64_t prng_uniform_range(PRNGState *prng, uint64_t range) {
    if (range <= 1) return 0;
    /* Rejection sampling to avoid modulo bias */
    uint64_t limit = UINT64_MAX - (UINT64_MAX % range);
    uint64_t r;
    do {
        r = prng_u64(prng);
    } while (r >= limit);
    return r % range;
}

void prng_random_bytes(PRNGState *prng, uint8_t *buf, size_t len) {
    if (!prng || !buf) return;
    for (size_t i = 0; i < len; i += 8) {
        uint64_t r = prng_u64(prng);
        size_t copy = (len - i < 8) ? (len - i) : 8;
        memcpy(buf + i, &r, copy);
    }
}

/* ---- Centered Binomial Sampling (L5) ---- */

int16_t binomial_sample_eta(PRNGState *prng, size_t eta) {
    if (eta == 0) return 0;
    /* psi_k = sum_{i=1}^{k} (b_i - b_i')
     * Each b_i, b_i' is a uniform bit.
     * Sample 2*eta bits, count ones to get sum of b_i + b_i'.
     * Result = (b_sum1 - b_sum2) = (#ones in first eta) - (#ones in second eta).
     */
    int16_t result = 0;
    for (size_t i = 0; i < eta; i++) {
        uint64_t r = prng_u64(prng);
        /* Each r gives 64 pairs of bits */
        uint64_t bits_a = r & 1;
        uint64_t bits_b = (r >> 1) & 1;
        result += (int16_t)(bits_a) - (int16_t)(bits_b);
    }
    return result;
}

int poly_binomial(Polynomial *p, size_t eta, PRNGState *prng) {
    if (!p || !p->coeffs || !prng) return -1;
    for (size_t i = 0; i < p->degree; i++) {
        int16_t val = binomial_sample_eta(prng, eta);
        if (val < 0) {
            p->coeffs[i] = p->modulus - (uint64_t)(-val);
        } else {
            p->coeffs[i] = (uint64_t)val % p->modulus;
        }
    }
    return 0;
}

/* ---- Ternary Sampling with Hamming Weight (L5) ---- */

int poly_ternary_weighted(Polynomial *p, size_t weight, PRNGState *prng) {
    if (!p || !p->coeffs || !prng) return -1;
    if (weight > p->degree) return -1;

    uint64_t q = p->modulus;
    memset(p->coeffs, 0, p->degree * sizeof(uint64_t));

    size_t half = weight / 2;

    /* Place +1 entries */
    for (size_t placed = 0; placed < half; ) {
        size_t idx = (size_t)prng_uniform_range(prng, p->degree);
        if (p->coeffs[idx] == 0) {
            p->coeffs[idx] = 1 % q;
            placed++;
        }
    }

    /* Place -1 entries (= q-1 mod q) */
    for (size_t placed = 0; placed < half; ) {
        size_t idx = (size_t)prng_uniform_range(prng, p->degree);
        if (p->coeffs[idx] == 0) {
            p->coeffs[idx] = q - 1;
            placed++;
        }
    }

    return 0;
}

int poly_fixed_hw(Polynomial *p, size_t h, PRNGState *prng) {
    if (!p || !p->coeffs || !prng) return -1;
    if (h > p->degree) return -1;

    uint64_t q = p->modulus;
    memset(p->coeffs, 0, p->degree * sizeof(uint64_t));

    /* Place h non-zero coefficients, each independently +1 or -1 */
    for (size_t placed = 0; placed < h; ) {
        size_t idx = (size_t)prng_uniform_range(prng, p->degree);
        if (p->coeffs[idx] == 0) {
            uint64_t sign_bit = prng_u64(prng) & 1;
            p->coeffs[idx] = sign_bit ? (q - 1) : (1 % q);
            placed++;
        }
    }
    return 0;
}

/* ---- Uniform Sampling (L5) ---- */

int poly_uniform_random(Polynomial *p, PRNGState *prng) {
    if (!p || !p->coeffs || !prng) return -1;
    uint64_t q = p->modulus;

    for (size_t i = 0; i < p->degree; i++) {
        uint64_t r = prng_u64(prng);
        p->coeffs[i] = r % q;
    }
    return 0;
}

/* ---- Discrete Gaussian Sampling (L5) ---- */

/* Standard normal CDF: Phi(x) = (1/2) * (1 + erf(x/sqrt(2))) */
static double normal_cdf(double x) {
    return 0.5 * (1.0 + erf(x / 1.4142135623730951));
}

/* Probability that discrete Gaussian at x: exp(-x^2/(2*sigma^2)) / S
 * where S = sum_{k=-inf}^{inf} exp(-k^2/(2*sigma^2)). */
static double dgauss_prob(int64_t x, double sigma) {
    return exp(-(double)(x * x) / (2.0 * sigma * sigma));
}

GaussianCDT* gaussian_cdt_create(double sigma, size_t tailcut) {
    if (sigma <= 0) return NULL;
    if (tailcut == 0) tailcut = 6;

    /* Tail bound: |x| <= tailcut * sigma */
    size_t max_val = (size_t)ceil(tailcut * sigma);
    size_t table_len = max_val + 1;  /* 0..max_val inclusive */

    GaussianCDT *cdt = (GaussianCDT*)calloc(1, sizeof(GaussianCDT));
    if (!cdt) return NULL;

    cdt->table = (double*)calloc(table_len, sizeof(double));
    cdt->prob_int = (uint64_t*)calloc(table_len, sizeof(uint64_t));
    if (!cdt->table || !cdt->prob_int) {
        gaussian_cdt_free(cdt); return NULL;
    }

    /* Compute unnormalized probabilities for |x| <= max_val */
    double *probs = (double*)calloc(table_len, sizeof(double));
    if (!probs) { gaussian_cdt_free(cdt); return NULL; }
    for (size_t i = 0; i < table_len; i++) {
        probs[i] = dgauss_prob((int64_t)i, sigma);
    }

    /* Normalize: sum of all probs (including negative side and 0) */
    double total = probs[0];  /* x=0 counted once */
    for (size_t i = 1; i < table_len; i++) {
        total += 2.0 * probs[i];  /* +x and -x */
    }

    /* Build cumulative table: P(|X| <= t) */
    double cum = probs[0] / total;
    for (size_t t = 0; t < table_len; t++) {
        if (t > 0) cum += 2.0 * probs[t] / total;
        cdt->table[t] = cum;
        /* Scale to [0, 2^32-1] for integer comparison */
        cdt->prob_int[t] = (uint64_t)(cum * (double)UINT32_MAX);
    }

    cdt->sigma = sigma;
    cdt->tailcut = tailcut;
    cdt->table_len = table_len;

    free(probs);
    return cdt;
}

void gaussian_cdt_free(GaussianCDT *cdt) {
    if (cdt) {
        free(cdt->table);
        free(cdt->prob_int);
        free(cdt);
    }
}

int64_t gaussian_sample_cdt(const GaussianCDT *cdt, PRNGState *prng) {
    if (!cdt || !prng) return 0;

    /* Sample uniform u in [0, 2^32-1] */
    uint32_t u = (uint32_t)prng_uniform_range(prng, UINT32_MAX);

    /* Binary search in CDT for smallest t such that P(|X| <= t) >= u */
    size_t lo = 0, hi = cdt->table_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cdt->prob_int[mid] < (uint64_t)u) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    int64_t abs_val = (int64_t)lo;

    /* Random sign */
    uint64_t sign_bit = prng_u64(prng) & 1;
    return sign_bit ? -abs_val : abs_val;
}

int64_t gaussian_sample_rejection(double sigma, PRNGState *prng) {
    /* Knuth-Yao-style rejection sampling.
     * Sample from base distribution (uniform over tail) and
     * accept with probability exp(-x^2/(2*sigma^2)).
     */
    if (sigma <= 0 || !prng) return 0;

    int64_t tail = (int64_t)ceil(6.0 * sigma);
    int max_attempts = 1000;

    for (int attempt = 0; attempt < max_attempts; attempt++) {
        /* Sample x uniformly in [-tail, tail] */
        uint64_t range = (uint64_t)(2 * tail + 1);
        uint64_t r = prng_uniform_range(prng, range);
        int64_t x = (int64_t)r - tail;

        /* Acceptance probability: exp(-x^2/(2*sigma^2)) */
        double p = dgauss_prob(x, sigma);
        double u = (double)prng_uniform_range(prng, UINT32_MAX) / (double)UINT32_MAX;

        if (u < p) return x;
    }

    return 0;  /* Fallback after max attempts */
}

int poly_gaussian(Polynomial *p, const GaussianCDT *cdt, PRNGState *prng) {
    if (!p || !p->coeffs || !cdt || !prng) return -1;
    uint64_t q = p->modulus;

    for (size_t i = 0; i < p->degree; i++) {
        int64_t val = gaussian_sample_cdt(cdt, prng);
        if (val < 0) {
            p->coeffs[i] = q - (uint64_t)(-val);
        } else {
            p->coeffs[i] = (uint64_t)val % q;
        }
    }
    return 0;
}
