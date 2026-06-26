/**
 * gsw_lwe.c — LWE Problem Implementation
 *
 * Implements discrete Gaussian sampling (CDT method), LWE sample
 * generation, and LWE instance construction.
 *
 * Reference: Regev — "On Lattices, Learning with Errors..." (JACM 2009)
 *            Micciancio & Peikert — "Trapdoors for Lattices" (EUROCRYPT 2012)
 */

#include "gsw_lwe.h"
#include <stdio.h>
#include <assert.h>
#include <math.h>
#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif
#include <stdlib.h>

/* External PRNG functions from gsw_core.c */
extern void    gsw_srand(uint64_t seed);
extern double  gsw_rand_uniform_double(void);
extern uint64_t gsw_rand_uniform_u64(void);
extern gsw_zq_t gsw_rand_zq(void);

/* =========================================================================
 * L3: Discrete Gaussian Distribution
 *
 * The Gaussian function: rho_{sigma,c}(x) = exp(-pi * ||x-c||^2 / sigma^2)
 * The discrete Gaussian D_{Z,sigma,c}(x) = rho(x) / rho(Z)
 *
 * We use the Cumulative Distribution Table (CDT) method for O(log n)
 * sampling with pre-computation.
 * ========================================================================= */

double gsw_gaussian_rho(double x, double sigma) {
    /* rho_{sigma}(x) = exp(-pi * x^2 / sigma^2) */
    return exp(-M_PI * x * x / (sigma * sigma));
}

double gsw_gaussian_R(double sigma, int tail_bound) {
    /* R = sum_{x = -T}^{T} rho_sigma(x) where T = tail_bound * sigma */
    double sum = 0.0;
    int T = (int)(tail_bound * sigma);
    for (int x = -T; x <= T; x++) {
        sum += gsw_gaussian_rho((double)x, sigma);
    }
    return sum;
}

gsw_gaussian_sampler_t *gsw_gaussian_sampler_init(double sigma) {
    if (sigma <= 0.0) return NULL;

    gsw_gaussian_sampler_t *s = (gsw_gaussian_sampler_t *)
        calloc(1, sizeof(gsw_gaussian_sampler_t));
    if (!s) return NULL;

    s->sigma = sigma;
    s->c = 0.0;
    s->tail_bound = GSW_BOUND;

    /* Build CDT for integers in [-T, T] where T = tail_bound * sigma */
    int T = (int)(sigma * s->tail_bound);
    s->cdt_size = (size_t)(2 * T + 1);
    s->cdt = (double *)calloc(s->cdt_size, sizeof(double));
    if (!s->cdt) { free(s); return NULL; }

    /* Compute unnormalized probabilities and cumulative sum */
    double total = 0.0;
    for (int i = -T; i <= T; i++) {
        double prob = gsw_gaussian_rho((double)i, sigma);
        total += prob;
        size_t idx = (size_t)(i + T);
        s->cdt[idx] = total;  /* Store cumulative sum */
    }

    /* Normalize to [0, 1] */
    for (size_t i = 0; i < s->cdt_size; i++) {
        s->cdt[i] /= total;
    }

    return s;
}

void gsw_gaussian_sampler_free(gsw_gaussian_sampler_t *sampler) {
    if (sampler) {
        free(sampler->cdt);
        free(sampler);
    }
}

int64_t gsw_gaussian_sample(const gsw_gaussian_sampler_t *sampler) {
    /* Binary search in CDT: find smallest i where CDT[i] >= u */
    double u = gsw_rand_uniform_double();
    int T = (int)(sampler->sigma * sampler->tail_bound);
    size_t lo = 0, hi = sampler->cdt_size;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (sampler->cdt[mid] < u) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    /* Convert index back to integer value */
    return (int64_t)lo - (int64_t)T;
}

gsw_zq_t gsw_gaussian_sample_mod_q(const gsw_gaussian_sampler_t *sampler) {
    int64_t sample = gsw_gaussian_sample(sampler);
    /* Map to [0, q-1] */
    int64_t r = sample % (int64_t)GSW_Q;
    if (r < 0) r += GSW_Q;
    return (gsw_zq_t)r;
}

/* =========================================================================
 * L1/L2: LWE Sample Generation
 *
 * An LWE sample: (a, b = <a,s> + e mod q)
 *   a ← Z_q^n uniformly
 *   e ← D_{Z,sigma} discrete Gaussian
 * ========================================================================= */

void gsw_lwe_sample_generate(const gsw_zq_t *s, size_t n,
                              const gsw_gaussian_sampler_t *sampler,
                              gsw_lwe_sample_t *sample) {
    assert(s && sampler && sample);
    sample->a = (gsw_zq_t *)calloc(n, sizeof(gsw_zq_t));
    assert(sample->a);

    /* Compute inner product <a, s> mod q while generating a */
    uint64_t inner = 0;
    for (size_t i = 0; i < n; i++) {
        sample->a[i] = gsw_rand_zq();
        inner += (uint64_t)sample->a[i] * (uint64_t)s[i];
        if (i % 16 == 15) inner %= GSW_Q;  /* Prevent overflow */
    }
    inner %= GSW_Q;

    /* Add error: b = <a,s> + e mod q */
    int64_t error = gsw_gaussian_sample(sampler);
    int64_t b_val = (int64_t)inner + error;
    int64_t b_mod = b_val % (int64_t)GSW_Q;
    if (b_mod < 0) b_mod += GSW_Q;
    sample->b = (gsw_zq_t)b_mod;
}

gsw_lwe_instance_t *gsw_lwe_instance_generate(const gsw_zq_t *s, size_t n,
                                               size_t m,
                                               const gsw_gaussian_sampler_t *sampler) {
    assert(s && sampler);
    gsw_lwe_instance_t *inst = (gsw_lwe_instance_t *)
        calloc(1, sizeof(gsw_lwe_instance_t));
    if (!inst) return NULL;

    inst->n = n;
    inst->m = m;
    inst->A = gsw_matrix_alloc(n, m);
    inst->b = (gsw_zq_t *)calloc(m, sizeof(gsw_zq_t));
    if (!inst->A || !inst->b) {
        gsw_lwe_instance_free(inst);
        return NULL;
    }

    gsw_lwe_sample_t sample;
    for (size_t j = 0; j < m; j++) {
        gsw_lwe_sample_generate(s, n, sampler, &sample);
        /* Copy a-vector into column j of A */
        for (size_t i = 0; i < n; i++) {
            gsw_matrix_set(inst->A, i, j, sample.a[i]);
        }
        inst->b[j] = sample.b;
        free(sample.a);
    }

    return inst;
}

void gsw_lwe_instance_free(gsw_lwe_instance_t *instance) {
    if (instance) {
        gsw_matrix_free(instance->A);
        free(instance->b);
        free(instance);
    }
}

/* =========================================================================
 * L4: LWE Verification and Analysis
 * ========================================================================= */

int gsw_lwe_verify_consistency(const gsw_matrix_t *A, const gsw_zq_t *b,
                                const gsw_zq_t *s, size_t n, size_t m,
                                int64_t bound) {
    assert(A && b && s);
    assert(A->rows == n && A->cols == m);
    int all_consistent = 1;

    for (size_t j = 0; j < m; j++) {
        /* Compute <a_j, s> mod q */
        uint64_t inner = 0;
        for (size_t i = 0; i < n; i++) {
            uint64_t aij = gsw_matrix_get(A, i, j);
            inner += aij * (uint64_t)s[i];
            if (i % 16 == 15) inner %= GSW_Q;
        }
        inner %= GSW_Q;

        /* Error = b_j - <a_j, s> mod q, centered */
        int64_t err = (int64_t)b[j] - (int64_t)inner;
        /* Center: map to [-q/2, q/2] */
        if (err > (int64_t)(GSW_Q / 2)) err -= (int64_t)GSW_Q;
        if (err < -(int64_t)(GSW_Q / 2)) err += (int64_t)GSW_Q;

        if (llabs(err) > bound) {
            all_consistent = 0;
            break;
        }
    }

    return all_consistent;
}

int64_t gsw_lwe_error_magnitude(const gsw_lwe_sample_t *sample,
                                 const gsw_zq_t *s, size_t n) {
    assert(sample && s);

    /* Compute <a, s> mod q */
    uint64_t inner = 0;
    for (size_t i = 0; i < n; i++) {
        inner += (uint64_t)sample->a[i] * (uint64_t)s[i];
        if (i % 16 == 15) inner %= GSW_Q;
    }
    inner %= GSW_Q;

    int64_t err = (int64_t)sample->b - (int64_t)inner;
    if (err > (int64_t)(GSW_Q / 2)) err -= (int64_t)GSW_Q;
    if (err < -(int64_t)(GSW_Q / 2)) err += (int64_t)GSW_Q;

    return err;
}

double gsw_lwe_estimate_advantage(double sigma, int bound, gsw_zq_t q) {
    /* Statistical distance between LWE and uniform:
     * For error magnitude B, advantage ~ exp(-pi * B^2 / sigma^2).
     * We estimate the log-advantage. */
    double B = sigma * bound;
    double log_adv = -M_PI * B * B / (sigma * sigma);
    /* Account for q: advantage scales with 1/q */
    log_adv -= log((double)q);
    return log_adv;
}