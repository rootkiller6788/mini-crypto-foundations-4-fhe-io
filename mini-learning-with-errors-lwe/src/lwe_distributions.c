/**
 * lwe_distributions.c ? Discrete Gaussian and Error Distributions for LWE
 *
 * Implements PRNG, uniform Z_q sampling, binary {0,1} sampling,
 * discrete Gaussian D_{Z,sigma} via rejection sampling, and
 * LWE instance generation (A, b = A*s + e).
 *
 * Knowledge points:
 *   L1: Discrete Gaussian D_{Z,sigma} definition
 *   L2: Error distribution as hardness foundation
 *   L3: Rejection sampling, Knuth-Yao method
 *   L4: Worst-case to average-case reduction (Regev 2005)
 *   L5: PRNG construction (LCG), sampling algorithms
 *
 * Reference: Micciancio & Regev, "Worst-case to average-case reductions
 *            based on Gaussian measures." SIAM J. Comput. 2007.
 */

#include "lwe_distributions.h"
#include <math.h>
#include <stdint.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ?????????????????????????????????????????????????????????????????????????
 * L5: PRNG ? Linear Congruential Generator with Knuth's parameters
 *
 * X_{n+1} = (a * X_n + c) mod m
 *   a = 6364136223846793005 (Knuth)
 *   c = 1442695040888963407
 *   m = 2^64
 *
 * This is a 64-bit LCG with full period. For cryptographic use,
 * replace with AES-CTR-DRBG or SHAKE-based PRNG.
 * ??????????????????????????????????????????????????????????????????????? */

#define LCG_MULTIPLIER UINT64_C(6364136223846793005)
#define LCG_INCREMENT  UINT64_C(1442695040888963407)

void lwe_prng_seed(LWE_PRNG *rng, uint64_t seed)
{
    if (!rng) return;
    rng->state = seed;
}

uint64_t lwe_prng_next64(LWE_PRNG *rng)
{
    if (!rng) return 0;
    rng->state = LCG_MULTIPLIER * rng->state + LCG_INCREMENT;
    return rng->state;
}

/**
 * lwe_prng_uniform ? Generate a double in [0, 1).
 *
 * Uses the high 53 bits for IEEE 754 double precision.
 */
double lwe_prng_uniform(LWE_PRNG *rng)
{
    if (!rng) return 0.0;
    uint64_t v = lwe_prng_next64(rng);
    return (double)(v >> 11) / (double)(UINT64_C(1) << 53);
}

/* ?????????????????????????????????????????????????????????????????????????
 * L5: Uniform sampling over Z_q
 *
 * Rejection sampling: generate random in [0, 2^k-1] where 2^k is the
 * smallest power of 2 >= q, reject if >= q.
 * Expected iterations: <= 2.
 * ??????????????????????????????????????????????????????????????????????? */

lwe_coeff_t lwe_sample_uniform_zq(LWE_PRNG *rng, lwe_mod_t q)
{
    if (!rng || q <= 1) return 0;

    /* Determine smallest power of 2 >= q */
    uint64_t mask = 1;
    while (mask < q) mask <<= 1;
    mask -= 1;

    while (1) {
        uint64_t candidate = lwe_prng_next64(rng) & mask;
        if (candidate < q) {
            return (lwe_coeff_t)candidate;
        }
    }
}

void lwe_vector_uniform(LWE_Vector *v, LWE_PRNG *rng)
{
    if (!v || !v->v || !rng) return;
    for (size_t i = 0; i < v->dim; i++) {
        v->v[i] = lwe_sample_uniform_zq(rng, v->q);
    }
}

void lwe_matrix_uniform(LWE_Matrix *M, LWE_PRNG *rng)
{
    if (!M || !M->data || !rng) return;
    size_t total = M->rows * M->cols;
    for (size_t i = 0; i < total; i++) {
        M->data[i] = lwe_sample_uniform_zq(rng, M->q);
    }
}

/* ?????????????????????????????????????????????????????????????????????????
 * L5: Binary distribution ? uniform over {0, 1}
 * ??????????????????????????????????????????????????????????????????????? */

int lwe_sample_binary(LWE_PRNG *rng)
{
    if (!rng) return 0;
    return (int)(lwe_prng_next64(rng) & 1);
}

void lwe_vector_binary(LWE_Vector *v, LWE_PRNG *rng)
{
    if (!v || !v->v || !rng) return;
    for (size_t i = 0; i < v->dim; i++) {
        v->v[i] = lwe_sample_binary(rng);
    }
}

/* ?????????????????????????????????????????????????????????????????????????
 * L1: Discrete Gaussian distribution D_{Z,sigma}
 *
 * Gaussian function over integers:
 *   rho_{sigma}(x) = exp(-pi * x^2 / sigma^2)
 *
 * The discrete Gaussian distribution D_{Z,sigma} assigns to each
 * integer x the probability rho_sigma(x) / sum_{y in Z} rho_sigma(y).
 *
 * Tail bound: Pr[|x| > t*sigma] < exp(-pi * t^2)
 * For t = 6, this is < 2^{-163}, negligible in practice.
 * ??????????????????????????????????????????????????????????????????????? */

DiscreteGaussianParams dg_params_create(double sigma, double tail_cut,
                                         lwe_coeff_t center)
{
    DiscreteGaussianParams dg;
    dg.sigma = sigma;
    dg.tail_bound = sigma * tail_cut;
    dg.center = center;
    return dg;
}

/**
 * lwe_dg_pdf_unnormalized ? rho_sigma(x) = exp(-pi * (x-c)^2 / sigma^2)
 *
 * Returns the unnormalized Gaussian weight at integer x.
 * Max value is 1.0 at x = center.
 */
double lwe_dg_pdf_unnormalized(lwe_coeff_t x, const DiscreteGaussianParams *dg)
{
    if (!dg || dg->sigma <= 0.0) return 0.0;
    double diff = (double)(x - dg->center);
    return exp(-M_PI * diff * diff / (dg->sigma * dg->sigma));
}

/**
 * lwe_sample_discrete_gaussian ? Sample from D_{Z,sigma} using
 * rejection sampling (Knuth-Yao method, simplified).
 *
 * Algorithm:
 *   1. Sample integer x uniformly from [-tail_bound, tail_bound]
 *   2. Compute acceptance probability p = rho_sigma(x) / rho_sigma(0)
 *      (since rho_sigma(0) = 1 is the max)
 *   3. Accept with probability p, else go to step 1
 *
 * Expected iterations = tail_bound / sum(rho) ? constant for
 * sigma * tail_cut >> sigma. Typically ~2-5 iterations.
 *
 * Complexity: O(1) expected per sample.
 */
lwe_coeff_t lwe_sample_discrete_gaussian(LWE_PRNG *rng,
                                          const DiscreteGaussianParams *dg)
{
    if (!rng || !dg || dg->sigma <= 0.0) return 0;

    double half_range = dg->tail_bound;
    if (half_range < 1.0) half_range = 1.0;

    while (1) {
        /* Sample candidate uniformly from [-half_range, half_range] */
        double u = lwe_prng_uniform(rng);
        lwe_coeff_t candidate = (lwe_coeff_t)((u * 2.0 - 1.0) * half_range + 0.5);

        /* Clamp to integer range */
        if (candidate < -(lwe_coeff_t)half_range)
            candidate = -(lwe_coeff_t)half_range;
        if (candidate > (lwe_coeff_t)half_range)
            candidate = (lwe_coeff_t)half_range;

        /* Acceptance probability */
        double rho = lwe_dg_pdf_unnormalized(candidate, dg);
        /* rho_sigma(center) = 1.0 (max value) */
        double accept_prob = rho;  /* / rho_sigma(center) which is 1.0 */

        /* Accept with probability accept_prob */
        if (lwe_prng_uniform(rng) < accept_prob) {
            return candidate + dg->center;
        }
    }
}

void lwe_vector_gaussian(LWE_Vector *v, LWE_PRNG *rng,
                          const DiscreteGaussianParams *dg)
{
    if (!v || !v->v || !rng || !dg) return;
    for (size_t i = 0; i < v->dim; i++) {
        v->v[i] = lwe_sample_discrete_gaussian(rng, dg);
    }
}

/* ?????????????????????????????????????????????????????????????????????????
 * L2: Error vector generation for LWE
 *
 * The error vector e must be "small" ? each coordinate is sampled from
 * the discrete Gaussian D_{Z,sigma}. The smallness guarantees that
 * b = A*s + e is a "noisy" linear equation, not a clean one.
 *
 * Security intuition: distinguishing A*s + e from uniform u is
 * conjectured to be computationally hard when e is small.
 * ??????????????????????????????????????????????????????????????????????? */

void lwe_error_vector_generate(LWE_Vector *e, LWE_PRNG *rng,
                                const DiscreteGaussianParams *dg)
{
    if (!e || !e->v || !rng || !dg) return;
    for (size_t i = 0; i < e->dim; i++) {
        lwe_coeff_t sample = lwe_sample_discrete_gaussian(rng, dg);
        /* Store in Z_q: center to [-q/2, q/2), then reduce */
        e->v[i] = lwe_mod_reduce(sample, e->q);
    }
}

/**
 * lwe_secretkey_generate ? Generate a secret key vector.
 *
 * Mode 0 (standard LWE): s ? Z_q^n uniformly.
 * Mode 1 (normal-form LWE): s ? ?^n from error distribution.
 *
 * Normal-form LWE is equivalently hard to standard LWE
 * (Applebaum, Cash, Peikert, Sahai; CRYPTO 2009).
 */
void lwe_secretkey_generate(LWE_SecretKey *sk, LWE_PRNG *rng, int mode,
                             const DiscreteGaussianParams *dg)
{
    if (!sk || !sk->s || !rng) return;

    if (mode == 0) {
        /* Uniform sampling over Z_q */
        for (size_t i = 0; i < sk->n; i++) {
            sk->s[i] = lwe_sample_uniform_zq(rng, sk->q);
        }
    } else {
        /* Gaussian "small" secret (normal-form LWE) */
        for (size_t i = 0; i < sk->n; i++) {
            lwe_coeff_t sample = lwe_sample_discrete_gaussian(rng, dg);
            sk->s[i] = lwe_mod_reduce(sample, sk->q);
        }
    }
}

/**
 * lwe_instance_generate ? Generate (A, b = A*s + e) as an LWE sample.
 *
 * Steps:
 *   1. Sample A uniformly from Z_q^{m*n}
 *   2. Sample e from discrete Gaussian over Z_q^m
 *   3. Compute b = A*s + e (mod q)
 *
 * This is the "learning" phase: an adversary sees (A, b) and
 * attempts to recover s (Search-LWE) or distinguish from uniform
 * (Decision-LWE).
 */
int lwe_instance_generate(LWE_Instance *inst, const LWE_SecretKey *sk,
                           LWE_PRNG *rng, const DiscreteGaussianParams *dg)
{
    if (!inst || !sk || !rng || !dg) return -1;
    if (!inst->A.data || !inst->b.v || !sk->s) return -2;
    if (inst->A.rows != inst->b.dim) return -3;
    if (inst->A.q != sk->q) return -4;

    /* 1. Sample A uniformly */
    lwe_matrix_uniform(&inst->A, rng);

    /* 2. Sample error e */
    lwe_error_vector_generate(&inst->b, rng, dg);

    /* 3. Compute b = A*s + e: first compute A*s, then add e */
    LWE_Vector As = lwe_vector_alloc(inst->A.rows, inst->A.q);
    if (!As.v) return -5;

    int ret = lwe_matvec_mul(&As, &inst->A, (const LWE_Vector *)sk);
    if (ret != 0) {
        lwe_vector_free(&As);
        return -6;
    }

    /* b = As + e */
    LWE_Vector b_temp = inst->b; /* save the error vector */
    ret = lwe_vector_add(&inst->b, &As, &b_temp);

    lwe_vector_free(&As);
    return ret;
}

void lwe_randomness_generate(LWE_Vector *r, LWE_PRNG *rng)
{
    lwe_vector_binary(r, rng);
}

/* ?????????????????????????????????????????????????????????????????????????
 * Statistical utilities ? Vector norms in centered representation
 *
 * Metrics for measuring error vector magnitude and ciphertext noise.
 *
 * L1 norm: ||v||_1 = sum_i |v_i|        (total variation)
 * L2 norm: ||v||_2 = sqrt(sum_i v_i^2)  (Euclidean length)
 * L_inf:   ||v||_inf = max_i |v_i|      (worst-case coordinate)
 * ??????????????????????????????????????????????????????????????????????? */

double lwe_vector_l1_norm_centered(const LWE_Vector *v)
{
    if (!v || !v->v) return 0.0;
    double norm = 0.0;
    for (size_t i = 0; i < v->dim; i++) {
        lwe_coeff_t centered = lwe_mod_center(v->v[i], v->q);
        norm += (centered >= 0) ? (double)centered : -(double)centered;
    }
    return norm;
}

double lwe_vector_l2_norm_centered(const LWE_Vector *v)
{
    if (!v || !v->v) return 0.0;
    double sum_sq = 0.0;
    for (size_t i = 0; i < v->dim; i++) {
        lwe_coeff_t centered = lwe_mod_center(v->v[i], v->q);
        sum_sq += (double)centered * (double)centered;
    }
    return sqrt(sum_sq);
}

double lwe_vector_linf_norm_centered(const LWE_Vector *v)
{
    if (!v || !v->v) return 0.0;
    double max_val = 0.0;
    for (size_t i = 0; i < v->dim; i++) {
        lwe_coeff_t centered = lwe_mod_center(v->v[i], v->q);
        double abs_val = (centered >= 0) ? (double)centered : -(double)centered;
        if (abs_val > max_val) max_val = abs_val;
    }
    return max_val;
}
