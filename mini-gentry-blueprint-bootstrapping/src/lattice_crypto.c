/*
 * lattice_crypto.c — Ring operations, RLWE primitives, NTT, noise modeling
 *
 * Implements foundational lattice-cryptographic operations for Gentry's
 * FHE bootstrapping blueprint. All ring arithmetic uses Z_q[x]/(x^n+1)
 * with negacyclic convolution.
 *
 * Reference:
 *   Lyubashevsky, Peikert, Regev (EUROCRYPT 2010) — "On Ideal Lattices and LWE"
 *   Regev (JACM 2009) — "On Lattices, LWE, and Cryptography"
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <assert.h>
#include "lattice_crypto.h"

/* ----------------------------------------------------------------------------
 * Internal RNG — simple xorshift128+ (sufficient for non-crypto demos)
 * ---------------------------------------------------------------------------- */
static uint64_t _rng_state[2] = { 0xDEADBEEF12345678ULL, 0xCAFEBABE87654321ULL };

static uint64_t _rng_next(void) {
    uint64_t s1 = _rng_state[0];
    const uint64_t s0 = _rng_state[1];
    _rng_state[0] = s0;
    s1 ^= s1 << 23;
    _rng_state[1] = s1 ^ s0 ^ (s1 >> 18) ^ (s0 >> 5);
    return _rng_state[1] + s0;
}

static int64_t _rand_mod(int64_t modulus) {
    uint64_t val = _rng_next();
    int64_t abs_mod = (modulus < 0) ? -modulus : modulus;
    return (int64_t)(val % (uint64_t)abs_mod);
}

void rng_seed(uint64_t seed_a, uint64_t seed_b) {
    _rng_state[0] = seed_a ? seed_a : 0xDEADBEEF12345678ULL;
    _rng_state[1] = seed_b ? seed_b : 0xCAFEBABE87654321ULL;
}

/* ----------------------------------------------------------------------------
 * Ring Element Allocation & Management  (L1, L3)
 * ---------------------------------------------------------------------------- */

PolyRingElement* ring_create(int n, int64_t modulus) {
    assert(n > 0 && (n & (n - 1)) == 0);  /* power of 2 */
    assert(modulus > 1);
    PolyRingElement* a = (PolyRingElement*)calloc(1, sizeof(PolyRingElement));
    if (!a) return NULL;
    a->coeff = (int64_t*)calloc((size_t)n, sizeof(int64_t));
    if (!a->coeff) { free(a); return NULL; }
    a->n = n;
    a->modulus = modulus;
    a->is_reduced = 1;
    a->norm_l2 = 0.0;
    a->norm_dirty = 0;
    return a;
}

PolyRingElement* ring_copy(const PolyRingElement* a) {
    if (!a) return NULL;
    PolyRingElement* b = ring_create(a->n, a->modulus);
    if (!b) return NULL;
    memcpy(b->coeff, a->coeff, (size_t)a->n * sizeof(int64_t));
    b->is_reduced = a->is_reduced;
    b->norm_l2 = a->norm_l2;
    b->norm_dirty = a->norm_dirty;
    return b;
}

void ring_free(PolyRingElement* a) {
    if (!a) return;
    free(a->coeff);
    free(a);
}

int ring_set(PolyRingElement* a, const PolyRingElement* b) {
    if (!a || !b) return -1;
    if (a->n != b->n || a->modulus != b->modulus) return -2;
    memcpy(a->coeff, b->coeff, (size_t)a->n * sizeof(int64_t));
    a->is_reduced = b->is_reduced;
    a->norm_l2 = b->norm_l2;
    a->norm_dirty = b->norm_dirty;
    return 0;
}

void ring_zero(PolyRingElement* a) {
    if (!a) return;
    memset(a->coeff, 0, (size_t)a->n * sizeof(int64_t));
    a->is_reduced = 1;
    a->norm_l2 = 0.0;
    a->norm_dirty = 0;
}

void ring_set_constant(PolyRingElement* a, int64_t val) {
    ring_zero(a);
    a->coeff[0] = val;
    a->norm_l2 = (double)val;
    a->norm_dirty = 0;
}

int ring_random_uniform(PolyRingElement* a) {
    if (!a) return -1;
    int64_t half_q = a->modulus / 2;
    for (int i = 0; i < a->n; i++) {
        a->coeff[i] = _rand_mod(a->modulus) - half_q;
    }
    a->is_reduced = 1;
    a->norm_dirty = 1;
    return 0;
}

void ring_reduce(PolyRingElement* a) {
    if (!a || a->is_reduced) return;
    int64_t q = a->modulus;
    int64_t half_q = q / 2;
    for (int i = 0; i < a->n; i++) {
        int64_t c = a->coeff[i];
        c = c % q;
        if (c > half_q)       c -= q;
        else if (c < -half_q) c += q;
        a->coeff[i] = c;
    }
    a->is_reduced = 1;
    a->norm_dirty = 1;
}

/* ----------------------------------------------------------------------------
 * Ring Arithmetic — mod (x^n+1), mod q  (L3)
 * ---------------------------------------------------------------------------- */

int ring_add(PolyRingElement* c, const PolyRingElement* a,
             const PolyRingElement* b) {
    if (!c || !a || !b) return -1;
    if (a->n != b->n || a->modulus != b->modulus) return -2;
    if (c->n != a->n || c->modulus != a->modulus) return -3;
    int64_t q = a->modulus;
    int n = a->n;
    int64_t half_q = q / 2;
    for (int i = 0; i < n; i++) {
        int64_t sum = a->coeff[i] + b->coeff[i];
        if (sum >= half_q)       sum -= q;
        else if (sum < -half_q)  sum += q;
        c->coeff[i] = sum;
    }
    c->is_reduced = 1;
    c->norm_dirty = 1;
    return 0;
}

int ring_sub(PolyRingElement* c, const PolyRingElement* a,
             const PolyRingElement* b) {
    if (!c || !a || !b) return -1;
    if (a->n != b->n || a->modulus != b->modulus) return -2;
    if (c->n != a->n || c->modulus != a->modulus) return -3;
    int64_t q = a->modulus;
    int n = a->n;
    int64_t half_q = q / 2;
    for (int i = 0; i < n; i++) {
        int64_t diff = a->coeff[i] - b->coeff[i];
        if (diff >= half_q)       diff -= q;
        else if (diff < -half_q)  diff += q;
        c->coeff[i] = diff;
    }
    c->is_reduced = 1;
    c->norm_dirty = 1;
    return 0;
}

/*
 * ring_mul: Negacyclic convolution a * b mod (x^n + 1, q).
 *
 * Formula: (a * b)[k] = Σ_{i=0}^k a[i]·b[k-i] - Σ_{i=k+1}^{n-1} a[i]·b[n+k-i]
 * This is the core O(n²) algorithm. For O(n log n) speed, use NTT.
 *
 * The x^n ≡ -1 relation results in the "negacyclic" (negated wrap) property.
 */
int ring_mul(PolyRingElement* c, const PolyRingElement* a,
             const PolyRingElement* b) {
    if (!c || !a || !b) return -1;
    if (a->n != b->n || a->modulus != b->modulus) return -2;
    if (c->n != a->n || c->modulus != a->modulus) return -3;

    int n = a->n;
    int64_t q = a->modulus;
    int64_t half_q = q / 2;

    /* Temporary buffer for accumulation */
    int64_t* tmp = (int64_t*)calloc((size_t)n, sizeof(int64_t));
    if (!tmp) return -4;

    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            int k = (i + j) % n;
            int64_t prod = a->coeff[i] * (int64_t)b->coeff[j];
            if (i + j < n) {
                tmp[k] += prod;
            } else {
                tmp[k] -= prod;  /* negacyclic wrap: x^n = -1 */
            }
        }
    }

    /* Reduce modulo q to canonical range */
    for (int i = 0; i < n; i++) {
        int64_t val = tmp[i] % q;
        if (val >= half_q)       val -= q;
        else if (val < -half_q)  val += q;
        c->coeff[i] = val;
    }

    free(tmp);
    c->is_reduced = 1;
    c->norm_dirty = 1;
    return 0;
}

int ring_mul_add(PolyRingElement* c, const PolyRingElement* a,
                 const PolyRingElement* b) {
    if (!c || !a || !b) return -1;
    if (a->n != b->n || a->modulus != b->modulus) return -2;
    if (c->n != a->n || c->modulus != a->modulus) return -3;

    int n = a->n;
    int64_t q = a->modulus;
    int64_t half_q = q / 2;

    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            int k = (i + j) % n;
            int64_t prod = a->coeff[i] * (int64_t)b->coeff[j];
            if (i + j < n) {
                c->coeff[k] += prod;
            } else {
                c->coeff[k] -= prod;
            }
        }
    }

    for (int i = 0; i < n; i++) {
        int64_t val = c->coeff[i] % q;
        if (val >= half_q)       val -= q;
        else if (val < -half_q)  val += q;
        c->coeff[i] = val;
    }
    c->is_reduced = 1;
    c->norm_dirty = 1;
    return 0;
}

/*
 * ring_mul_xk: Multiply by monomial x^k in R_q = Z_q[x]/(x^n+1)
 *
 * x^k · (Σ a_i x^i) = Σ a_i x^{i+k} (mod x^n+1)
 * For i+k < n:  coefficient moves to position i+k
 * For i+k ≥ n:  coefficient wraps with a NEGATIVE sign (x^n = -1)
 *
 * Complexity: O(n)
 */
int ring_mul_xk(PolyRingElement* c, const PolyRingElement* a, int k) {
    if (!c || !a) return -1;
    if (c->n != a->n || c->modulus != a->modulus) return -3;
    int n = a->n;
    k = ((k % n) + n) % n;  /* normalize */
    int64_t* tmp = (int64_t*)calloc((size_t)n, sizeof(int64_t));
    if (!tmp) return -4;
    for (int i = 0; i < n; i++) {
        int new_pos = (i + k) % n;
        if (i + k < n) {
            tmp[new_pos] = a->coeff[i];
        } else {
            tmp[new_pos] = -a->coeff[i];  /* negacyclic wrap */
        }
    }
    memcpy(c->coeff, tmp, (size_t)n * sizeof(int64_t));
    free(tmp);
    c->is_reduced = 1;
    c->norm_dirty = 1;
    return 0;
}

/* ----------------------------------------------------------------------------
 * Norms & Noise Estimation  (L3, L2)
 * ---------------------------------------------------------------------------- */

double ring_norm_l2(const PolyRingElement* a) {
    if (!a) return 0.0;
    if (!a->norm_dirty) return a->norm_l2;
    double sum = 0.0;
    for (int i = 0; i < a->n; i++) {
        sum += (double)a->coeff[i] * (double)a->coeff[i];
    }
    /* Cast away const to cache; this is an internal optimization */
    ((PolyRingElement*)a)->norm_l2 = sqrt(sum);
    ((PolyRingElement*)a)->norm_dirty = 0;
    return ((PolyRingElement*)a)->norm_l2;
}

double ring_norm_linf(const PolyRingElement* a) {
    if (!a) return 0.0;
    double max_val = 0.0;
    for (int i = 0; i < a->n; i++) {
        double abs_val = fabs((double)a->coeff[i]);
        if (abs_val > max_val) max_val = abs_val;
    }
    return max_val;
}

/*
 * ring_norm_canonical: Canonical embedding norm.
 *
 * The canonical embedding maps Z[x]/(x^n+1) → C^n by evaluating at
 * the 2n-th roots of unity. For cyclotomic rings, this norm is
 * bounded by √n · ℓ₂_norm (for the real embedding).
 *
 * Here we compute the L2 norm of the coefficient vector,
 * which is within √n of the canonical embedding norm.
 * For FHE noise analysis, both norms agree up to poly(n) factors.
 */
double ring_norm_canonical(const PolyRingElement* a) {
    if (!a) return 0.0;
    double l2 = ring_norm_l2(a);
    double n = (double)a->n;
    /* Canonical embedding norm expansion factor is ≤ √n */
    double can = l2 * sqrt(n);
    /* Additional factor from the ring geometry (~ √(2n/π) for cyclotomic) */
    double geom_factor = sqrt(2.0 * n / 3.141592653589793);
    double bound = can * sqrt(geom_factor);
    /* Return a conservative estimate */
    return bound > l2 ? bound : l2;
}

double ring_estimate_add_noise(double noise_a, double noise_b) {
    return noise_a + noise_b + 1.0;
}

double ring_estimate_mul_noise(double noise_a, double noise_b,
                               int ring_dim, double fresh_noise) {
    /* η_mul ≤ η_a·η_b · n · B² + fresh_noise
     * B ~ 1 for coeffs in {0,1}, bounded uniform, etc.
     * The n factor arises from the convolution summation.
     */
    double base = noise_a * noise_b * (double)ring_dim * 1.0;
    return base + fresh_noise;
}

/* ----------------------------------------------------------------------------
 * Discrete Gaussian Distribution  (L1, L5)
 * ---------------------------------------------------------------------------- */

/*
 * dg_init: Initialize a discrete Gaussian sampler.
 *
 * Uses the inverse CDF method with a precomputed table.
 * The distribution has parameter sigma and is truncated at tail_factor·sigma.
 *
 * Sampled probability for x: Pr[x] ∝ exp(-π·x²/σ²)
 * (Normalized by the sum over the truncated range.)
 */
DiscreteGaussian* dg_init(double sigma, int tail_factor) {
    if (sigma <= 0.0 || tail_factor <= 0) return NULL;
    DiscreteGaussian* dg = (DiscreteGaussian*)calloc(1, sizeof(DiscreteGaussian));
    if (!dg) return NULL;
    dg->sigma = sigma;
    dg->tail_bound = sigma * tail_factor;
    int max_s = (int)ceil(dg->tail_bound);
    dg->max_sample = max_s;
    dg->table_size = 2 * max_s + 1;
    dg->cdf_table = (double*)calloc((size_t)dg->table_size, sizeof(double));
    if (!dg->cdf_table) { free(dg); return NULL; }

    /* Build unnormalized PDF */
    double* pdf = (double*)calloc((size_t)dg->table_size, sizeof(double));
    if (!pdf) { free(dg->cdf_table); free(dg); return NULL; }
    double total = 0.0;
    for (int i = 0; i < dg->table_size; i++) {
        int x = i - max_s;
        double val = exp(-3.141592653589793 * x * x / (sigma * sigma));
        pdf[i] = val;
        total += val;
    }

    /* Normalize to CDF */
    double accum = 0.0;
    for (int i = 0; i < dg->table_size; i++) {
        accum += pdf[i] / total;
        dg->cdf_table[i] = accum;
    }
    dg->precomputed = 1;
    free(pdf);
    return dg;
}

void dg_free(DiscreteGaussian* dg) {
    if (!dg) return;
    free(dg->cdf_table);
    free(dg);
}

/*
 * dg_sample: Sample one integer from the discrete Gaussian.
 * Uses inverse-transform sampling with a binary search on the CDF.
 */
int64_t dg_sample(const DiscreteGaussian* dg) {
    if (!dg || !dg->precomputed) return 0;
    double r = (double)_rng_next() / (double)UINT64_MAX;
    /* Binary search in CDF table */
    int lo = 0, hi = dg->table_size - 1;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (dg->cdf_table[mid] < r) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo - dg->max_sample;
}

/* Sample every coefficient from discrete Gaussian */
int ring_sample_gaussian(PolyRingElement* a, const DiscreteGaussian* dg) {
    if (!a || !dg) return -1;
    for (int i = 0; i < a->n; i++) {
        a->coeff[i] = dg_sample(dg);
    }
    a->is_reduced = 1;
    a->norm_dirty = 1;
    return 0;
}

/* Sample from bounded uniform distribution {-bound, ..., bound} */
int ring_sample_bounded_uniform(PolyRingElement* a, int bound) {
    if (!a || bound < 0) return -1;
    int range = 2 * bound + 1;
    for (int i = 0; i < a->n; i++) {
        int64_t r = _rand_mod(1000000);
        a->coeff[i] = (r % range) - bound;
    }
    a->is_reduced = 1;
    a->norm_dirty = 1;
    return 0;
}

/* ----------------------------------------------------------------------------
 * RLWE Sampling & Decapsulation  (L2)
 * ---------------------------------------------------------------------------- */

/*
 * rlwe_sample_create: Generate one RLWE sample (a, b = a·s + e).
 *
 * This is the fundamental building block of RLWE-based SHE:
 *   - Public key: (a, b = -(a·s + 2e))  — semantically secure under RLWE
 *   - Key switching key: RLWE samples encoding s₁ under s₂
 *   - Circular security: Encrypting sk under pk₂ for bootstrapping
 */
RLWEInstance* rlwe_sample_create(const PolyRingElement* secret,
                                 const DiscreteGaussian* dg) {
    if (!secret || !dg) return NULL;
    RLWEInstance* inst = (RLWEInstance*)calloc(1, sizeof(RLWEInstance));
    if (!inst) return NULL;

    int n = secret->n;
    int64_t q = secret->modulus;

    /* a ← R_q uniform */
    inst->a = ring_create(n, q);
    if (!inst->a) { free(inst); return NULL; }
    ring_random_uniform(inst->a);

    /* b = a·s + e where e ← χ */
    inst->b = ring_create(n, q);
    if (!inst->b) { ring_free(inst->a); free(inst); return NULL; }

    /* Compute a·s */
    ring_mul(inst->b, inst->a, secret);

    /* Add error e ← discrete Gaussian */
    PolyRingElement* noise = ring_create(n, q);
    if (!noise) { ring_free(inst->b); ring_free(inst->a); free(inst); return NULL; }
    ring_sample_gaussian(noise, dg);
    ring_add(inst->b, inst->b, noise);

    double n_norm = ring_norm_l2(noise);
    inst->noise = n_norm;
    ring_free(noise);
    return inst;
}

/* Create count RLWE samples (batch) */
RLWEInstance** rlwe_sample_create_many(const PolyRingElement* secret,
                                        const DiscreteGaussian* dg,
                                        int count) {
    if (!secret || !dg || count <= 0) return NULL;
    RLWEInstance** arr = (RLWEInstance**)calloc((size_t)count, sizeof(RLWEInstance*));
    if (!arr) return NULL;
    for (int i = 0; i < count; i++) {
        arr[i] = rlwe_sample_create(secret, dg);
        if (!arr[i]) {
            for (int j = 0; j < i; j++) rlwe_instance_free(arr[j]);
            free(arr);
            return NULL;
        }
    }
    return arr;
}

/*
 * rlwe_decapsulate: Recover (approximately) b - a·s.
 *
 * Dec(pk, (a,b)) = b - a·s ≈ message + noise
 * If the encoding is m + 2e, then parity gives m.
 */
int rlwe_decapsulate(PolyRingElement* out, const RLWEInstance* inst,
                     const PolyRingElement* secret) {
    if (!out || !inst || !secret) return -1;
    if (out->n != inst->a->n || out->modulus != inst->a->modulus) return -2;

    PolyRingElement* as = ring_copy(inst->a);
    if (!as) return -4;
    ring_mul(as, inst->a, secret);
    ring_sub(out, inst->b, as);
    ring_free(as);
    return 0;
}

void rlwe_instance_free(RLWEInstance* inst) {
    if (!inst) return;
    ring_free(inst->a);
    ring_free(inst->b);
    free(inst);
}

/* ----------------------------------------------------------------------------
 * NTT: Number Theoretic Transform  (L5)
 *
 * Implements Cooley-Tukey NTT for Z_q[x]/(x^n+1) where q ≡ 1 (mod 2n).
 * Multiplication becomes pointwise in NTT domain — O(n log n).
 * ---------------------------------------------------------------------------- */

static int64_t _mod_exp(int64_t base, int64_t exp, int64_t mod) {
    int64_t result = 1;
    int64_t b = base % mod;
    while (exp > 0) {
        if (exp & 1) result = (result * b) % mod;
        b = (b * b) % mod;
        exp >>= 1;
    }
    return result;
}

static int64_t _mod_inv(int64_t a, int64_t mod) {
    return _mod_exp(a, mod - 2, mod);  /* Fermat's little theorem for prime mod */
}

NTTContext* ntt_init(int n, int64_t modulus) {
    if (n <= 0 || (n & (n - 1)) != 0) return NULL;
    if (modulus <= 0) return NULL;

    NTTContext* ctx = (NTTContext*)calloc(1, sizeof(NTTContext));
    if (!ctx) return NULL;

    ctx->n = n;
    ctx->modulus = modulus;

    /* Find primitive 2n-th root of unity.
     * For Z_q[x]/(x^n+1), need ω such that ω^n ≡ -1 (mod q).
     * i.e., ω is a primitive (2n)-th root of unity.
     * Find the minimal generator g of Z_q^*, then ω = g^{(q-1)/(2n)}.
     *
     * For toy parameters with prime q: try small generators.
     */
    int64_t omega = 0;
    /* For small primes, search for primitive root */
    for (int64_t g = 2; g < modulus && g < 200; g++) {
        int64_t candidate = _mod_exp(g, (modulus - 1) / (2 * n), modulus);
        /* Check: candidate^n mod modulus should be -1 (i.e., modulus-1) */
        if (_mod_exp(candidate, n, modulus) == modulus - 1) {
            omega = candidate;
            break;
        }
    }

    if (omega == 0) {
        /* Fallback: try direct search for n-th root of -1 */
        for (int64_t w = 2; w < modulus && w < 2000; w++) {
            if (_mod_exp(w, n, modulus) == modulus - 1) {
                omega = w;
                break;
            }
        }
        if (omega == 0) { free(ctx); return NULL; }
    }

    /* Precompute powers of ω */
    ctx->roots = (int64_t*)calloc((size_t)n, sizeof(int64_t));
    ctx->inv_roots = (int64_t*)calloc((size_t)n, sizeof(int64_t));
    if (!ctx->roots || !ctx->inv_roots) {
        free(ctx->roots); free(ctx->inv_roots); free(ctx); return NULL;
    }

    ctx->roots[0] = 1;
    for (int i = 1; i < n; i++) {
        ctx->roots[i] = (ctx->roots[i-1] * omega) % modulus;
    }

    /* Inverse primitive root: ω_inv = ω^{-1} mod q */
    int64_t omega_inv = _mod_inv(omega, modulus);
    ctx->inv_roots[0] = 1;
    for (int i = 1; i < n; i++) {
        ctx->inv_roots[i] = (ctx->inv_roots[i-1] * omega_inv) % modulus;
    }

    ctx->inv_n = _mod_inv(n, modulus);
    ctx->initialized = 1;
    return ctx;
}

/*
 * ntt_forward: In-place forward NTT.
 *
 * Maps Z_q[x]/(x^n+1) → Z_q^n via the Chinese Remainder Theorem.
 * Coefficients in NTT domain are evaluations at powers of ω.
 *
 * Uses Cooley-Tukey (DIT) structure with bit-reversal.
 */
int ntt_forward(NTTContext* ctx, PolyRingElement* a) {
    if (!ctx || !a || !ctx->initialized) return -1;
    if (a->n != ctx->n || a->modulus != ctx->modulus) return -2;
    int64_t q = ctx->modulus;
    int n = a->n;

    /* Bit-reversal permutation */
    for (int i = 1, j = 0; i < n; i++) {
        int bit = n >> 1;
        for (; j & bit; bit >>= 1) { j ^= bit; }
        j ^= bit;
        if (i < j) {
            int64_t tmp = a->coeff[i];
            a->coeff[i] = a->coeff[j];
            a->coeff[j] = tmp;
        }
    }

    /* Butterfly loops */
    for (int len = 2; len <= n; len <<= 1) {
        int half = len >> 1;
        int step = n / len;
        for (int i = 0; i < n; i += len) {
            for (int j = 0; j < half; j++) {
                int64_t u = a->coeff[i + j];
                int64_t v = (a->coeff[i + j + half] * ctx->roots[j * step]) % q;
                a->coeff[i + j] = (u + v) % q;
                a->coeff[i + j + half] = (u - v + q) % q;
            }
        }
    }
    a->is_reduced = 0;
    a->norm_dirty = 1;
    return 0;
}

int ntt_inverse(NTTContext* ctx, PolyRingElement* a) {
    if (!ctx || !a || !ctx->initialized) return -1;
    if (a->n != ctx->n || a->modulus != ctx->modulus) return -2;
    int64_t q = ctx->modulus;
    int n = a->n;

    /* Bit-reversal */
    for (int i = 1, j = 0; i < n; i++) {
        int bit = n >> 1;
        for (; j & bit; bit >>= 1) { j ^= bit; }
        j ^= bit;
        if (i < j) {
            int64_t tmp = a->coeff[i];
            a->coeff[i] = a->coeff[j];
            a->coeff[j] = tmp;
        }
    }

    /* Inverse butterfly */
    for (int len = 2; len <= n; len <<= 1) {
        int half = len >> 1;
        int step = n / len;
        for (int i = 0; i < n; i += len) {
            for (int j = 0; j < half; j++) {
                int64_t u = a->coeff[i + j];
                int64_t v = a->coeff[i + j + half];
                a->coeff[i + j] = (u + v) % q;
                a->coeff[i + j + half] = ((u - v + q) % q * ctx->inv_roots[j * step]) % q;
            }
        }
    }

    /* Multiply by n^{-1} */
    for (int i = 0; i < n; i++) {
        a->coeff[i] = (a->coeff[i] * ctx->inv_n) % q;
    }
    a->is_reduced = 0;
    a->norm_dirty = 1;
    return 0;
}

int ntt_mul(NTTContext* ctx, PolyRingElement* c,
            const PolyRingElement* a, const PolyRingElement* b) {
    if (!ctx || !c || !a || !b || !ctx->initialized) return -1;
    if (c->n != a->n || a->n != b->n) return -2;

    PolyRingElement* A = ring_copy(a);
    PolyRingElement* B = ring_copy(b);
    if (!A || !B) { ring_free(A); ring_free(B); return -4; }

    ntt_forward(ctx, A);
    ntt_forward(ctx, B);

    for (int i = 0; i < a->n; i++) {
        c->coeff[i] = (A->coeff[i] * B->coeff[i]) % a->modulus;
    }

    ntt_inverse(ctx, c);
    c->is_reduced = 1;
    c->norm_dirty = 1;
    ring_free(A);
    ring_free(B);
    return 0;
}

void ntt_free(NTTContext* ctx) {
    if (!ctx) return;
    free(ctx->roots);
    free(ctx->inv_roots);
    free(ctx);
}

/* ----------------------------------------------------------------------------
 * Utilities
 * ---------------------------------------------------------------------------- */

void ring_print(const PolyRingElement* a, const char* name) {
    if (!a) { printf("%s: (null)\n", name); return; }
    printf("%s (n=%d, q=%lld): [", name, a->n, (long long)a->modulus);
    int show = (a->n > 8) ? 8 : a->n;
    for (int i = 0; i < show; i++) {
        printf("%lld%s", (long long)a->coeff[i], (i < show - 1) ? ", " : "");
    }
    if (a->n > 8) printf(", ... (%d more)", a->n - 8);
    printf("]  ||·||₂=%.2f\n", ring_norm_l2(a));
}

void dg_print(const DiscreteGaussian* dg) {
    if (!dg) { printf("DiscreteGaussian: (null)\n"); return; }
    printf("DiscreteGaussian: σ=%.3f tail=%.1f (max_sample=%d table=%d)\n",
           dg->sigma, dg->tail_bound, dg->max_sample, dg->table_size);
}
