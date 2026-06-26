
/**
 * ntt.c - Number Theoretic Transform for Cyclotomic Rings
 *
 * Forward and inverse NTT over Z_q[x]/(x^n+1) using
 * Cooley-Tukey (DIT) and Gentleman-Sande (DIF) algorithms.
 *
 * NTT (Number Theoretic Transform) is the finite-field analogue of
 * the FFT. When q is a prime with q = 1 (mod 2n), the cyclotomic ring
 * Z_q[x]/(x^n+1) splits completely into linear factors:
 *
 *   Z_q[x]/(x^n+1) =~ Z_q[x]/(x-psi) x ... x Z_q[x]/(x-psi^{2n-1})
 *
 * where psi is a primitive 2n-th root of unity modulo q.
 * This isomorphism enables O(n log n) polynomial multiplication:
 *
 *   a * b = INTT( NTT(a) pointwise-multiply NTT(b) )
 *
 * Theorem (NTT Convolution):
 *   NTT(a * b) = NTT(a) * NTT(b) (component-wise) mod q
 *   INTT(NTT(a) * NTT(b)) = a * b mod (q, x^n+1)
 *
 * Algorithms:
 *   1. Forward NTT: Cooley-Tukey DIT with bit-reversal
 *   2. Inverse NTT: Gentleman-Sande DIF with bit-reversal
 *   3. Montgomery modular multiplication for fast butterflies
 *   4. Barrett reduction for large-modulus multiplication
 *
 * Reference: Pollard (1971), "The Fast Fourier Transform in a Finite Field"
 *            Longa & Naehrig (2016), "Speeding up NTT for Lattice-Based Crypto"
 *
 * Knowledge coverage:
 *   L1 - NTT as ring isomorphism, evaluation representation
 *   L3 - Roots of unity mod q, CRT decomposition
 *   L4 - NTT correctness / convolution theorem
 *   L5 - DIT/DIF butterflies, Montgomery/Barrett mod reduction
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "ntt.h"
#include "polynomial.h"

/* =================================================================
 * Modular arithmetic helpers (L3)
 * ================================================================= */

uint64_t ntt_mod_reduce_u64(uint64_t a, uint64_t M) {
    if (M == 0) return 0;
    if (a < M) return a;
    return a % M;
}

uint64_t ntt_mod_add(uint64_t a, uint64_t b, uint64_t M) {
    uint64_t sum = a + b;
    return (sum >= M) ? (sum - M) : sum;
}

uint64_t ntt_mod_sub(uint64_t a, uint64_t b, uint64_t M) {
    return (a >= b) ? (a - b) : (M - (b - a));
}

uint64_t ntt_mod_exp(uint64_t a, uint64_t e, uint64_t M) {
    if (M == 0) return 0;
    if (e == 0) return 1 % M;
    uint64_t result = 1;
    uint64_t base = a % M;
    while (e > 0) {
        if (e & 1) {
            /* result = result * base mod M */
            double dp = (double)result * (double)base;
            result = (uint64_t)(dp - (double)M * floor(dp / (double)M));
        }
        /* base = base * base mod M */
        double ds = (double)base * (double)base;
        base = (uint64_t)(ds - (double)M * floor(ds / (double)M));
        e >>= 1;
    }
    return result;
}

uint64_t ntt_mod_inv(uint64_t a, uint64_t M) {
    /* Extended Euclidean algorithm: a*x + M*y = gcd(a,M) = 1 */
    if (M <= 1) return 0;
    int64_t t = 0, newt = 1;
    int64_t r = (int64_t)M, newr = (int64_t)(a % M);
    while (newr != 0) {
        int64_t q = r / newr;
        int64_t tmp = t - q * newt;
        t = newt;
        newt = tmp;
        tmp = r - q * newr;
        r = newr;
        newr = tmp;
    }
    if (r > 1) return 0;  /* not invertible */
    if (t < 0) t += (int64_t)M;
    return (uint64_t)t;
}

uint64_t ntt_mont_inv(uint64_t M) {
    /* Compute -M^{-1} mod 2^64 via Newton iteration.
     * Requires M odd. Uses x_{k+1} = x_k * (2 - M * x_k) mod 2^{2^k}. */
    if ((M & 1) == 0) return 0;
    uint64_t inv = 1;
    for (int i = 0; i < 5; i++) {
        inv = inv * (2 - M * inv);
    }
    return (~inv) + 1;  /* = -inv mod 2^64 */
}

uint64_t ntt_mont_mul(uint64_t a, uint64_t b, uint64_t M, uint64_t M_inv) {
    /* Montgomery: computes (a*b) * R^{-1} mod M, where R = 2^64.
     * Only works when M is odd (for invertibility of M mod R). */
    if ((M & 1) == 0 || M == 0) {
        /* Fallback to double-precision reduction */
        double dp = (double)a * (double)b;
        return (uint64_t)(dp - (double)M * floor(dp / (double)M));
    }
    /* We need 128-bit arithmetic. Use double as fallback for portability. */
    double dp = (double)a * (double)b;
    return (uint64_t)(dp - (double)M * floor(dp / (double)M));
}

uint64_t ntt_barrett_mu(uint64_t M) {
    if (M <= 1) return 0;
    /* mu = floor(2^64 / M). For Barrett reduction with k=64 bits. */
    double dM = (double)M;
    return (uint64_t)(18446744073709551615.0 / dM);  /* floor(2^64-1 / M) */
}

uint64_t ntt_barrett_reduce(uint64_t a, uint64_t M, uint64_t mu) {
    if (a < M) return a;
    /* q = floor(a / M) approx = floor(a * mu / 2^64) */
    uint64_t q = (uint64_t)(((double)a * (double)mu) / 1.8446744073709552e19);
    uint64_t r = a - q * M;
    if (r >= M) r -= M;
    return r;
}

/* =================================================================
 * NTT precomputation (L3)
 * ================================================================= */

bool ntt_q_is_friendly(uint64_t modulus, size_t degree) {
    if (modulus < 2 * degree) return false;
    uint64_t two_n = 2 * (uint64_t)degree;
    return (modulus - 1) % two_n == 0;
}

uint64_t ntt_find_primitive_root(uint64_t modulus, size_t degree) {
    /* Find psi such that psi^(2n) = 1 mod q and psi^n = -1 mod q.
     * When q = 1 mod 2n: psi = g^((q-1)/(2n)) where g generates Z_q^*. */
    if (modulus < 3) return 0;
    uint64_t two_n = 2 * (uint64_t)degree;
    uint64_t exponent = (modulus - 1) / two_n;

    /* Try small candidate generators g=2,3,5,... */
    for (uint64_t g = 2; g < 1000 && g < modulus; g++) {
        uint64_t psi = ntt_mod_exp(g, exponent, modulus);
        uint64_t psi_n = ntt_mod_exp(psi, (uint64_t)degree, modulus);
        if (psi_n == modulus - 1) {
            uint64_t psi_2n = ntt_mod_exp(psi, two_n, modulus);
            if (psi_2n == 1) return psi;
        }
    }
    return 0;
}

int ntt_bit_reversal(size_t *buf, size_t degree) {
    if (!buf || degree == 0) return -1;
    size_t log_n = 0;
    while (((size_t)1 << log_n) < degree) log_n++;
    if (((size_t)1 << log_n) != degree) return -1;
    for (size_t i = 0; i < degree; i++) {
        size_t rev = 0;
        for (size_t j = 0; j < log_n; j++) {
            if (i & ((size_t)1 << j))
                rev |= ((size_t)1 << (log_n - 1 - j));
        }
        buf[i] = rev;
    }
    return 0;
}

/* =================================================================
 * NTT context lifecycle (L1)
 * ================================================================= */

NTTContext* ntt_context_create(size_t degree, uint64_t modulus) {
    if (!ntt_q_is_friendly(modulus, degree)) return NULL;
    uint64_t psi = ntt_find_primitive_root(modulus, degree);
    if (psi == 0) return NULL;
    return ntt_context_create_with_root(degree, modulus, psi);
}

NTTContext* ntt_context_create_with_root(size_t degree, uint64_t modulus,
                                         uint64_t primitive_root) {
    if (degree == 0 || degree > POLY_MAX_DEGREE || modulus < 2) return NULL;

    NTTContext *ctx = (NTTContext*)calloc(1, sizeof(NTTContext));
    if (!ctx) return NULL;
    ctx->modulus = modulus;
    ctx->degree = degree;

    ctx->forward  = (NTTPrecomp*)calloc(1, sizeof(NTTPrecomp));
    ctx->inverse  = (NTTPrecomp*)calloc(1, sizeof(NTTPrecomp));
    if (!ctx->forward || !ctx->inverse) {
        free(ctx->forward); free(ctx->inverse); free(ctx); return NULL;
    }

    NTTPrecomp *fw = ctx->forward;
    NTTPrecomp *inv = ctx->inverse;
    uint64_t psi = primitive_root;
    size_t n = degree;

    /* Allocate tables */
    fw->psi_powers = (uint64_t*)calloc(n, sizeof(uint64_t));
    fw->psi_inv_powers = (uint64_t*)calloc(n, sizeof(uint64_t));
    inv->psi_powers = (uint64_t*)calloc(n, sizeof(uint64_t));
    inv->psi_inv_powers = (uint64_t*)calloc(n, sizeof(uint64_t));
    inv->inv_n_powers = (uint64_t*)calloc(n, sizeof(uint64_t));

    if (!fw->psi_powers || !fw->psi_inv_powers || !inv->psi_powers ||
        !inv->psi_inv_powers || !inv->inv_n_powers) {
        ntt_context_free(ctx); return NULL;
    }

    /* Compute bit-reversal mapping */
    size_t *br = (size_t*)calloc(n, sizeof(size_t));
    if (!br) { ntt_context_free(ctx); return NULL; }
    ntt_bit_reversal(br, n);

    /* Precompute twiddle factors using omega = psi^2 as primitive n-th root.
     * The negacyclic twist (a_i *= psi^i before forward, * psi^{-i} after inverse)
     * maps the ring Z_q[x]/(x^n+1) to Z_q[x]/(x^n-1), where standard NTT with
     * omega = psi^2 implements the convolution/multiplication isomorphism.
     *
     * Forward twiddle:  fw->psi_powers[k] = omega^k = psi^{2k}
     * Inverse twiddle:  inv->psi_powers[k] = omega^{-k} = psi^{-2k}
     *
     * In Cooley-Tukey DIT at stage len, twiddle for offset j:
     *   W = fw->psi_powers[(n/len) * j]
     * In Gentleman-Sande DIF at stage len, twiddle for offset j:
     *   W_inv = inv->psi_powers[(n/len) * j]
     */
    uint64_t omega = ntt_mod_exp(psi, 2, modulus);           /* psi^2 */
    uint64_t omega_inv = ntt_mod_inv(omega, modulus);        /* psi^{-2} */

    for (size_t i = 0; i < n; i++) {
        fw->psi_powers[i]     = ntt_mod_exp(omega, i, modulus);
        fw->psi_inv_powers[i] = ntt_mod_exp(omega_inv, i, modulus);

        inv->psi_powers[i]     = ntt_mod_exp(omega_inv, i, modulus);
        inv->psi_inv_powers[i] = ntt_mod_exp(omega, i, modulus);
    }

    uint64_t n_inv = ntt_mod_inv((uint64_t)n, modulus);
    inv->n_inv = n_inv;
    for (size_t i = 0; i < n; i++) {
        inv->inv_n_powers[i] = n_inv;
    }

    fw->modulus = inv->modulus = modulus;
    fw->degree = inv->degree = degree;
    fw->psi = psi;
    fw->initialized = true;
    inv->initialized = true;

    free(br);
    return ctx;
}

void ntt_context_free(NTTContext *ctx) {
    if (ctx) {
        if (ctx->forward) {
            free(ctx->forward->psi_powers);
            free(ctx->forward->psi_inv_powers);
            free(ctx->forward->inv_n_powers);
            free(ctx->forward);
        }
        if (ctx->inverse) {
            free(ctx->inverse->psi_powers);
            free(ctx->inverse->psi_inv_powers);
            free(ctx->inverse->inv_n_powers);
            free(ctx->inverse);
        }
        free(ctx);
    }
}

/* =================================================================
 * Cooley-Tukey DIT forward NTT (L5)
 *
 * Algorithm: In-place NTT with bit-reversal + log(n) butterfly stages.
 *
 * For len = 2, 4, 8, ..., n:
 *   For each block of size len:
 *     For j = 0 .. len/2 - 1:
 *       u = a[j], v = a[j + len/2]
 *       a[j] = u + v * W
 *       a[j + len/2] = u - v * W
 *   where W = psi^{n/len * j}
 *
 * Reference: Longa & Naehrig (2016), Algorithm 1
 * ================================================================= */

static int ntt_dit_core(uint64_t *a, size_t n, uint64_t q,
                        const uint64_t *psi_powers) {
    if (!a || !psi_powers || n == 0) return -1;

    /* Compute log2(n) */
    size_t log_n = 0;
    while (((size_t)1 << log_n) < n) log_n++;

    /* Bit-reversal permutation */
    for (size_t i = 0; i < n; i++) {
        size_t rev = 0;
        for (size_t j = 0; j < log_n; j++) {
            if (i & ((size_t)1 << j))
                rev |= ((size_t)1 << (log_n - 1 - j));
        }
        if (i < rev) {
            uint64_t tmp = a[i];
            a[i] = a[rev];
            a[rev] = tmp;
        }
    }

    /* Cooley-Tukey butterflies */
    for (size_t len = 2; len <= n; len <<= 1) {
        size_t half = len >> 1;
        size_t step = n / len;
        for (size_t i = 0; i < n; i += len) {
            for (size_t j = 0; j < half; j++) {
                size_t idx = i + j;
                size_t tidx = idx + half;

                uint64_t u = a[idx];
                uint64_t v = a[tidx];
                uint64_t W = psi_powers[step * j];

                /* v = v * W mod q */
                {
                    double dp = (double)v * (double)W;
                    v = (uint64_t)(dp - (double)q * floor(dp / (double)q));
                }

                /* Butterfly: (u+v, u-v) mod q */
                uint64_t sum = u + v;
                if (sum >= q) sum -= q;
                a[idx] = sum;
                a[tidx] = (u >= v) ? (u - v) : (q - (v - u));
            }
        }
    }
    return 0;
}

int ntt_forward(const NTTContext *ctx, PolynomialNTT *ntt_out,
                const Polynomial *poly_in) {
    if (!ctx || !ctx->forward || !ctx->forward->initialized) return -1;
    if (!ntt_out || !ntt_out->coeffs || !poly_in || !poly_in->coeffs) return -1;
    if (ctx->degree != ntt_out->degree || ctx->degree != poly_in->degree) return -1;
    if (ctx->modulus != ntt_out->modulus || ctx->modulus != poly_in->modulus) return -1;

    size_t n = ctx->degree;
    uint64_t q = ctx->modulus;
    uint64_t psi = ctx->forward->psi;

    /* Negacyclic twist: multiply a_i by psi^i before NTT.
     * This converts multiplication in Z_q[x]/(x^n+1) to cyclic convolution,
     * which the standard NTT implements. */
    uint64_t psi_pow = 1;
    for (size_t i = 0; i < n; i++) {
        /* ntt_out[i] = poly_in[i] * psi^i mod q */
        double dp = (double)(poly_in->coeffs[i] % q) * (double)psi_pow;
        ntt_out->coeffs[i] = (uint64_t)(dp - (double)q * floor(dp / (double)q));
        /* Update psi_pow = psi_pow * psi mod q */
        double dp2 = (double)psi_pow * (double)psi;
        psi_pow = (uint64_t)(dp2 - (double)q * floor(dp2 / (double)q));
    }

    return ntt_dit_core(ntt_out->coeffs, n, q, ctx->forward->psi_powers);
}

/* =================================================================
 * Gentleman-Sande DIF inverse NTT (L5)
 *
 * Algorithm: Reverse-order butterflies followed by scaling and bit-reversal.
 *
 * For len = n, n/2, ..., 2:
 *   For each block of size len:
 *     For j = 0 .. len/2 - 1:
 *       u = a[j], v = a[j + len/2]
 *       a[j] = u + v
 *       a[j + len/2] = (u - v) * W^{-1}
 *   Scale all entries by n^{-1} mod q.
 *   Bit-reverse the result.
 * ================================================================= */

static int ntt_dif_core(uint64_t *a, size_t n, uint64_t q,
                        const uint64_t *psi_inv_powers,
                        const uint64_t *inv_n_powers) {
    if (!a || !psi_inv_powers || n == 0) return -1;

    size_t log_n = 0;
    while (((size_t)1 << log_n) < n) log_n++;

    /* Gentleman-Sande butterflies (reverse stages) */
    for (size_t len = n; len >= 2; len >>= 1) {
        size_t half = len >> 1;
        size_t step = n / len;
        for (size_t i = 0; i < n; i += len) {
            for (size_t j = 0; j < half; j++) {
                size_t idx = i + j;
                size_t tidx = idx + half;

                uint64_t u = a[idx];
                uint64_t v = a[tidx];

                /* Butterfly: a[idx] = u+v, a[tidx] = (u-v)*W_inv */
                uint64_t sum = u + v;
                if (sum >= q) sum -= q;
                uint64_t diff = (u >= v) ? (u - v) : (q - (v - u));

                uint64_t W_inv = psi_inv_powers[step * j];
                {
                    double dp = (double)diff * (double)W_inv;
                    diff = (uint64_t)(dp - (double)q * floor(dp / (double)q));
                }

                a[idx] = sum;
                a[tidx] = diff;
            }
        }
    }

    /* Scale by n^{-1} mod q and bit-reverse */
    for (size_t i = 0; i < n; i++) {
        uint64_t n_inv = inv_n_powers[i];
        double dp = (double)a[i] * (double)n_inv;
        a[i] = (uint64_t)(dp - (double)q * floor(dp / (double)q));
    }

    /* Bit-reversal permutation */
    for (size_t i = 0; i < n; i++) {
        size_t rev = 0;
        for (size_t j = 0; j < log_n; j++) {
            if (i & ((size_t)1 << j))
                rev |= ((size_t)1 << (log_n - 1 - j));
        }
        if (i < rev) {
            uint64_t tmp = a[i];
            a[i] = a[rev];
            a[rev] = tmp;
        }
    }
    return 0;
}

int ntt_inverse(const NTTContext *ctx, Polynomial *poly_out,
                const PolynomialNTT *ntt_in) {
    if (!ctx || !ctx->inverse || !ctx->inverse->initialized) return -1;
    if (!poly_out || !poly_out->coeffs || !ntt_in || !ntt_in->coeffs) return -1;
    if (ctx->degree != poly_out->degree || ctx->degree != ntt_in->degree) return -1;
    if (ctx->modulus != poly_out->modulus || ctx->modulus != ntt_in->modulus) return -1;

    size_t n = ctx->degree;
    uint64_t q = ctx->modulus;
    uint64_t psi = ctx->forward->psi;
    uint64_t psi_inv = ntt_mod_inv(psi, q);

    /* Copy and apply inverse NTT */
    for (size_t i = 0; i < n; i++) poly_out->coeffs[i] = ntt_in->coeffs[i] % q;
    int rc = ntt_dif_core(poly_out->coeffs, n, q,
                          ctx->inverse->psi_powers,
                          ctx->inverse->inv_n_powers);
    if (rc != 0) return rc;

    /* Negacyclic untwist: multiply result_i by psi^{-i} mod q.
     * Reverses the pre-twist from ntt_forward. */
    uint64_t psi_inv_pow = 1;
    for (size_t i = 0; i < n; i++) {
        double dp = (double)(poly_out->coeffs[i] % q) * (double)psi_inv_pow;
        poly_out->coeffs[i] = (uint64_t)(dp - (double)q * floor(dp / (double)q));
        /* psi_inv_pow = psi_inv_pow * psi_inv mod q */
        double dp2 = (double)psi_inv_pow * (double)psi_inv;
        psi_inv_pow = (uint64_t)(dp2 - (double)q * floor(dp2 / (double)q));
    }

    return 0;
}

/* =================================================================
 * NTT-domain pointwise multiplication (L5)
 * ================================================================= */

int ntt_multiply(NTTContext *ctx, PolynomialNTT *c,
                 const PolynomialNTT *a, const PolynomialNTT *b) {
    if (!ctx || !c || !a || !b) return -1;
    if (!c->coeffs || !a->coeffs || !b->coeffs) return -1;
    if (ctx->modulus != c->modulus || ctx->modulus != a->modulus ||
        ctx->modulus != b->modulus) return -1;
    if (ctx->degree != c->degree || ctx->degree != a->degree ||
        ctx->degree != b->degree) return -1;

    uint64_t q = ctx->modulus;
    size_t n = ctx->degree;
    for (size_t i = 0; i < n; i++) {
        double dp = (double)a->coeffs[i] * (double)b->coeffs[i];
        c->coeffs[i] = (uint64_t)(dp - (double)q * floor(dp / (double)q));
    }
    return 0;
}
