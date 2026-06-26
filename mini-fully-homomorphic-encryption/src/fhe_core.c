/**
 * fhe_core.c ? Fully Homomorphic Encryption: Core Implementation
 *
 * Implements the fundamental operations for polynomial arithmetic over
 * R_q = Z_q[x]/(x^N+1), key generation (LWE-based), encryption, decryption,
 * and noise budget management.
 *
 * Knowledge Coverage:
 *   L1: Concrete instantiation of ciphertext, secret key, public key types
 *   L2: IND-CPA via LWE, noise budget tracking, compactness invariant
 *   L3: Polynomial ring R_q arithmetic (add, sub, mul, norms)
 *   L4: Correctness proof: Dec(sk, Enc(pk, m)) = m if noise < q/(2p)
 *   L5: KeyGen (RLWE sampling), Encrypt (LWE with error), Decrypt (dot+round)
 *
 * References:
 *   Lyubashevsky, Peikert, Regev (2013). "A Toolkit for Ring-LWE." EUROCRYPT.
 *   Gentry, Sahai, Waters (2013). "Homomorphic Encryption from LWE." CRYPTO.
 *   Arora & Barak (2009), Chapter 9.
 */

#include "fhe_core.h"
#include "fhe_math.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>

/* ============================================================================
 * L3: Polynomial Memory Management
 * ============================================================================ */

fhe_poly_t* fhe_poly_alloc(size_t N, uint64_t q) {
    fhe_poly_t *p = (fhe_poly_t*)malloc(sizeof(fhe_poly_t));
    if (!p) return NULL;
    p->N = N;
    p->q = q;
    p->coeffs = (uint64_t*)calloc(N, sizeof(uint64_t));
    if (!p->coeffs) { free(p); return NULL; }
    return p;
}

void fhe_poly_free(fhe_poly_t *p) {
    if (!p) return;
    free(p->coeffs);
    free(p);
}

void fhe_poly_zero(fhe_poly_t *p) {
    if (!p) return;
    memset(p->coeffs, 0, p->N * sizeof(uint64_t));
}

int fhe_poly_copy(fhe_poly_t *dst, const fhe_poly_t *src) {
    if (!dst || !src || dst->N != src->N) return -1;
    dst->q = src->q;
    memcpy(dst->coeffs, src->coeffs, src->N * sizeof(uint64_t));
    return 0;
}

void fhe_poly_set_coeff(fhe_poly_t *p, size_t idx, uint64_t value) {
    if (!p || idx >= p->N) return;
    p->coeffs[idx] = value % p->q;
}

uint64_t fhe_poly_get_coeff(const fhe_poly_t *p, size_t idx) {
    if (!p || idx >= p->N) return 0;
    return p->coeffs[idx];
}

/* ============================================================================
 * L3: Polynomial Arithmetic in R_q = Z_q[x]/(x^N + 1)
 * ============================================================================
 * Key identity: x^N ? -1 mod (x^N + 1), so x^{N+k} ? -x^k.
 * The ring R_q is the 2N-th cyclotomic ring; its structure enables
 * efficient NTT-based multiplication and ideal lattice security.
 */

int fhe_poly_add(fhe_poly_t *c, const fhe_poly_t *a, const fhe_poly_t *b) {
    if (!c || !a || !b) return -1;
    if (a->N != b->N || c->N != a->N || a->q != b->q) return -1;
    c->q = a->q;
    for (size_t i = 0; i < c->N; i++) {
        c->coeffs[i] = fhe_mod_add(a->coeffs[i], b->coeffs[i], c->q);
    }
    return 0;
}

int fhe_poly_sub(fhe_poly_t *c, const fhe_poly_t *a, const fhe_poly_t *b) {
    if (!c || !a || !b) return -1;
    if (a->N != b->N || c->N != a->N || a->q != b->q) return -1;
    c->q = a->q;
    for (size_t i = 0; i < c->N; i++) {
        c->coeffs[i] = fhe_mod_sub(a->coeffs[i], b->coeffs[i], c->q);
    }
    return 0;
}

/**
 * Schoolbook polynomial multiplication with negacyclic reduction.
 * For R_q = Z_q[x]/(x^N+1): x^{i+j} mod (x^N+1) = (-1)^{floor((i+j)/N)} x^{(i+j)%N}
 * Complexity: O(N^2). For N >= 256 delegates to NTT-based fhe_poly_mul_ntt.
 *
 * Knowledge: The negacyclic convolution structure of cyclotomic rings.
 * Theorem: R_q = Z_q[x]/(Phi_{2N}(x)) where Phi_{2N}(x) = x^N+1 for N = 2^k.
 */
int fhe_poly_mul(fhe_poly_t *c, const fhe_poly_t *a, const fhe_poly_t *b) {
    if (!c || !a || !b) return -1;
    if (a->N != b->N || c->N != a->N || a->q != b->q) return -1;

    size_t N = a->N;
    uint64_t q = a->q;

    if (N >= 256) {
        return fhe_poly_mul_ntt(c, a, b);
    }

    uint64_t *tmp = (uint64_t*)calloc(2 * N, sizeof(uint64_t));
    if (!tmp) return -1;

    for (size_t i = 0; i < N; i++) {
        if (a->coeffs[i] == 0) continue;
        for (size_t j = 0; j < N; j++) {
            if (b->coeffs[j] == 0) continue;
            uint64_t prod = fhe_mod_mul(a->coeffs[i], b->coeffs[j], q);
            size_t deg = i + j;
            size_t wraps = deg / N;
            size_t idx = deg % N;
            if (wraps % 2 == 1) {
                tmp[idx] = fhe_mod_sub(tmp[idx], prod, q);
            } else {
                tmp[idx] = fhe_mod_add(tmp[idx], prod, q);
            }
        }
    }

    memcpy(c->coeffs, tmp, N * sizeof(uint64_t));
    c->q = q;
    free(tmp);
    return 0;
}

void fhe_poly_add_scalar(fhe_poly_t *c, const fhe_poly_t *a, uint64_t scalar) {
    if (!c || !a) return;
    c->q = a->q;
    for (size_t i = 0; i < c->N; i++) {
        c->coeffs[i] = fhe_mod_add(a->coeffs[i], scalar, c->q);
    }
}

void fhe_poly_mul_scalar(fhe_poly_t *c, const fhe_poly_t *a, uint64_t scalar) {
    if (!c || !a) return;
    c->q = a->q;
    for (size_t i = 0; i < c->N; i++) {
        c->coeffs[i] = fhe_mod_mul(a->coeffs[i], scalar, c->q);
    }
}

/* ============================================================================
 * L3: Polynomial Norms
 * ============================================================================
 * Norms measure the "size" of ring elements for noise analysis.
 *
 * Decryption correctness (L4): ||c0 + c1*s - Delta*m||_inf < q/(2p)
 * where Delta = floor(q/p) is the scaling factor.
 */

/** Infinity norm: maximum absolute centered coefficient value */
uint64_t fhe_poly_norm_inf(const fhe_poly_t *a) {
    if (!a) return 0;
    uint64_t max_val = 0;
    for (size_t i = 0; i < a->N; i++) {
        uint64_t cent = fhe_mod_center(a->coeffs[i], a->q);
        if (cent > max_val) max_val = cent;
    }
    return max_val;
}

/** L2 norm (Euclidean) of coefficient vector */
double fhe_poly_norm_l2(const fhe_poly_t *a) {
    if (!a) return 0.0;
    double sum_sq = 0.0;
    for (size_t i = 0; i < a->N; i++) {
        double cent = (double)fhe_mod_center(a->coeffs[i], a->q);
        sum_sq += cent * cent;
    }
    return sqrt(sum_sq);
}

/**
 * Canonical embedding norm: L-infinity norm in the canonical embedding.
 * For R = Z[x]/(x^N+1): can-embedding evaluates a(x) at all primitive 2N-th roots.
 * Bound: ||a||_can <= N * ||a||_inf (worst-case bound).
 *
 * Knowledge: The canonical embedding maps ring elements to complex vectors,
 * and the expansion factor bounds how much operations amplify norm.
 */
double fhe_poly_canonical_norm(const fhe_poly_t *a) {
    if (!a) return 0.0;
    uint64_t inf_norm = fhe_poly_norm_inf(a);
    return (double)a->N * (double)inf_norm;
}

/* ============================================================================
 * L5: Ciphertext Memory Management
 * ============================================================================ */

fhe_ciphertext_t* fhe_ct_alloc(size_t N, uint64_t q) {
    fhe_ciphertext_t *ct = (fhe_ciphertext_t*)malloc(sizeof(fhe_ciphertext_t));
    if (!ct) return NULL;
    ct->c0.coeffs = (uint64_t*)calloc(N, sizeof(uint64_t));
    ct->c1.coeffs = (uint64_t*)calloc(N, sizeof(uint64_t));
    if (!ct->c0.coeffs || !ct->c1.coeffs) {
        free(ct->c0.coeffs);
        free(ct->c1.coeffs);
        free(ct);
        return NULL;
    }
    ct->c0.N = ct->c1.N = N;
    ct->c0.q = ct->c1.q = q;
    ct->Q = q;
    ct->level = 0;
    ct->noise_estimate = 0.0;
    return ct;
}

void fhe_ct_free(fhe_ciphertext_t *ct) {
    if (!ct) return;
    free(ct->c0.coeffs);
    free(ct->c1.coeffs);
    free(ct);
}

fhe_secret_key_t* fhe_sk_alloc(size_t N, uint64_t q) {
    fhe_secret_key_t *sk = (fhe_secret_key_t*)malloc(sizeof(fhe_secret_key_t));
    if (!sk) return NULL;
    sk->s.coeffs = (uint64_t*)calloc(N, sizeof(uint64_t));
    if (!sk->s.coeffs) { free(sk); return NULL; }
    sk->s.N = N;
    sk->s.q = q;
    sk->N = N;
    return sk;
}

void fhe_sk_free(fhe_secret_key_t *sk) {
    if (!sk) return;
    free(sk->s.coeffs);
    free(sk);
}

fhe_public_key_t* fhe_pk_alloc(size_t N, uint64_t q) {
    fhe_public_key_t *pk = (fhe_public_key_t*)malloc(sizeof(fhe_public_key_t));
    if (!pk) return NULL;
    pk->a.coeffs = (uint64_t*)calloc(N, sizeof(uint64_t));
    pk->b.coeffs = (uint64_t*)calloc(N, sizeof(uint64_t));
    if (!pk->a.coeffs || !pk->b.coeffs) {
        free(pk->a.coeffs); free(pk->b.coeffs); free(pk); return NULL;
    }
    pk->a.N = pk->b.N = N;
    pk->a.q = pk->b.q = q;
    pk->N = N;
    pk->q = q;
    pk->p = FHE_DEFAULT_P;
    return pk;
}

void fhe_pk_free(fhe_public_key_t *pk) {
    if (!pk) return;
    free(pk->a.coeffs);
    free(pk->b.coeffs);
    free(pk);
}

fhe_eval_key_t* fhe_ek_alloc(size_t N, uint64_t q, size_t num_ksk) {
    fhe_eval_key_t *ek = (fhe_eval_key_t*)malloc(sizeof(fhe_eval_key_t));
    if (!ek) return NULL;
    ek->ksk0 = (fhe_poly_t*)malloc(num_ksk * sizeof(fhe_poly_t));
    ek->ksk1 = (fhe_poly_t*)malloc(num_ksk * sizeof(fhe_poly_t));
    if (!ek->ksk0 || !ek->ksk1) {
        free(ek->ksk0); free(ek->ksk1); free(ek); return NULL;
    }
    for (size_t i = 0; i < num_ksk; i++) {
        ek->ksk0[i].coeffs = (uint64_t*)calloc(N, sizeof(uint64_t));
        ek->ksk1[i].coeffs = (uint64_t*)calloc(N, sizeof(uint64_t));
        if (!ek->ksk0[i].coeffs || !ek->ksk1[i].coeffs) {
            for (size_t j = 0; j <= i; j++) {
                free(ek->ksk0[j].coeffs);
                free(ek->ksk1[j].coeffs);
            }
            free(ek->ksk0); free(ek->ksk1); free(ek);
            return NULL;
        }
        ek->ksk0[i].N = ek->ksk1[i].N = N;
        ek->ksk0[i].q = ek->ksk1[i].q = q;
    }
    ek->num_ksk = num_ksk;
    ek->N = N;
    ek->q = q;
    ek->p = FHE_DEFAULT_P;
    return ek;
}

void fhe_ek_free(fhe_eval_key_t *ek) {
    if (!ek) return;
    for (size_t i = 0; i < ek->num_ksk; i++) {
        free(ek->ksk0[i].coeffs);
        free(ek->ksk1[i].coeffs);
    }
    free(ek->ksk0);
    free(ek->ksk1);
    free(ek);
}

/* ============================================================================
 * L5: Parameter Selection
 * ============================================================================
 * fhe_params_init maps (lambda, L) -> (N, q, sigma).
 *
 * Knowledge: Security of RLWE depends on N (ring dimension), q (modulus size),
 * and sigma (error width). The LWE estimator (Albrecht et al. 2015) provides
 * concrete parameter recommendations.
 *
 * Heuristic: lambda ~ 1.8 * sqrt(N * log2(q) / log2(sigma))
 * For ternary secrets with sigma=3.2: N ~ 150 * lambda gives conservative margin.
 */
fhe_params_t fhe_params_init(size_t lambda, size_t L) {
    fhe_params_t params;
    params.N = 1024;
    if (lambda >= 192) params.N = 8192;
    else if (lambda >= 128) params.N = 4096;
    else if (lambda >= 80)  params.N = 1024;

    params.q = 0x3FFFFFFF00000001ULL;  /* NTT-friendly: q = 1 mod 2N up to N=1024 */
    if (params.N >= 4096) {
        params.q = 0xFFFFFFFF00000001ULL;  /* larger NTT prime for big rings */
    }

    params.p = FHE_DEFAULT_P;
    params.sigma = FHE_DEFAULT_SIGMA;
    params.L = L;
    params.lambda = lambda;

    params.ell = 0;
    uint64_t tmp = params.q;
    while (tmp > 0) { params.ell++; tmp >>= 1; }

    return params;
}

/* ============================================================================
 * L5: Key Generation -- Ring-LWE Instantiation
 * ============================================================================
 * Theorem (RLWE Hardness, LPR 2013):
 *   For appropriate (N, q, chi), (a, a*s + e) is computationally
 *   indistinguishable from uniform under worst-case hardness of
 *   approx-SVP on ideal lattices in the cyclotomic ring.
 *
 * KeyGen:
 *   1. Sample s <- chi^n (ternary {-1,0,1})
 *   2. Sample a <- U(R_q)
 *   3. Sample e <- D_{Z,sigma}
 *   4. b = -a*s + p*e (mod q)
 *   5. pk = (a, b), sk = s
 *
 * Eval key: encryptions of s^2 under s for relinearization.
 */
int fhe_keygen(fhe_public_key_t *pk, fhe_secret_key_t *sk,
               fhe_eval_key_t *ek, const fhe_params_t *params) {
    if (!pk || !sk || !ek || !params) return -1;
    if (params->N == 0 || params->q == 0) return -1;

    size_t N = params->N;
    uint64_t q = params->q;
    static int seeded = 0;
    if (!seeded) { srand((unsigned)time(NULL)); seeded = 1; }

    /* 1. Sample secret key s as ternary polynomial */
    fhe_poly_sample_ternary(&sk->s, 1);
    sk->N = N;

    /* 2. Sample uniform public a */
    fhe_poly_sample_uniform(&pk->a);
    pk->a.q = q;

    /* 3. Sample error e from discrete Gaussian */
    fhe_poly_t *e = fhe_poly_alloc(N, q);
    if (!e) return -1;
    fhe_poly_sample_gaussian(e, params->sigma);

    /* 4. Compute b = -a*s + p*e (mod q) */
    fhe_poly_t *tmp = fhe_poly_alloc(N, q);
    if (!tmp) { fhe_poly_free(e); return -1; }
    fhe_poly_mul(tmp, &pk->a, &sk->s);
    for (size_t i = 0; i < N; i++) {
        pk->b.coeffs[i] = fhe_mod_sub(0, tmp->coeffs[i], q);
    }
    for (size_t i = 0; i < N; i++) {
        uint64_t pe = fhe_mod_mul(params->p, e->coeffs[i], q);
        pk->b.coeffs[i] = fhe_mod_add(pk->b.coeffs[i], pe, q);
    }
    pk->b.q = q;
    pk->N = N;
    pk->q = q;
    pk->p = params->p;

    /* 5. Generate evaluation key: encryptions of s^2 under s */
    fhe_poly_t *s2 = fhe_poly_alloc(N, q);
    if (!s2) { fhe_poly_free(tmp); fhe_poly_free(e); return -1; }
    fhe_poly_mul(s2, &sk->s, &sk->s);

    uint64_t base = 1ULL << (params->ell / ek->num_ksk);
    if (base < 2) base = 2;

    for (size_t i = 0; i < ek->num_ksk; i++) {
        fhe_poly_sample_uniform(&ek->ksk0[i]);
        ek->ksk0[i].q = q;

        fhe_poly_t *digit = fhe_poly_alloc(N, q);
        if (!digit) {
            fhe_poly_free(s2); fhe_poly_free(tmp); fhe_poly_free(e);
            return -1;
        }
        uint64_t pow_base = 1;
        for (size_t k = 0; k < i; k++) {
            if (pow_base > q / base) break;
            pow_base *= base;
        }
        for (size_t j = 0; j < N; j++) {
            digit->coeffs[j] = (s2->coeffs[j] / pow_base) % base;
        }
        digit->q = q;

        fhe_poly_mul(tmp, &ek->ksk0[i], &sk->s);
        for (size_t j = 0; j < N; j++) {
            ek->ksk1[i].coeffs[j] = fhe_mod_sub(0, tmp->coeffs[j], q);
        }
        fhe_poly_t *ei = fhe_poly_alloc(N, q);
        if (!ei) {
            fhe_poly_free(digit); fhe_poly_free(s2);
            fhe_poly_free(tmp); fhe_poly_free(e);
            return -1;
        }
        fhe_poly_sample_gaussian(ei, params->sigma);
        for (size_t j = 0; j < N; j++) {
            uint64_t pe = fhe_mod_mul(params->p, ei->coeffs[j], q);
            ek->ksk1[i].coeffs[j] = fhe_mod_add(ek->ksk1[i].coeffs[j], pe, q);
            ek->ksk1[i].coeffs[j] = fhe_mod_add(ek->ksk1[i].coeffs[j],
                                                  digit->coeffs[j], q);
        }
        fhe_poly_free(ei);
        fhe_poly_free(digit);
    }

    fhe_poly_free(s2);
    fhe_poly_free(tmp);
    fhe_poly_free(e);
    return 0;
}

/* ============================================================================
 * L5: Encryption -- Ring-LWE Public-Key Encryption
 * ============================================================================
 * Encrypt(pk, m):
 *   1. u <- chi^n (randomness)
 *   2. e0, e1 <- D_{Z,sigma} (fresh noise)
 *   3. c0 = a*u + p*e0 + Delta*m (mod q)
 *   4. c1 = b*u + p*e1 (mod q)
 *   5. ct = (c0, c1)
 *
 * Delta = floor(q/p) is the scaling factor separating message from noise.
 * IND-CPA security: u and (e0, e1) make each encryption fresh.
 */
int fhe_encrypt(fhe_ciphertext_t *ct, const fhe_plaintext_t *m,
                const fhe_public_key_t *pk, const fhe_params_t *params) {
    if (!ct || !m || !pk || !params) return -1;

    size_t N = params->N;
    uint64_t q = params->q;
    uint64_t delta = q / params->p;

    /* Randomness u */
    fhe_poly_t *u = fhe_poly_alloc(N, q);
    if (!u) return -1;
    fhe_poly_sample_ternary(u, 1);

    /* Noise */
    fhe_poly_t *e0 = fhe_poly_alloc(N, q);
    fhe_poly_t *e1 = fhe_poly_alloc(N, q);
    if (!e0 || !e1) {
        fhe_poly_free(u); fhe_poly_free(e0); fhe_poly_free(e1); return -1;
    }
    fhe_poly_sample_gaussian(e0, params->sigma);
    fhe_poly_sample_gaussian(e1, params->sigma);

    /* c0 = b*u + p*e0 + Delta*m  (using b = -(a*s + p*ek) for correctness) */
    fhe_poly_t *tmp = fhe_poly_alloc(N, q);
    if (!tmp) {
        fhe_poly_free(u); fhe_poly_free(e0); fhe_poly_free(e1); return -1;
    }
    fhe_poly_mul(tmp, &pk->b, u);
    for (size_t i = 0; i < N; i++) {
        ct->c0.coeffs[i] = tmp->coeffs[i];
        uint64_t pe = fhe_mod_mul(params->p, e0->coeffs[i], q);
        ct->c0.coeffs[i] = fhe_mod_add(ct->c0.coeffs[i], pe, q);
        uint64_t dm = fhe_mod_mul(delta, m->mx.coeffs[i], q);
        ct->c0.coeffs[i] = fhe_mod_add(ct->c0.coeffs[i], dm, q);
    }

    /* c1 = a*u + p*e1 */
    fhe_poly_mul(tmp, &pk->a, u);
    for (size_t i = 0; i < N; i++) {
        ct->c1.coeffs[i] = tmp->coeffs[i];
        uint64_t pe = fhe_mod_mul(params->p, e1->coeffs[i], q);
        ct->c1.coeffs[i] = fhe_mod_add(ct->c1.coeffs[i], pe, q);
    }
    ct->c0.q = ct->c1.q = q;
    ct->Q = q;
    ct->level = (int)params->L;
    ct->noise_estimate = params->sigma * sqrt(2.0 * (double)N);

    fhe_poly_free(tmp);
    fhe_poly_free(u);
    fhe_poly_free(e0);
    fhe_poly_free(e1);
    return 0;
}

/* ============================================================================
 * L5: Decryption -- Ring-LWE
 * ============================================================================
 * Decrypt(sk, ct):
 *   1. z = c0 + c1*s (mod q)
 *   2. m = round(z * p / q) mod p
 *
 * Correctness (L4):
 *   c0 + c1*s = (a*u + p*e0 + Delta*m) + (b*u + p*e1)*s
 *   Since b = -a*s + p*ek (keygen noise):
 *   c0 + c1*s = a*u + p*e0 + Delta*m + (-a*s*u + p*ek*u + p*e1)*s
 *   The non-message terms are small (bounded by sigma-polynomial),
 *   so rounding recovers m when noise < q/(2p).
 */
int fhe_decrypt(fhe_plaintext_t *m, const fhe_ciphertext_t *ct,
                const fhe_secret_key_t *sk, const fhe_params_t *params) {
    if (!m || !ct || !sk || !params) return -1;

    size_t N = params->N;
    uint64_t q = params->q;
    uint64_t p = params->p;

    fhe_poly_t *c1s = fhe_poly_alloc(N, q);
    if (!c1s) return -1;
    fhe_poly_mul(c1s, &ct->c1, &sk->s);

    for (size_t i = 0; i < N; i++) {
        uint64_t z = fhe_mod_add(ct->c0.coeffs[i], c1s->coeffs[i], q);
        int64_t z_cent;
        if (z > q / 2) z_cent = (int64_t)z - (int64_t)q;
        else z_cent = (int64_t)z;
        /* Round z_cent * p / q to nearest integer, with correct negative handling */
        int64_t delta = (int64_t)(q / p);
        int64_t m_val;
        if (z_cent >= 0) {
            m_val = (z_cent + delta / 2) / delta;
        } else {
            /* For negative: round away from zero by subtracting half-delta */
            m_val = (z_cent - delta / 2) / delta;
        }
        m_val = ((m_val % (int64_t)p) + (int64_t)p) % (int64_t)p;
        m->mx.coeffs[i] = (uint64_t)m_val;
    }
    m->mx.q = p;
    m->mx.N = N;
    m->scale = 1.0;
    m->is_complex = 0;

    fhe_poly_free(c1s);
    return 0;
}

/* ============================================================================
 * L5: Noise Estimation
 * ============================================================================
 * Measure the actual noise: distance from decryption intermediate to
 * nearest valid plaintext encoding.
 */
double fhe_estimate_noise(const fhe_ciphertext_t *ct,
                          const fhe_secret_key_t *sk) {
    if (!ct || !sk) return 0.0;

    size_t N = ct->c0.N;
    uint64_t q = ct->c0.q;

    fhe_poly_t *c1s = fhe_poly_alloc(N, q);
    if (!c1s) return -1.0;
    fhe_poly_mul(c1s, &ct->c1, &sk->s);

    double max_noise = 0.0;
    for (size_t i = 0; i < N; i++) {
        uint64_t z = fhe_mod_add(ct->c0.coeffs[i], c1s->coeffs[i], q);
        int64_t z_cent;
        if (z > q / 2) z_cent = (int64_t)z - (int64_t)q;
        else z_cent = (int64_t)z;
        int64_t delta = (int64_t)(q / FHE_DEFAULT_P);
        if (delta == 0) delta = 1;
        int64_t nearest = ((z_cent + delta/2) / delta) * delta;
        double noise_i = fabs((double)(z_cent - nearest));
        if (noise_i > max_noise) max_noise = noise_i;
    }

    fhe_poly_free(c1s);
    return max_noise;
}

int fhe_can_decrypt(const fhe_ciphertext_t *ct) {
    if (!ct) return 0;
    double noise_bound = (double)ct->Q / (2.0 * (double)FHE_DEFAULT_P);
    return (ct->noise_estimate < noise_bound) ? 1 : 0;
}

/* ============================================================================
 * L2: Noise Budget Management
 * ============================================================================
 * The noise budget tracks remaining homomorphic capacity.
 * Each addition consumes ~0.5 bits; each multiplication consumes
 * ~log2(N)+1 bits due to the expanded ciphertext product.
 *
 * This is the fundamental efficiency metric of leveled FHE schemes.
 * Bootstrapping (fhe_bootstrapping.c) resets the budget to enable
 * unbounded computation.
 */
fhe_noise_budget_t fhe_noise_budget_init(const fhe_params_t *params) {
    fhe_noise_budget_t budget;
    double q_over_sigma = (double)params->q / params->sigma;
    budget.total_budget = log2(q_over_sigma) - log2((double)params->p);
    budget.remaining_budget = budget.total_budget;
    budget.growth_add = 0.5;
    budget.growth_mul = log2((double)params->N) + 1.0;
    budget.ops_add_count = 0;
    budget.ops_mul_count = 0;
    return budget;
}

void fhe_noise_budget_update_add(fhe_noise_budget_t *budget) {
    if (!budget) return;
    budget->remaining_budget -= budget->growth_add;
    budget->ops_add_count++;
}

void fhe_noise_budget_update_mul(fhe_noise_budget_t *budget) {
    if (!budget) return;
    budget->remaining_budget -= budget->growth_mul;
    budget->ops_mul_count++;
}
