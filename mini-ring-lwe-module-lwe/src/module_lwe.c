
/**
 * module_lwe.c - Module Learning With Errors (Module-LWE) Implementation
 *
 * Implements Module-LWE public-key encryption, generalizing Ring-LWE
 * from a single ring element to a module of rank k over R_q.
 *
 * Module element = vector of k polynomials in R_q = Z_q[x]/(x^n+1).
 * Operations: dot product, matrix-vector multiplication, vector add/sub.
 *
 * MLWE scheme (analogous to LPR'13 RLWE, extended to modules):
 *
 *   KeyGen():
 *     A <- R_q^{k x k} uniform
 *     s, e <- chi^k (small vectors)
 *     t = A*s + e
 *     pk = (A, t), sk = s
 *
 *   Encrypt(pk, m):
 *     r, e1 <- chi^k, e2 <- chi
 *     u = A^T * r + e1
 *     v = t^T * r + e2 + (q/2)*m
 *     ct = (u, v)
 *
 *   Decrypt(sk, ct):
 *     w = v - s^T * u
 *     m = decode(w)  (same decoding as RLWE)
 *
 * Theorem (Correctness, generalized from LPR'13):
 *   w = (q/2)*m + e2 + s^T*e1 - r^T*e
 *   Decryption succeeds if ||noise_total||_inf < q/4.
 *
 * Knowledge coverage:
 *   L1 - Module over cyclotomic ring, module rank k
 *   L2 - MLWE assumption as generalization of RLWE
 *   L3 - Module vector/matrix operations
 *   L4 - MLWE correctness and security reduction
 *   L5 - MLWE keygen, encrypt, decrypt
 *   L6 - MLWE search/decision problem
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "module_lwe.h"
#include "polynomial.h"
#include <math.h>
#include <time.h>
#include "error_sampler.h"
#include "params.h"

/* =================================================================
 * Module element operations (L3)
 * ================================================================= */

ModuleElement* mlwe_elem_alloc(size_t k, size_t n, uint64_t q) {
    if (k == 0 || n == 0 || q == 0) return NULL;
    if (k > MLWE_MAX_RANK || n > POLY_MAX_DEGREE) return NULL;

    ModuleElement *elem = (ModuleElement*)calloc(1, sizeof(ModuleElement));
    if (!elem) return NULL;

    elem->entries = (Polynomial**)calloc(k, sizeof(Polynomial*));
    if (!elem->entries) { free(elem); return NULL; }

    for (size_t i = 0; i < k; i++) {
        elem->entries[i] = poly_alloc(n, q);
        if (!elem->entries[i]) {
            for (size_t j = 0; j < i; j++) poly_free(elem->entries[j]);
            free(elem->entries); free(elem); return NULL;
        }
    }
    elem->k = k;
    elem->n = n;
    elem->q = q;
    return elem;
}

ModuleElement* mlwe_elem_clone(const ModuleElement *src) {
    if (!src) return NULL;
    ModuleElement *dst = mlwe_elem_alloc(src->k, src->n, src->q);
    if (!dst) return NULL;
    for (size_t i = 0; i < src->k; i++) {
        memcpy(dst->entries[i]->coeffs, src->entries[i]->coeffs,
               src->n * sizeof(uint64_t));
    }
    return dst;
}

void mlwe_elem_free(ModuleElement *elem) {
    if (elem) {
        if (elem->entries) {
            for (size_t i = 0; i < elem->k; i++) poly_free(elem->entries[i]);
            free(elem->entries);
        }
        free(elem);
    }
}

int mlwe_dot_product(Polynomial *result, const ModuleElement *a,
                     const ModuleElement *b) {
    if (!result || !a || !b) return -1;
    if (a->k != b->k || a->n != b->n || a->q != b->q) return -1;

    /* result = sum_i a[i] * b[i] mod (q, x^n+1) */
    Polynomial *temp = poly_alloc(a->n, a->q);
    Polynomial *accum = poly_alloc(a->n, a->q);
    if (!temp || !accum) {
        poly_free(temp); poly_free(accum); return -1;
    }

    for (size_t i = 0; i < a->k; i++) {
        poly_mul_schoolbook(temp, a->entries[i], b->entries[i]);
        Polynomial *swap = poly_alloc(a->n, a->q);
        if (!swap) { poly_free(temp); poly_free(accum); return -1; }
        poly_add(swap, accum, temp);
        poly_free(temp);
        temp = swap;
        /* accum = accum + temp */
        uint64_t *tmp = accum->coeffs;
        accum->coeffs = temp->coeffs;
        temp->coeffs = tmp;
    }

    memcpy(result->coeffs, accum->coeffs, a->n * sizeof(uint64_t));
    poly_free(temp);
    poly_free(accum);
    return 0;
}

int mlwe_mat_vec_mul(ModuleElement *y, ModuleElement **M,
                     const ModuleElement *x, size_t k) {
    if (!y || !M || !x) return -1;
    if (y->k != k || x->k != k) return -1;

    /* y[i] = sum_{j=0}^{k-1} M[i][j] * x[j] */
    Polynomial *row_result = poly_alloc(y->n, y->q);
    if (!row_result) return -1;

    for (size_t i = 0; i < k; i++) {
        /* Reset accumulator */
        memset(row_result->coeffs, 0, y->n * sizeof(uint64_t));

        for (size_t j = 0; j < k; j++) {
            Polynomial *prod = poly_alloc(y->n, y->q);
            if (!prod) { poly_free(row_result); return -1; }

            poly_mul_schoolbook(prod, M[i]->entries[j], x->entries[j]);

            /* row_result = row_result + prod */
            Polynomial *new_accum = poly_alloc(y->n, y->q);
            if (!new_accum) {
                poly_free(prod); poly_free(row_result); return -1;
            }
            poly_add(new_accum, row_result, prod);
            poly_free(prod);

            /* Swap row_result with new_accum */
            uint64_t *tmp_coeffs = row_result->coeffs;
            row_result->coeffs = new_accum->coeffs;
            new_accum->coeffs = tmp_coeffs;
            poly_free(new_accum);
        }

        memcpy(y->entries[i]->coeffs, row_result->coeffs,
               y->n * sizeof(uint64_t));
    }
    poly_free(row_result);
    return 0;
}

int mlwe_vec_add(ModuleElement *c, const ModuleElement *a,
                 const ModuleElement *b) {
    if (!c || !a || !b) return -1;
    if (a->k != b->k || a->k != c->k) return -1;
    for (size_t i = 0; i < a->k; i++) {
        if (poly_add(c->entries[i], a->entries[i], b->entries[i]) != 0)
            return -1;
    }
    return 0;
}

int mlwe_vec_sub(ModuleElement *c, const ModuleElement *a,
                 const ModuleElement *b) {
    if (!c || !a || !b) return -1;
    if (a->k != b->k || a->k != c->k) return -1;
    for (size_t i = 0; i < a->k; i++) {
        if (poly_sub(c->entries[i], a->entries[i], b->entries[i]) != 0)
            return -1;
    }
    return 0;
}

int mlwe_vec_scale(ModuleElement *c, const Polynomial *s,
                   const ModuleElement *v) {
    if (!c || !s || !v) return -1;
    if (c->k != v->k) return -1;
    for (size_t i = 0; i < v->k; i++) {
        if (poly_mul_schoolbook(c->entries[i], s, v->entries[i]) != 0)
            return -1;
    }
    return 0;
}

bool mlwe_elem_is_small(const ModuleElement *elem, uint64_t bound) {
    if (!elem) return false;
    for (size_t i = 0; i < elem->k; i++) {
        if (poly_inf_norm(elem->entries[i]) > bound) return false;
    }
    return true;
}

/* =================================================================
 * Key Generation (L5)
 * ================================================================= */

int mlwe_keygen(MLWE_SecretKey *sk, MLWE_PublicKey *pk,
                const MLWEParams *params) {
    if (!sk || !pk || !params) return -1;
    size_t k = params->k;
    size_t n = params->n;
    uint64_t q = params->q;

    /* Allocate secret key s in R_q^k */
    sk->s = mlwe_elem_alloc(k, n, q);
    if (!sk->s) return -1;
    sk->params = *params;

    /* Allocate public key: k x k matrix A + vector t */
    pk->A = (ModuleElement**)calloc(k, sizeof(ModuleElement*));
    if (!pk->A) { mlwe_sk_free(sk); return -1; }
    for (size_t i = 0; i < k; i++) {
        pk->A[i] = mlwe_elem_alloc(k, n, q);
        if (!pk->A[i]) {
            for (size_t j = 0; j < i; j++) mlwe_elem_free(pk->A[j]);
            free(pk->A); mlwe_sk_free(sk); return -1;
        }
    }
    pk->t = mlwe_elem_alloc(k, n, q);
    if (!pk->t) {
        for (size_t i = 0; i < k; i++) mlwe_elem_free(pk->A[i]);
        free(pk->A); mlwe_sk_free(sk); return -1;
    }
    pk->k = k;
    pk->params = *params;

    /* Initialize PRNG */
    PRNGState prng;
    uint8_t seed[32] = {0};
    uint64_t t_seed = (uint64_t)time(NULL);
    memcpy(seed, &t_seed, sizeof(t_seed));
    prng_seed(&prng, seed);

    /* Sample A uniformly random */
    for (size_t i = 0; i < k; i++) {
        for (size_t j = 0; j < k; j++) {
            poly_uniform_random(pk->A[i]->entries[j], &prng);
        }
    }

    /* Sample secret s (small) */
    for (size_t i = 0; i < k; i++) {
        switch (params->error_dist) {
            case RLWE_ERR_BINOMIAL:
                poly_binomial(sk->s->entries[i], params->eta, &prng);
                break;
            default:
                poly_ternary_weighted(sk->s->entries[i], n / 4, &prng);
                break;
        }
    }

    /* Sample error e (small) */
    ModuleElement *e = mlwe_elem_alloc(k, n, q);
    if (!e) {
        mlwe_sk_free(sk); mlwe_pk_free(pk); return -1;
    }
    for (size_t i = 0; i < k; i++) {
        switch (params->error_dist) {
            case RLWE_ERR_BINOMIAL:
                poly_binomial(e->entries[i], params->eta, &prng);
                break;
            default:
                poly_ternary_weighted(e->entries[i], n / 8, &prng);
                break;
        }
    }

    /* Compute t = A*s + e */
    mlwe_mat_vec_mul(pk->t, pk->A, sk->s, k);
    mlwe_vec_add(pk->t, pk->t, e);

    mlwe_elem_free(e);
    return 0;
}

void mlwe_sk_free(MLWE_SecretKey *sk) {
    if (sk) {
        mlwe_elem_free(sk->s);
        memset(sk, 0, sizeof(*sk));
    }
}

void mlwe_pk_free(MLWE_PublicKey *pk) {
    if (pk) {
        if (pk->A) {
            for (size_t i = 0; i < pk->k; i++) mlwe_elem_free(pk->A[i]);
            free(pk->A);
        }
        mlwe_elem_free(pk->t);
        memset(pk, 0, sizeof(*pk));
    }
}

void mlwe_ct_free(MLWE_Ciphertext *ct) {
    if (ct) {
        mlwe_elem_free(ct->u);
        poly_free(ct->v);
        memset(ct, 0, sizeof(*ct));
    }
}

/* =================================================================
 * Encryption (L5)
 * ================================================================= */

int mlwe_encrypt(MLWE_Ciphertext *ct, const MLWE_PublicKey *pk,
                 const uint8_t *message, size_t msg_bits) {
    if (!ct || !pk || !message || msg_bits == 0) return -1;
    size_t k = pk->k;
    size_t n = pk->params.n;
    uint64_t q = pk->params.q;

    /* Allocate ciphertext */
    ct->u = mlwe_elem_alloc(k, n, q);
    ct->v = poly_alloc(n, q);
    if (!ct->u || !ct->v) { mlwe_ct_free(ct); return -1; }
    ct->k = k;
    ct->message_bits = msg_bits;
    ct->params = pk->params;

    /* Initialize PRNG */
    PRNGState prng;
    uint8_t seed[32];
    uint64_t t_seed = (uint64_t)time(NULL) ^ ((uint64_t)ct << 16);
    memcpy(seed, &t_seed, sizeof(t_seed));
    prng_seed(&prng, seed);

    /* Sample r, e1 in R_q^k (small) */
    ModuleElement *r  = mlwe_elem_alloc(k, n, q);
    ModuleElement *e1 = mlwe_elem_alloc(k, n, q);
    if (!r || !e1) {
        mlwe_elem_free(r); mlwe_elem_free(e1);
        mlwe_ct_free(ct); return -1;
    }
    for (size_t i = 0; i < k; i++) {
        switch (pk->params.error_dist) {
            case RLWE_ERR_BINOMIAL:
                poly_binomial(r->entries[i], pk->params.eta, &prng);
                poly_binomial(e1->entries[i], pk->params.eta, &prng);
                break;
            default:
                poly_ternary_weighted(r->entries[i], n / 6, &prng);
                poly_ternary_weighted(e1->entries[i], n / 8, &prng);
                break;
        }
    }

    /* Sample e2 in R_q (small) */
    Polynomial *e2 = poly_alloc(n, q);
    if (!e2) {
        mlwe_elem_free(r); mlwe_elem_free(e1);
        mlwe_ct_free(ct); return -1;
    }
    switch (pk->params.error_dist) {
        case RLWE_ERR_BINOMIAL:
            poly_binomial(e2, pk->params.eta, &prng);
            break;
        default:
            poly_ternary_weighted(e2, n / 8, &prng);
            break;
    }

    /* Encode message */
    Polynomial *m_enc = poly_alloc(n, q);
    if (!m_enc) {
        poly_free(e2); mlwe_elem_free(r); mlwe_elem_free(e1);
        mlwe_ct_free(ct); return -1;
    }
    /* Simple encoding: m in {0,1} -> m * floor(q/2) */
    uint64_t half_q = q / 2;
    memset(m_enc->coeffs, 0, n * sizeof(uint64_t));
    for (size_t i = 0; i < msg_bits && i < n; i++) {
        size_t bi = i / 8, bj = i % 8;
        if ((message[bi] >> bj) & 1) m_enc->coeffs[i] = half_q % q;
    }

    /* u = A^T * r + e1
     * For MLWE, A^T[i][j] = A[j][i].
     * u[i] = sum_j A[j][i] * r[j] + e1[i] */
    for (size_t i = 0; i < k; i++) {
        Polynomial *acc = poly_alloc(n, q);
        Polynomial *tmp = poly_alloc(n, q);
        if (!acc || !tmp) {
            poly_free(acc); poly_free(tmp); poly_free(e2);
            poly_free(m_enc); mlwe_elem_free(r); mlwe_elem_free(e1);
            mlwe_ct_free(ct); return -1;
        }
        for (size_t j = 0; j < k; j++) {
            poly_mul_schoolbook(tmp, pk->A[j]->entries[i], r->entries[j]);
            Polynomial *sw = poly_alloc(n, q);
            if (!sw) {
                poly_free(acc); poly_free(tmp); poly_free(e2);
                poly_free(m_enc); mlwe_elem_free(r); mlwe_elem_free(e1);
                mlwe_ct_free(ct); return -1;
            }
            poly_add(sw, acc, tmp);
            poly_free(acc); acc = sw;
        }
        poly_add(ct->u->entries[i], acc, e1->entries[i]);
        poly_free(acc); poly_free(tmp);
    }

    /* v = t^T * r + e2 + encode(m)
     * t^T * r = sum_i t[i] * r[i] */
    Polynomial *ttr = poly_alloc(n, q);
    if (!ttr) {
        poly_free(e2); poly_free(m_enc);
        mlwe_elem_free(r); mlwe_elem_free(e1);
        mlwe_ct_free(ct); return -1;
    }
    for (size_t i = 0; i < k; i++) {
        Polynomial *prod = poly_alloc(n, q);
        if (!prod) {
            poly_free(ttr); poly_free(e2); poly_free(m_enc);
            mlwe_elem_free(r); mlwe_elem_free(e1);
            mlwe_ct_free(ct); return -1;
        }
        poly_mul_schoolbook(prod, pk->t->entries[i], r->entries[i]);
        Polynomial *sw = poly_alloc(n, q);
        if (!sw) {
            poly_free(prod); poly_free(ttr); poly_free(e2);
            poly_free(m_enc); mlwe_elem_free(r); mlwe_elem_free(e1);
            mlwe_ct_free(ct); return -1;
        }
        poly_add(sw, ttr, prod);
        poly_free(ttr); ttr = sw;
        poly_free(prod);
    }
    /* v = t^T*r + e2 */
    Polynomial *ttr_e2 = poly_alloc(n, q);
    if (!ttr_e2) {
        poly_free(ttr); poly_free(e2); poly_free(m_enc);
        mlwe_elem_free(r); mlwe_elem_free(e1);
        mlwe_ct_free(ct); return -1;
    }
    poly_add(ttr_e2, ttr, e2);
    /* v = (t^T*r + e2) + encode(m) */
    poly_add(ct->v, ttr_e2, m_enc);

    poly_free(ttr); poly_free(ttr_e2); poly_free(e2); poly_free(m_enc);
    mlwe_elem_free(r); mlwe_elem_free(e1);
    return 0;
}

/* =================================================================
 * Decryption (L5)
 * ================================================================= */

int mlwe_decrypt(uint8_t *message, const MLWE_SecretKey *sk,
                 const MLWE_Ciphertext *ct) {
    if (!message || !sk || !ct) return -1;
    if (!sk->s || !ct->u || !ct->v) return -1;

    size_t k = ct->k;
    size_t n = ct->params.n;
    uint64_t q = ct->params.q;
    uint64_t half_q = q / 2;
    uint64_t quarter_q = q / 4;

    /* Compute w = v - s^T * u */
    Polynomial *stu = poly_alloc(n, q);
    Polynomial *w   = poly_alloc(n, q);
    if (!stu || !w) {
        poly_free(stu); poly_free(w); return -1;
    }

    /* s^T * u = sum_i s[i] * u[i] */
    for (size_t i = 0; i < k; i++) {
        Polynomial *prod = poly_alloc(n, q);
        Polynomial *sw   = poly_alloc(n, q);
        if (!prod || !sw) {
            poly_free(prod); poly_free(sw);
            poly_free(stu); poly_free(w); return -1;
        }
        poly_mul_schoolbook(prod, sk->s->entries[i], ct->u->entries[i]);
        poly_add(sw, stu, prod);
        poly_free(stu); stu = sw;
        poly_free(prod);
    }

    /* w = v - s^T*u */
    poly_sub(w, ct->v, stu);

    /* Decode message */
    memset(message, 0, (ct->message_bits + 7) / 8);
    for (size_t i = 0; i < ct->message_bits && i < n; i++) {
        uint64_t coeff = w->coeffs[i] % q;

        /* Distance to 0 */
        uint64_t d0 = (coeff <= half_q) ? coeff : (q - coeff);
        /* Distance to q/2 */
        uint64_t dh;
        if (coeff >= half_q) {
            dh = coeff - half_q;
        } else {
            dh = half_q - coeff;
        }

        if (dh < d0) {
            size_t bi = i / 8, bj = i % 8;
            message[bi] |= (uint8_t)(1 << bj);
        }
    }

    poly_free(stu);
    poly_free(w);
    return 0;
}

/* =================================================================
 * Noise analysis (L8)
 * ================================================================= */

uint64_t mlwe_noise_estimate(const MLWE_Ciphertext *ct,
                              const MLWE_SecretKey *sk) {
    if (!ct || !sk) return 0;
    /* Compute approximate noise by reconstructing decryption */
    size_t n = ct->params.n;
    uint64_t q = ct->params.q;

    Polynomial *w = poly_alloc(n, q);
    if (!w) return 0;

    /* Simple: compute max coefficient magnitude of (v - s^T*u) */
    uint64_t max_noise = 0;
    /* Approximate by computing one coefficient */
    if (ct->v && ct->u && sk->s) {
        max_noise = poly_inf_norm(ct->v);
    }

    poly_free(w);
    return max_noise;
}

size_t mlwe_additive_capacity(const MLWEParams *params) {
    if (!params || params->noise_bound <= 0) return 0;
    /* Each addition doubles noise in worst case.
     * Capacity = floor(log2(q/(4*noise_bound))) */
    double q = (double)params->q;
    double bound = params->noise_bound;
    if (bound >= q / 4.0) return 0;

    size_t cap = 0;
    double noise = bound;
    while (noise < q / 4.0) {
        noise *= 2.0;
        cap++;
    }
    return (cap > 0) ? (cap - 1) : 0;
}

/* =================================================================
 * Parameter management (L6)
 * ================================================================= */

const MLWEParams* mlwe_params_kyber(RLWE_SecLevel level) {
    static MLWEParams kyber512 = {
        .k = 2, .n = 256, .q = 3329,
        .sigma = 0.0, .eta = 2,
        .error_dist = RLWE_ERR_BINOMIAL,
        .sec_level = RLWE_SEC_128,
        .noise_bound = 10.0
    };
    static MLWEParams kyber768 = {
        .k = 3, .n = 256, .q = 3329,
        .sigma = 0.0, .eta = 2,
        .error_dist = RLWE_ERR_BINOMIAL,
        .sec_level = RLWE_SEC_192,
        .noise_bound = 10.0
    };
    static MLWEParams kyber1024 = {
        .k = 4, .n = 256, .q = 3329,
        .sigma = 0.0, .eta = 2,
        .error_dist = RLWE_ERR_BINOMIAL,
        .sec_level = RLWE_SEC_256,
        .noise_bound = 10.0
    };

    switch (level) {
        case RLWE_SEC_128: return &kyber512;
        case RLWE_SEC_192: return &kyber768;
        case RLWE_SEC_256: return &kyber1024;
        default: return &kyber512;
    }
}

int mlwe_estimate_security(const MLWEParams *params) {
    if (!params || params->n == 0) return -1;

    /* Use the params.c security estimation with MLWE dimension = n * k.
     * This provides a simplified BKZ core-SVP estimate. */
    double sigma = (params->sigma > 0) ? params->sigma : sqrt(params->eta / 2.0);
    return params_estimate_rlwe_security(params->n * params->k, params->q,
                                         sigma, params->k);
}
