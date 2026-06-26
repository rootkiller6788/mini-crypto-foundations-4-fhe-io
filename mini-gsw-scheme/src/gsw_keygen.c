/**
 * gsw_keygen.c — GSW Key Generation Implementation
 *
 * Implements secret key generation (random vector in Z_q^n) and
 * public key generation (LWE instance with m = n*ell samples).
 *
 * Reference: Gentry-Sahai-Waters §3.2 (CRYPTO 2013)
 */

#include "gsw_keygen.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <math.h>

extern uint64_t gsw_rand_uniform_u64(void);
extern gsw_zq_t gsw_rand_zq(void);
extern void gsw_srand(uint64_t seed);

/* =========================================================================
 * L1: Secret Key Generation
 *
 * GSW.SecretKeyGen(1^lambda):
 *   Sample s uniformly at random from Z_q^n.
 *   Return sk = s.
 *
 * The vector s is the "trapdoor": t^T · M ≈ 0 for the public key M.
 * ========================================================================= */

gsw_secret_key_t *gsw_keygen_secret(void) {
    gsw_secret_key_t *sk = (gsw_secret_key_t *)calloc(1, sizeof(gsw_secret_key_t));
    if (!sk) return NULL;

    sk->dim = GSW_N;
    sk->coeffs = (gsw_zq_t *)calloc(sk->dim, sizeof(gsw_zq_t));
    if (!sk->coeffs) { free(sk); return NULL; }

    for (size_t i = 0; i < sk->dim; i++) {
        sk->coeffs[i] = gsw_rand_zq();
    }

    return sk;
}

gsw_secret_key_t *gsw_keygen_secret_seeded(uint64_t seed) {
    gsw_srand(seed);
    return gsw_keygen_secret();
}

void gsw_keygen_secret_free(gsw_secret_key_t *sk) {
    if (sk) {
        /* Zero out key material for security */
        if (sk->coeffs) {
            memset(sk->coeffs, 0, sk->dim * sizeof(gsw_zq_t));
            free(sk->coeffs);
        }
        free(sk);
    }
}

/* =========================================================================
 * L1/L3: Public Key Generation
 *
 * GSW.PublicKeyGen(sk = s):
 *   A ← Z_q^{n×m} uniformly random.
 *   e ← D_{Z,sigma}^m (discrete Gaussian).
 *   b = A^T · s + e (mod q).
 *   Return pk = (A, b).
 *
 * The public key is exactly an LWE instance. The dual relationship
 * (1, -s)^T · [A; b^T] = e^T ≈ 0 enables encryption.
 * ========================================================================= */

gsw_public_key_t *gsw_keygen_public(const gsw_secret_key_t *sk) {
    assert(sk && sk->dim == GSW_N);

    gsw_public_key_t *pk = (gsw_public_key_t *)calloc(1, sizeof(gsw_public_key_t));
    if (!pk) return NULL;

    pk->rows = GSW_N;
    pk->cols = GSW_M;
    pk->A = gsw_matrix_alloc(pk->rows, pk->cols);
    pk->b = (gsw_zq_t *)calloc(pk->cols, sizeof(gsw_zq_t));
    if (!pk->A || !pk->b) {
        gsw_keygen_public_free(pk);
        return NULL;
    }

    /* Initialize Gaussian sampler for error generation */
    gsw_gaussian_sampler_t *sampler = gsw_gaussian_sampler_init(GSW_SIGMA);
    if (!sampler) {
        gsw_keygen_public_free(pk);
        return NULL;
    }

    /* Generate m LWE samples: for each column j,
     * A[:,j] is random, b[j] = <A[:,j], s> + e_j */
    for (size_t j = 0; j < pk->cols; j++) {
        /* Generate random a-vector (column j of A) */
        uint64_t inner = 0;
        for (size_t i = 0; i < pk->rows; i++) {
            gsw_zq_t a_val = gsw_rand_zq();
            gsw_matrix_set(pk->A, i, j, a_val);
            inner += (uint64_t)a_val * (uint64_t)sk->coeffs[i];
            if (i % 16 == 15) inner %= GSW_Q;
        }
        inner %= GSW_Q;

        /* Add Gaussian error */
        int64_t error = gsw_gaussian_sample(sampler);

        /* b[j] = <a_j, s> + e_j mod q, ensuring [0, q-1] */
        int64_t b_val = (int64_t)inner + error;
        int64_t b_mod = b_val % (int64_t)GSW_Q;
        if (b_mod < 0) b_mod += GSW_Q;
        pk->b[j] = (gsw_zq_t)b_mod;
    }

    gsw_gaussian_sampler_free(sampler);
    return pk;
}

void gsw_keygen_pair(gsw_secret_key_t **sk_out, gsw_public_key_t **pk_out) {
    assert(sk_out && pk_out);
    *sk_out = gsw_keygen_secret();
    if (!*sk_out) { *pk_out = NULL; return; }
    *pk_out = gsw_keygen_public(*sk_out);
    if (!*pk_out) { gsw_keygen_secret_free(*sk_out); *sk_out = NULL; }
}

void gsw_keygen_public_free(gsw_public_key_t *pk) {
    if (pk) {
        gsw_matrix_free(pk->A);
        if (pk->b) {
            memset(pk->b, 0, pk->cols * sizeof(gsw_zq_t));
            free(pk->b);
        }
        free(pk);
    }
}

void gsw_keygen_pair_free(gsw_secret_key_t *sk, gsw_public_key_t *pk) {
    gsw_keygen_secret_free(sk);
    gsw_keygen_public_free(pk);
}

/* =========================================================================
 * L4: Key Validation
 * ========================================================================= */

int gsw_keygen_validate_public(const gsw_public_key_t *pk) {
    if (!pk || !pk->A || !pk->b) return 0;
    if (pk->rows != GSW_N || pk->cols != GSW_M) return 0;

    /* Verify A entries in [0, q-1] */
    for (size_t i = 0; i < pk->rows; i++) {
        for (size_t j = 0; j < pk->cols; j++) {
            if (gsw_matrix_get(pk->A, i, j) >= GSW_Q) return 0;
        }
    }

    /* Verify b entries in [0, q-1] */
    for (size_t j = 0; j < pk->cols; j++) {
        if (pk->b[j] >= GSW_Q) return 0;
    }

    return 1;
}

int gsw_keygen_estimate_security(void) {
    /* Heuristic based on LWE estimator approach (Albrecht et al., 2015).
     * For parameters (n, q, sigma), the primal attack cost is roughly
     * 2^{0.292 * beta} where beta is the BKZ block size.
     * Rough estimate: security bits ~ sqrt(n * log2(q)) / sigma */
    double raw = sqrt((double)GSW_N * GSW_LOGQ) / GSW_SIGMA;
    int bits = (int)(raw * 8.0);
    return (bits > 0) ? bits : 1;
}

int gsw_keygen_is_nontrivial(const gsw_public_key_t *pk) {
    if (!pk || !pk->A) return 0;

    /* Check that A is not all zeros */
    int nonzero = 0;
    size_t total = pk->rows * pk->cols;
    for (size_t i = 0; i < total; i++) {
        if (pk->A->data[i] != 0) { nonzero = 1; break; }
    }
    if (!nonzero) return 0;

    /* Check that b is not all zeros */
    nonzero = 0;
    for (size_t j = 0; j < pk->cols; j++) {
        if (pk->b[j] != 0) { nonzero = 1; break; }
    }
    return nonzero;
}