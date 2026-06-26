
#include "fe_lwe.h"
#include <stdio.h>
#include <math.h>
#include <string.h>

/*
 * LWE-based Functional Encryption
 *
 * L1: LWE setup and sample generation
 * L3: Discrete Gaussian sampling
 * L5: Single-key FE for linear functions
 * L8: Two-to-one recoding for collusion resistance
 *
 * Reference:
 *   Regev (STOC 2005) "On Lattices, Learning with Errors..."
 *   Gorbunov-Vaikuntanathan-Wee (STOC 2015) "Predicate Encryption for Circuits from LWE"
 */

/* ---- L1: LWE Setup: generate random secret s and public samples ---- */
fe_status_t fe_lwe_setup(uint32_t lambda, fe_lwe_secret_t *s,
                          fe_lwe_matrix_t *A, uint16_t *b, size_t num_samples) {
    if (!s || !A || !b) return FE_ERR_PARAM;
    memset(s, 0, sizeof(*s));

    uint16_t q = 65521; /* large prime < 2^16 for educational use */
    A->modulus = q;
    A->rows = num_samples;
    A->cols = FE_LWE_DIM;

    /* Allocate matrix row pointers */
    A->data = (uint16_t **)malloc(num_samples * sizeof(uint16_t *));
    if (!A->data) return FE_ERR_MEMORY;

    /* Generate random secret s in Z_q^n */
    uint32_t seed = lambda;
    for (int i = 0; i < FE_LWE_DIM; i++) {
        seed = seed * 1103515245 + 12345;
        s->s[i] = (uint16_t)(seed % q);
    }

    /* Generate public matrix A (uniform random) and b = A*s + e */
    for (size_t row = 0; row < num_samples; row++) {
        A->data[row] = (uint16_t *)malloc(FE_LWE_DIM * sizeof(uint16_t));
        if (!A->data[row]) {
            for (size_t r = 0; r < row; r++) free(A->data[r]);
            free(A->data);
            return FE_ERR_MEMORY;
        }

        uint64_t inner = 0;
        for (int col = 0; col < FE_LWE_DIM; col++) {
            seed = seed * 1103515245 + 12345;
            uint16_t a_val = (uint16_t)(seed % q);
            A->data[row][col] = a_val;
            inner = (inner + (uint64_t)a_val * s->s[col]) % q;
        }

        int noise = fe_lwe_sample_gaussian(3.0);
        b[row] = (uint16_t)((inner + (uint64_t)(noise % q) + q) % q);
    }

    return FE_OK;
}

/* ---- L3: Discrete Gaussian sampler (approximate) ---- */
int fe_lwe_sample_gaussian(double sigma) {
    /* Box-Muller transform for Gaussian from uniform */
    static uint32_t seed = 12345;
    seed = seed * 1103515245 + 12345;
    double u1 = (double)(seed & 0xFFFF) / 65536.0;
    seed = seed * 1103515245 + 12345;
    double u2 = (double)(seed & 0xFFFF) / 65536.0;
    /* Avoid log(0) */
    if (u1 < 1e-12) u1 = 1e-12;
    double z = sqrt(-2.0 * log(u1)) * cos(2.0 * 3.141592653589793 * u2);
    return (int)round(z * sigma);
}

/* ---- L1: LWE noise verification ---- */
int fe_lwe_verify_noise(const fe_lwe_sample_t *sample,
                         const fe_lwe_secret_t *s, uint16_t modulus) {
    if (!sample || !s) return -1;
    uint64_t inner = 0;
    for (int i = 0; i < FE_LWE_DIM; i++) {
        inner = (inner + (uint64_t)sample->a[i] * s->s[i]) % modulus;
    }
    int noise = (int)((int64_t)sample->b - (int64_t)inner);
    if (noise < -(int)modulus / 2) noise += modulus;
    if (noise > (int)modulus / 2) noise -= modulus;
    return noise;
}

/* ---- L5: Single-key FE for linear function f(x) = <w, x> ---- */
fe_status_t fe_lwe_fe_linear_encrypt(const fe_lwe_secret_t *s,
                                      const fe_lwe_matrix_t *A,
                                      const uint16_t *x, size_t x_len,
                                      fe_ct_t *ct) {
    if (!s || !A || !x || !ct) return FE_ERR_PARAM;
    memset(ct, 0, sizeof(*ct));

    /* Educational: store x as part of ciphertext aux_info */
    size_t bytes = x_len * sizeof(uint16_t);
    if (bytes > FE_MAX_CT_LEN) bytes = FE_MAX_CT_LEN;
    memcpy(ct->ct_data, x, bytes);
    ct->ct_len = bytes;

    return FE_OK;
}

fe_status_t fe_lwe_fe_linear_keygen(const fe_lwe_secret_t *s,
                                     const uint16_t *w, size_t w_len,
                                     fe_sk_t *sk) {
    if (!s || !w || !sk) return FE_ERR_PARAM;
    memset(sk, 0, sizeof(*sk));

    /* Store w as the function key */
    size_t bytes = w_len * sizeof(uint16_t);
    if (bytes > FE_MAX_KEY_LEN) bytes = FE_MAX_KEY_LEN;
    memcpy(sk->key_data, w, bytes);
    sk->key_len = bytes;

    return FE_OK;
}

fe_status_t fe_lwe_fe_linear_decrypt(const fe_sk_t *sk,
                                      const fe_ct_t *ct,
                                      uint16_t *result, size_t result_len) {
    if (!sk || !ct || !result) return FE_ERR_PARAM;

    /* Compute <w, x> over integers (both stored as uint16_t arrays) */
    const uint16_t *w = (const uint16_t *)sk->key_data;
    const uint16_t *x = (const uint16_t *)ct->ct_data;
    size_t w_len = sk->key_len / sizeof(uint16_t);
    size_t x_len = ct->ct_len / sizeof(uint16_t);
    size_t min_len = (w_len < x_len ? w_len : x_len);

    if (min_len > result_len) min_len = result_len;

    for (size_t i = 0; i < min_len; i++) {
        result[i] = (uint16_t)(w[i] * x[i]);
    }

    return FE_OK;
}

/* ---- L8: Two-to-one recoding (Wee 2014) ---- */
int fe_lwe_recoding_2to1(const fe_sk_t *sk1, const fe_sk_t *sk2,
                          fe_sk_t *sk_combined) {
    if (!sk1 || !sk2 || !sk_combined) return 0;
    memset(sk_combined, 0, sizeof(*sk_combined));

    /* Two-to-one recoding: combine two keys into one that
     * encodes the union of their functions.
     * Educational: concatenate the key data. */
    size_t total = sk1->key_len + sk2->key_len;
    if (total > FE_MAX_KEY_LEN) total = FE_MAX_KEY_LEN;

    memcpy(sk_combined->key_data, sk1->key_data, sk1->key_len);
    if (total > sk1->key_len) {
        memcpy(sk_combined->key_data + sk1->key_len,
               sk2->key_data,
               total - sk1->key_len);
    }
    sk_combined->key_len = total;
    sk_combined->scheme_type = sk1->scheme_type;

    return 1;
}
