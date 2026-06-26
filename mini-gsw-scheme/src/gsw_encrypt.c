/**
 * gsw_encrypt.c — GSW Encryption Implementation
 *
 * Implements the GSW encryption algorithm for single bits, integers,
 * and byte arrays. The core encryption produces a low-noise ciphertext
 * matrix by embedding the message into the gadget matrix structure.
 *
 * Reference: Gentry-Sahai-Waters §3.3 (CRYPTO 2013)
 */

#include "gsw_encrypt.h"
#include "gsw_lwe.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <math.h>

extern gsw_zq_t gsw_rand_zq(void);
extern int      gsw_rand_bit(void);
extern void     gsw_srand(uint64_t seed);

/* =========================================================================
 * L3 Helper: Build public key matrix M = [A; b^T] in Z_q^{(n+1)×m}
 *
 * The matrix M is the key structure for encryption.
 * For s' = (1, -t^T), we have s' · M = e^T (the error vector).
 * ========================================================================= */

static gsw_matrix_t *gsw_build_pk_matrix(const gsw_public_key_t *pk) {
    gsw_matrix_t *M = gsw_matrix_alloc(GSW_N + 1, GSW_M);
    if (!M) return NULL;

    /* First n rows = A */
    for (size_t i = 0; i < GSW_N; i++) {
        for (size_t j = 0; j < GSW_M; j++) {
            gsw_matrix_set(M, i, j, gsw_matrix_get(pk->A, i, j));
        }
    }
    /* Last row = b^T */
    for (size_t j = 0; j < GSW_M; j++) {
        gsw_matrix_set(M, GSW_N, j, pk->b[j]);
    }

    return M;
}

/* =========================================================================
 * L1/L3: GSW Core Encryption
 *
 * Encrypt(mu in {0,1}, pk):
 *   1. Build M = [A; b^T] in Z_q^{(n+1)×m}
 *   2. Sample random binary matrix R in {0,1}^{m×N}
 *   3. Compute C_raw = M · R + mu · G mod q
 *   4. Output C = Flatten(C_raw)
 *
 * Decryption correctness:
 *   Let s' = (1, -t^T) where t is the secret key.
 *   s' · C = s' · M · R + mu · s' · G
 *          = e^T · R + mu · s' · G
 *   Since e is small and R is binary, e^T·R is small.
 *   Then s'·C ≈ mu · s'·G, and mu is recovered by rounding.
 * ========================================================================= */

gsw_ciphertext_t *gsw_encrypt_bit(const gsw_public_key_t *pk, int mu,
                                   const gsw_gadget_t *gadget) {
    assert(pk && gadget);
    if (mu != 0 && mu != 1) return NULL;

    /* Build public key matrix M = [A; b^T] */
    gsw_matrix_t *M = gsw_build_pk_matrix(pk);
    if (!M) return NULL;

    /* Sample random binary matrix R in {0,1}^{m×N} */
    gsw_matrix_t *R = gsw_matrix_alloc(GSW_M, GSW_NN);
    if (!R) { gsw_matrix_free(M); return NULL; }
    for (size_t i = 0; i < GSW_M; i++) {
        for (size_t j = 0; j < GSW_NN; j++) {
            gsw_matrix_set(R, i, j, (gsw_zq_t)gsw_rand_bit());
        }
    }

    /* Compute M · R (mod q) */
    gsw_matrix_t *MR = gsw_matrix_alloc(GSW_N + 1, GSW_NN);
    if (!MR) {
        gsw_matrix_free(M); gsw_matrix_free(R); return NULL;
    }
    gsw_matrix_mul(MR, M, R);

    /* Add mu · G */
    if (mu) {
        gsw_matrix_add(MR, MR, gadget->G);
    }

    /* Create ciphertext structure — fresh encryptions are NOT flattened.
     * Flatten is applied in homomorphic operations to bound noise growth. */
    gsw_ciphertext_t *ct = (gsw_ciphertext_t *)calloc(1, sizeof(gsw_ciphertext_t));
    if (!ct) {
        gsw_matrix_free(M); gsw_matrix_free(R); gsw_matrix_free(MR);
        return NULL;
    }
    ct->C = MR;
    ct->rows = GSW_N + 1;
    ct->cols = GSW_NN;
    ct->is_flattened = 0;

    gsw_matrix_free(M);
    gsw_matrix_free(R);
    return ct;
}

/* =========================================================================
 * L1/L5: Encrypting Integers and Byte Arrays
 *
 * Multi-bit messages are encrypted bit-by-bit. Each ciphertext encrypts
 * a single bit. This enables bitwise homomorphic operations.
 * ========================================================================= */

gsw_ciphertext_t **gsw_encrypt_integer(const gsw_public_key_t *pk, gsw_zq_t msg,
                                        const gsw_gadget_t *gadget, size_t *num_bits) {
    assert(pk && gadget && num_bits);

    /* Determine number of bits needed to represent msg */
    size_t bits = 0;
    gsw_zq_t tmp = msg;
    do {
        bits++;
        tmp >>= 1;
    } while (tmp > 0);
    if (bits == 0) bits = 1;

    gsw_ciphertext_t **cts = (gsw_ciphertext_t **)calloc(bits, sizeof(gsw_ciphertext_t *));
    if (!cts) { *num_bits = 0; return NULL; }

    for (size_t i = 0; i < bits; i++) {
        int bit = (int)((msg >> i) & 1);
        cts[i] = gsw_encrypt_bit(pk, bit, gadget);
        if (!cts[i]) {
            /* Cleanup on failure */
            for (size_t j = 0; j < i; j++) gsw_ciphertext_free(cts[j]);
            free(cts);
            *num_bits = 0;
            return NULL;
        }
    }

    *num_bits = bits;
    return cts;
}

gsw_ciphertext_t **gsw_encrypt_bytes(const gsw_public_key_t *pk,
                                      const uint8_t *data, size_t len,
                                      const gsw_gadget_t *gadget) {
    assert(pk && data && gadget);
    if (len == 0) return NULL;

    size_t total_bits = len * 8;
    gsw_ciphertext_t **cts = (gsw_ciphertext_t **)calloc(total_bits, sizeof(gsw_ciphertext_t *));
    if (!cts) return NULL;

    for (size_t byte_idx = 0; byte_idx < len; byte_idx++) {
        uint8_t byte = data[byte_idx];
        for (int bit_idx = 0; bit_idx < 8; bit_idx++) {
            int bit = (byte >> bit_idx) & 1;
            size_t ct_idx = byte_idx * 8 + bit_idx;
            cts[ct_idx] = gsw_encrypt_bit(pk, bit, gadget);
            if (!cts[ct_idx]) {
                for (size_t j = 0; j < ct_idx; j++) gsw_ciphertext_free(cts[j]);
                free(cts);
                return NULL;
            }
        }
    }
    return cts;
}

/* =========================================================================
 * Ciphertext Utility Functions
 * ========================================================================= */

void gsw_ciphertext_free(gsw_ciphertext_t *ct) {
    if (ct) {
        gsw_matrix_free(ct->C);
        free(ct);
    }
}

void gsw_ciphertext_free_array(gsw_ciphertext_t **cts, size_t count) {
    if (cts) {
        for (size_t i = 0; i < count; i++) {
            gsw_ciphertext_free(cts[i]);
        }
        free(cts);
    }
}

gsw_ciphertext_t *gsw_ciphertext_clone(const gsw_ciphertext_t *ct) {
    if (!ct || !ct->C) return NULL;

    gsw_ciphertext_t *clone = (gsw_ciphertext_t *)calloc(1, sizeof(gsw_ciphertext_t));
    if (!clone) return NULL;

    clone->C = gsw_matrix_alloc(ct->rows, ct->cols);
    if (!clone->C) { free(clone); return NULL; }
    gsw_matrix_copy(clone->C, ct->C);

    clone->rows = ct->rows;
    clone->cols = ct->cols;
    clone->is_flattened = ct->is_flattened;
    return clone;
}

size_t gsw_ciphertext_serialized_size(const gsw_ciphertext_t *ct) {
    if (!ct || !ct->C) return 0;
    /* Format: rows(8) + cols(8) + is_flattened(4) + data(rows*cols*8) */
    return 8 + 8 + 4 + ct->rows * ct->cols * sizeof(gsw_zq_t);
}

size_t gsw_ciphertext_serialize(const gsw_ciphertext_t *ct,
                                 uint8_t *buf, size_t buflen) {
    assert(ct && buf);
    size_t needed = gsw_ciphertext_serialized_size(ct);
    if (buflen < needed) return 0;

    size_t offset = 0;
    memcpy(buf + offset, &ct->rows, 8); offset += 8;
    memcpy(buf + offset, &ct->cols, 8); offset += 8;
    int32_t flat = (int32_t)ct->is_flattened;
    memcpy(buf + offset, &flat, 4); offset += 4;
    size_t data_size = ct->rows * ct->cols * sizeof(gsw_zq_t);
    memcpy(buf + offset, ct->C->data, data_size);
    offset += data_size;

    return offset;
}

gsw_ciphertext_t *gsw_ciphertext_deserialize(const uint8_t *buf, size_t buflen) {
    if (!buf || buflen < 20) return NULL;

    gsw_ciphertext_t *ct = (gsw_ciphertext_t *)calloc(1, sizeof(gsw_ciphertext_t));
    if (!ct) return NULL;

    size_t offset = 0;
    memcpy(&ct->rows, buf + offset, 8); offset += 8;
    memcpy(&ct->cols, buf + offset, 8); offset += 8;
    int32_t flat = 0;
    memcpy(&flat, buf + offset, 4); offset += 4;
    ct->is_flattened = flat;

    size_t data_size = ct->rows * ct->cols * sizeof(gsw_zq_t);
    if (offset + data_size > buflen) {
        free(ct);
        return NULL;
    }

    ct->C = gsw_matrix_alloc(ct->rows, ct->cols);
    if (!ct->C) { free(ct); return NULL; }
    memcpy(ct->C->data, buf + offset, data_size);

    return ct;
}

double gsw_ciphertext_estimate_noise(const gsw_ciphertext_t *ct,
                                      const gsw_secret_key_t *sk) {
    if (!ct || !ct->C || !sk) return -1.0;

    /* Extract column ell-1 for noise estimation.
     * Noise = <(1, -t), C[:,ell-1]> - mu * q/2 taken mod q and centered. */
    const size_t col_idx = GSW_ELL - 1;
    uint64_t inner = 0;
    for (size_t i = 0; i < GSW_N; i++) {
        gsw_zq_t c_ij = gsw_matrix_get(ct->C, i, col_idx);
        inner += (uint64_t)c_ij * (uint64_t)sk->coeffs[i];
        if (i % 16 == 15) inner %= GSW_Q;
    }
    inner %= GSW_Q;

    /* Subtract last row contribution: -<t, first_n_rows> + last_row */
    gsw_zq_t last = gsw_matrix_get(ct->C, GSW_N, col_idx);
    int64_t val = (int64_t)last - (int64_t)inner;
    if (val > (int64_t)(GSW_Q / 2)) val -= (int64_t)GSW_Q;
    if (val < -(int64_t)(GSW_Q / 2)) val += (int64_t)GSW_Q;

    /* The expected value for mu=0 is near 0; for mu=1 is near q/2.
     * Noise is the deviation from the nearest expected value. */
    int64_t abs_val = llabs(val);
    int64_t dev0 = abs_val;
    int64_t dev1 = llabs(abs_val - (int64_t)(GSW_Q / 2));
    int64_t noise_est = (dev0 < dev1) ? dev0 : dev1;

    return (double)noise_est;
}