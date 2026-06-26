/**
 * gsw_decrypt.c - GSW Decryption Implementation
 *
 * Reference: Gentry-Sahai-Waters S3.4 (CRYPTO 2013)
 */

#include "gsw_decrypt.h"
#include "gsw_encrypt.h"
#include <stdio.h>
#include <assert.h>
#include <math.h>

int gsw_decrypt_bit(const gsw_secret_key_t *sk, const gsw_ciphertext_t *ct) {
    assert(sk && ct && ct->C);
    if (sk->dim != GSW_N) return -1;
    if (ct->rows != GSW_N + 1 || ct->cols != GSW_NN) return -1;

    /* Decrypt at column GSW_ELL-1 where G[0][ell-1] = 2^{ell-1} = q/2.
     * s' dot G[:,ell-1] = q/2, so mu encoded as mu*q/2.
     * For unflattened ciphertext, entries are Z_q values directly.
     * For flattened, we reconstruct from block col*ell..col*ell+ell-1. */
    const size_t col = GSW_ELL - 1;
    gsw_zq_t row_vals[GSW_N + 1];

    if (ct->is_flattened) {
        for (size_t i = 0; i < GSW_N + 1; i++) {
            gsw_zq_t val = 0, pow = 1;
            size_t block_start = col * GSW_ELL;
            for (size_t j = 0; j < GSW_ELL; j++) {
                if (gsw_matrix_get(ct->C, i, block_start + j)) val = gsw_add(val, pow);
                pow = gsw_mul(pow, 2);
            }
            row_vals[i] = val;
        }
    } else {
        for (size_t i = 0; i < GSW_N + 1; i++) {
            row_vals[i] = gsw_matrix_get(ct->C, i, col);
        }
    }

    uint64_t inner = 0;
    for (size_t i = 0; i < GSW_N; i++) {
        inner += (uint64_t)row_vals[i] * (uint64_t)sk->coeffs[i];
        if (i % 16 == 15) inner %= GSW_Q;
    }
    inner %= GSW_Q;

    int64_t value = (int64_t)row_vals[GSW_N] - (int64_t)inner;
    if (value > (int64_t)(GSW_Q / 2)) value -= (int64_t)GSW_Q;
    if (value < -(int64_t)(GSW_Q / 2)) value += (int64_t)GSW_Q;

    int64_t abs_val = (value >= 0) ? value : -value;
    return (abs_val <= (int64_t)(GSW_Q / 4)) ? 0 : 1;
}

int64_t gsw_decrypt_integer(const gsw_secret_key_t *sk,
                             gsw_ciphertext_t **cts, size_t num_bits) {
    assert(sk && cts);
    if (num_bits > 64) return -1;
    int64_t result = 0;
    for (size_t i = 0; i < num_bits; i++) {
        int bit = gsw_decrypt_bit(sk, cts[i]);
        if (bit < 0) return -1;
        result |= ((int64_t)bit << i);
    }
    return result;
}

int gsw_decrypt_bytes(const gsw_secret_key_t *sk,
                       gsw_ciphertext_t **cts, size_t num_bytes,
                       uint8_t *out) {
    assert(sk && cts && out);
    if (num_bytes == 0) return 0;
    for (size_t bi = 0; bi < num_bytes; bi++) {
        uint8_t byte = 0;
        for (int j = 0; j < 8; j++) {
            int bit = gsw_decrypt_bit(sk, cts[bi * 8 + j]);
            if (bit < 0) return -1;
            if (bit) byte |= (1 << j);
        }
        out[bi] = byte;
    }
    return 0;
}

int64_t gsw_decrypt_slack(const gsw_secret_key_t *sk, const gsw_ciphertext_t *ct) {
    assert(sk && ct && ct->C);
    const size_t col = GSW_ELL - 1;
    gsw_zq_t row_vals[GSW_N + 1];

    if (ct->is_flattened) {
        for (size_t i = 0; i < GSW_N + 1; i++) {
            gsw_zq_t val = 0, pow = 1;
            size_t block_start = col * GSW_ELL;
            for (size_t j = 0; j < GSW_ELL; j++) {
                if (gsw_matrix_get(ct->C, i, block_start + j)) val = gsw_add(val, pow);
                pow = gsw_mul(pow, 2);
            }
            row_vals[i] = val;
        }
    } else {
        for (size_t i = 0; i < GSW_N + 1; i++) {
            row_vals[i] = gsw_matrix_get(ct->C, i, col);
        }
    }

    uint64_t inner = 0;
    for (size_t i = 0; i < GSW_N; i++) {
        inner += (uint64_t)row_vals[i] * (uint64_t)sk->coeffs[i];
        if (i % 16 == 15) inner %= GSW_Q;
    }
    inner %= GSW_Q;

    int64_t value = (int64_t)row_vals[GSW_N] - (int64_t)inner;
    if (value > (int64_t)(GSW_Q / 2)) value -= (int64_t)GSW_Q;
    if (value < -(int64_t)(GSW_Q / 2)) value += (int64_t)GSW_Q;

    int64_t abs_val = llabs(value);
    int64_t dev0 = abs_val;
    int64_t dev1 = llabs(abs_val - (int64_t)(GSW_Q / 2));
    if (dev0 <= dev1)
        return (int64_t)(GSW_Q / 4) - dev0;
    else
        return (int64_t)(GSW_Q / 4) - dev1;
}

int gsw_decrypt_verify_roundtrip(const gsw_secret_key_t *sk,
                                  const gsw_public_key_t *pk,
                                  int mu, const gsw_gadget_t *gadget) {
    assert(sk && pk && gadget);
    gsw_ciphertext_t *ct = gsw_encrypt_bit(pk, mu, gadget);
    if (!ct) return 0;
    int recovered = gsw_decrypt_bit(sk, ct);
    gsw_ciphertext_free(ct);
    return (recovered == mu) ? 1 : 0;
}

int64_t gsw_decrypt_initial_noise_bound(void) {
    double B = GSW_SIGMA * GSW_BOUND;
    return (int64_t)((double)GSW_M * B);
}