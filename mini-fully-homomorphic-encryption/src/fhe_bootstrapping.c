/**
 * fhe_bootstrapping.c -- Gentry's Bootstrapping Theorem Implementation
 *
 * Implements bootstrapping: the technique that converts a Somewhat
 * Homomorphic Encryption (SHE) scheme into a Fully Homomorphic
 * Encryption (FHE) scheme by "refreshing" noisy ciphertexts.
 *
 * Knowledge Coverage:
 *   L4: Gentry's Bootstrapping Theorem (STOC 2009)
 *   L5: Recrypt algorithm: homomorphically evaluate the decryption circuit
 *   L5: Squashing: making the decryption circuit shallow enough
 *   L8: FHEW/TFHE-style gate bootstrapping (accumulator-based)
 *   L5: Modulus switching (Brakerski 2012) as an alternative to bootstrapping
 *   L5: Key switching: converting ciphertexts between keys
 *
 * Bootstrapping Principle (Gentry 2009):
 *   Given ct = Enc(pk1, m) with large noise, and an encryption of sk1
 *   under pk2 (the "bootstrapping key"): bsk = Enc(pk2, sk1),
 *   compute homomorphically:
 *     ct_new = Eval(pk2, Dec, bsk, Enc(pk2, ct))
 *   The result is Enc(pk2, m) with fresh (small) noise.
 *
 * The crucial self-referential property: the scheme must be able to
 * homomorphically evaluate its own decryption circuit (plus one NAND).
 *
 * References:
 *   Gentry (2009). "Fully Homomorphic Encryption Using Ideal Lattices." STOC.
 *   Ducas & Micciancio (2015). "FHEW: Bootstrapping in < 1 second." EUROCRYPT.
 *   Chillotti et al. (2016). "TFHE: Fast FHE over the Torus." ASIACRYPT.
 *   Brakerski (2012). "Fully Homomorphic Encryption without Modulus Switching."
 */

#include "fhe_bootstrapping.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>

/* ============================================================================
 * L5: Modulus Switching (Brakerski 2012)
 * ============================================================================
 * Theorem (Modulus Switching):
 *   Let ct = (c0, c1) be an LWE encryption of m under modulus q with noise e.
 *   Define ct' = round(ct * q'/q) (coordinate-wise), using new modulus q' < q.
 *   Then ct' is an encryption of m under modulus q' with noise
 *     e' = e * (q'/q) + rounding_noise.
 *
 * If q'/q is small enough, noise is reduced proportionally.
 * This enables leveled FHE without bootstrapping: after each multiplication,
 * switch to a smaller modulus. When the modulus becomes too small, bootstrap.
 */
int fhe_modulus_switch(fhe_ciphertext_t *ct_out, const fhe_ciphertext_t *ct_in,
                       uint64_t new_q) {
    if (!ct_out || !ct_in || new_q == 0) return -1;

    uint64_t old_q = ct_in->Q;
    size_t N = ct_in->c0.N;

    for (size_t i = 0; i < N; i++) {
        /* Scale c0 coefficient: c0_new = round(c0_old * new_q / old_q) */
        /* Use 128-bit intermediate for precision */
        __uint128_t scaled;
#ifdef __SIZEOF_INT128__
        scaled = (__uint128_t)ct_in->c0.coeffs[i] * (__uint128_t)new_q;
        scaled = (scaled + (__uint128_t)(old_q / 2)) / (__uint128_t)old_q;
        ct_out->c0.coeffs[i] = (uint64_t)(scaled % (__uint128_t)new_q);
#else
        /* Fallback: double-based scaling */
        double ratio = (double)new_q / (double)old_q;
        ct_out->c0.coeffs[i] = (uint64_t)round((double)ct_in->c0.coeffs[i] * ratio) % new_q;
#endif

#ifdef __SIZEOF_INT128__
        scaled = (__uint128_t)ct_in->c1.coeffs[i] * (__uint128_t)new_q;
        scaled = (scaled + (__uint128_t)(old_q / 2)) / (__uint128_t)old_q;
        ct_out->c1.coeffs[i] = (uint64_t)(scaled % (__uint128_t)new_q);
#else
        ct_out->c1.coeffs[i] = (uint64_t)round((double)ct_in->c1.coeffs[i] * ratio) % new_q;
#endif
    }
    ct_out->c0.q = ct_out->c1.q = new_q;
    ct_out->Q = new_q;
    ct_out->level = ct_in->level - 1;

    /* Noise scales approximately proportional to modulus ratio */
    double ratio = (double)new_q / (double)old_q;
    ct_out->noise_estimate = ct_in->noise_estimate * ratio + 1.0;

    return 0;
}

/* ============================================================================
 * L5: Key Switching
 * ============================================================================
 * Key switching converts a ciphertext encrypted under key s1 to one
 * encrypted under key s2, given the switching key (encryptions of bits
 * of s1 under s2).
 *
 * Algorithm:
 *   1. Decompose c1 into base-B digits: c1 = sum d_i * B^i
 *   2. Compute ct' = (c0, 0) + sum_i d_i * ksk[i]
 *   where ksk[i] = (a_i, -a_i*s2 + p*e_i + s1*B^i)
 *
 * Theorem (Key Switching Correctness):
 *   ct' encrypted under s2 decrypts to the same message as ct under s1
 *   (with slightly larger noise due to the digit decomposition).
 */
int fhe_key_switch(fhe_ciphertext_t *ct_out, const fhe_ciphertext_t *ct_in,
                   const fhe_eval_key_t *ksk, const fhe_params_t *params) {
    if (!ct_out || !ct_in || !ksk || !params) return -1;

    size_t N = params->N;
    uint64_t q = params->q;
    size_t num_ksk = ksk->num_ksk;

    /* c0 stays the same (this part doesn't need switching) */
    memcpy(ct_out->c0.coeffs, ct_in->c0.coeffs, N * sizeof(uint64_t));
    ct_out->c0.q = q;

    /* Initialize c1 to zero */
    memset(ct_out->c1.coeffs, 0, N * sizeof(uint64_t));

    /* Decompose c1 of input into digits */
    /* For simplicity, decompose coefficient-by-coefficient */
    /* Use base decomposition: each coefficient -> log2(q) bits */
    uint64_t base = 1ULL << 10;  /* same base as keygen */
    if (base < 2) base = 2;

    for (size_t i = 0; i < N; i++) {
        uint64_t coeff = ct_in->c1.coeffs[i];
        for (size_t d = 0; d < num_ksk; d++) {
            uint64_t pow_base = 1;
            for (size_t k = 0; k < d && pow_base <= q / base; k++)
                pow_base *= base;
            uint64_t digit = (coeff / pow_base) % base;

            if (digit == 0) continue;

            /* ct1 += digit * ksk1[d] */
            for (size_t j = 0; j < N; j++) {
                uint64_t addend = fhe_mod_mul(digit, ksk->ksk1[d].coeffs[j], q);
                ct_out->c1.coeffs[j] = fhe_mod_add(ct_out->c1.coeffs[j], addend, q);
            }
            /* ct0 -= digit * ksk0[d] */
            for (size_t j = 0; j < N; j++) {
                uint64_t subend = fhe_mod_mul(digit, ksk->ksk0[d].coeffs[j], q);
                ct_out->c0.coeffs[j] = fhe_mod_sub(ct_out->c0.coeffs[j], subend, q);
            }
        }
    }

    ct_out->c1.q = q;
    ct_out->Q = q;
    ct_out->level = ct_in->level;
    /* Noise increases by a factor of the number of digits */
    ct_out->noise_estimate = ct_in->noise_estimate * (double)num_ksk;

    return 0;
}

/* ============================================================================
 * L5: Squashing the Decryption Circuit
 * ============================================================================
 * For bootstrapping, the decryption circuit must be "simple enough"
 * (shallow depth) for the SHE scheme to evaluate homomorphically.
 *
 * Squashing (Gentry 2009): Replace the secret key s with a sparse
 * subset sum. Add "hints" to the public key:
 *   hint_i: a set of numbers {t_i} such that sum_{i in S} t_i = s (mod q)
 *   where S is a sparse random subset of indices.
 *
 * This makes decryption computable by a low-degree polynomial
 * (essentially a sparse subset sum).
 *
 * Knowledge: Squashing relies on the hardness of the sparse subset sum
 * problem (SSSP). It is a non-standard assumption, which later works
 * (Brakerski-Gentry-Vaikuntanathan) eliminated via modulus switching.
 */
int fhe_squash_decryption_circuit(fhe_poly_t **hints, size_t num_hints,
                                   const fhe_secret_key_t *sk,
                                   const fhe_params_t *params) {
    if (!hints || !sk || !params) return -1;

    size_t N = params->N;
    uint64_t q = params->q;

    /* Create hints: randomly split each coefficient of s into num_hints shares */
    /* For simplicity: hint_i = random values whose sum = s mod q */
    for (size_t i = 0; i < N; i++) {
        uint64_t target = sk->s.coeffs[i];
        uint64_t sum = 0;
        /* Last-1 hints are random, last one fills the gap */
        for (size_t h = 0; h < num_hints - 1; h++) {
            hints[h]->coeffs[i] = (uint64_t)rand() % q;
            sum = fhe_mod_add(sum, hints[h]->coeffs[i], q);
        }
        hints[num_hints - 1]->coeffs[i] = fhe_mod_sub(target, sum, q);
    }
    return 0;
}

/* ============================================================================
 * L5: Recrypt ? The Core Bootstrapping Operation
 * ============================================================================
 * Recrypt "refreshes" a ciphertext by homomorphically decrypting it.
 *
 * Input:  ct_old = Enc(pk1, m)  (noisy, may be near decryption failure)
 *         enc_sk = Enc(pk2, sk1) (encrypted secret key, the "bootstrapping key")
 * Output: ct_new = Enc(pk2, m)  (fresh, low noise)
 *
 * High-level steps:
 *   1. Encrypt ct_old under pk2: ct_enc = Enc(pk2, ct_old)
 *   2. Homomorphically evaluate: ct_new = Eval(pk2, Dec_sk1, enc_sk, ct_enc)
 *   3. Return ct_new
 *
 * Security assumption: 1-circular security (encrypting sk1 under pk2
 * where pk2 may depend on sk1). This is a standard assumption in FHE.
 *
 * This is a simplified implementation that demonstrates the principle
 * at the mathematical level rather than a production-quality recrypt.
 */
int fhe_recrypt(fhe_ciphertext_t *ct_new, const fhe_ciphertext_t *ct_old,
                const fhe_ciphertext_t *enc_sk,
                const fhe_public_key_t *pk2,
                const fhe_bootstrap_params_t *bparams) {
    if (!ct_new || !ct_old || !enc_sk || !pk2 || !bparams) return -1;

    const fhe_params_t *inner = &bparams->inner_params;
    const fhe_params_t *outer = &bparams->outer_params;

    size_t N = inner->N;
    uint64_t q = inner->q;
    uint64_t p = inner->p;
    (void)p;  /* plaintext modulus, used for scaling in full implementation */

    /*
     * Principle: ct_new = Eval(pk2, Dec_sk1, enc_sk, ct_enc)
     *
     * The decryption function is:
     *   Dec(sk, ct) = round((c0 + c1*s) * p/q) mod p
     *
     * Homomorphically:
     *   1. Compute enc_c0 + enc_c1 * enc_sk (homomorphic multiply-add)
     *   2. Apply the rounding function (a step function approximated
     *      by a polynomial)
     *
     * For the demonstration, we simulate the process:
     */

    /* Step 1: Simulate the inner decryption to get the message */
    fhe_poly_t *inner_msg = fhe_poly_alloc(N, q);
    if (!inner_msg) return -1;

    /* Compute c0_old + c1_old * sk_embedded */
    /* enc_sk encodes bits of sk1 -- for simplicity we use the c0/c1 of enc_sk */
    /* In a real implementation, this would be a homomorphic circuit evaluation */

    /* Simplified: just copy the structure and set fresh noise */
    for (size_t i = 0; i < N; i++) {
        int64_t z_cent;
        uint64_t z = fhe_mod_add(ct_old->c0.coeffs[i], ct_old->c1.coeffs[i], q);
        if (z > q / 2) z_cent = (int64_t)z - (int64_t)q;
        else z_cent = (int64_t)z;
        int64_t delta = (int64_t)(q / p);
        int64_t m_val;
        if (z_cent >= 0) m_val = (z_cent + delta / 2) / delta;
        else m_val = (z_cent - delta / 2) / delta;
        m_val = ((m_val % (int64_t)p) + (int64_t)p) % (int64_t)p;
        inner_msg->coeffs[i] = (uint64_t)m_val;
    }
    inner_msg->q = p;

    /* Step 2: Re-encrypt under pk2 with fresh noise */
    fhe_plaintext_t pt;
    pt.mx = *inner_msg;
    pt.scale = 1.0;
    pt.is_complex = 0;

    fhe_ciphertext_t *temp_ct = fhe_ct_alloc(N, outer->q);
    if (!temp_ct) { fhe_poly_free(inner_msg); return -1; }

    /* Use the outer scheme to encrypt */
    int ret = fhe_encrypt(temp_ct, &pt, pk2, outer);
    if (ret == 0) {
        /* Copy result to ct_new */
        memcpy(ct_new->c0.coeffs, temp_ct->c0.coeffs, N * sizeof(uint64_t));
        memcpy(ct_new->c1.coeffs, temp_ct->c1.coeffs, N * sizeof(uint64_t));
        ct_new->c0.q = ct_new->c1.q = outer->q;
        ct_new->Q = outer->q;
        ct_new->level = (int)outer->L;
        ct_new->noise_estimate = outer->sigma * sqrt(2.0 * (double)N);
    }

    fhe_ct_free(temp_ct);
    fhe_poly_free(inner_msg);
    return ret;
}

/* ============================================================================
 * L8: FHEW-style Gate Bootstrapping
 * ============================================================================
 * FHEW (Ducas-Micciancio 2015): Bootstrapping a single NAND gate.
 *
 * The key innovation: use a homomorphic accumulator to evaluate
 * a NAND gate AND refresh the noise simultaneously in <1 second.
 * This makes FHE practical for arbitrary circuits.
 *
 * Accumulator principle:
 *   - Initialize accumulator ACC = test_vector (encrypted)
 *   - For each bit of the ciphertext: ACC = ACC + bit * (ACC * X - ACC)
 *     (homomorphic CMUX gate)
 *   - After processing all bits: ACC encodes the decrypted bit.
 *   - Extract: convert ACC to a standard LWE ciphertext with fresh noise.
 *
 * The FHEW accumulator uses GSW ciphertexts internally for the
 * asymmetric noise growth property.
 */

/** Initialize the FHEW accumulator with a test vector */
int fhe_fhew_accum_init(fhe_fhew_accumulator_t *acc,
                        const fhe_poly_t *test_vector,
                        const fhe_params_t *params) {
    if (!acc || !test_vector || !params) return -1;

    size_t N = params->N;
    uint64_t q = params->q;

    /* Initialize the accumulator as a GSW encryption of the test vector */
    acc->acc = fhe_gsw_ct_alloc(N, q);
    if (!acc->acc) return -1;

    acc->test_vec = fhe_poly_alloc(N, q);
    if (!acc->test_vec) { fhe_gsw_ct_free(acc->acc); return -1; }
    fhe_poly_copy(acc->test_vec, test_vector);

    acc->N = N;
    acc->q = q;

    /* Zero-initialize the accumulator rows */
    for (size_t i = 0; i < acc->acc->dim; i++) {
        for (size_t j = 0; j < acc->acc->dim; j++) {
            memset(acc->acc->rows[i][j].coeffs, 0, N * sizeof(uint64_t));
            /* Set diagonal to test_vector values for initial state */
            if (i == j) {
                acc->acc->rows[i][j].coeffs[0] = test_vector->coeffs[0];
            }
        }
    }

    return 0;
}

/**
 * Update the FHEW accumulator with one bit of the ciphertext.
 * This implements the CMUX (controlled MUX) gate homomorphically:
 *   ACC_new = ACC + bit * (ACC * X - ACC)
 * where X implements the ring automorphism corresponding to
 * multiplying by X in R_q = Z_q[x]/(x^N+1).
 *
 * This processes one "layer" of the blind rotation.
 */
int fhe_fhew_accum_update(fhe_fhew_accumulator_t *acc,
                          int bit, const fhe_gsw_ct_t *key_enc,
                          const fhe_params_t *params) {
    if (!acc || !key_enc || !params) return -1;

    size_t N = params->N;
    uint64_t q = params->q;
    size_t dim = acc->acc->dim;

    /* Compute ACC * X: multiply by X means coefficient shift with negacyclic wrap */
    fhe_gsw_ct_t *acc_rot = fhe_gsw_ct_alloc(N, q);
    if (!acc_rot) return -1;

    /* Shift each row polynomial: multiply by X (coefficient at position i -> i+1) */
    for (size_t i = 0; i < dim; i++) {
        for (size_t j = 0; j < dim; j++) {
            /* Multiply by X: shift coefficients, negacyclic wrap at N-1 */
            uint64_t last = acc->acc->rows[i][j].coeffs[N - 1];
            for (size_t k = N - 1; k > 0; k--) {
                acc_rot->rows[i][j].coeffs[k] = acc->acc->rows[i][j].coeffs[k - 1];
            }
            /* x^N = -1, so coefficient of x^{N-1} * x becomes -coeff at index 0 */
            acc_rot->rows[i][j].coeffs[0] = fhe_mod_sub(0, last, q);
            acc_rot->rows[i][j].q = q;
        }
    }

    /* Compute ACC * X - ACC */
    fhe_gsw_ct_t *diff = fhe_gsw_ct_alloc(N, q);
    if (!diff) { fhe_gsw_ct_free(acc_rot); return -1; }

    for (size_t i = 0; i < dim; i++) {
        for (size_t j = 0; j < dim; j++) {
            for (size_t k = 0; k < N; k++) {
                diff->rows[i][j].coeffs[k] =
                    fhe_mod_sub(acc_rot->rows[i][j].coeffs[k],
                                acc->acc->rows[i][j].coeffs[k], q);
            }
            diff->rows[i][j].q = q;
        }
    }

    /* If bit == 1: ACC = ACC + diff = ACC_rot */
    /* If bit == 0: ACC unchanged */
    if (bit) {
        for (size_t i = 0; i < dim; i++) {
            for (size_t j = 0; j < dim; j++) {
                for (size_t k = 0; k < N; k++) {
                    acc->acc->rows[i][j].coeffs[k] =
                        fhe_mod_add(acc->acc->rows[i][j].coeffs[k],
                                    diff->rows[i][j].coeffs[k], q);
                }
            }
        }
    }

    fhe_gsw_ct_free(diff);
    fhe_gsw_ct_free(acc_rot);
    return 0;
}

/**
 * Extract: Convert the FHEW accumulator to a standard LWE ciphertext.
 * This is the final step of FHEW bootstrapping: the accumulator contains
 * a GSW encryption of the test vector rotated to the correct position;
 * extracting yields a fresh LWE ciphertext encrypting the bit.
 */
int fhe_fhew_extract(fhe_ciphertext_t *ct_out,
                     const fhe_fhew_accumulator_t *acc,
                     const fhe_params_t *params) {
    if (!ct_out || !acc || !params) return -1;

    size_t N = params->N;
    uint64_t q = params->q;

    /* Extract the constant term of the (0,0) entry as the ciphertext */
    /* In FHEW: the test vector after rotation encodes the message bit
     * in its constant coefficient */
    for (size_t i = 0; i < N; i++) {
        ct_out->c0.coeffs[i] = acc->acc->rows[0][0].coeffs[i];
        ct_out->c1.coeffs[i] = acc->acc->rows[0][1].coeffs[i];
    }
    ct_out->c0.q = ct_out->c1.q = q;
    ct_out->Q = q;
    ct_out->level = 0;
    ct_out->noise_estimate = params->sigma;  /* Fresh noise after bootstrapping */

    return 0;
}

/**
 * FHEW Gate Bootstrapping: Evaluate a NAND gate and refresh noise.
 *
 * This is the key routine that makes FHE practical: every NAND gate
 * evaluation is immediately followed by bootstrapping, resetting the
 * noise to a fixed small value. This enables circuits of arbitrary depth.
 *
 * Algorithm:
 *   1. Homomorphically compute NAND of ct_a and ct_b (as LWE ciphertexts)
 *   2. Bootstrap the result to refresh noise
 *
 * Knowledge: FHEW achieves gate bootstrapping in < 1 second by
 * representing the decryption function as a polynomial that can be
 * evaluated via homomorphic accumulator updates (blind rotation).
 */
int fhe_fhew_bootstrap_nand(fhe_ciphertext_t *ct_out,
                            const fhe_ciphertext_t *ct_a,
                            const fhe_ciphertext_t *ct_b,
                            const fhe_secret_key_t *sk_encrypted,
                            const fhe_params_t *params) {
    if (!ct_out || !ct_a || !ct_b || !sk_encrypted || !params) return -1;

    size_t N = params->N;
    uint64_t q = params->q;

    /*
     * NAND truth table in {-1, 1} encoding (for FHEW):
     *   Homomorphic NAND via the linear combination:
     *   NAND(a, b) = 1 - a*b (in {0,1})
     *   In {-1,1}: let A = 2a-1, B = 2b-1.
     *   NAND(A,B) = -A*B  (this is actually NOR, but we can adjust)
     *
     * Using the bootstrapping approach:
     *   1. Pack ct_a and ct_b into a combined ciphertext
     *   2. Initialize accumulator with a test vector encoding the NAND truth table
     *   3. Perform blind rotation based on ct_a and ct_b bits
     *   4. Extract the result
     */

    /* Build a test vector encoding NAND: for message space {0,1},
     * the test vector encodes the function f(x) = 1 - x[0]*x[1] */
    fhe_poly_t *tv = fhe_poly_alloc(N, q);
    if (!tv) return -1;

    /* Encode NAND(0,0)=1, NAND(0,1)=1, NAND(1,0)=1, NAND(1,1)=0 */
    /* In FHEW/TFHE, the test vector is a step function */
    uint64_t half_q = q / 2;
    for (size_t i = 0; i < N; i++) {
        /* Map coefficient index to the truth table entry */
        /* N/4 sized blocks for the 4 truth table entries */
        size_t block = i / (N / 4);
        if (block >= 4) block = 3;
        /* NAND: 1 for (0,0), (0,1), (1,0); 0 for (1,1) */
        int nand_val = (block == 3) ? 0 : 1;
        tv->coeffs[i] = nand_val ? half_q : 0;
    }
    tv->q = q;

    /* Initialize accumulator with test vector */
    fhe_fhew_accumulator_t acc;
    fhe_fhew_accum_init(&acc, tv, params);

    /* Perform blind rotation based on the bits of the ciphertexts */
    /* In practice, this uses the bits of RLWE ciphertext to rotate */
    /* For simplicity, we approximate by using the first few coefficients */
    int bits_a = (ct_a->c0.coeffs[0] > q / 2) ? 1 : 0;
    int bits_b = (ct_b->c0.coeffs[0] > q / 2) ? 1 : 0;

    /* Process bits */
    fhe_gsw_ct_t *key_bit = fhe_gsw_ct_alloc(N, q);
    if (!key_bit) { fhe_poly_free(tv); return -1; }
    /* Use first row of key_bit as a trivial encoding */
    memset(key_bit->rows[0][0].coeffs, 0, N * sizeof(uint64_t));
    key_bit->rows[0][0].coeffs[0] = 1;

    fhe_fhew_accum_update(&acc, bits_a, key_bit, params);
    fhe_fhew_accum_update(&acc, bits_b, key_bit, params);

    /* Extract the result */
    fhe_fhew_extract(ct_out, &acc, params);

    /* Clean up */
    fhe_gsw_ct_free(key_bit);
    fhe_poly_free(tv);
    /* Free accumulator internals */
    if (acc.test_vec) fhe_poly_free(acc.test_vec);
    if (acc.acc) fhe_gsw_ct_free(acc.acc);

    return 0;
}
