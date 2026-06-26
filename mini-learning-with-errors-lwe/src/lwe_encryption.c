/**
 * lwe_encryption.c ? Regev's LWE-Based Public-Key Encryption Scheme
 *
 * Implements the first PKE from LWE (Regev 2005, J. ACM 2009):
 *   KeyGen, Encrypt (single bit), Decrypt, Homomorphic XOR,
 *   Multi-bit message encryption, Ciphertext noise estimation.
 *
 * Knowledge points:
 *   L1: Regev encryption scheme definition
 *   L2: Public-key encryption from LWE
 *   L4: Correctness theorem (|error| < q/4 implies correct decryption)
 *   L5: KeyGen/Enc/Dec algorithms, homomorphic addition
 *   L6: Bit-by-bit encryption as canonical LWE application
 *   L7: Application to post-quantum cryptography
 *
 * Reference: Regev, O. "On lattices, learning with errors, random linear
 *            codes, and cryptography." J. ACM 56(6), 2009.
 */

#include "lwe_encryption.h"
#include <string.h>
#include <math.h>
#include <stdlib.h>

/* ?????????????????????????????????????????????????????????????????????????
 * L5: Key Generation ? KeyGen(1^n)
 *
 * Algorithm:
 *   1. Sample secret key s ? Z_q^n uniformly
 *   2. Sample matrix A ? Z_q^{m?n} uniformly
 *   3. Sample error vector e ? ?^m (discrete Gaussian)
 *   4. Compute b = A?s + e (mod q)
 *   5. pk = (A, b), sk = s
 *
 * Security: IND-CPA under the LWE assumption (Regev 2005).
 * The public key (A, b) is indistinguishable from (A, u) where
 * u is uniform ? this is exactly the Decision-LWE assumption.
 * ??????????????????????????????????????????????????????????????????????? */

int lwe_keygen(LWE_KeyPair *kp, const LWE_Params *params,
               LWE_PRNG *rng, const DiscreteGaussianParams *dg)
{
    if (!kp || !params || !rng || !dg) return -1;

    /* Initialize with zeros */
    memset(kp, 0, sizeof(*kp));
    kp->params = *params;

    /* 1. Allocate and generate secret key s */
    kp->sk = lwe_secretkey_alloc(params->n, params->q);
    if (!kp->sk.s) return -2;
    lwe_secretkey_generate(&kp->sk, rng, 0, dg);

    /* 2. Allocate public key components */
    kp->pk.A = lwe_matrix_alloc(params->m, params->n, params->q);
    if (!kp->pk.A.data) { lwe_secretkey_free(&kp->sk); return -3; }

    kp->pk.b = lwe_vector_alloc(params->m, params->q);
    if (!kp->pk.b.v) {
        lwe_matrix_free(&kp->pk.A);
        lwe_secretkey_free(&kp->sk);
        return -4;
    }
    kp->pk.params = *params;

    /* 3-4. Generate LWE instance as public key */
    LWE_Instance pk_inst;
    pk_inst.A = kp->pk.A;
    pk_inst.b = kp->pk.b;
    pk_inst.params = *params;

    int ret = lwe_instance_generate(&pk_inst, &kp->sk, rng, dg);
    if (ret != 0) {
        lwe_matrix_free(&kp->pk.A);
        lwe_vector_free(&kp->pk.b);
        lwe_secretkey_free(&kp->sk);
        return -5;
    }

    return 0;
}

void lwe_keypair_free(LWE_KeyPair *kp)
{
    if (!kp) return;
    lwe_matrix_free(&kp->pk.A);
    lwe_vector_free(&kp->pk.b);
    lwe_secretkey_free(&kp->sk);
    memset(kp, 0, sizeof(*kp));
}

/* ?????????????????????????????????????????????????????????????????????????
 * L5: Encryption ? Enc(pk, ?)
 *
 * Algorithm:
 *   1. Sample r ? {0,1}^m uniformly
 *   2. Compute c1 = r^T ? A (mod q)
 *   3. Compute c2 = r^T ? b + ? ? ?q/2? (mod q)
 *   4. Output ct = (c1, c2)
 *
 * The ciphertext has size: n?log q + log q bits.
 * Expansion factor ? (n+1)/1 = n+1 for 1 bit of plaintext.
 *
 * Noise: The fresh noise is r^T?e, with |r^T?e| ? m?B.
 * ??????????????????????????????????????????????????????????????????????? */

int lwe_encrypt_bit(LWE_Ciphertext *ct, const LWE_PublicKey *pk,
                    int mu, LWE_PRNG *rng)
{
    if (!ct || !pk || !rng) return -1;
    if (!ct->c1 || !pk->A.data || !pk->b.v) return -2;
    if (pk->A.rows != pk->b.dim) return -3;
    if (ct->n != pk->A.cols) return -4;
    if (mu != 0 && mu != 1) return -5;

    size_t m = pk->A.rows;

    lwe_mod_t q = pk->A.q;
    lwe_coeff_t half_q = (lwe_coeff_t)(q / 2);

    /* 1. Sample randomness r ? {0,1}^m */
    LWE_Vector r = lwe_vector_alloc(m, q);
    if (!r.v) return -6;
    lwe_randomness_generate(&r, rng);

    /* 2. c1 = r^T ? A */
    LWE_Vector c1_vec; c1_vec.v = ct->c1; c1_vec.dim = ct->n; c1_vec.q = ct->q;
    int ret = lwe_vecmat_mul(&c1_vec, &r, &pk->A);
    if (ret != 0) { lwe_vector_free(&r); return -7; }

    /* 3. c2 = r^T ? b + ? ? ?q/2? */
    lwe_coeff_t rt_b = lwe_dot_product(&r, &pk->b);
    lwe_coeff_t mu_term = (mu == 1) ? half_q : 0;
    ct->c2 = lwe_mod_add(rt_b, mu_term, q);

    lwe_vector_free(&r);
    return 0;
}

/* ?????????????????????????????????????????????????????????????????????????
 * L5: Decryption ? Dec(sk, ct)
 *
 * Algorithm:
 *   1. Compute d = c2 - ?c1, s? (mod q)
 *   2. Center d to [-q/2, q/2)
 *   3. If |d| < q/4, output 0; else output 1
 *
 * Correctness proof (L4):
 *   c2 - ?c1, s? = (r^T?b + ???q/2?) - r^T?A?s
 *                 = r^T?(A?s + e) + ???q/2? - r^T?A?s
 *                 = r^T?e + ???q/2?
 *
 * If |r^T?e| < q/4, then:
 *   - ?=0: d = r^T?e ? [-q/4, q/4], |d| < q/4 ? output 0
 *   - ?=1: d = r^T?e + q/2 ? [q/4, 3q/4], centered is in [-q/4, q/4]
 *          but shifted; key: |d - q/2| = |r^T?e| < q/4
 *          Since q/2 > q/4, d is closer to q/2 than 0 ? output 1
 * ??????????????????????????????????????????????????????????????????????? */

int lwe_decrypt_bit(const LWE_Ciphertext *ct, const LWE_SecretKey *sk)
{
    if (!ct || !sk) return -1;
    if (!ct->c1 || !sk->s) return -2;
    if (ct->n != sk->n) return -3;
    if (ct->q != sk->q) return -4;

    lwe_mod_t q = ct->q;

    /* 1. Compute inner product ?c1, s? */
    LWE_Vector c1_vec;
    c1_vec.v   = ct->c1;
    c1_vec.dim = ct->n;
    c1_vec.q   = ct->q;

    lwe_coeff_t inner = lwe_dot_product(&c1_vec, (const LWE_Vector *)sk);

    /* d = c2 - inner (mod q) */
    lwe_coeff_t d = lwe_mod_sub(ct->c2, inner, q);

    /* 2. Center d to [-q/2, q/2) */
    lwe_coeff_t d_centered = lwe_mod_center(d, q);

    /* 3. Decision boundary at q/4 */
    lwe_coeff_t half_q = (lwe_coeff_t)(q / 2);
    lwe_coeff_t quarter_q = (lwe_coeff_t)(q / 4);

    /* Compute absolute value of centered d */
    lwe_coeff_t abs_d = (d_centered >= 0) ? d_centered : -d_centered;

    if (abs_d < quarter_q) {
        return 0;
    } else {
        /* Check if closer to half_q (i.e., ?=1) */
        lwe_coeff_t dist_to_half = (d_centered >= 0)
            ? ((d_centered > half_q) ? (d_centered - half_q) : (half_q - d_centered))
            : ((d_centered < -half_q) ? (-half_q - d_centered) : (d_centered + half_q));
        if (dist_to_half < 0) dist_to_half = -dist_to_half;

        if (dist_to_half < quarter_q) {
            return 1;
        }
        /* Fallback: if ambiguous, return -1 (decryption error) */
        return -2;
    }
}

/* ?????????????????????????????????????????????????????????????????????????
 * L5: Homomorphic Operations
 *
 * Plaintext space: {0,1} with XOR (addition mod 2).
 * Ciphertext addition corresponds to plaintext XOR.
 *
 * Noise growth under addition:
 *   e_sum = e_1 + e_2,  ||e_sum|| ? ||e_1|| + ||e_2||
 * ??????????????????????????????????????????????????????????????????????? */

int lwe_homomorphic_add(LWE_Ciphertext *ct_sum,
                         const LWE_Ciphertext *ct1,
                         const LWE_Ciphertext *ct2)
{
    if (!ct_sum || !ct1 || !ct2) return -1;
    if (ct1->n != ct2->n || ct1->q != ct2->q) return -2;
    if (ct_sum->n != ct1->n || ct_sum->q != ct1->q) return -3;
    if (!ct_sum->c1 || !ct1->c1 || !ct2->c1) return -4;

    lwe_mod_t q = ct1->q;

    /* c1_sum = c1_1 + c1_2 (mod q) */
    for (size_t i = 0; i < ct1->n; i++) {
        ct_sum->c1[i] = lwe_mod_add(ct1->c1[i], ct2->c1[i], q);
    }

    /* c2_sum = c2_1 + c2_2 (mod q) */
    ct_sum->c2 = lwe_mod_add(ct1->c2, ct2->c2, q);

    return 0;
}

int lwe_homomorphic_xor_plain(LWE_Ciphertext *ct, int mu, lwe_mod_t q)
{
    if (!ct) return -1;
    if (mu != 0 && mu != 1) return -2;
    if (q == 0) return -3;

    lwe_coeff_t half_q = (lwe_coeff_t)(q / 2);
    lwe_coeff_t mu_term = (mu == 1) ? half_q : 0;
    ct->c2 = lwe_mod_add(ct->c2, mu_term, q);

    return 0;
}

/**
 * lwe_ciphertext_noise ? Estimate the noise in a ciphertext.
 *
 * Computes nse = |c2 - ?c1, s? - ???q/2?| in centered representation.
 *
 * This is the total error that builds up through homomorphic operations.
 * When noise ? q/4, decryption may fail.
 */
double lwe_ciphertext_noise(const LWE_Ciphertext *ct, const LWE_SecretKey *sk)
{
    if (!ct || !sk || !ct->c1 || !sk->s) return -1.0;
    if (ct->n != sk->n || ct->q != sk->q) return -2.0;
    if (ct->q == 0) return -3.0;

    lwe_mod_t q = ct->q;
    lwe_coeff_t half_q = (lwe_coeff_t)(q / 2);

    /* Compute inner product */
    LWE_Vector c1_vec;
    c1_vec.v = ct->c1;
    c1_vec.dim = ct->n;
    c1_vec.q = ct->q;

    lwe_coeff_t inner = lwe_dot_product(&c1_vec, (const LWE_Vector *)sk);

    /* d = c2 - inner */
    lwe_coeff_t d = lwe_mod_sub(ct->c2, inner, q);
    lwe_coeff_t d_centered = lwe_mod_center(d, q);

    double abs_d = (d_centered >= 0) ? (double)d_centered : -(double)d_centered;
    double quarter_q_val = (double)q / 4.0;

    /* Check if closer to 0 or half_q */
    if (abs_d < quarter_q_val) {
        /* ? = 0, noise = |d| */
        return abs_d;
    } else {
        /* ? = 1, noise = |d - half_q| */
        double dist = abs_d - (double)half_q;
        if (dist < 0) dist = -dist;
        return dist;
    }
}

/* ?????????????????????????????????????????????????????????????????????????
 * Multi-bit message encryption
 *
 * Encrypts each bit independently using the same public key.
 * For a k-bit message, produces k ciphertexts.
 *
 * Security: IND-CPA holds by hybrid argument over k bits.
 * Size: k * (n + 1) * log q bits.
 * ??????????????????????????????????????????????????????????????????????? */

LWE_MultiCiphertext lwe_multict_alloc(size_t k, const LWE_Params *params)
{
    LWE_MultiCiphertext mct;
    memset(&mct, 0, sizeof(mct));
    if (!params || k == 0) return mct;

    mct.k = k;
    mct.params = *params;
    mct.bits = (LWE_Ciphertext *)calloc(k, sizeof(LWE_Ciphertext));
    if (!mct.bits) { mct.k = 0; return mct; }

    for (size_t i = 0; i < k; i++) {
        mct.bits[i] = lwe_ciphertext_alloc(params->n, params->q);
        if (!mct.bits[i].c1) {
            /* Clean up already-allocated bits */
            for (size_t j = 0; j < i; j++) {
                lwe_ciphertext_free(&mct.bits[j]);
            }
            free(mct.bits);
            mct.bits = NULL;
            mct.k = 0;
            return mct;
        }
    }

    return mct;
}

void lwe_multict_free(LWE_MultiCiphertext *mct)
{
    if (!mct || !mct->bits) return;
    for (size_t i = 0; i < mct->k; i++) {
        lwe_ciphertext_free(&mct->bits[i]);
    }
    free(mct->bits);
    mct->bits = NULL;
    mct->k = 0;
}

int lwe_encrypt_message(LWE_MultiCiphertext *mct, const LWE_PublicKey *pk,
                         uint64_t msg, LWE_PRNG *rng)
{
    if (!mct || !pk || !rng || !mct->bits) return -1;

    for (size_t i = 0; i < mct->k; i++) {
        int bit = (int)((msg >> i) & 1);
        int ret = lwe_encrypt_bit(&mct->bits[i], pk, bit, rng);
        if (ret != 0) return -2;
    }

    return 0;
}

uint64_t lwe_decrypt_message(const LWE_MultiCiphertext *mct,
                              const LWE_SecretKey *sk)
{
    if (!mct || !sk) return 0;
    if (!mct->bits) return 0;

    uint64_t msg = 0;
    for (size_t i = 0; i < mct->k && i < 64; i++) {
        int bit = lwe_decrypt_bit(&mct->bits[i], sk);
        if (bit == 1) {
            msg |= (UINT64_C(1) << i);
        }
        /* If bit == 0 or -1 (error), treat as 0 */
    }

    return msg;
}
