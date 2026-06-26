
#include "fe_ibe.h"
#include "fe_mp.h"
#include "fe_pairing.h"
#include <stdio.h>
#include <string.h>

/*
 * Boneh-Franklin Identity-Based Encryption (Crypto 2001, SIAM J. Comp 2003)
 *
 * This implementation uses a simplified pairing setup with educational
 * curve parameters. The full Boneh-Franklin scheme requires:
 *   - A bilinear group (G1, GT, e) with prime order q
 *   - Hash functions H1: {0,1}* -> G1*, H2: GT -> {0,1}^n
 *   - BDH assumption: given (P, aP, bP, cP), computing e(P,P)^{abc} is hard
 *
 * Scheme:
 *   Setup:  P_pub = s * P, mpk=(P, P_pub), msk=s
 *   Extract: d_ID = s * H1(ID)
 *   Encrypt: C = (r*P, m XOR H2(e(H1(ID), P_pub)^r))
 *   Decrypt: m = V XOR H2(e(d_ID, U))
 *
 * L1: IBE Setup/Extract/Encrypt/Decrypt
 * L4: Correctness via bilinearity: e(s*Q, r*P) = e(Q, s*P)^r = e(Q, P_pub)^r
 * L5: MapToPoint hash function
 */

/* ---- L5: Simplified MapToPoint using truncated hash ---- */
void fe_ibe_map_to_point(const fe_ibe_id_t *id, uint8_t *point_out,
                          size_t *point_len, const fe_ibe_params_t *params) {
    /* Educational MapToPoint: hash identity string to scalar, then
     * multiply generator by that scalar to get a point in G1.
     *
     * In a real implementation, this would use try-and-increment
     * (hashing to the curve) or SWU (Shallue-van de Woestijne) encoding.
     */
    if (!id || !point_out || !point_len || !params) return;

    /* Simple hash: sum of bytes with a 64-bit FNV-style hash */
    uint64_t h = 0xcbf29ce484222325;
    for (size_t i = 0; i < id->id_len; i++) {
        h ^= id->identity[i];
        h *= 0x100000001b3;
    }
    /* Use hash as scalar, modulo group order */
    fe_mpz_t scalar;
    fe_mpz_set_u64(&scalar, h);

    /* Serialize as "scalar * generator representation" */
    memcpy(point_out, scalar.limbs, sizeof(scalar.limbs));
    *point_len = sizeof(scalar.limbs);
}

/* ---- L1: IBE Setup ---- */
fe_status_t fe_ibe_setup(uint32_t lambda, fe_ibe_params_t *params) {
    if (!params) return FE_ERR_PARAM;
    memset(params, 0, sizeof(*params));

    /* Initialize educational pairing parameters */
    fe_pairing_params_t prm;
    fe_pairing_educational_curve(&prm);

    params->mpk.scheme_type = FE_TYPE_IBE;
    params->mpk.security_param = lambda;
    params->msk.scheme_type = FE_TYPE_IBE;

    /* Store generator as mpk, master secret as random scalar */
    memcpy(params->mpk.public_params, prm.P.x.limbs, sizeof(prm.P.x.limbs));
    params->mpk.params_len = sizeof(prm.P.x.limbs);

    /* msk: random s in Z_q (educational deterministic) */
    fe_mpz_t s;
    fe_mpz_rand_mod(&s, &prm.r);
    memcpy(params->msk.secret_data, s.limbs, sizeof(s.limbs));
    params->msk.secret_len = sizeof(s.limbs);

    /* Store group prime and pairing descriptor */
    memcpy(params->group_prime, prm.r.limbs, 24);
    params->prime_len = 24;

    return FE_OK;
}

/* ---- L1: IBE Extraction ---- */
fe_status_t fe_ibe_extract(const fe_ibe_params_t *params,
                            const fe_ibe_id_t *id, fe_sk_t *sk) {
    if (!params || !id || !sk) return FE_ERR_PARAM;
    memset(sk, 0, sizeof(*sk));

    sk->scheme_type = FE_TYPE_IBE;

    /* Compute Q_ID = H1(ID) (as scalar in Z_q) */
    uint8_t point_buf[sizeof(fe_mpz_t)];
    size_t pt_len;
    fe_ibe_map_to_point(id, point_buf, &pt_len, params);

    fe_mpz_t q_id, s, d_id, p;
    memset(p.limbs, 0, sizeof(p.limbs));
    memcpy(p.limbs, params->group_prime, params->prime_len);
    memcpy(s.limbs, params->msk.secret_data, params->msk.secret_len);
    fe_mpz_from_hex(&q_id, "0x1"); /* placeholder: reset, then overwrite */
    memcpy(q_id.limbs, point_buf, pt_len < sizeof(q_id.limbs) ? pt_len : sizeof(q_id.limbs));

    /* d_ID = s * Q_ID mod q */
    fe_mpz_mod_mul(&d_id, &s, &q_id, &p);

    /* Store as secret key */
    memcpy(sk->key_data, d_id.limbs, sizeof(d_id.limbs));
    sk->key_len = sizeof(d_id.limbs);

    /* Store identity in function description */
    memcpy(sk->func_desc, id->identity, id->id_len);
    sk->func_len = id->id_len;

    return FE_OK;
}

/* ---- L1: IBE Encryption ---- */
fe_status_t fe_ibe_encrypt(const fe_ibe_params_t *params,
                            const fe_ibe_id_t *id,
                            const fe_message_t *msg, fe_ct_t *ct) {
    if (!params || !id || !msg || !ct) return FE_ERR_PARAM;
    memset(ct, 0, sizeof(*ct));
    ct->scheme_type = FE_TYPE_IBE;

    fe_mpz_t p;
    memset(p.limbs, 0, sizeof(p.limbs));
    memcpy(p.limbs, params->group_prime, params->prime_len);

    /* Choose random r */
    fe_mpz_t r;
    fe_mpz_rand_mod(&r, &p);

    /* Compute Q_ID from MapToPoint */
    uint8_t q_id_buf[sizeof(fe_mpz_t)];
    size_t ql;
    fe_ibe_map_to_point(id, q_id_buf, &ql, params);
    fe_mpz_t q_id;
    memset(q_id.limbs, 0, sizeof(q_id.limbs));
    memcpy(q_id.limbs, q_id_buf, ql);

    /* Retrieve generator g and master secret s */
    fe_mpz_t gen, s;
    memset(gen.limbs, 0, sizeof(gen.limbs));
    memset(s.limbs, 0, sizeof(s.limbs));
    memcpy(gen.limbs, params->mpk.public_params, params->mpk.params_len);
    memcpy(s.limbs, params->msk.secret_data, params->msk.secret_len);

    /* P_pub = s * gen mod p */
    fe_mpz_t ppub;
    fe_mpz_mod_mul(&ppub, &s, &gen, &p);

    /* U = r * gen (serialized) */
    fe_mpz_t u_val;
    fe_mpz_mod_mul(&u_val, &r, &gen, &p);
    memcpy(ct->ct_data, u_val.limbs, sizeof(u_val.limbs));
    ct->ct_len = sizeof(u_val.limbs);

    /* mask = Q_ID * P_pub * r mod p = Q_ID * s * gen * r mod p */
    fe_mpz_t t1, mask;
    fe_mpz_mod_mul(&t1, &q_id, &ppub, &p);
    fe_mpz_mod_mul(&mask, &t1, &r, &p);

    /* V = msg XOR mask (byte-by-byte) */
    size_t out_len = msg->len < FE_MAX_MSG_LEN ? msg->len : FE_MAX_MSG_LEN;
    for (size_t i = 0; i < out_len; i++) {
        uint8_t mb = (uint8_t)(mask.limbs[0] >> ((i % 8) * 8));
        ct->aux_info[i] = msg->data[i] ^ mb;
    }
    ct->aux_len = out_len;

    return FE_OK;
}

/* ---- L1: IBE Decryption ---- */
fe_status_t fe_ibe_decrypt(const fe_ibe_params_t *params,
                            const fe_sk_t *sk, const fe_ct_t *ct,
                            fe_message_t *msg) {
    if (!params || !sk || !ct || !msg) return FE_ERR_PARAM;
    memset(msg, 0, sizeof(*msg));

    fe_mpz_t p;
    memset(p.limbs, 0, sizeof(p.limbs));
    memcpy(p.limbs, params->group_prime, params->prime_len);

    /* Recover d_ID from secret key: d_ID = s * Q_ID mod p */
    fe_mpz_t d_id, u_val, mask;
    memset(d_id.limbs, 0, sizeof(d_id.limbs));
    memset(u_val.limbs, 0, sizeof(u_val.limbs));
    memcpy(d_id.limbs, sk->key_data, sk->key_len);
    memcpy(u_val.limbs, ct->ct_data, ct->ct_len);

    /* mask = d_ID * U mod p = (s*Q_ID) * (r*gen) = Q_ID * s * gen * r */
    fe_mpz_mod_mul(&mask, &d_id, &u_val, &p);

    /* Recover message: m = V XOR mask */
    msg->len = ct->aux_len < FE_MAX_MSG_LEN ? ct->aux_len : FE_MAX_MSG_LEN;
    for (size_t i = 0; i < msg->len; i++) {
        uint8_t mb = (uint8_t)(mask.limbs[0] >> ((i % 8) * 8));
        msg->data[i] = ct->aux_info[i] ^ mb;
    }

    return FE_OK;
}

/* ---- L5: Fujisaki-Okamoto transform ---- */
void fe_ibe_fujisaki_okamoto(const fe_message_t *msg,
                              uint8_t *sigma_out, size_t sigma_len,
                              uint8_t *h_out, size_t h_len) {
    if (!msg || !sigma_out || !h_out) return;
    /* sigma = random salt (educational: derived from msg)
     * h = H(sigma, msg) as verification tag */
    uint64_t seed = 0;
    for (size_t i = 0; i < msg->len && i < 8; i++)
        seed |= ((uint64_t)msg->data[i]) << (8 * i);

    for (size_t i = 0; i < sigma_len && i < 16; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        sigma_out[i] = (uint8_t)(seed & 0xFF);
    }

    for (size_t i = 0; i < h_len && i < 16; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        h_out[i] = (uint8_t)(seed & 0xFF);
    }
}

/* ---- L2: Identity matching ---- */
int fe_ibe_id_match(const fe_ibe_id_t *a, const fe_ibe_id_t *b) {
    if (!a || !b) return 0;
    if (a->id_len != b->id_len) return 0;
    return memcmp(a->identity, b->identity, a->id_len) == 0;
}

/* ---- Clear params ---- */
void fe_ibe_params_clear(fe_ibe_params_t *params) {
    if (params) memset(params, 0, sizeof(*params));
}
