/**
 * fe_inner_product.h — Inner Product Encryption (IPE)
 *
 * IPE is a functional encryption scheme for the function family
 *   F = { f_v(x) = <x, v> } for vectors x, v in Z_p^n
 *
 * Given an encryption of x and a secret key for v, decryption reveals
 * the inner product <x, v> = sum_{i=1}^n x_i * v_i mod p.
 *
 * This is one of the simplest non-trivial FE constructions and serves as
 * a pedagogical bridge from public-key encryption to general FE.
 *
 * Construction from pairings (Katz-Sahai-Waters, 2008):
 *   Setup(1^lambda, n) -> (mpk, msk):
 *     Choose g1 in G1, g2 in G2 (generators of bilinear groups).
 *     Choose random s1,...,sn, t1,...,tn from Z_p.
 *   KeyGen(msk, v): sk_v = prod_{i=1}^n g1^{s_i * v_i}
 *   Encrypt(mpk, x): ct = {ct_i = g2^{t_i * x_i}} for i=1..n
 *   Decrypt(sk_v, ct): e(sk_v, g2) / prod_i e(g1^{s_i * v_i}, ct_i)?
 *
 * Simpler construction (Abdalla et al., 2015, from DDH):
 *   Setup: pick random s, t0, t1. mpk = (g^s, g^{t0}, g^{t1}).
 *   KeyGen(msk, v): sk = (s - <t, v>) mod p
 *   Encrypt(mpk, x): ct0 = g^r, ct_i = g^{t_i * r} * g^{x_i}
 *   Decrypt: use sk to compute g^{<t,x>*r + <x,v>}, then discrete-log <x,v>
 *
 * Knowledge Mapping:
 *   L1: IPE definition, inner-product function family
 *   L2: Function hiding vs message hiding
 *   L3: Vector spaces Z_p^n, bilinear pairings
 *   L4: Security reduction to DDH / SXDH assumption
 *   L5: Katz-Sahai-Waters IPE construction
 *   L6: Encrypted database queries (threshold inner product)
 *   L7: Privacy-preserving statistics (correlations, weighted sums)
 *   L8: Function-private IPE, multi-input IPE
 */

#ifndef FE_INNER_PRODUCT_H
#define FE_INNER_PRODUCT_H

#include "fe_core.h"
#include "fe_mp.h"

#define FE_IPE_MAX_DIM         16
#define FE_IPE_MAX_PRIME_LEN   64

/**
 * L3: Vector over Z_p of dimension up to FE_IPE_MAX_DIM.
 */
typedef struct fe_ipe_vector {
    fe_mpz_t entries[FE_IPE_MAX_DIM];
    size_t dim;
    fe_mpz_t modulus;
} fe_ipe_vector_t;

/**
 * L1: IPE scheme parameters.
 *
 * Based on the DDH-based construction from Abdalla-Bourse-De Caro-Pointcheval (PKC 2015).
 * Using a cyclic group G = <g> of prime order p.
 */
typedef struct fe_ipe_params {
    fe_mpk_t mpk;
    fe_msk_t msk;
    fe_mpz_t p;                  /* group order (prime) */
    size_t vector_dim;           /* dimension n */
    /* mpk components: g, h1 = g^{t1}, ..., hn = g^{tn}, u = g^s */
    uint8_t generator[FE_MP_LIMBS * 8];
    uint8_t h[FE_IPE_MAX_DIM][FE_MP_LIMBS * 8];
    uint8_t u[FE_MP_LIMBS * 8];
    /* msk components: s, t1, ..., tn */
    fe_mpz_t master_s;
    fe_mpz_t t[FE_IPE_MAX_DIM];
} fe_ipe_params_t;

/**
 * L1: IPE Setup.
 *
 * Setup(1^lambda, n) -> (mpk, msk)
 *
 * Choose random s, t1..tn in Z_p.
 * mpk = (g, h1 = g^{t1}, ..., hn = g^{tn}, u = g^s).
 * msk = (s, t1, ..., tn).
 */
fe_status_t fe_ipe_setup(uint32_t lambda, size_t dim, fe_ipe_params_t *params);

/**
 * L1: IPE Key Generation for vector v.
 *
 * KeyGen(msk, v) -> sk_v
 *
 * Given msk = (s, t) and vector v = (v1,...,vn):
 *   sk_v = s - sum_{i=1}^n t_i * v_i mod p
 */
fe_status_t fe_ipe_keygen(const fe_ipe_params_t *params,
                           const fe_ipe_vector_t *v,
                           fe_sk_t *sk);

/**
 * L1: IPE Encryption of vector x.
 *
 * Encrypt(mpk, x) -> ct
 *
 * Choose random r in Z_p:
 *   ct0 = g^r
 *   ct_i = h_i^r * g^{x_i} = g^{t_i * r + x_i} for i=1..n
 */
fe_status_t fe_ipe_encrypt(const fe_ipe_params_t *params,
                            const fe_ipe_vector_t *x,
                            fe_ct_t *ct);

/**
 * L1: IPE Decryption.
 *
 * Decrypt(sk_v, ct) -> <x, v>
 *
 * Compute: g^{sk_v * r + sum x_i * v_i}, then solve discrete log for <x, v>.
 * Since <x, v> is small (bounded range), use baby-step giant-step or brute force.
 *
 * Correctness:
 *   e = u^r * prod_i ct_i^{v_i} / ct0^{sk_v}
 *     = g^{s*r} * prod_i g^{(t_i*r + x_i)*v_i} / g^{(s - sum t_i*v_i)*r}
 *     = g^{sum_i x_i * v_i} = g^{<x,v>}
 */
fe_status_t fe_ipe_decrypt(const fe_ipe_params_t *params,
                            const fe_sk_t *sk,
                            const fe_ct_t *ct,
                            int64_t *inner_product);

/**
 * L2: Function privacy for IPE.
 *
 * In the function-hiding setting, both x and v must remain hidden.
 * The DDH-IPE scheme can be upgraded to function privacy using
 * the dual pairing vector space framework (Okamoto-Takashima 2010).
 *
 * This function computes a re-randomized key for the same v that
 * is unlinkable to the original key.
 */
void fe_ipe_rerandomize_key(const fe_ipe_params_t *params,
                             const fe_sk_t *sk,
                             fe_sk_t *sk_new);

/**
 * L5: Discrete log solver for small ranges (used in IPE decryption).
 *
 * Given g and h = g^x where 0 <= x < bound, find x.
 * Uses baby-step giant-step: O(sqrt(bound)) group operations.
 */
int fe_ipe_dlog_small(const uint8_t *g, const uint8_t *h,
                       int64_t bound, const fe_mpz_t *p,
                       int64_t *x_out);

#endif /* FE_INNER_PRODUCT_H */
