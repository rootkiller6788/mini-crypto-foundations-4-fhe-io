/**
 * fe_pairing.h — Bilinear Pairing Operations for FE
 *
 * A bilinear pairing is a map e: G1 x G2 -> GT where G1, G2, GT are groups
 * of prime order p. The pairing satisfies:
 *
 *   Bilinearity: e(g1^a, g2^b) = e(g1, g2)^{ab} for all a,b in Z_p
 *   Non-degeneracy: e(g1, g2) != 1_GT (if g1,g2 are generators)
 *   Computability: e can be computed efficiently
 *
 * Pairing types (Galbraith-Paterson-Smart 2008):
 *   Type 1: G1 = G2  (symmetric pairing, e.g., supersingular curves)
 *   Type 2: G1 != G2 with efficient homomorphism G2 -> G1
 *   Type 3: G1 != G2 with no efficient homomorphism (most efficient)
 *
 * For educational purposes, we implement a simplified pairing on a
 * small-order supersingular elliptic curve (Type 1).
 *
 * Reference:
 *   Boneh & Franklin (2001) "Identity-Based Encryption from the Weil Pairing"
 *   Silverman "The Arithmetic of Elliptic Curves" (2009)
 *
 * Knowledge Mapping:
 *   L1: Bilinear map definition, pairing-based cryptography
 *   L2: CDH/DDH/BDH computational assumptions in pairing groups
 *   L3: Elliptic curves over finite fields, Tate/Weil pairing, group law
 *   L4: MOV/Frey-Ruck attack: DLP in G1 reduces to DLP in GT extension field
 *   L5: Miller's algorithm for Weil pairing computation
 *   L6: Tripartite Diffie-Hellman (Joux 2000) using pairings
 */

#ifndef FE_PAIRING_H
#define FE_PAIRING_H

#include "fe_core.h"
#include "fe_mp.h"

/**
 * L3: Elliptic curve point in affine coordinates (x, y).
 *
 * For a curve E: y^2 = x^3 + ax + b over GF(p),
 * a point P = (x, y) satisfies the curve equation.
 * The point at infinity O is represented by the "infinity" flag.
 */
typedef struct fe_ec_point {
    fe_mpz_t x;
    fe_mpz_t y;
    int infinity;    /* 1 if this is the point at infinity O */
} fe_ec_point_t;

/**
 * L3: Elliptic curve parameters.
 *
 * E: y^2 = x^3 + ax + b (mod p)
 * The group order N is the number of points on the curve.
 */
typedef struct fe_ec_params {
    fe_mpz_t p;       /* field characteristic (prime) */
    fe_mpz_t a;       /* curve parameter a */
    fe_mpz_t b;       /* curve parameter b */
    fe_mpz_t N;       /* group order = #E(GF(p)) */
    fe_mpz_t h;       /* cofactor */
} fe_ec_params_t;

/**
 * L3: Pairing parameters.
 *
 * For a symmetric (Type 1) pairing, G1 = G2 = E[r] (r-torsion subgroup).
 * The embedding degree k is the smallest integer such that r | (p^k - 1).
 *
 * For educational pairing: use a small curve with embedding degree k=2.
 */
typedef struct fe_pairing_params {
    fe_ec_params_t curve;
    fe_mpz_t r;             /* subgroup order (prime) */
    int embedding_degree;   /* k */
    fe_ec_point_t P;         /* generator of G1 */
    fe_ec_point_t Q;         /* second generator (independent) */
} fe_pairing_params_t;

/**
 * L5: Miller's algorithm for computing the Weil pairing.
 *
 * Given P, Q in E[r], compute e_r(P, Q) = f_{r,P}(Q) / f_{r,Q}(P)
 * where f_{n,P} is the Miller function with divisor n[P] - [nP] - (n-1)[O].
 *
 * Algorithm: double-and-add on the Miller function.
 * Complexity: O(log r) elliptic curve operations, O(log r) field operations.
 *
 * This is the foundational algorithm that enables all pairing-based FE.
 */
fe_status_t fe_pairing_weil(const fe_pairing_params_t *params,
                             const fe_ec_point_t *P,
                             const fe_ec_point_t *Q,
                             fe_mpz_t *result);

/**
 * L5: Simplified Tate pairing for educational use.
 *
 * The (reduced) Tate pairing: t_r(P, Q) = f_{r,P}(Q)^{(p^k-1)/r}.
 * More efficient than Weil in practice by factor ~2.
 */
fe_status_t fe_pairing_tate(const fe_pairing_params_t *params,
                             const fe_ec_point_t *P,
                             const fe_ec_point_t *Q,
                             fe_mpz_t *result);

/**
 * L3: Elliptic curve point addition: R = P + Q.
 *
 * Standard chord-and-tangent law over GF(p).
 * Handles all cases: O + P = P, P + (-P) = O, generic addition.
 */
void fe_ec_add(const fe_ec_params_t *curve,
                const fe_ec_point_t *P,
                const fe_ec_point_t *Q,
                fe_ec_point_t *R);

/**
 * L3: Elliptic curve point doubling: R = 2 * P.
 */
void fe_ec_dbl(const fe_ec_params_t *curve,
                const fe_ec_point_t *P,
                fe_ec_point_t *R);

/**
 * L3: Scalar multiplication: R = k * P using double-and-add.
 */
void fe_ec_mul(const fe_ec_params_t *curve,
                const fe_mpz_t *k,
                const fe_ec_point_t *P,
                fe_ec_point_t *R);

/**
 * L3: Check if point lies on the curve.
 * Returns 1 if y^2 = x^3 + ax + b (mod p), 0 otherwise.
 */
int fe_ec_on_curve(const fe_ec_params_t *curve, const fe_ec_point_t *P);

/**
 * L3: Field extension arithmetic for embedding degree 2.
 * GT is a subgroup of GF(p^2)*, represented as a + b*sqrt(d) mod p.
 */
typedef struct fe_fp2 {
    fe_mpz_t a;   /* real part */
    fe_mpz_t b;   /* sqrt(d) part */
} fe_fp2_t;

/** Multiply two elements in GF(p^2). */
void fe_fp2_mul(fe_fp2_t *r, const fe_fp2_t *x, const fe_fp2_t *y,
                 const fe_mpz_t *p, const fe_mpz_t *d);

/** Exponentiate in GF(p^2): r = x^e mod p. */
void fe_fp2_exp(fe_fp2_t *r, const fe_fp2_t *x, const fe_mpz_t *e,
                 const fe_mpz_t *p, const fe_mpz_t *d);

/** Final exponentiation for Tate pairing: (p^k - 1) / r. */
void fe_pairing_final_exp(fe_fp2_t *r, const fe_pairing_params_t *params);

/**
 * L6: Joux's tripartite Diffie-Hellman (ANTS 2000).
 *
 * Three parties A, B, C exchange a shared key in one round using pairings:
 *   A broadcasts a*P, B broadcasts b*P, C broadcasts c*P.
 *   Each computes K = e(P, P)^{a*b*c}.
 *
 * This was the first positive application of pairings in cryptography.
 */
void fe_pairing_tripartite_dh(const fe_pairing_params_t *params,
                               const fe_mpz_t *a, const fe_mpz_t *b,
                               const fe_mpz_t *c, fe_mpz_t *shared_key);

/** Initialize a small educational elliptic curve for demonstrations. */
void fe_pairing_educational_curve(fe_pairing_params_t *params);

#endif /* FE_PAIRING_H */
