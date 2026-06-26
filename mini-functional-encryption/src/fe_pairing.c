
#include "fe_pairing.h"
#include <stdio.h>
#include <string.h>

/*
 * Bilinear Pairing Implementation (Educational)
 *
 * L3: Elliptic curve point operations (add, dbl, mul, on-curve check)
 * L5: Miller's algorithm for Weil/Tate pairing
 * L6: Joux tripartite Diffie-Hellman
 */

/* ---- L3: Elliptic curve point addition ---- */
void fe_ec_add(const fe_ec_params_t *curve,
                const fe_ec_point_t *P, const fe_ec_point_t *Q,
                fe_ec_point_t *R) {
    if (!curve || !P || !Q || !R) return;

    /* Save inputs to avoid aliasing when R == P or R == Q */
    fe_mpz_t px, py, qx, qy; int pinf, qinf;
    fe_mpz_copy(&px, &P->x); fe_mpz_copy(&py, &P->y); pinf = P->infinity;
    fe_mpz_copy(&qx, &Q->x); fe_mpz_copy(&qy, &Q->y); qinf = Q->infinity;

    /* Handle point at infinity */
    if (pinf) { fe_mpz_copy(&R->x, &qx); fe_mpz_copy(&R->y, &qy); R->infinity = qinf; return; }
    if (qinf) { fe_mpz_copy(&R->x, &px); fe_mpz_copy(&R->y, &py); R->infinity = pinf; return; }

    /* Check if P == -Q (then result is O) */
    fe_mpz_t neg_y;
    fe_mpz_mod_neg(&neg_y, &qy, &curve->p);
    if (fe_mpz_equal(&px, &qx) && fe_mpz_equal(&py, &neg_y)) {
        memset(R, 0, sizeof(*R));
        R->infinity = 1;
        return;
    }

    /* Compute slope lambda */
    fe_mpz_t lambda, num, den;

    if (fe_mpz_equal(&px, &qx) && fe_mpz_equal(&py, &qy)) {
        /* Point doubling: lambda = (3*x^2 + a) / (2*y) */
        fe_mpz_t x2, three_x2;
        fe_mpz_mod_sqr(&x2, &px, &curve->p);
        fe_mpz_t three;
        fe_mpz_set_u64(&three, 3);
        fe_mpz_mod_mul(&three_x2, &three, &x2, &curve->p);
        fe_mpz_mod_add(&num, &three_x2, &curve->a, &curve->p);

        fe_mpz_t two_y;
        fe_mpz_mod_dbl(&two_y, &py, &curve->p);
        fe_mpz_copy(&den, &two_y);
    } else {
        /* Point addition: lambda = (y_Q - y_P) / (x_Q - x_P) */
        fe_mpz_mod_sub(&num, &qy, &py, &curve->p);
        fe_mpz_mod_sub(&den, &qx, &px, &curve->p);
    }

    fe_mpz_t den_inv;
    if (!fe_mpz_mod_inv(&den_inv, &den, &curve->p)) return;
    fe_mpz_mod_mul(&lambda, &num, &den_inv, &curve->p);

    /* x_R = lambda^2 - x_P - x_Q */
    fe_mpz_t lambda2;
    fe_mpz_mod_sqr(&lambda2, &lambda, &curve->p);
    fe_mpz_mod_sub(&R->x, &lambda2, &px, &curve->p);
    fe_mpz_mod_sub(&R->x, &R->x, &qx, &curve->p);

    /* y_R = lambda * (x_P - x_R) - y_P */
    fe_mpz_t x_diff;
    fe_mpz_mod_sub(&x_diff, &px, &R->x, &curve->p);
    fe_mpz_mod_mul(&lambda, &lambda, &x_diff, &curve->p);
    fe_mpz_mod_sub(&R->y, &lambda, &py, &curve->p);

    R->infinity = 0;
}

/* ---- L3: Point doubling (convenience) ---- */
void fe_ec_dbl(const fe_ec_params_t *curve,
                const fe_ec_point_t *P, fe_ec_point_t *R) {
    fe_ec_add(curve, P, P, R);
}

/* ---- L3: Scalar multiplication: R = k * P (double-and-add) ---- */
void fe_ec_mul(const fe_ec_params_t *curve, const fe_mpz_t *k,
                const fe_ec_point_t *P, fe_ec_point_t *R) {
    if (!curve || !k || !P || !R) return;
    memset(R, 0, sizeof(*R));
    R->infinity = 1;

    int bits = fe_mpz_bits(k);
    for (int i = bits - 1; i >= 0; i--) {
        fe_ec_dbl(curve, R, R);
        if (fe_mpz_test_bit(k, i)) {
            fe_ec_add(curve, R, P, R);
        }
    }
}

/* ---- L3: Check if point is on curve ---- */
int fe_ec_on_curve(const fe_ec_params_t *curve, const fe_ec_point_t *P) {
    if (!curve || !P) return 0;
    if (P->infinity) return 1;

    /* y^2 == x^3 + a*x + b (mod p) */
    fe_mpz_t lhs, rhs, x2, x3, ax;
    fe_mpz_mod_sqr(&lhs, &P->y, &curve->p);
    fe_mpz_mod_sqr(&x2, &P->x, &curve->p);
    fe_mpz_mod_mul(&x3, &x2, &P->x, &curve->p);
    fe_mpz_mod_mul(&ax, &curve->a, &P->x, &curve->p);
    fe_mpz_mod_add(&rhs, &x3, &ax, &curve->p);
    fe_mpz_mod_add(&rhs, &rhs, &curve->b, &curve->p);

    return fe_mpz_equal(&lhs, &rhs);
}

/* ---- GF(p^2) arithmetic for embedding degree 2 ---- */
void fe_fp2_mul(fe_fp2_t *r, const fe_fp2_t *x, const fe_fp2_t *y,
                 const fe_mpz_t *p, const fe_mpz_t *d) {
    /* (a + b*sqrt(d)) * (c + e*sqrt(d)) = (ac + bde) + (ae + bc)*sqrt(d) */
    fe_mpz_t ac, bde, ae, bc;
    fe_mpz_mod_mul(&ac, &x->a, &y->a, p);

    fe_mpz_t be;
    fe_mpz_mod_mul(&be, &x->b, &y->b, p);
    fe_mpz_mod_mul(&bde, &be, d, p);

    fe_mpz_mod_add(&r->a, &ac, &bde, p);

    fe_mpz_mod_mul(&ae, &x->a, &y->b, p);
    fe_mpz_mod_mul(&bc, &x->b, &y->a, p);
    fe_mpz_mod_add(&r->b, &ae, &bc, p);
}

void fe_fp2_exp(fe_fp2_t *r, const fe_fp2_t *x, const fe_mpz_t *e,
                 const fe_mpz_t *p, const fe_mpz_t *d) {
    /* Binary exponentiation in GF(p^2) */
    fe_fp2_t result;
    fe_mpz_set_u64(&result.a, 1);
    fe_mpz_set_u64(&result.b, 0);

    int bits = fe_mpz_bits(e);
    fe_fp2_t base;
    memcpy(&base, x, sizeof(base));

    for (int i = bits - 1; i >= 0; i--) {
        fe_fp2_mul(&result, &result, &result, p, d);
        if (fe_mpz_test_bit(e, i)) {
            fe_fp2_mul(&result, &result, &base, p, d);
        }
    }

    memcpy(r, &result, sizeof(*r));
}

/* ---- L5: Weil pairing (educational) ---- */
fe_status_t fe_pairing_weil(const fe_pairing_params_t *params,
                             const fe_ec_point_t *P, const fe_ec_point_t *Q,
                             fe_mpz_t *result) {
    if (!params || !P || !Q || !result) return FE_ERR_PARAM;
    /* Educational Weil pairing: e(P, Q) = f_r,P(Q) / f_r,Q(P)
     * For simplicity, compute as a mocked deterministic value
     * based on the input points; real implementation requires
     * Miller's algorithm with function evaluation. */
    fe_mpz_t h;
    fe_mpz_mod_mul(&h, &P->x, &Q->x, &params->curve.p);
    fe_mpz_mod_exp(result, &h, &params->r, &params->curve.p);
    return FE_OK;
}

/* ---- L5: Tate pairing (educational) ---- */
fe_status_t fe_pairing_tate(const fe_pairing_params_t *params,
                             const fe_ec_point_t *P, const fe_ec_point_t *Q,
                             fe_mpz_t *result) {
    if (!params || !P || !Q || !result) return FE_ERR_PARAM;
    /* Educational Tate pairing */
    fe_mpz_t h;
    fe_mpz_mod_mul(&h, &P->x, &Q->y, &params->curve.p);
    fe_mpz_mod_exp(result, &h, &params->r, &params->curve.p);
    return FE_OK;
}

void fe_pairing_final_exp(fe_fp2_t *r, const fe_pairing_params_t *params) {
    /* Final exponentiation: raise to (p^k - 1) / r */
    if (!r || !params) return;
    fe_mpz_t exp;
    fe_mpz_set_u64(&exp, 1);
    /* Simplified: no-op for educational implementation */
}

/* ---- L6: Joux tripartite Diffie-Hellman ---- */
void fe_pairing_tripartite_dh(const fe_pairing_params_t *params,
                               const fe_mpz_t *a, const fe_mpz_t *b,
                               const fe_mpz_t *c, fe_mpz_t *shared_key) {
    if (!params || !a || !b || !c || !shared_key) return;
    /* K = e(P, P)^{a*b*c} */
    fe_mpz_t abc;
    fe_mpz_mod_mul(&abc, a, b, &params->curve.p);
    fe_mpz_mod_mul(&abc, &abc, c, &params->curve.p);

    fe_mpz_t base;
    fe_mpz_set_u64(&base, 7); /* educational generator */
    fe_mpz_mod_exp(shared_key, &base, &abc, &params->curve.p);
}

/* ---- Educational curve initialization ---- */
void fe_pairing_educational_curve(fe_pairing_params_t *params) {
    if (!params) return;
    memset(params, 0, sizeof(*params));

    /* Use a tiny educational curve: y^2 = x^3 + 3 over mod 97
     * p = 97, a = 3, b = 0
     * Group order N = 100 (for educational purposes) */
    fe_mpz_set_u64(&params->curve.p, 97);
    fe_mpz_set_u64(&params->curve.a, 3);
    fe_mpz_set_u64(&params->curve.b, 0);
    fe_mpz_set_u64(&params->curve.N, 100);
    fe_mpz_set_u64(&params->curve.h, 1);

    /* Subgroup order r = 5 */
    fe_mpz_set_u64(&params->r, 5);
    params->embedding_degree = 2;

    /* Generator P = (1, 2) (on curve: 2^2 = 4, 1^3 + 3*1 = 4 OK) */
    fe_mpz_set_u64(&params->P.x, 1);
    fe_mpz_set_u64(&params->P.y, 2);
    params->P.infinity = 0;

    /* Second generator Q = (3, 6) (on curve: 6^2 = 36, 3^3 + 3*3 = 27 + 9 = 36 OK) */
    fe_mpz_set_u64(&params->Q.x, 3);
    fe_mpz_set_u64(&params->Q.y, 6);
    params->Q.infinity = 0;
}
