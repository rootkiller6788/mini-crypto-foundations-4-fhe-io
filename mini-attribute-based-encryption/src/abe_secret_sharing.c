/*
 * abe_secret_sharing.c -- Shamir Secret Sharing & Lagrange Interpolation
 *
 * L1: Share, (k,n)-threshold secret sharing, Shamir scheme
 * L2: Polynomial evaluation, Lagrange interpolation, info-theoretic security
 * L3: Finite field Z_p, polynomial ring, Lagrange basis polynomials
 * L4: Shamir's theorem (info-theoretic security for k-1 shares)
 *     Lagrange uniqueness theorem (degree <= m-1 polynomial from m points)
 * L5: Shamir share generation, Lagrange reconstruction, batch coefficient
 *     precomputation, access tree secret distribution/collection/reconstruction
 *
 * Reference: Shamir (1979) "How to Share a Secret", CACM 22(11):612-613
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276, CMU 15-859
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "abe_core.h"
#include "abe_secret_sharing.h"
#include "abe_policy.h"

/* === Shamir Share Generation === */

Share* shamir_generate_shares(long long secret, int k, int n, long long p) {
    /* f(x) = s + a1*x + a2*x^2 + ... + a_{k-1}*x^{k-1} mod p
     * Evaluate at x = 1, 2, ..., n using Horner's method. */
    Share* shares = (Share*)malloc(sizeof(Share) * n);
    assert(shares != NULL);
    long long* coeffs = (long long*)malloc(sizeof(long long) * k);
    assert(coeffs != NULL);
    coeffs[0] = ((secret % p) + p) % p;
    for (int i = 1; i < k; i++)
        coeffs[i] = abe_rand_mod_p(p) % (p - 1);

    for (int xi = 0; xi < n; xi++) {
        long long xv = xi + 1;
        long long y = 0;
        for (int d = k - 1; d >= 0; d--) {
            y = mod_mul(y, xv, p);
            y = mod_add(y, coeffs[d], p);
        }
        shares[xi].x = xv;
        shares[xi].y = y;
    }
    free(coeffs);
    return shares;
}

Share* shamir_generate_shares_custom(long long secret, int k,
                                      const long long* x_coords, int n,
                                      long long p) {
    /* Same as above but with user-provided x-coordinates.
     * Used in ABE where x-coordinates correspond to attribute IDs. */
    Share* shares = (Share*)malloc(sizeof(Share) * n);
    assert(shares != NULL);
    long long* coeffs = (long long*)malloc(sizeof(long long) * k);
    assert(coeffs != NULL);
    coeffs[0] = ((secret % p) + p) % p;
    for (int i = 1; i < k; i++)
        coeffs[i] = abe_rand_mod_p(p) % (p - 1);

    for (int xi = 0; xi < n; xi++) {
        long long y = 0;
        for (int d = k - 1; d >= 0; d--) {
            y = mod_mul(y, x_coords[xi], p);
            y = mod_add(y, coeffs[d], p);
        }
        shares[xi].x = x_coords[xi];
        shares[xi].y = y;
    }
    free(coeffs);
    return shares;
}

/* === Shamir Reconstruction === */

long long shamir_reconstruct(const Share* shares, int n_shares, long long p) {
    /* s = sum y_i * L_i(0) mod p */
    assert(n_shares >= 1);
    long long* xp = (long long*)malloc(sizeof(long long) * n_shares);
    assert(xp != NULL);
    for (int i = 0; i < n_shares; i++) xp[i] = shares[i].x;
    long long* omega = lagrange_coefficients_zero(xp, n_shares, p);
    long long secret = 0;
    for (int i = 0; i < n_shares; i++)
        secret = mod_add(secret, mod_mul(omega[i], shares[i].y, p), p);
    free(omega);
    free(xp);
    return secret;
}

long long shamir_reconstruct_with_coeffs(const Share* shares, int n_shares,
                                           const long long* omega, long long p) {
    /* Efficient path for ABE: reuse precomputed Lagrange coefficients. */
    long long secret = 0;
    for (int i = 0; i < n_shares; i++)
        secret = mod_add(secret, mod_mul(omega[i], shares[i].y, p), p);
    return secret;
}

/* === Lagrange Interpolation === */

long long lagrange_basis(long long x, int i, const long long* x_points,
                          int m, long long p) {
    /* L_i(x) = prod_{j!=i} (x - x_j) / (x_i - x_j) mod p */
    long long num = 1, den = 1;
    for (int j = 0; j < m; j++) {
        if (j == i) continue;
        num = mod_mul(num, mod_sub(x, x_points[j], p), p);
        den = mod_mul(den, mod_sub(x_points[i], x_points[j], p), p);
    }
    long long iden = mod_inv(den, p);
    return (iden == 0) ? 0 : mod_mul(num, iden, p);
}

long long* lagrange_coefficients_zero(const long long* x_points, int m,
                                        long long p) {
    /* omega_i = L_i(0) = prod_{j!=i} (-x_j) / (x_i - x_j) mod p
     * Precomputed for repeated ABE decryption operations. */
    long long* omega = (long long*)malloc(sizeof(long long) * m);
    assert(omega != NULL);
    for (int i = 0; i < m; i++) {
        long long num = 1, den = 1;
        for (int j = 0; j < m; j++) {
            if (j == i) continue;
            num = mod_mul(num, mod_sub(0, x_points[j], p), p);
            den = mod_mul(den, mod_sub(x_points[i], x_points[j], p), p);
        }
        long long iden = mod_inv(den, p);
        omega[i] = mod_mul(num, iden, p);
    }
    return omega;
}

long long* lagrange_coefficients_at(long long x, const long long* x_points,
                                      int m, long long p) {
    /* omega_i = L_i(x) for arbitrary evaluation point x. */
    long long* omega = (long long*)malloc(sizeof(long long) * m);
    assert(omega != NULL);
    for (int i = 0; i < m; i++) {
        long long num = 1, den = 1;
        for (int j = 0; j < m; j++) {
            if (j == i) continue;
            num = mod_mul(num, mod_sub(x, x_points[j], p), p);
            den = mod_mul(den, mod_sub(x_points[i], x_points[j], p), p);
        }
        long long iden = mod_inv(den, p);
        omega[i] = (iden == 0) ? 0 : mod_mul(num, iden, p);
    }
    return omega;
}

long long* lagrange_interpolate_polynomial(const Share* points, int m,
                                              long long p) {
    /* Recover polynomial coefficients from m point-value pairs.
     * Uses Lagrange expansion: f(x) = sum y_i * L_i(x)
     * Then expand each L_i(x) = prod_{j!=i} (x - x_j) / denom_i. */
    long long* coeffs = (long long*)calloc(m, sizeof(long long));
    assert(coeffs != NULL);

    long long* denoms = (long long*)malloc(sizeof(long long) * m);
    for (int i = 0; i < m; i++) {
        denoms[i] = 1;
        for (int j = 0; j < m; j++) {
            if (j == i) continue;
            denoms[i] = mod_mul(denoms[i],
                mod_sub(points[i].x, points[j].x, p), p);
        }
    }

    for (int i = 0; i < m; i++) {
        long long iden = mod_inv(denoms[i], p);
        long long w = mod_mul(points[i].y, iden, p);
        long long* term = (long long*)calloc(m, sizeof(long long));
        term[0] = 1;
        int deg = 0;

        for (int j = 0; j < m; j++) {
            if (j == i) continue;
            /* Multiply term by (x - x_j) */
            for (int d = deg + 1; d >= 0; d--) {
                long long from_prev = (d > 0) ? term[d - 1] : 0;
                long long from_self = (d <= deg)
                    ? mod_mul(term[d], mod_sub(0, points[j].x, p), p) : 0;
                term[d] = mod_add(from_prev, from_self, p);
            }
            deg++;
        }

        for (int d = 0; d < m; d++)
            coeffs[d] = mod_add(coeffs[d], mod_mul(term[d], w, p), p);
        free(term);
    }
    free(denoms);
    return coeffs;
}

long long polynomial_evaluate(const long long* coeffs, int degree,
                                long long x, long long p) {
    /* Horner's method: O(d) multiplications, no exponentiation. */
    long long result = 0;
    for (int i = degree - 1; i >= 0; i--) {
        result = mod_mul(result, x, p);
        result = mod_add(result, coeffs[i], p);
    }
    return result;
}

/* === Access Tree Secret Sharing === */

static LeafShare* g_ls = NULL;
static int g_lc = 0;

static void sdr(AccessPolicy* policy, int node_id,
                long long secret, long long p) {
    if (node_id < 0 || node_id >= policy->num_nodes) return;
    PolicyNode* node = &policy->nodes[node_id];
    node->share = secret;

    if (node->type == NODE_LEAF) {
        if (g_ls && g_lc < ABE_MAX_LSSS_ROWS) {
            g_ls[g_lc].attr_id = node->attr_id;
            g_ls[g_lc].share = secret;
            g_lc++;
        }
        return;
    }
    if (node->num_children == 0) return;

    long long* xc = (long long*)malloc(sizeof(long long) * node->num_children);
    assert(xc != NULL);
    for (int i = 0; i < node->num_children; i++)
        xc[i] = node->children[i] + 1;

    Share* cs = shamir_generate_shares_custom(
        secret, node->threshold, xc, node->num_children, p);
    for (int i = 0; i < node->num_children; i++)
        sdr(policy, node->children[i], cs[i].y, p);

    free(cs);
    free(xc);
}

int policy_distribute_secret(AccessPolicy* policy, int node_id,
                               long long secret, long long p) {
    g_lc = 0;
    int ml = policy_count_leaves(policy);
    g_ls = (LeafShare*)malloc(sizeof(LeafShare) * ml);
    assert(g_ls != NULL);
    sdr(policy, node_id, secret, p);
    return g_lc;
}

LeafShare* policy_collect_leaf_shares(const AccessPolicy* policy,
                                        int* n_leaves_out) {
    int nl = policy_count_leaves(policy);
    LeafShare* result = (LeafShare*)malloc(sizeof(LeafShare) * nl);
    assert(result != NULL);
    int idx = 0;
    for (int i = 0; i < g_lc && idx < nl; i++)
        result[idx++] = g_ls[i];
    free(g_ls);
    g_ls = NULL;
    g_lc = 0;
    *n_leaves_out = idx;
    return result;
}

long long policy_reconstruct_node(const AccessPolicy* policy, int node_id,
                                    const LeafShare* leaf_shares,
                                    int n_leaf_shares, long long p) {
    if (node_id < 0 || node_id >= policy->num_nodes) return 0;
    PolicyNode* node = &policy->nodes[node_id];

    if (node->type == NODE_LEAF) {
        for (int i = 0; i < n_leaf_shares; i++)
            if (leaf_shares[i].attr_id == node->attr_id)
                return leaf_shares[i].share;
        return 0;
    }

    int na = 0;
    long long* xs = (long long*)malloc(sizeof(long long) * node->num_children);
    long long* ys = (long long*)malloc(sizeof(long long) * node->num_children);
    assert(xs != NULL && ys != NULL);

    for (int i = 0; i < node->num_children; i++) {
        long long cs = policy_reconstruct_node(
            policy, node->children[i], leaf_shares, n_leaf_shares, p);
        if (cs != 0) {
            xs[na] = node->children[i] + 1;
            ys[na] = cs;
            na++;
        }
    }

    long long result = 0;
    if (na >= node->threshold) {
        long long* omega = lagrange_coefficients_zero(xs, na, p);
        for (int i = 0; i < na; i++)
            result = mod_add(result, mod_mul(omega[i], ys[i], p), p);
        free(omega);
    }
    free(xs);
    free(ys);
    return result;
}
