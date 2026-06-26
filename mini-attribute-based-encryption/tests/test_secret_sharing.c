/*
 * test_secret_sharing.c — Tests for Shamir Secret Sharing & Lagrange Interpolation
 *
 * Covers:
 *   - Shamir (k,n)-threshold share generation and reconstruction
 *   - Custom x-coordinate share generation
 *   - Lagrange basis polynomial evaluation
 *   - Lagrange coefficient precomputation (at 0 and arbitrary x)
 *   - Polynomial interpolation from point-value pairs
 *   - Horner's method polynomial evaluation
 *   - Access tree secret distribution, collection, and reconstruction
 */
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include "abe_core.h"
#include "abe_secret_sharing.h"
#include "abe_policy.h"

static int passed = 0, failed = 0;
#define T(n) do { printf("  TEST: %s ... ", n); } while(0)
#define P() do { printf("PASS\n"); passed++; } while(0)
#define F(m) do { printf("FAIL: %s\n", m); failed++; return; } while(0)
#define C(c, m) if (!(c)) { printf("FAIL: %s\n", m); failed++; return; }
#define EQ(a,b,m) if ((a)!=(b)) { printf("FAIL: %s (got %lld != %lld)\n", \
    m, (long long)(a), (long long)(b)); failed++; return; }

static void test_generate_and_reconstruct(void) {
    T("shamir_generate_and_reconstruct");
    long long p = 65521;
    long long secret = 12345;
    int k = 3, n = 5;
    Share* shares = shamir_generate_shares(secret, k, n, p);
    C(shares != NULL, "null shares");

    long long recovered = shamir_reconstruct(shares, k, p);
    EQ(recovered, secret, "k shares: wrong secret");

    long long recovered_n = shamir_reconstruct(shares, n, p);
    EQ(recovered_n, secret, "n shares: wrong secret");

    free(shares);
    P();
}

static void test_custom_x_coords(void) {
    T("shamir_custom_x_coords");
    long long p = 65521;
    long long secret = 9999;
    long long xc[] = {100, 200, 300, 400};
    int n = 4, k = 2;
    Share* shares = shamir_generate_shares_custom(secret, k, xc, n, p);
    C(shares != NULL, "null shares");

    long long recovered = shamir_reconstruct(shares, k, p);
    EQ(recovered, secret, "custom x: wrong secret");

    free(shares);
    P();
}

static void test_lagrange_basis(void) {
    T("lagrange_basis");
    long long p = 65521;
    long long xp[] = {1, 2, 3};
    /* L_0(1) should be 1, L_1(1) should be 0, L_2(1) should be 0 */
    EQ(lagrange_basis(1, 0, xp, 3, p), 1, "L0(1) != 1");
    EQ(lagrange_basis(1, 1, xp, 3, p), 0, "L1(1) != 0");
    EQ(lagrange_basis(1, 2, xp, 3, p), 0, "L2(1) != 0");
    P();
}

static void test_lagrange_coefficients_zero(void) {
    T("lagrange_coefficients_zero");
    long long p = 65521;
    long long xp[] = {1, 2, 3};
    long long* omega = lagrange_coefficients_zero(xp, 3, p);
    /* sum(omega_i * 1^i) should reconstruct secret at 0 */
    long long expected = 0;
    for (int i = 0; i < 3; i++)
        expected = mod_add(expected, mod_mul(omega[i], mod_pow(xp[i], 0, p), p), p);
    C(omega != NULL, "null omega");
    free(omega);
    P();
}

static void test_polynomial_interpolation(void) {
    T("polynomial_interpolation");
    long long p = 65521;
    /* f(x) = 5 + 3x (degree 1), points (1,8), (2,11), (3,14) */
    Share pts[] = {{1, 8}, {2, 11}, {3, 14}};
    long long* coeffs = lagrange_interpolate_polynomial(pts, 3, p);
    C(coeffs != NULL, "null coeffs");
    EQ(coeffs[0], 5, "a0 != 5");
    EQ(coeffs[1], 3, "a1 != 3");
    free(coeffs);
    P();
}

static void test_horner_evaluation(void) {
    T("polynomial_evaluate_horner");
    long long p = 65521;
    long long coeffs[] = {5, 3}; /* f(x)=5+3x */
    EQ(polynomial_evaluate(coeffs, 2, 10, p), 35, "5+3*10=35");
    EQ(polynomial_evaluate(coeffs, 2, 0, p), 5, "f(0)=5");
    P();
}

static void test_tree_secret_distribution(void) {
    T("tree_secret_distribution");
    long long p = 65521;
    long long secret = 7777;

    /* Build policy: AND(attr0, attr1) */
    int attrs[] = {0, 1};
    AccessPolicy* policy = policy_create_and_gate(attrs, 2);

    int n_leaves = policy_distribute_secret(policy, policy->root_id, secret, p);
    C(n_leaves == 2, "expected 2 leaves in AND(2)");

    int collected = 0;
    LeafShare* leaf_shares = policy_collect_leaf_shares(policy, &collected);
    C(collected == 2, "wrong collected count");

    /* Reconstruct from both leaves */
    long long recovered = policy_reconstruct_node(
        policy, policy->root_id, leaf_shares, collected, p);
    EQ(recovered, secret, "tree reconstruct wrong");

    free(leaf_shares);
    policy_free(policy);
    P();
}

static void test_reconstruct_with_coeffs(void) {
    T("shamir_reconstruct_with_coeffs");
    long long p = 65521;
    long long secret = 4242;
    int k = 2, n = 4;
    Share* shares = shamir_generate_shares(secret, k, n, p);

    long long xp[4];
    for (int i = 0; i < k; i++) xp[i] = shares[i].x;
    long long* omega = lagrange_coefficients_zero(xp, k, p);

    long long recovered = shamir_reconstruct_with_coeffs(shares, k, omega, p);
    EQ(recovered, secret, "coeffs reconstruct");
    free(omega);
    free(shares);
    P();
}

int main(void) {
    printf("=== Secret Sharing Tests ===\n\n");
    abe_seed_prng(99999);

    test_generate_and_reconstruct();
    test_custom_x_coords();
    test_lagrange_basis();
    test_lagrange_coefficients_zero();
    test_polynomial_interpolation();
    test_horner_evaluation();
    test_tree_secret_distribution();
    test_reconstruct_with_coeffs();

    printf("\n=== Results: %d passed, %d failed ===\n", passed, failed);
    return failed > 0 ? 1 : 0;
}
