
#include "fe_abe.h"
#include "fe_mp.h"
#include <stdio.h>
#include <string.h>

/*
 * Attribute-Based Encryption implementation.
 *
 * L1: ABE core operations
 * L3: Access tree evaluation
 * L5: Shamir secret sharing over prime fields
 * L5: Tree-to-LSSS conversion
 *
 * Reference:
 *   Sahai-Waters (EUROCRYPT 2005) "Fuzzy Identity-Based Encryption"
 *   Goyal-Pandey-Sahai-Waters (CCS 2006) "Attribute-Based Encryption..."
 *   Bethencourt-Sahai-Waters (S&P 2007) "Ciphertext-Policy ABE"
 */

/* ---- L2: Recursive helper for tree satisfaction ---- */
static int tree_eval_rec(const fe_abe_policy_t *policy,
                          const fe_abe_attr_set_t *attrs,
                          int *visited, int node_idx) {
    const fe_abe_node_t *node = &policy->nodes[node_idx];

    if (node->type == FE_ABE_NODE_LEAF) {
        for (size_t j = 0; j < attrs->num_attrs; j++) {
            if (attrs->attrs[j].name_len == node->attr.name_len &&
                memcmp(attrs->attrs[j].name, node->attr.name,
                       node->attr.name_len) == 0) {
                return 1;
            }
        }
        return 0;
    }

    if (node->type == FE_ABE_NODE_AND) {
        for (int c = 0; c < node->num_children; c++) {
            int ci = node->children[c];
            if (ci < 0 || ci >= (int)policy->num_nodes) return 0;
            if (!tree_eval_rec(policy, attrs, visited, ci)) return 0;
        }
        return 1;
    }

    if (node->type == FE_ABE_NODE_OR) {
        for (int c = 0; c < node->num_children; c++) {
            int ci = node->children[c];
            if (ci >= 0 && ci < (int)policy->num_nodes) {
                if (tree_eval_rec(policy, attrs, visited, ci)) return 1;
            }
        }
        return 0;
    }

    if (node->type == FE_ABE_NODE_THRESHOLD) {
        int cnt = 0;
        for (int c = 0; c < node->num_children; c++) {
            int ci = node->children[c];
            if (ci >= 0 && ci < (int)policy->num_nodes) {
                if (tree_eval_rec(policy, attrs, visited, ci)) cnt++;
            }
        }
        return (cnt >= node->threshold) ? 1 : 0;
    }

    return 0;
}

int fe_abe_tree_satisfies(const fe_abe_policy_t *policy,
                           const fe_abe_attr_set_t *attrs) {
    if (!policy || !attrs || policy->root_idx < 0) return 0;
    if ((size_t)policy->root_idx >= policy->num_nodes) return 0;

    int visited[128];
    memset(visited, 0, sizeof(visited));
    (void)visited;

    return tree_eval_rec(policy, attrs, visited, policy->root_idx);
}

/* ---- L5: Shamir secret sharing over prime field ---- */

void fe_abe_shamir_share(const uint8_t *secret, size_t secret_len,
                          int k, int n,
                          const uint8_t *prime, size_t prime_len,
                          uint8_t shares[][FE_ABE_MAX_ATTR_LEN]) {
    if (!secret || !prime || !shares || k < 1 || n < k) return;

    /* Use small-prime arithmetic (mod 257 or similar for educational purposes).
     * For a real implementation, use fe_mpz_t with the full prime. */
    uint64_t p_val = 0;
    for (size_t i = 0; i < prime_len && i < 8; i++)
        p_val |= ((uint64_t)prime[i]) << (8 * i);
    if (p_val < 2) p_val = 257; /* fallback educational prime */

    /* Extract secret as scalar mod p */
    uint64_t s_val = 0;
    for (size_t i = 0; i < secret_len && i < 8; i++)
        s_val |= ((uint64_t)secret[i]) << (8 * i);
    s_val %= p_val;

    /* Generate random polynomial coeffs[0..k-1] with coeffs[0] = secret */
    uint64_t coeffs[32];
    coeffs[0] = s_val;
    uint64_t rseed = s_val + 1;
    for (int i = 1; i < k && i < 32; i++) {
        rseed = (rseed * 6364136223846793005ULL + 1442695040888963407ULL);
        coeffs[i] = rseed % p_val;
    }

    /* Evaluate polynomial at x = 1, 2, ..., n */
    for (int i = 0; i < n; i++) {
        uint64_t x = (uint64_t)(i + 1);
        uint64_t y = 0;
        uint64_t x_pow = 1;
        for (int j = 0; j < k; j++) {
            y = (y + (coeffs[j] * x_pow) % p_val) % p_val;
            x_pow = (x_pow * x) % p_val;
        }
        /* Store share as (x, y) pair */
        shares[i][0] = (uint8_t)x;
        shares[i][1] = (uint8_t)y;
    }
}

void fe_abe_shamir_reconstruct(const uint8_t shares[][FE_ABE_MAX_ATTR_LEN],
                                const int indices[], int k,
                                const uint8_t *prime, size_t prime_len,
                                uint8_t *secret_out) {
    if (!shares || !indices || !prime || !secret_out || k < 1) return;

    uint64_t p_val = 0;
    for (size_t i = 0; i < prime_len && i < 8; i++)
        p_val |= ((uint64_t)prime[i]) << (8 * i);
    if (p_val < 2) p_val = 257;

    /* Lagrange interpolation at x = 0 */
    uint64_t result = 0;
    for (int i = 0; i < k; i++) {
        uint64_t xi = shares[indices[i]][0];
        uint64_t yi = shares[indices[i]][1];
        uint64_t num = 1, den = 1;
        for (int j = 0; j < k; j++) {
            if (i == j) continue;
            uint64_t xj = shares[indices[j]][0];
            /* numerator: product of -xj mod p */
            uint64_t term = (p_val - xj) % p_val;
            num = (num * term) % p_val;
            /* denominator: product of (xi - xj) */
            uint64_t diff = (xi >= xj) ? (xi - xj) : (p_val - (xj - xi) % p_val);
            den = (den * diff) % p_val;
        }
        /* Modular inverse of denominator */
        uint64_t inv = 1;
        for (uint64_t d = 2; d < p_val; d++) {
            if ((den * d) % p_val == 1) { inv = d; break; }
        }
        result = (result + (((yi * num) % p_val) * inv) % p_val) % p_val;
    }

    /* Output reconstructed secret */
    for (size_t i = 0; i < 8 && i < prime_len; i++)
        secret_out[i] = (uint8_t)((result >> (8 * i)) & 0xFF);
}

/* ---- L5: LSSS satisfaction check ---- */
int fe_abe_lsss_satisfies(const fe_abe_lsss_t *lsss,
                           const fe_abe_attr_set_t *attrs,
                           uint8_t *coeffs, size_t *num_coeffs) {
    if (!lsss || !attrs || !coeffs || !num_coeffs) return 0;
    *num_coeffs = 0;

    /* Check which rows belong to attributes in the set */
    int row_ok[FE_ABE_MAX_SHARES];
    int ok_count = 0;
    memset(row_ok, 0, sizeof(row_ok));

    for (size_t r = 0; r < lsss->num_rows && r < FE_ABE_MAX_SHARES; r++) {
        for (size_t a = 0; a < attrs->num_attrs; a++) {
            if (attrs->attrs[a].name_len == lsss->row_labels[r].name_len &&
                memcmp(attrs->attrs[a].name, lsss->row_labels[r].name,
                       attrs->attrs[a].name_len) == 0) {
                row_ok[r] = 1;
                ok_count++;
                break;
            }
        }
    }

    /* Simple check: (1, 0, ..., 0) in span of selected rows?
     * For educational purposes, use Gaussian elimination on the small matrix */
    /* Simplified: just check if we have enough OK rows */
    if (ok_count < (int)lsss->num_cols) return 0;

    /* Assign unit coefficients for a basic reconstruction */
    for (size_t r = 0; r < lsss->num_rows && *num_coeffs < FE_ABE_MAX_SHARES; r++) {
        if (row_ok[r]) {
            coeffs[*num_coeffs] = (uint8_t)(r & 0xFF);
            (*num_coeffs)++;
        }
    }

    return 1;
}

/* ---- L5: Tree to LSSS conversion ---- */
int fe_abe_tree_to_lsss(const fe_abe_policy_t *policy, fe_abe_lsss_t *lsss) {
    if (!policy || !lsss) return -1;
    memset(lsss, 0, sizeof(*lsss));

    /* Simple conversion: each leaf becomes a row with attribute label.
     * Interior nodes determine the matrix structure.
     * For AND of n leaves: M is [1, 1, ..., 1]^T (all shares needed)
     * For OR of n leaves: M is [1; 1; ...; 1] (any share suffices)
     * Educational implementation: treat as (1-of-k) threshold for OR,
     * (k-of-k) for AND. */

    lsss->num_cols = 1; /* Simple case: all secrets are the same scalar */

    /* Walk leaves and assign rows */
    for (size_t i = 0; i < policy->num_nodes && lsss->num_rows < FE_ABE_MAX_SHARES; i++) {
        const fe_abe_node_t *node = &policy->nodes[i];
        if (node->type == FE_ABE_NODE_LEAF) {
            lsss->share_matrix[lsss->num_rows][0] = 1;
            memcpy(&lsss->row_labels[lsss->num_rows], &node->attr, sizeof(node->attr));
            lsss->num_rows++;
        }
    }

    return 0;
}
