
#include "fe_abe.h"
#include <stdio.h>
#include <string.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  %s: ", name); } while(0)
#define PASS() do { printf("PASS\n"); tests_passed++; } while(0)
#define FAIL(msg) do { printf("FAIL (%s)\n", msg); } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return 0; } } while(0)

static int test_tree_satisfy_and(void) {
    TEST("AND tree satisfy");
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.root_idx = 2;
    policy.num_nodes = 3;

    /* leaf 0: attr "A" */
    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "A", 1);
    policy.nodes[0].attr.name_len = 1;

    /* leaf 1: attr "B" */
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "B", 1);
    policy.nodes[1].attr.name_len = 1;

    /* root 2: AND(leaf0, leaf1) */
    policy.nodes[2].type = FE_ABE_NODE_AND;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0;
    policy.nodes[2].children[1] = 1;

    /* attrs: {A, B} should satisfy */
    fe_abe_attr_set_t attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.num_attrs = 2;
    memcpy(attrs.attrs[0].name, "A", 1); attrs.attrs[0].name_len = 1;
    memcpy(attrs.attrs[1].name, "B", 1); attrs.attrs[1].name_len = 1;
    CHECK(fe_abe_tree_satisfies(&policy, &attrs) == 1, "A+B should satisfy AND");

    /* attrs: {A} only should NOT satisfy AND */
    attrs.num_attrs = 1;
    CHECK(fe_abe_tree_satisfies(&policy, &attrs) == 0, "A alone should not satisfy AND");

    PASS();
    return 1;
}

static int test_tree_satisfy_or(void) {
    TEST("OR tree satisfy");
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.root_idx = 2;
    policy.num_nodes = 3;

    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "X", 1);
    policy.nodes[0].attr.name_len = 1;
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "Y", 1);
    policy.nodes[1].attr.name_len = 1;
    policy.nodes[2].type = FE_ABE_NODE_OR;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0;
    policy.nodes[2].children[1] = 1;

    fe_abe_attr_set_t attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.num_attrs = 1;
    memcpy(attrs.attrs[0].name, "X", 1); attrs.attrs[0].name_len = 1;
    CHECK(fe_abe_tree_satisfies(&policy, &attrs) == 1, "X should satisfy OR");

    memcpy(attrs.attrs[0].name, "Z", 1);
    CHECK(fe_abe_tree_satisfies(&policy, &attrs) == 0, "Z should NOT satisfy OR");

    PASS();
    return 1;
}

static int test_shamir_share(void) {
    TEST("Shamir secret sharing");
    uint8_t secret[] = {42, 0, 0, 0, 0, 0, 0, 0};
    uint8_t prime[] = {101, 0, 0, 0, 0, 0, 0, 0};
    uint8_t shares[5][FE_ABE_MAX_ATTR_LEN];
    memset(shares, 0, sizeof(shares));

    fe_abe_shamir_share(secret, 8, 3, 5, prime, 8, shares);
    CHECK(shares[0][0] != 0, "share 0 x non-zero");
    CHECK(shares[0][1] != 0, "share 0 y non-zero");

    /* Reconstruct */
    int indices[] = {0, 2, 4};
    uint8_t recovered[8];
    memset(recovered, 0, sizeof(recovered));
    fe_abe_shamir_reconstruct(shares, indices, 3, prime, 8, recovered);
    CHECK(recovered[0] == 42, "reconstructed secret");

    PASS();
    return 1;
}

static int test_tree_to_lsss(void) {
    TEST("tree to LSSS conversion");
    fe_abe_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    policy.root_idx = 2;
    policy.num_nodes = 3;
    policy.nodes[0].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[0].attr.name, "P", 1); policy.nodes[0].attr.name_len = 1;
    policy.nodes[1].type = FE_ABE_NODE_LEAF;
    memcpy(policy.nodes[1].attr.name, "Q", 1); policy.nodes[1].attr.name_len = 1;
    policy.nodes[2].type = FE_ABE_NODE_AND;
    policy.nodes[2].num_children = 2;
    policy.nodes[2].children[0] = 0; policy.nodes[2].children[1] = 1;

    fe_abe_lsss_t lsss;
    int rc = fe_abe_tree_to_lsss(&policy, &lsss);
    CHECK(rc == 0, "conversion");
    CHECK(lsss.num_rows >= 2, "at least 2 rows");

    fe_abe_attr_set_t attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.num_attrs = 2;
    memcpy(attrs.attrs[0].name, "P", 1); attrs.attrs[0].name_len = 1;
    memcpy(attrs.attrs[1].name, "Q", 1); attrs.attrs[1].name_len = 1;

    uint8_t coeffs[FE_ABE_MAX_SHARES];
    size_t nc;
    CHECK(fe_abe_lsss_satisfies(&lsss, &attrs, coeffs, &nc) == 1, "LSSS satisfies");

    PASS();
    return 1;
}

int main(void) {
    printf("Test: fe_abe\n");
    test_tree_satisfy_and();
    test_tree_satisfy_or();
    test_shamir_share();
    test_tree_to_lsss();
    printf("  Result: %d/%d passed\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
