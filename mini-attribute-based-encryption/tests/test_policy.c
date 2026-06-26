/*
 * test_policy.c — Tests for Access Policies, LSSS, and DNF
 */
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"

static int passed = 0, failed = 0;
#define T(n) do { printf("  TEST: %s ... ", n); } while(0)
#define P() do { printf("PASS\n"); passed++; } while(0)
#define F(m) do { printf("FAIL: %s\n", m); failed++; } while(0)
#define C(c,m) if(!(c)){F(m);return;}
#define EQ(a,b,m) if((a)!=(b)){printf("FAIL: %s (%lld!=%lld)\n",m,(long long)(a),(long long)(b));failed++;return;}

static void test_and_policy(void) {
    T("and_policy_evaluation");
    int attrs[] = {0, 1, 2};
    AccessPolicy* p = policy_create_and_gate(attrs, 3);

    AttributeSet* s_full = attrset_create(3);
    attrset_add(s_full, 0); attrset_add(s_full, 1); attrset_add(s_full, 2);
    C(policy_evaluate_root(p, s_full), "full set should satisfy");
    attrset_free(s_full);

    AttributeSet* s_partial = attrset_create(3);
    attrset_add(s_partial, 0); attrset_add(s_partial, 1);
    C(!policy_evaluate_root(p, s_partial), "partial set should not satisfy");
    attrset_free(s_partial);

    policy_free(p);
    P();
}

static void test_or_policy(void) {
    T("or_policy_evaluation");
    int attrs[] = {0, 1, 2};
    AccessPolicy* p = policy_create_or_gate(attrs, 3);

    AttributeSet* s = attrset_create(3);
    attrset_add(s, 1);
    C(policy_evaluate_root(p, s), "single attr should satisfy OR");
    attrset_free(s);

    AttributeSet* se = attrset_create(3);
    C(!policy_evaluate_root(p, se), "empty set should not satisfy");
    attrset_free(se);

    policy_free(p);
    P();
}

static void test_threshold_policy(void) {
    T("threshold_policy");
    int attrs[] = {0, 1, 2, 3};
    AccessPolicy* p = policy_create_threshold(2, attrs, 4);

    AttributeSet* s2 = attrset_create(4);
    attrset_add(s2, 0); attrset_add(s2, 2);
    C(policy_evaluate_root(p, s2), "2-of-4 should satisfy");
    attrset_free(s2);

    AttributeSet* s1 = attrset_create(4);
    attrset_add(s1, 0);
    C(!policy_evaluate_root(p, s1), "1-of-4 should not satisfy");
    attrset_free(s1);

    policy_free(p);
    P();
}

static void test_medical_policy(void) {
    T("medical_record_policy");
    int doc = 0, card = 1, neuro = 2;
    AccessPolicy* p = policy_create_medical_record(doc, card, neuro);

    AttributeSet* s_ok = attrset_create(4);
    attrset_add(s_ok, doc); attrset_add(s_ok, card);
    C(policy_evaluate_root(p, s_ok), "doctor+cardiology");
    attrset_free(s_ok);

    AttributeSet* s_no = attrset_create(4);
    attrset_add(s_no, doc); attrset_add(s_no, 99);
    C(!policy_evaluate_root(p, s_no), "doctor only");
    attrset_free(s_no);

    policy_free(p);
    P();
}

static void test_lsss_authorized(void) {
    T("lsss_authorized_check");
    long long prime = 65521;
    int attrs[] = {0, 1};
    AccessPolicy* policy = policy_create_and_gate(attrs, 2);
    LSSS* lsss = policy_to_lsss(policy, prime);
    C(lsss != NULL, "null LSSS");

    AttributeSet* s = attrset_create(2);
    attrset_add(s, 0); attrset_add(s, 1);
    C(lsss_is_authorized(lsss, s, prime), "should be authorized");
    attrset_free(s);

    AttributeSet* s_bad = attrset_create(1);
    attrset_add(s_bad, 0);
    C(!lsss_is_authorized(lsss, s_bad, prime), "should not be authorized");
    attrset_free(s_bad);

    lsss_free(lsss);
    policy_free(policy);
    P();
}

static void test_policy_stats(void) {
    T("policy_statistics");
    int attrs[] = {10, 20, 30};
    AccessPolicy* p = policy_create_and_gate(attrs, 3);
    C(policy_count_leaves(p) == 3, "wrong leaf count");
    C(policy_max_depth(p) == 2, "wrong depth");
    policy_free(p);
    P();
}

static void test_dnf_conversion(void) {
    T("dnf_conversion");
    int attrs[] = {0, 1};
    AccessPolicy* p = policy_create_or_gate(attrs, 2);
    PolicyDNF* dnf = policy_to_dnf(p, NULL);
    C(dnf != NULL, "null DNF");
    C(dnf->n_terms >= 1, "no DNF terms");

    AttributeSet* s = attrset_create(2);
    attrset_add(s, 0);
    C(policy_dnf_evaluate(dnf, s), "DNF should evaluate true");
    attrset_free(s);

    policy_dnf_free(dnf);
    policy_free(p);
    P();
}

int main(void) {
    printf("=== Policy Tests ===\n\n");
    abe_seed_prng(11111);
    test_and_policy();
    test_or_policy();
    test_threshold_policy();
    test_medical_policy();
    test_lsss_authorized();
    test_policy_stats();
    test_dnf_conversion();
    printf("\n=== Results: %d passed, %d failed ===\n", passed, failed);
    return failed > 0 ? 1 : 0;
}
