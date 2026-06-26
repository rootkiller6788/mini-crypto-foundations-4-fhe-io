/**
 * test_all.c - Comprehensive test suite for mini-learning-with-errors-lwe
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>
#include "lwe_core.h"
#include "lwe_distributions.h"
#include "lwe_encryption.h"
#include "lwe_lattice.h"

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  TEST %s... ", name); } while(0)
#define PASS() do { tests_passed++; printf("PASSED\n"); } while(0)
#define FAIL(msg) do { printf("FAILED: %s\n", msg); return; } while(0)

void test_params_validate(void) {
    TEST("lwe_params_validate");
    LWE_Params p = lwe_params_create(16, 65537, 64, 0.01, 650.0);
    assert(lwe_params_validate(&p) == 0);
    PASS();
}

void test_params_invalid(void) {
    TEST("lwe_params_validate (invalid)");
    LWE_Params p = lwe_params_create(0, 0, 0, 0.0, 0.0);
    assert(lwe_params_validate(&p) != 0);
    PASS();
}

void test_mod_reduce(void) {
    TEST("lwe_mod_reduce");
    assert(lwe_mod_reduce(7, 5) == 2);
    assert(lwe_mod_reduce(-3, 5) == 2);
    PASS();
}

void test_mod_add(void) {
    TEST("lwe_mod_add");
    assert(lwe_mod_add(3, 4, 7) == 0);
    assert(lwe_mod_add(5, 5, 7) == 3);
    PASS();
}

void test_mod_mul(void) {
    TEST("lwe_mod_mul");
    assert(lwe_mod_mul(3, 5, 7) == 1);
    PASS();
}

void test_mod_inv(void) {
    TEST("lwe_mod_inv");
    assert(lwe_mod_mul(3, lwe_mod_inv(3, 7), 7) == 1);
    assert(lwe_mod_inv(0, 7) == 0);
    PASS();
}

void test_mod_center(void) {
    TEST("lwe_mod_center");
    assert(lwe_mod_center(0, 7) == 0);
    assert(lwe_mod_center(1, 7) == 1);
    assert(lwe_mod_center(6, 7) == -1);
    PASS();
}

void test_vector_ops(void) {
    TEST("vector alloc/add/dot");
    LWE_Vector v = lwe_vector_alloc(10, 65537);
    assert(v.dim == 10 && v.v != NULL);
    lwe_vector_free(&v);
    assert(v.v == NULL);

    LWE_Vector x = lwe_vector_alloc(4, 11);
    LWE_Vector y = lwe_vector_alloc(4, 11);
    LWE_Vector z = lwe_vector_alloc(4, 11);
    x.v[0]=3; x.v[1]=7; x.v[2]=0; x.v[3]=1;
    y.v[0]=5; y.v[1]=6; y.v[2]=9; y.v[3]=5;
    assert(lwe_vector_add(&z, &x, &y) == 0);
    assert(z.v[0]==8 && z.v[1]==2 && z.v[2]==9 && z.v[3]==6);
    lwe_coeff_t d = lwe_dot_product(&x, &y);
    assert(d == (3*5+7*6+0*9+1*5) % 11);
    lwe_vector_free(&x); lwe_vector_free(&y); lwe_vector_free(&z);
    PASS();
}

void test_matvec_mul(void) {
    TEST("matvec_mul");
    LWE_Matrix A = lwe_matrix_alloc(2, 3, 100);
    LWE_Vector x = lwe_vector_alloc(3, 100);
    LWE_Vector y = lwe_vector_alloc(2, 100);
    lwe_matrix_set(&A,0,0,1); lwe_matrix_set(&A,0,1,2); lwe_matrix_set(&A,0,2,3);
    lwe_matrix_set(&A,1,0,4); lwe_matrix_set(&A,1,1,5); lwe_matrix_set(&A,1,2,6);
    x.v[0]=1; x.v[1]=1; x.v[2]=1;
    assert(lwe_matvec_mul(&y, &A, &x) == 0);
    assert(y.v[0]==6 && y.v[1]==15);
    lwe_matrix_free(&A); lwe_vector_free(&x); lwe_vector_free(&y);
    PASS();
}

void test_vecmat_mul(void) {
    TEST("vecmat_mul");
    LWE_Matrix A = lwe_matrix_alloc(2, 3, 100);
    LWE_Vector v = lwe_vector_alloc(2, 100);
    LWE_Vector w = lwe_vector_alloc(3, 100);
    lwe_matrix_set(&A,0,0,1); lwe_matrix_set(&A,0,1,2); lwe_matrix_set(&A,0,2,3);
    lwe_matrix_set(&A,1,0,4); lwe_matrix_set(&A,1,1,5); lwe_matrix_set(&A,1,2,6);
    v.v[0]=1; v.v[1]=1;
    assert(lwe_vecmat_mul(&w, &v, &A) == 0);
    assert(w.v[0]==5 && w.v[1]==7 && w.v[2]==9);
    lwe_matrix_free(&A); lwe_vector_free(&v); lwe_vector_free(&w);
    PASS();
}

void test_prng(void) {
    TEST("PRNG deterministic");
    LWE_PRNG r1, r2;
    lwe_prng_seed(&r1, 42);
    lwe_prng_seed(&r2, 42);
    assert(lwe_prng_next64(&r1) == lwe_prng_next64(&r2));
    PASS();
}

void test_uniform(void) {
    TEST("uniform Z_q sampling");
    LWE_PRNG rng;
    lwe_prng_seed(&rng, 12345);
    for (int i = 0; i < 100; i++) {
        lwe_coeff_t x = lwe_sample_uniform_zq(&rng, 17);
        assert(x >= 0 && x < 17);
    }
    PASS();
}

void test_gaussian(void) {
    TEST("discrete Gaussian");
    LWE_PRNG rng;
    lwe_prng_seed(&rng, 999);
    DiscreteGaussianParams dg = dg_params_create(3.2, 6.0, 0);
    int small = 0;
    for (int i = 0; i < 500; i++) {
        lwe_coeff_t x = lwe_sample_discrete_gaussian(&rng, &dg);
        if (x >= -3 && x <= 3) small++;
    }
    assert(small > 200);
    PASS();
}

void test_encrypt_decrypt(void) {
    TEST("encrypt/decrypt correctness");
    LWE_Params params = lwe_params_create(64, 65537, 256, 0.001, 3.0);
    LWE_PRNG rng;
    lwe_prng_seed(&rng, 0xFEEDC0DE);
    DiscreteGaussianParams dg = dg_params_create(3.0, 6.0, 0);
    LWE_KeyPair kp;
    assert(lwe_keygen(&kp, &params, &rng, &dg) == 0);
    int errors = 0;
    for (int i = 0; i < 30; i++) {
        int bit = i & 1;
        LWE_Ciphertext ct = lwe_ciphertext_alloc(params.n, params.q);
        assert(lwe_encrypt_bit(&ct, &kp.pk, bit, &rng) == 0);
        if (lwe_decrypt_bit(&ct, &kp.sk) != bit) errors++;
        lwe_ciphertext_free(&ct);
    }
    assert(errors == 0);
    lwe_keypair_free(&kp);
    PASS();
}

void test_homomorphic(void) {
    TEST("homomorphic add");
    LWE_Params params = lwe_params_create(64, 65537, 512, 0.0005, 2.0);
    LWE_PRNG rng;
    lwe_prng_seed(&rng, 0xBEEF);
    DiscreteGaussianParams dg = dg_params_create(2.0, 6.0, 0);
    LWE_KeyPair kp;
    assert(lwe_keygen(&kp, &params, &rng, &dg) == 0);
    LWE_Ciphertext ct0 = lwe_ciphertext_alloc(params.n, params.q);
    LWE_Ciphertext ct1 = lwe_ciphertext_alloc(params.n, params.q);
    LWE_Ciphertext ct_sum = lwe_ciphertext_alloc(params.n, params.q);
    assert(lwe_encrypt_bit(&ct0, &kp.pk, 0, &rng) == 0);
    assert(lwe_encrypt_bit(&ct1, &kp.pk, 1, &rng) == 0);
    assert(lwe_homomorphic_add(&ct_sum, &ct0, &ct1) == 0);
    assert(lwe_decrypt_bit(&ct_sum, &kp.sk) == 1);
    lwe_ciphertext_free(&ct0); lwe_ciphertext_free(&ct1);
    lwe_ciphertext_free(&ct_sum); lwe_keypair_free(&kp);
    PASS();
}

void test_multibit(void) {
    TEST("multi-bit message");
    LWE_Params params = lwe_params_create(32, 163841, 128, 0.001, 2.0);
    LWE_PRNG rng;
    lwe_prng_seed(&rng, 0xDADA);
    DiscreteGaussianParams dg = dg_params_create(2.0, 6.0, 0);
    LWE_KeyPair kp;
    assert(lwe_keygen(&kp, &params, &rng, &dg) == 0);
    LWE_MultiCiphertext mct = lwe_multict_alloc(16, &params);
    uint64_t msg = 0xABCD;
    assert(lwe_encrypt_message(&mct, &kp.pk, msg, &rng) == 0);
    assert(lwe_decrypt_message(&mct, &kp.sk) == msg);
    lwe_multict_free(&mct); lwe_keypair_free(&kp);
    PASS();
}

void test_noise(void) {
    TEST("noise bounds");
    LWE_Params p = lwe_params_create(64, 65537, 200, 0.001, 5.0);
    double fresh = lwe_noise_bound_fresh(&p);
    assert(fabs(fresh - 1000.0) < 1e-9);
    assert(fabs(lwe_noise_bound_add(100, 200) - 300) < 1e-9);
    assert(lwe_max_add_depth(&p) == 16);
    PASS();
}

void test_determinant(void) {
    TEST("lattice determinant");
    LatticeBasis B = lattice_basis_alloc(2);
    B.data[0]=2; B.data[1]=1; B.data[2]=1; B.data[3]=2;
    assert(lattice_determinant(&B) == 3);
    lattice_basis_free(&B);
    PASS();
}

void test_hadamard(void) {
    TEST("Hadamard ratio");
    LatticeBasis B = lattice_basis_alloc(2);
    B.data[0]=3; B.data[1]=0; B.data[2]=0; B.data[3]=4;
    double r = lattice_hadamard_ratio(&B);
    assert(r > 0.95);
    lattice_basis_free(&B);
    PASS();
}

void test_gs(void) {
    TEST("Gram-Schmidt");
    LatticeBasis B = lattice_basis_alloc(2);
    B.data[0]=1; B.data[1]=1; B.data[2]=1; B.data[3]=0;
    double *Bstar = malloc(4 * sizeof(double));
    assert(lattice_gram_schmidt(Bstar, &B) == 0);
    double n2 = Bstar[2]*Bstar[2] + Bstar[3]*Bstar[3];
    assert(n2 > 0.1);
    free(Bstar); lattice_basis_free(&B);
    PASS();
}

void test_svp(void) {
    TEST("SVP enumeration");
    LatticeBasis B = lattice_basis_alloc(2);
    B.data[0]=3; B.data[1]=1; B.data[2]=1; B.data[3]=2;
    SVP_Result r; r.v = NULL;
    assert(lattice_svp_enumeration(&r, &B) == 0);
    assert(r.norm_sq > 0 && r.v != NULL);
    free(r.v); lattice_basis_free(&B);
    PASS();
}

void test_cvp(void) {
    TEST("CVP Babai");
    LatticeBasis B = lattice_basis_alloc(2);
    B.data[0]=5; B.data[1]=0; B.data[2]=0; B.data[3]=5;
    LWE_Vector t = lwe_vector_alloc(2, 1000);
    LWE_Vector v = lwe_vector_alloc(2, 1000);
    t.v[0]=2; t.v[1]=3;
    assert(lattice_cvp_babai(&v, &t, &B) == 0);
    lattice_basis_free(&B); lwe_vector_free(&t); lwe_vector_free(&v);
    PASS();
}

void test_sis(void) {
    TEST("SIS");
    SIS_Instance sis = sis_instance_alloc(2, 4, 7, 2);
    LWE_Vector x = lwe_vector_alloc(4, 7);
    x.v[0]=1; x.v[1]=-1; x.v[2]=1; x.v[3]=0;
    assert(sis_verify(&x, &sis) == 0);
    lwe_vector_free(&x); sis_instance_free(&sis);
    PASS();
}

void test_bdd(void) {
    TEST("BDD Babai round");
    BDD_Instance bdd = bdd_instance_alloc(2, 1000);
    bdd.B.data[0]=10; bdd.B.data[1]=0;
    bdd.B.data[2]=0;  bdd.B.data[3]=10;
    bdd.t.v[0]=3; bdd.t.v[1]=-2; bdd.d=2.0;
    LWE_Vector v = lwe_vector_alloc(2, 1000);
    assert(bdd_solve_babai_round(&v, &bdd) == 0);
    bdd_instance_free(&bdd); lwe_vector_free(&v);
    PASS();
}

void test_lll(void) {
    TEST("LLL reduction");
    LatticeBasis B = lattice_basis_alloc(3);
    B.data[0]=19; B.data[1]=2;  B.data[2]=32;
    B.data[3]=3;  B.data[4]=20; B.data[5]=1;
    B.data[6]=8;  B.data[7]=5;  B.data[8]=28;
    double hr_before = lattice_hadamard_ratio(&B);
    assert(lattice_lll_reduce(&B, 0.75) == 0);
    double hr_after = lattice_hadamard_ratio(&B);
    printf("(%.4f -> %.4f) ", hr_before, hr_after);
    lattice_basis_free(&B);
    PASS();
}

void test_security(void) {
    TEST("security estimate");
    LWE_Params p = lwe_params_create(512, 1ULL << 32, 1024, 0.005, 10.0);
    assert(lwe_estimate_security_bits(&p) > 0.0);
    PASS();
}

int main(void) {
    printf("=== mini-learning-with-errors-lwe Test Suite ===\n\n");
    test_params_validate();
    test_params_invalid();
    test_mod_reduce();
    test_mod_add();
    test_mod_mul();
    test_mod_inv();
    test_mod_center();
    test_vector_ops();
    test_matvec_mul();
    test_vecmat_mul();
    test_prng();
    test_uniform();
    test_gaussian();
    test_encrypt_decrypt();
    test_homomorphic();
    test_multibit();
    test_noise();
    test_determinant();
    test_hadamard();
    test_gs();
    test_svp();
    test_cvp();
    test_sis();
    test_bdd();
    test_lll();
    test_security();
    printf("\n=== %d/%d tests passed ===\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
