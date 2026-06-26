/**
 * lwe_demo_lattice.c - Lattice problems demonstration
 *
 * Demonstrates the classical lattice problems that underpin
 * LWE security: SVP, CVP, SIS, BDD, and LLL basis reduction.
 *
 * This maps to L6: canonical lattice problems as
 * computational hardness foundations.
 */
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "lwe_core.h"
#include "lwe_lattice.h"

int main(void) {
    printf("=== Lattice Problems Demo ===\n\n");

    /* ?? Basis and fundamental quantities ?? */
    printf("1. Lattice Basis and Invariants\n");
    LatticeBasis B = lattice_basis_alloc(3);
    B.data[0] = 1; B.data[1] = 2; B.data[2] = 3;
    B.data[3] = 0; B.data[4] = 4; B.data[5] = 5;
    B.data[6] = 0; B.data[7] = 0; B.data[8] = 6;

    printf("   Basis B (rows):\n");
    for (size_t i = 0; i < B.dim; i++) {
        printf("     [");
        for (size_t j = 0; j < B.dim; j++) {
            printf("%4ld", (long)B.data[i * B.dim + j]);
        }
        printf(" ]\n");
    }

    int64_t det = lattice_determinant(&B);
    printf("   det(L) = %ld\n", (long)det);

    double hr = lattice_hadamard_ratio(&B);
    printf("   Hadamard ratio H(B) = %.6f\n", hr);

    double mink = lattice_minkowski_bound(&B);
    printf("   Minkowski bound lambda1 <= %.3f\n", mink);

    double gh = lattice_lambda1_heuristic(&B);
    printf("   Gaussian heuristic lambda1 ~ %.3f\n", gh);

    /* ?? Gram-Schmidt ?? */
    printf("\n2. Gram-Schmidt Orthogonalization\n");
    double *Bstar = (double *)malloc(B.dim * B.dim * sizeof(double));
    if (lattice_gram_schmidt(Bstar, &B) == 0) {
        double norms[3];
        for (size_t i = 0; i < B.dim; i++) {
            norms[i] = 0;
            for (size_t j = 0; j < B.dim; j++) {
                norms[i] += Bstar[i * B.dim + j] * Bstar[i * B.dim + j];
            }
            norms[i] = sqrt(norms[i]);
            printf("   ||b*_%zu|| = %.3f\n", i, norms[i]);
        }

        /* Lovasz condition check */
        double delta = 0.75;
        for (size_t i = 0; i < B.dim - 1; i++) {
            double lhs = norms[i+1] * norms[i+1];
            double rhs = delta * norms[i] * norms[i];
            printf("   Lovasz(%zu): %.3f >= %.3f ? %s\n", i, lhs, rhs,
                   (lhs >= rhs) ? "YES" : "NO (needs reduction)");
        }
    }
    free(Bstar);

    /* ?? SVP ?? */
    printf("\n3. Shortest Vector Problem (SVP)\n");
    LatticeBasis B2 = lattice_basis_alloc(2);
    B2.data[0] = 3; B2.data[1] = 2;
    B2.data[2] = 1; B2.data[3] = 4;

    SVP_Result svp_res;
    svp_res.v = NULL;
    int64_t svp_ret = lattice_svp_enumeration(&svp_res, &B2);
    if (svp_ret == 0) {
        printf("   Shortest vector found: [%ld, %ld], ||v||^2 = %ld\n",
               (long)svp_res.v[0], (long)svp_res.v[1],
               (long)svp_res.norm_sq);
        double svp_norm = sqrt((double)svp_res.norm_sq);
        double bound = lattice_minkowski_bound(&B2);
        printf("   ||v|| = %.3f <= Minkowski bound %.3f: %s\n",
               svp_norm, bound, (svp_norm <= bound) ? "YES" : "NO");
        free(svp_res.v);
    } else {
        printf("   SVP failed (ret=%ld)\n", (long)svp_ret);
    }
    lattice_basis_free(&B2);

    /* ?? CVP ?? */
    printf("\n4. Closest Vector Problem (CVP) via Babai\n");
    LatticeBasis B3 = lattice_basis_alloc(2);
    B3.data[0] = 10; B3.data[1] = 0;
    B3.data[2] = 0;  B3.data[3] = 10;

    LWE_Vector target = lwe_vector_alloc(2, 1000);
    target.v[0] = 3; target.v[1] = -4;
    printf("   Lattice: Z^2 scaled by 10, target = [3, -4]\n");

    LWE_Vector approx = lwe_vector_alloc(2, 1000);
    if (lattice_cvp_babai(&approx, &target, &B3) == 0) {
        lwe_coeff_t c0 = lwe_mod_center(approx.v[0], 1000);
        lwe_coeff_t c1 = lwe_mod_center(approx.v[1], 1000);
        printf("   Closest lattice vector: [%ld, %ld]\n",
               (long)c0, (long)c1);
        printf("   Distance: %.3f\n",
               sqrt((double)(c0-3)*(c0-3) + (double)(c1+4)*(c1+4)));
    }
    lattice_basis_free(&B3);
    lwe_vector_free(&target);
    lwe_vector_free(&approx);

    /* ?? BDD ?? */
    printf("\n5. Bounded Distance Decoding (BDD)\n");
    BDD_Instance bdd = bdd_instance_alloc(2, 1000);
    bdd.B.data[0] = 5; bdd.B.data[1] = 1;
    bdd.B.data[2] = 0; bdd.B.data[3] = 5;
    bdd.t.v[0] = 7; bdd.t.v[1] = 2;
    bdd.d = 2.5;

    LWE_Vector bdd_v = lwe_vector_alloc(2, 1000);
    if (bdd_solve_babai_round(&bdd_v, &bdd) == 0) {
        lwe_coeff_t v0 = lwe_mod_center(bdd_v.v[0], 1000);
        lwe_coeff_t v1 = lwe_mod_center(bdd_v.v[1], 1000);
        printf("   BDD solution: [%ld, %ld] (dist guarantee <= %.1f)\n",
               (long)v0, (long)v1, bdd.d);
    }
    bdd_instance_free(&bdd);
    lwe_vector_free(&bdd_v);

    /* ?? LLL ?? */
    printf("\n6. LLL Basis Reduction\n");
    LatticeBasis B4 = lattice_basis_alloc(3);
    B4.data[0] = 105; B4.data[1] = 821; B4.data[2] = 404;
    B4.data[3] = 586; B4.data[4] = 212; B4.data[5] = 729;
    B4.data[6] = 993; B4.data[7] = 135; B4.data[8] = 517;

    double hr_before = lattice_hadamard_ratio(&B4);
    int64_t det_before = lattice_determinant(&B4);

    if (lattice_lll_reduce(&B4, 0.75) == 0) {
        double hr_after = lattice_hadamard_ratio(&B4);
        int64_t det_after = lattice_determinant(&B4);
        printf("   det(L): %ld -> %ld (should be equal)\n",
               (long)det_before, (long)det_after);
        printf("   H(B):   %.6f -> %.6f (higher is better)\n",
               hr_before, hr_after);

        /* Show first reduced basis vector */
        printf("   First reduced vector: [%ld, %ld, %ld]\n",
               (long)B4.data[0], (long)B4.data[1], (long)B4.data[2]);
        int64_t b1_norm_sq = B4.data[0]*B4.data[0]
                           + B4.data[1]*B4.data[1]
                           + B4.data[2]*B4.data[2];
        printf("   ||b1||^2 = %ld\n", (long)b1_norm_sq);
    } else {
        printf("   LLL reduction failed\n");
    }
    lattice_basis_free(&B4);

    /* Cleanup */
    lattice_basis_free(&B);
    printf("\n=== Lattice Demo Complete ===\n");
    return 0;
}
