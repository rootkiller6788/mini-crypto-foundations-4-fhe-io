/**
 * lwe_demo_basic.c - Basic LWE operations demonstration
 *
 * Demonstrates core LWE concepts: parameter setup, vector/matrix
 * operations over Z_q, modular arithmetic, and noise analysis.
 */
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "lwe_core.h"
#include "lwe_distributions.h"

int main(void) {
    printf("=== LWE Basic Demo ===\n\n");

    printf("1. LWE Parameter Setup\n");
    LWE_Params params = lwe_params_create(256, 65537, 512, 0.005, 300.0);
    printf("   n=%zu, q=%lu, m=%zu, alpha=%.4f, B=%.1f\n",
           params.n, (unsigned long)params.q, params.m, params.alpha, params.B);

    int valid = lwe_params_validate(&params);
    printf("   Parameters valid: %s\n", valid == 0 ? "YES" : "NO");

    double security = lwe_estimate_security_bits(&params);
    printf("   Estimated security: %.1f bits\n", security);

    printf("\n2. Modular Arithmetic in Z_q\n");
    lwe_mod_t q = 65537;
    printf("   Z_%lu arithmetic:\n", (unsigned long)q);
    printf("   100 + 200 = %ld (mod %lu)\n",
           (long)lwe_mod_add(100, 200, q), (unsigned long)q);
    printf("   1000 * 500 = %ld (mod %lu)\n",
           (long)lwe_mod_mul(1000, 500, q), (unsigned long)q);
    printf("   3^{-1} mod 7 = %ld\n", (long)lwe_mod_inv(3, 7));
    printf("   center(65536, 65537) = %ld (should be -1)\n",
           (long)lwe_mod_center(65536, 65537));

    printf("\n3. Vector Operations\n");
    LWE_Vector a = lwe_vector_alloc(4, 100);
    LWE_Vector b = lwe_vector_alloc(4, 100);
    a.v[0]=10; a.v[1]=20; a.v[2]=30; a.v[3]=40;
    b.v[0]=5;  b.v[1]=15; b.v[2]=25; b.v[3]=35;
    lwe_coeff_t dot = lwe_dot_product(&a, &b);
    printf("   a = [10,20,30,40], b = [5,15,25,35]\n");
    printf("   dot(a,b) = %ld mod 100\n", (long)dot);

    LWE_Vector c = lwe_vector_alloc(4, 100);
    lwe_vector_add(&c, &a, &b);
    printf("   a + b = [%ld,%ld,%ld,%ld]\n",
           (long)c.v[0], (long)c.v[1], (long)c.v[2], (long)c.v[3]);

    printf("\n4. Matrix-Vector Multiplication\n");
    LWE_Matrix A = lwe_matrix_alloc(2, 2, 100);
    lwe_matrix_set(&A, 0, 0, 1); lwe_matrix_set(&A, 0, 1, 2);
    lwe_matrix_set(&A, 1, 0, 3); lwe_matrix_set(&A, 1, 1, 4);
    LWE_Vector x = lwe_vector_alloc(2, 100);
    x.v[0]=1; x.v[1]=1;
    LWE_Vector y = lwe_vector_alloc(2, 100);
    lwe_matvec_mul(&y, &A, &x);
    printf("   A = [[1,2],[3,4]], x = [1,1]\n");
    printf("   A*x = [%ld,%ld]\n", (long)y.v[0], (long)y.v[1]);

    printf("\n5. Noise Analysis\n");
    printf("   Fresh noise bound: %.1f\n", lwe_noise_bound_fresh(&params));
    printf("   Noise growth: B1+B2 = %.1f\n", lwe_noise_bound_add(100.0, 200.0));
    printf("   Max additive depth: %zu\n", lwe_max_add_depth(&params));
    printf("   Noise ceiling (q/4): %.1f\n", (double)params.q / 4.0);

    lwe_vector_free(&a); lwe_vector_free(&b); lwe_vector_free(&c);
    lwe_vector_free(&x); lwe_vector_free(&y);
    lwe_matrix_free(&A);

    printf("\n=== Demo Complete ===\n");
    return 0;
}
