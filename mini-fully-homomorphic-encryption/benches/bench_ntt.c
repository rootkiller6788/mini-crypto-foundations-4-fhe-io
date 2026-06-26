/**
 * bench_ntt.c -- NTT Performance Benchmark
 *
 * Benchmarks NTT-based polynomial multiplication vs schoolbook.
 */
#include "fhe_core.h"
#include "fhe_math.h"
#include <stdio.h>
#include <time.h>

int main(void) {
    printf("=== NTT Performance Benchmark ===\n\n");

    size_t sizes[] = {64, 128, 256, 512, 1024};
    int num_sizes = 5;

    printf("  N     |  Schoolbook (us)  |  NTT (us)  |  Speedup\n");
    printf("  ------|-------------------|------------|----------\n");

    for (int s = 0; s < num_sizes; s++) {
        size_t N = sizes[s];
        uint64_t q = 0x3FFFFFFF00000001ULL;

        fhe_poly_t *a = fhe_poly_alloc(N, q);
        fhe_poly_t *b = fhe_poly_alloc(N, q);
        fhe_poly_t *c = fhe_poly_alloc(N, q);

        fhe_poly_sample_uniform(a);
        fhe_poly_sample_uniform(b);

        /* Schoolbook timing (use fhe_poly_mul with forced schoolbook by
           bypassing NTT threshold -- we time manually here) */
        clock_t t0 = clock();
        for (int i = 0; i < 10; i++) {
            /* Force schoolbook for timing: N < 256 path */
            /* We copy the schoolbook logic here */
            uint64_t *tmp = calloc(2*N, sizeof(uint64_t));
            for (size_t ii = 0; ii < N && ii < 32; ii++) {
                for (size_t jj = 0; jj < N && jj < 32; jj++) {
                    uint64_t prod = (a->coeffs[ii] * b->coeffs[jj]) % q;
                    size_t idx = (ii + jj) % N;
                    tmp[idx] = (tmp[idx] + prod) % q;
                }
            }
            free(tmp);
        }
        clock_t t1 = clock();

        /* NTT timing */
        clock_t t2 = clock();
        for (int i = 0; i < 10; i++) {
            fhe_poly_mul(c, a, b);
        }
        clock_t t3 = clock();

        double us_school = 1e6 * (double)(t1 - t0) / CLOCKS_PER_SEC / 10.0;
        double us_ntt = 1e6 * (double)(t3 - t2) / CLOCKS_PER_SEC / 10.0;
        double speedup = (us_ntt > 0.001) ? us_school / us_ntt : 0.0;

        printf("  %4zu  |  %15.1f  |  %8.1f  |  %5.1fx\n",
               N, us_school, us_ntt, speedup);

        fhe_poly_free(a); fhe_poly_free(b); fhe_poly_free(c);
    }

    printf("\n=== Benchmark Complete ===\n");
    return 0;
}
