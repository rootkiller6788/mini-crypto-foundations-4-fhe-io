/*
 * bench_pairing.c — Bilinear pairing benchmark
 *
 * Measures the throughput of bilinear pairing operations for
 * performance characterization of the ABE scheme.
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "abe_core.h"

static double get_time_sec(void) {
    return (double)clock() / CLOCKS_PER_SEC;
}

int main(void) {
    printf("=== Bilinear Pairing Benchmark ===\n\n");
    abe_seed_prng(12345);

    BilinearGroup* bg = bilinear_group_create(32);
    printf("Group: p=%lld (%d bits)\n", bg->p, bg->prime_bits);

    const int N = 100000;
    long long p = bg->p;

    /* Benchmark modular multiplication */
    printf("\n--- mod_mul ---\n");
    double t0 = get_time_sec();
    volatile long long acc = 1;
    for (int i = 0; i < N; i++) {
        long long a = abe_rand_mod_p(p);
        long long b = abe_rand_mod_p(p);
        acc = mod_mul(acc, mod_mul(a, b, p), p);
    }
    double t1 = get_time_sec();
    printf("  %d iterations: %.3f sec (%.0f ops/sec)\n",
           N, t1 - t0, N / (t1 - t0));
    (void)acc;

    /* Benchmark modular exponentiation */
    printf("\n--- mod_pow ---\n");
    t0 = get_time_sec();
    for (int i = 0; i < N / 10; i++) {
        long long base = abe_rand_mod_p(p);
        long long exp  = abe_rand_mod_p(p);
        acc = mod_pow(base, exp, p);
    }
    t1 = get_time_sec();
    printf("  %d iterations: %.3f sec (%.0f ops/sec)\n",
           N / 10, t1 - t0, (N / 10) / (t1 - t0));

    /* Benchmark bilinear pairing */
    printf("\n--- bilinear_pairing ---\n");
    t0 = get_time_sec();
    for (int i = 0; i < N / 10; i++) {
        long long a = abe_rand_mod_p(p);
        long long b = abe_rand_mod_p(p);
        acc = bilinear_pairing(a, b, bg);
    }
    t1 = get_time_sec();
    printf("  %d iterations: %.3f sec (%.0f ops/sec)\n",
           N / 10, t1 - t0, (N / 10) / (t1 - t0));

    /* Benchmark product pairing */
    printf("\n--- bilinear_product_pairing (n=10) ---\n");
    long long a_exps[10], b_exps[10];
    t0 = get_time_sec();
    for (int i = 0; i < N / 100; i++) {
        for (int j = 0; j < 10; j++) {
            a_exps[j] = abe_rand_mod_p(p);
            b_exps[j] = abe_rand_mod_p(p);
        }
        acc = bilinear_product_pairing(a_exps, b_exps, 10, bg);
    }
    t1 = get_time_sec();
    printf("  %d iterations: %.3f sec (%.0f ops/sec)\n",
           N / 100, t1 - t0, (N / 100) / (t1 - t0));

    bilinear_group_free(bg);
    printf("\n=== Benchmark Complete ===\n");
    return 0;
}
