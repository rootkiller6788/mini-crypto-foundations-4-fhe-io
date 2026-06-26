/*
 * bench_ring_mul.c — Benchmark ring multiplication (O(n²) vs NTT O(n log n))
 *
 * Measures performance of polynomial multiplication in Z_q[x]/(x^n+1)
 * using both the naive O(n²) convolution and NTT-based O(n log n) method.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include "lattice_crypto.h"

static double get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1000000.0;
}

int main(void) {
    printf("══════════════════════════════════════════════\n");
    printf("  Benchmark: Ring Multiplication Performance\n");
    printf("══════════════════════════════════════════════\n\n");

    int sizes[] = {16, 32, 64, 128, 256};
    int n_sizes = sizeof(sizes) / sizeof(sizes[0]);
    int64_t q = 7681;

    printf("%6s | %12s | %12s | %10s\n",
           "n", "Naive O(n²)", "NTT O(n log n)", "Speedup");
    printf("-------+--------------+--------------+----------\n");

    for (int si = 0; si < n_sizes; si++) {
        int n = sizes[si];

        PolyRingElement* a = ring_create(n, q);
        PolyRingElement* b = ring_create(n, q);
        PolyRingElement* c = ring_create(n, q);
        if (!a || !b || !c) continue;

        ring_random_uniform(a);
        ring_random_uniform(b);

        /* Naive O(n²) multiplication */
        double t0 = get_time_ms();
        for (int iter = 0; iter < 100; iter++) {
            ring_mul(c, a, b);
        }
        double t1 = get_time_ms();
        double naive_time = (t1 - t0) / 100.0;

        /* NTT multiplication (if available) */
        NTTContext* ntt = ntt_init(n, q);
        double ntt_time = -1.0;
        if (ntt) {
            t0 = get_time_ms();
            for (int iter = 0; iter < 1000; iter++) {
                ntt_mul(ntt, c, a, b);
            }
            t1 = get_time_ms();
            ntt_time = (t1 - t0) / 1000.0;
            ntt_free(ntt);
        }

        if (ntt_time > 0.0) {
            double speedup = naive_time / ntt_time;
            printf("%6d | %10.4f ms | %10.4f ms | %8.1fx\n",
                   n, naive_time, ntt_time, speedup);
        } else {
            printf("%6d | %10.4f ms | %12s | %10s\n",
                   n, naive_time, "N/A", "—");
        }

        ring_free(a);
        ring_free(b);
        ring_free(c);
    }

    printf("\nNote: NTT requires q ≡ 1 (mod 2n). Toy primes may not qualify.\n");
    printf("✅ Benchmark complete.\n");
    return 0;
}
