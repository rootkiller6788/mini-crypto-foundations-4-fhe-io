
#include "fe_mp.h"
#include "fe_pairing.h"
#include <stdio.h>
#include <time.h>

/*
 * Micro-benchmarks for FE operations.
 * Measures throughput for core cryptographic primitives.
 */

#ifdef _WIN32
#include <windows.h>
static double get_time_secs(void) {
    LARGE_INTEGER freq, count;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&count);
    return (double)count.QuadPart / (double)freq.QuadPart;
}
#else
#include <sys/time.h>
static double get_time_secs(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec * 1e-6;
}
#endif

static void bench_modular_mul(int iterations) {
    fe_mpz_t p, a, b, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&a, 53);
    fe_mpz_set_u64(&b, 71);

    double start = get_time_secs();
    for (int i = 0; i < iterations; i++) {
        fe_mpz_mod_mul(&r, &a, &b, &p);
    }
    double elapsed = get_time_secs() - start;
    printf("  mod_mul: %d iterations in %.4f sec (%.2f ops/sec)\n",
           iterations, elapsed, (double)iterations / elapsed);
}

static void bench_mod_exp(int iterations) {
    fe_mpz_t p, base, exp, r;
    fe_mpz_set_u64(&p, 97);
    fe_mpz_set_u64(&base, 5);
    fe_mpz_set_u64(&exp, 13);

    double start = get_time_secs();
    for (int i = 0; i < iterations; i++) {
        fe_mpz_mod_exp(&r, &base, &exp, &p);
    }
    double elapsed = get_time_secs() - start;
    printf("  mod_exp: %d iterations in %.4f sec (%.2f ops/sec)\n",
           iterations, elapsed, (double)iterations / elapsed);
}

static void bench_ec_add(int iterations) {
    fe_pairing_params_t prm;
    fe_pairing_educational_curve(&prm);
    fe_ec_point_t R;

    double start = get_time_secs();
    for (int i = 0; i < iterations; i++) {
        fe_ec_add(&prm.curve, &prm.P, &prm.Q, &R);
    }
    double elapsed = get_time_secs() - start;
    printf("  ec_add:  %d iterations in %.4f sec (%.2f ops/sec)\n",
           iterations, elapsed, (double)iterations / elapsed);
}

static void bench_ec_mul(int iterations) {
    fe_pairing_params_t prm;
    fe_pairing_educational_curve(&prm);
    fe_mpz_t k;
    fe_mpz_set_u64(&k, 7);
    fe_ec_point_t R;

    double start = get_time_secs();
    for (int i = 0; i < iterations; i++) {
        fe_ec_mul(&prm.curve, &k, &prm.P, &R);
    }
    double elapsed = get_time_secs() - start;
    printf("  ec_mul:  %d iterations in %.4f sec (%.2f ops/sec)\n",
           iterations, elapsed, (double)iterations / elapsed);
}

int main(void) {
    printf("=== FE Micro-Benchmarks ===\n");
    int N = 100000;
    bench_modular_mul(N);
    bench_mod_exp(N / 100);
    bench_ec_add(N);
    bench_ec_mul(N / 10);
    return 0;
}
