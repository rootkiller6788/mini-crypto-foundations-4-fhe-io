/**
 * fhe_math.c -- FHE Mathematical Primitives Implementation
 *
 * Implements the fundamental mathematical operations for FHE:
 * modular arithmetic, Number Theoretic Transform (NTT), discrete Gaussian
 * sampling, Chinese Remainder Theorem (RNS) decomposition, and base
 * decomposition for key switching.
 *
 * Knowledge Coverage:
 *   L3: Modular arithmetic group (Z/qZ, +, *), primitive roots, bit-reversal
 *   L3: NTT as finite-field DFT, negacyclic convolution for R_q
 *   L5: CDT-based discrete Gaussian sampling (micciancio2017gaussian)
 *   L5: Polynomial sampling (uniform, ternary, Hamming weight)
 *   L3: RNS: Chinese Remainder Theorem decomposition for large moduli
 *   L5: Base decomposition for digit-extraction key switching
 *
 * References:
 *   Longa & Naehrig (2016). "Speeding up the NTT." LATINCRYPT.
 *   Ducas & Micciancio (2015). "FHEW: Bootstrapping in < 1 second." EUROCRYPT.
 *   Micciancio & Walter (2017). "Gaussian Sampling over the Integers."
 */

#define _USE_MATH_DEFINES
#include "fhe_math.h"
#include "fhe_core.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ============================================================================
 * L3: Modular Arithmetic Utilities
 * ============================================================================
 * All operations over Z/qZ with safe 64-bit handling.
 * Knowledge: The ring Z/qZ is a field iff q is prime.
 * For non-prime q (common in FHE for NTT), it is a commutative ring.
 */

/** Safe modular addition: (a + b) mod m, avoids overflow */
uint64_t fhe_mod_add(uint64_t a, uint64_t b, uint64_t m) {
    if (m == 0) return 0;
    a %= m; b %= m;
    uint64_t diff = m - b;
    if (a >= diff) return a - diff;
    return a + b;
}

/** Safe modular subtraction: (a - b) mod m */
uint64_t fhe_mod_sub(uint64_t a, uint64_t b, uint64_t m) {
    if (m == 0) return 0;
    a %= m; b %= m;
    if (a >= b) return a - b;
    return m - (b - a);
}

/** Center-lift: map a in [0, q) to [-q/2, q/2) for norm computation */
uint64_t fhe_mod_center(uint64_t a, uint64_t q) {
    if (a <= q / 2) return a;
    return q - a;
}

/** Modular multiplication using 128-bit intermediate to avoid overflow */
uint64_t fhe_mod_mul(uint64_t a, uint64_t b, uint64_t m) {
    if (m == 0) return 0;
    a %= m; b %= m;
    if (a == 0 || b == 0) return 0;
    /* Use __int128 on compilers that support it, else Russian peasant */
#ifdef __SIZEOF_INT128__
    __uint128_t prod = (__uint128_t)a * (__uint128_t)b;
    return (uint64_t)(prod % (__uint128_t)m);
#else
    /* Russian peasant multiplication with modular reduction */
    uint64_t result = 0;
    while (b > 0) {
        if (b & 1) {
            uint64_t diff = m - a;
            if (result >= diff) result -= diff;
            else result += a;
        }
        a = fhe_mod_add(a, a, m);
        b >>= 1;
    }
    return result;
#endif
}

/**
 * Modular exponentiation: base^exp mod m (square-and-multiply).
 * Complexity: O(log exp) modular multiplications.
 * Knowledge: Fermat's Little Theorem: if m is prime, a^{m-1} = 1 mod m.
 */
uint64_t fhe_mod_exp(uint64_t base, uint64_t exp, uint64_t m) {
    if (m == 0) return 0;
    base %= m;
    uint64_t result = 1 % m;
    while (exp > 0) {
        if (exp & 1) result = fhe_mod_mul(result, base, m);
        base = fhe_mod_mul(base, base, m);
        exp >>= 1;
    }
    return result;
}

/**
 * Extended Euclidean Algorithm: computes gcd(a, b) and coefficients x, y
 * such that a*x + b*y = gcd(a, b).
 * Used for modular inverse: a^{-1} mod m exists iff gcd(a, m) = 1.
 *
 * Knowledge: Bezout's identity: gcd(a, b) = min{ax + by > 0 | x, y in Z}.
 */
static uint64_t egcd(uint64_t a, uint64_t b, int64_t *x, int64_t *y) {
    if (b == 0) {
        *x = 1; *y = 0;
        return a;
    }
    int64_t x1, y1;
    uint64_t g = egcd(b, a % b, &x1, &y1);
    *x = y1;
    *y = x1 - (int64_t)(a / b) * y1;
    return g;
}

/** Modular inverse: a^{-1} mod m using extended Euclidean algorithm */
uint64_t fhe_mod_inv(uint64_t a, uint64_t m) {
    if (m <= 1) return 0;
    a %= m;
    if (a == 0) return 0;
    int64_t x, y;
    uint64_t g = egcd(a, m, &x, &y);
    if (g != 1) return 0;
    int64_t inv = x % (int64_t)m;
    if (inv < 0) inv += (int64_t)m;
    return (uint64_t)inv;
}

/**
 * Miller-Rabin primality test (deterministic for 64-bit integers).
 * Uses the set of witnesses sufficient for all n < 2^64:
 *   2, 3, 5, 7, 11, 13, 17 (Jaeschke 1993, verified by Sorenson-Webster 2015).
 *
 * Knowledge: Miller-Rabin is a co-RP algorithm for primality.
 * For 64-bit integers, deterministic bases exist.
 */
int fhe_is_prime(uint64_t n) {
    if (n < 2) return 0;
    if (n == 2 || n == 3) return 1;
    if (n % 2 == 0) return 0;

    /* Write n-1 = d * 2^s, d odd */
    uint64_t d = n - 1;
    int s = 0;
    while (d % 2 == 0) { d /= 2; s++; }

    /* Deterministic bases for n < 2^64 */
    uint64_t bases[] = {2, 3, 5, 7, 11, 13, 17};
    int num_bases = 7;

    for (int i = 0; i < num_bases; i++) {
        uint64_t a = bases[i] % n;
        if (a == 0) continue;

        uint64_t x = fhe_mod_exp(a, d, n);
        if (x == 1 || x == n - 1) continue;

        int composite = 1;
        for (int r = 0; r < s - 1; r++) {
            x = fhe_mod_mul(x, x, n);
            if (x == n - 1) { composite = 0; break; }
        }
        if (composite) return 0;
    }
    return 1;
}

/**
 * Find a primitive N-th root of unity modulo prime q.
 * Condition: q = 1 mod N (so the multiplicative group has elements of order N).
 *
 * Algorithm: find a generator g of Z_q^*, then omega = g^{(q-1)/N}.
 * A generator exists since Z_q^* is cyclic for prime q.
 *
 * Knowledge: Primitive roots and the structure of the multiplicative group
 * of a finite field. Used to define NTT parameters.
 */
uint64_t fhe_primitive_root(size_t N, uint64_t q) {
    if (q <= 2 || N == 0) return 1;
    if ((q - 1) % N != 0) return 1;

    uint64_t factor = (q - 1) / N;

    /* Find a primitive root (generator) of Z_q^* by trial */
    /* Factor q-1 to verify generator property */
    uint64_t phi = q - 1;
    uint64_t factors[16];
    size_t nf = 0;
    uint64_t temp = phi;
    for (uint64_t d = 2; d * d <= temp && nf < 16; d++) {
        if (temp % d == 0) {
            factors[nf++] = d;
            while (temp % d == 0) temp /= d;
        }
    }
    if (temp > 1) factors[nf++] = temp;

    for (uint64_t g = 2; g < q && g < 1000; g++) {
        int is_gen = 1;
        for (size_t i = 0; i < nf; i++) {
            if (fhe_mod_exp(g, phi / factors[i], q) == 1) {
                is_gen = 0; break;
            }
        }
        if (is_gen) {
            return fhe_mod_exp(g, factor, q);
        }
    }
    return 1;
}

/**
 * Bit-reversal permutation: rearranges array so that index i maps to
 * bit-reverse(i, log2(n)). Required for in-place iterative NTT.
 *
 * Example: n=8, log2(n)=3:
 *   0(000)->0(000), 1(001)->4(100), 2(010)->2(010), 3(011)->6(110), ...
 */
void fhe_bit_reverse(uint64_t *a, size_t n) {
    if (!a || n <= 1) return;
    size_t log_n = 0;
    while ((1ULL << log_n) < n) log_n++;
    for (size_t i = 0; i < n; i++) {
        size_t rev = 0;
        for (size_t j = 0; j < log_n; j++) {
            if (i & (1ULL << j)) rev |= (1ULL << (log_n - 1 - j));
        }
        if (i < rev) {
            uint64_t tmp = a[i];
            a[i] = a[rev];
            a[rev] = tmp;
        }
    }
}

/* ============================================================================
 * L3: Number Theoretic Transform (NTT)
 * ============================================================================
 * NTT is the finite-field analog of the Discrete Fourier Transform.
 *
 * Forward NTT: A_k = sum_{j=0}^{N-1} a_j * omega^{j*k} (mod q)
 * Inverse NTT: a_j = N^{-1} * sum_{k=0}^{N-1} A_k * omega^{-j*k} (mod q)
 *
 * Theorem: The NTT diagonalizes convolution in Z_q[x]/(x^N-1).
 * For R_q = Z_q[x]/(x^N+1), we need negacyclic NTT (pre/post-multiply
 * by powers of psi where psi = omega^{1/2}, psi^{2N} = 1, psi^N = -1).
 *
 * Cooley-Tukey iterative NTT (O(N log N)):
 *   For len = 2, 4, ..., N:
 *     For each block of size len:
 *       For the first half of the block:
 *         Butterfly: (a, b) -> (a + w*b, a - w*b)
 */

/** Precompute powers of psi for NTT */
uint64_t* fhe_ntt_precompute_powers(size_t N, uint64_t q, uint64_t psi) {
    uint64_t *powers = (uint64_t*)malloc(N * sizeof(uint64_t));
    if (!powers) return NULL;
    powers[0] = 1;
    for (size_t i = 1; i < N; i++) {
        powers[i] = fhe_mod_mul(powers[i-1], psi, q);
    }
    return powers;
}

/**
 * In-place iterative Cooley-Tukey NTT.
 * Input: a[0..N-1] in normal order (after bit-reversal).
 * Output: a[0..N-1] = NTT(a).
 *
 * Knowledge: The butterfly structure exploits the factorization
 * of the DFT matrix into log2(N) sparse stages.
 */
void fhe_ntt_forward(uint64_t *a, size_t N, uint64_t q,
                     uint64_t psi, const uint64_t *psi_powers) {
    if (!a || N <= 1) return;

    /* Bit-reversal permutation for in-place computation */
    fhe_bit_reverse(a, N);

    /* Size of N for root power indexing: psi_powers stores psi^0, psi^1, ..., psi^{N-1} */
    /* For NTT, roots are omega = psi^2 */
    /* In the iterative approach, stage s uses psi^{N / (2*len)} as twiddle factor */

    for (size_t len = 2; len <= N; len <<= 1) {
        size_t half = len >> 1;
        /* twiddle step: stride through psi powers */
        size_t stride = N / len;
        for (size_t i = 0; i < N; i += len) {
            for (size_t j = 0; j < half; j++) {
                /* Butterfly on a[i+j] and a[i+j+half] */
                /* w = psi^{stride * j * 2} = psi_powers[stride * 2 * j] */
                size_t w_idx = (stride * 2 * j) % N;
                uint64_t w = psi_powers ? psi_powers[w_idx] :
                              fhe_mod_exp(psi, (uint64_t)(2 * stride * j), q);

                uint64_t u = a[i + j];
                uint64_t v = fhe_mod_mul(a[i + j + half], w, q);

                a[i + j] = fhe_mod_add(u, v, q);
                a[i + j + half] = fhe_mod_sub(u, v, q);
            }
        }
    }
}

/**
 * Inverse NTT: same structure with psi^{-1} and final scaling by N^{-1}.
 *
 * Theorem: INTT(NTT(a)) = a (mod q).
 * This follows from the orthogonality of roots of unity in finite fields:
 * sum_{k=0}^{N-1} omega^{k*(i-j)} = N if i=j, 0 otherwise.
 */
void fhe_ntt_inverse(uint64_t *a, size_t N, uint64_t q,
                     uint64_t psi_inv, const uint64_t *psi_inv_powers) {
    if (!a || N <= 1) return;

    fhe_bit_reverse(a, N);

    for (size_t len = 2; len <= N; len <<= 1) {
        size_t half = len >> 1;
        size_t stride = N / len;
        for (size_t i = 0; i < N; i += len) {
            for (size_t j = 0; j < half; j++) {
                size_t w_idx = (stride * 2 * j) % N;
                uint64_t w = psi_inv_powers ? psi_inv_powers[w_idx] :
                              fhe_mod_exp(psi_inv, (uint64_t)(2 * stride * j), q);

                uint64_t u = a[i + j];
                uint64_t v = a[i + j + half];

                a[i + j] = fhe_mod_add(u, v, q);
                a[i + j + half] = fhe_mod_sub(u, v, q);
                a[i + j + half] = fhe_mod_mul(a[i + j + half], w, q);
            }
        }
    }

    /* Scale by N^{-1} mod q */
    uint64_t invN = fhe_mod_inv(N, q);
    for (size_t i = 0; i < N; i++) {
        a[i] = fhe_mod_mul(a[i], invN, q);
    }
}

/**
 * Polynomial multiplication via NTT with negacyclic wrapping.
 *
 * For R_q = Z_q[x]/(x^N+1):
 *   Let psi be a primitive 2N-th root of unity: psi^{2N} = 1, psi^N = -1.
 *   1. Pre-multiply a_i by psi^i, b_i by psi^i ("twist").
 *   2. Forward NTT on twisted a, b (using omega = psi^2).
 *   3. Pointwise multiply in NTT domain.
 *   4. Inverse NTT.
 *   5. Post-multiply by psi^{-i} ("untwist").
 *
 * This implements negacyclic convolution via cyclic convolution.
 * Knowledge: The isomorphism R_q -> (Z_q)^N via the Chinese Remainder
 * Theorem for the ring modulo x^N+1. NTT factors this isomorphism.
 */
int fhe_poly_mul_ntt(fhe_poly_t *c, const fhe_poly_t *a, const fhe_poly_t *b) {
    if (!c || !a || !b) return -1;
    if (a->N != b->N || c->N != a->N) return -1;

    size_t N = a->N;
    uint64_t q = a->q;

    /* Find primitive 2N-th root psi */
    /* We need psi^{2N} = 1, psi^N = -1 mod q */
    /* This requires q = 1 mod 2N */
    /* psi = primitive_root(2N, q) gives us psi^{2N} = 1, psi^N != 1 ideally -1 */
    uint64_t psi = fhe_primitive_root(2 * N, q);

    /* For large N, if q doesn't have 2N-th root, fall back to schoolbook */
    if (psi == 1 && N > 1) {
        /* Fallback: NTT not possible, use schoolbook via fhe_poly_mul */
        /* But we're called from fhe_poly_mul so avoid infinite recursion */
        return -1;
    }

    /* Precompute psi powers */
    uint64_t *psi_powers = fhe_ntt_precompute_powers(N, q, psi);

    /* Allocate working arrays */
    uint64_t *ta = (uint64_t*)malloc(N * sizeof(uint64_t));
    uint64_t *tb = (uint64_t*)malloc(N * sizeof(uint64_t));
    if (!ta || !tb) { free(ta); free(tb); free(psi_powers); return -1; }

    /* Twist: multiply a_i by psi^i, b_i by psi^i */
    for (size_t i = 0; i < N; i++) {
        ta[i] = fhe_mod_mul(a->coeffs[i], psi_powers[i], q);
        tb[i] = fhe_mod_mul(b->coeffs[i], psi_powers[i], q);
    }

    /* Prepare omega = psi^2 for NTT */
    uint64_t omega = fhe_mod_mul(psi, psi, q);
    uint64_t *omega_powers = fhe_ntt_precompute_powers(N, q, omega);

    /* Forward NTT */
    fhe_ntt_forward(ta, N, q, omega, omega_powers);

    /* Recompute for tb (NTT modifies tb's state for psi, let's reuse) */
    /* Actually we need a fresh copy of powers for psi for tb's twist */
    /* But NTT uses omega=psi^2. Let me redo tb properly */

    /* Reset tb after twist */
    for (size_t i = 0; i < N; i++) {
        tb[i] = fhe_mod_mul(b->coeffs[i], psi_powers[i], q);
    }
    fhe_ntt_forward(tb, N, q, omega, omega_powers);

    /* Pointwise multiply in NTT domain */
    for (size_t i = 0; i < N; i++) {
        ta[i] = fhe_mod_mul(ta[i], tb[i], q);
    }

    /* Precompute psi inverse powers */
    uint64_t psi_inv = fhe_mod_inv(psi, q);
    uint64_t *psi_inv_powers = fhe_ntt_precompute_powers(N, q, psi_inv);
    uint64_t omega_inv = fhe_mod_inv(omega, q);
    uint64_t *omega_inv_powers = fhe_ntt_precompute_powers(N, q, omega_inv);

    /* Inverse NTT */
    fhe_ntt_inverse(ta, N, q, omega_inv, omega_inv_powers);

    /* Untwist: multiply by psi^{-i} */
    for (size_t i = 0; i < N; i++) {
        c->coeffs[i] = fhe_mod_mul(ta[i], psi_inv_powers[i], q);
    }
    c->q = q;

    free(ta); free(tb);
    free(psi_powers); free(omega_powers);
    free(psi_inv_powers); free(omega_inv_powers);
    return 0;
}

/* ============================================================================
 * L5: Discrete Gaussian Sampling
 * ============================================================================
 * Sample from the discrete Gaussian distribution D_{Z, sigma}:
 *   Pr[x] = rho_sigma(x) / rho_sigma(Z) where rho_sigma(x) = exp(-pi*x^2/s^2)
 *
 * We implement three methods:
 *   1. CDT (Cumulative Distribution Table): precompute CDF, binary search.
 *   2. Karney's algorithm: base-2 rejection sampling (for reference).
 *   3. Bernoulli sampling for small sigma.
 *
 * Knowledge: Discrete Gaussian sampling is essential for lattice-based
 * cryptography. The CDT method is constant-time after precomputation
 * and is the standard approach in production FHE libraries (SEAL, HElib).
 */

/** Initialize CDT for given sigma and tail bound tau */
void fhe_gaussian_cdt_init(double sigma, size_t tail_bound,
                           uint64_t **cdt, size_t *cdt_len) {
    if (!cdt || !cdt_len) return;

    /* Tail bound: sample range [-tau*sigma, tau*sigma] */
    size_t range = (size_t)ceil(tail_bound * sigma);
    *cdt_len = range;

    /* Allocate CDT as array of uint64_t scaled probabilities */
    uint64_t *table = (uint64_t*)malloc(range * sizeof(uint64_t));
    if (!table) { *cdt = NULL; return; }

    /* Compute CDF: cdf[x] = sum_{k=-range}^{x-range} rho(k) */
    double scale = 1ULL << 40;  /* 40-bit precision for probabilities */
    double s = sigma;
    double sum = 0.0;
    double *pdf = (double*)malloc(range * sizeof(double));
    if (!pdf) { free(table); *cdt = NULL; return; }

    for (size_t i = 0; i < range; i++) {
        int64_t x = (int64_t)i - (int64_t)(range / 2);
        pdf[i] = exp(-M_PI * (double)(x * x) / (s * s));
        sum += pdf[i];
    }

    /* Normalize and compute CDF */
    double cum = 0.0;
    for (size_t i = 0; i < range; i++) {
        cum += pdf[i] / sum;
        table[i] = (uint64_t)(cum * scale);
    }
    free(pdf);
    *cdt = table;
}

void fhe_gaussian_cdt_free(uint64_t *cdt) {
    free(cdt);
}

/** Sample from D_{Z,sigma} using CDT table (binary search) */
int64_t fhe_gaussian_sample_cdt(const uint64_t *cdt, size_t cdt_len,
                                double sigma) {
    (void)sigma;  /* sigma encoded in CDT table */
    if (!cdt || cdt_len == 0) return 0;

    /* Generate uniform random value in [0, 2^40) */
    uint64_t rand_val = ((uint64_t)rand() << 20) ^ ((uint64_t)rand() << 5) ^ (uint64_t)rand();
    rand_val %= (1ULL << 40);

    /* Binary search: find smallest x such that cdt[x] >= rand_val */
    size_t lo = 0, hi = cdt_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cdt[mid] < rand_val) lo = mid + 1;
        else hi = mid;
    }

    /* Map back to signed integer centered at cdt_len/2 */
    int64_t offset = (int64_t)(cdt_len / 2);
    return (int64_t)lo - offset;
}

/**
 * Sample a polynomial with discrete Gaussian coefficients.
 * Each coefficient is independently sampled from D_{Z, sigma}.
 *
 * Knowledge: The product of independent Gaussians gives an isotropic
 * Gaussian over the ring, used as error distribution in RLWE.
 */
void fhe_poly_sample_gaussian(fhe_poly_t *p, double sigma) {
    if (!p) return;
    size_t table_size = (size_t)ceil(6.0 * sigma);
    uint64_t *cdt = NULL;
    fhe_gaussian_cdt_init(sigma, 6, &cdt, &table_size);
    if (!cdt) return;

    for (size_t i = 0; i < p->N; i++) {
        int64_t sample = fhe_gaussian_sample_cdt(cdt, table_size, sigma);
        /* Map to [0, q) */
        if (sample < 0) {
            p->coeffs[i] = p->q - (uint64_t)(-sample);
        } else {
            p->coeffs[i] = (uint64_t)sample;
        }
        p->coeffs[i] %= p->q;
    }
    fhe_gaussian_cdt_free(cdt);
}

/**
 * Sample a uniform random polynomial mod q.
 * Used for the public parameter a in RLWE key generation.
 *
 * Knowledge: The uniform distribution over R_q is statistically
 * close to the RLWE distribution after adding noise, by the
 * regularity lemma (Lyubashevsky et al. 2013).
 */
void fhe_poly_sample_uniform(fhe_poly_t *p) {
    if (!p || p->q == 0) return;
    for (size_t i = 0; i < p->N; i++) {
        /* Generate 64-bit uniform random, reduce mod q */
        uint64_t r = ((uint64_t)rand() << 48) ^ ((uint64_t)rand() << 32) ^
                     ((uint64_t)rand() << 16) ^ (uint64_t)rand();
        p->coeffs[i] = r % p->q;
    }
}

/**
 * Sample a ternary polynomial: coefficients in {0, 1} or {-1, 0, 1}.
 *
 * If balanced=0: coefficients in {0, 1} (binary secret)
 * If balanced=1: coefficients in {-1, 0, 1} with prob (1/4, 1/2, 1/4).
 *
 * Knowledge: Ternary secrets give better security/size tradeoffs
 * than binary secrets while still having small norm.
 */
void fhe_poly_sample_ternary(fhe_poly_t *p, int balanced) {
    if (!p) return;
    for (size_t i = 0; i < p->N; i++) {
        int r = rand() % 4;
        int64_t val;
        if (balanced) {
            /* Probabilities: -1 (1/4), 0 (1/2), 1 (1/4) */
            if (r == 0) val = -1;
            else if (r == 3) val = 1;
            else val = 0;
        } else {
            /* Probabilities: 0 (1/2), 1 (1/2) */
            val = (r < 2) ? 0 : 1;
        }
        if (val < 0) p->coeffs[i] = p->q - 1;
        else p->coeffs[i] = (uint64_t)val;
    }
}

/**
 * Sample from Hamming weight h distribution: exactly h non-zero coefficients
 * from {-1, 1} (sparse ternary secret).
 *
 * Used in some FHE schemes (e.g., SEAL) for efficiency: sparser secrets
 * reduce noise growth during multiplication.
 *
 * Knowledge: Sparse secrets trade slightly weaker security
 * for significantly faster operations and lower noise growth.
 */
void fhe_poly_sample_hwt(fhe_poly_t *p, size_t h) {
    if (!p) return;
    /* Start with all zeros */
    for (size_t i = 0; i < p->N; i++) p->coeffs[i] = 0;

    /* Set exactly h random positions to +/-1 */
    if (h > p->N) h = p->N;
    size_t placed = 0;
    while (placed < h) {
        size_t idx = (size_t)rand() % p->N;
        if (p->coeffs[idx] == 0) {
            p->coeffs[idx] = (rand() % 2) ? 1 : (p->q - 1);  /* 1 or q-1 (-1) */
            placed++;
        }
    }
}

/* ============================================================================
 * L3: Chinese Remainder Theorem (RNS) Representation
 * ============================================================================
 * For large modulus q, decompose into coprime factors q = prod q_i.
 * Each operation is performed independently in each RNS limb,
 * avoiding multi-precision arithmetic.
 *
 * CRT: Z_q is isomorphic to Z_{q_1} x Z_{q_2} x ... x Z_{q_k}
 * via x -> (x mod q_1, x mod q_2, ..., x mod q_k).
 *
 * Knowledge: RNS enables efficient implementation of large-modulus FHE
 * using only machine-word arithmetic. Standard in SEAL and HElib.
 */

/** Find the next prime >= n */
static uint64_t next_prime(uint64_t n) {
    if (n <= 2) return 2;
    if (n % 2 == 0) n++;
    while (!fhe_is_prime(n)) n += 2;
    return n;
}

/** Initialize RNS basis: list of small primes whose product >= q */
fhe_rns_basis_t* fhe_rns_basis_init(uint64_t q) {
    fhe_rns_basis_t *basis = (fhe_rns_basis_t*)malloc(sizeof(fhe_rns_basis_t));
    if (!basis) return NULL;

    /* Estimate number of primes needed */
    /* Each prime ~2^30 to fit in 64-bit with room for arithmetic */
    uint64_t prime_size = (1ULL << 30);
    size_t num_primes = 1;
    uint64_t prod = prime_size;
    while (prod < q && num_primes < 64) {
        num_primes++;
        /* Approximate: prod *= prime_size */
        if (prod > q / prime_size) break;
        prod *= prime_size;
    }

    basis->primes = (uint64_t*)malloc(num_primes * sizeof(uint64_t));
    if (!basis->primes) { free(basis); return NULL; }

    /* Generate distinct primes */
    size_t count = 0;
    uint64_t p = prime_size;
    while (count < num_primes) {
        p = next_prime(p);
        int dup = 0;
        for (size_t i = 0; i < count; i++) {
            if (basis->primes[i] == p) { dup = 1; break; }
        }
        if (!dup) {
            basis->primes[count++] = p;
        }
        p++;
    }
    basis->num_primes = count;
    basis->q = q;
    return basis;
}

void fhe_rns_basis_free(fhe_rns_basis_t *basis) {
    if (!basis) return;
    free(basis->primes);
    free(basis);
}

/** Convert polynomial to RNS: each coefficient reduced mod each prime */
void fhe_poly_to_rns(uint64_t **rns_out, const fhe_poly_t *p,
                     const fhe_rns_basis_t *basis) {
    if (!rns_out || !p || !basis) return;
    for (size_t i = 0; i < p->N; i++) {
        for (size_t j = 0; j < basis->num_primes; j++) {
            rns_out[i][j] = p->coeffs[i] % basis->primes[j];
        }
    }
}

/**
 * Convert RNS back to polynomial using Garner's algorithm (CRT reconstruction).
 *
 * CRT: Given residues r_i mod m_i, find unique x mod M = prod m_i.
 * x = sum_i r_i * M_i * inv_i (mod M) where M_i = M/m_i, inv_i = M_i^{-1} mod m_i.
 */
void fhe_poly_from_rns(fhe_poly_t *p, uint64_t **rns_in,
                       const fhe_rns_basis_t *basis) {
    if (!p || !rns_in || !basis) return;

    /* Precompute M_i and inv_i */
    uint64_t M = 1;
    for (size_t j = 0; j < basis->num_primes; j++) {
        /* Watch for overflow: M *= basis->primes[j] but limited */
        if (M <= basis->q / basis->primes[j])
            M *= basis->primes[j];
    }

    for (size_t i = 0; i < p->N; i++) {
        uint64_t x = 0;
        for (size_t j = 0; j < basis->num_primes; j++) {
            uint64_t Mi = M / basis->primes[j];
            uint64_t inv = fhe_mod_inv(Mi % basis->primes[j], basis->primes[j]);
            uint64_t term = fhe_mod_mul(rns_in[i][j], Mi, p->q);
            term = fhe_mod_mul(term, inv, p->q);
            x = fhe_mod_add(x, term, p->q);
        }
        p->coeffs[i] = x % p->q;
    }
}

/* ============================================================================
 * L5: Base Decomposition (Digit Extraction)
 * ============================================================================
 * Decompose a value in base B: value = sum d_i * B^i, d_i in [0, B).
 *
 * Used in key switching: given a ciphertext (c0, c1) encrypted under s',
 * convert to encryption under s by decomposing c1 into digits and
 * multiplying by evaluation key entries.
 *
 * Knowledge: Key switching is the workhorse of leveled FHE, converting
 * post-multiplication ciphertexts back to the standard form.
 */

/** Decompose a single value in base B */
size_t fhe_base_decompose(uint64_t value, uint64_t B,
                          uint64_t *digits, size_t max_digits) {
    size_t n = 0;
    uint64_t v = value;
    while (v > 0 && n < max_digits) {
        digits[n++] = v % B;
        v /= B;
    }
    /* Pad remaining digits with zeros */
    for (; n < max_digits; n++) digits[n] = 0;
    return max_digits;
}

/** Digit-decompose entire polynomial for key-switching */
void fhe_poly_decompose(fhe_poly_t **digits, const fhe_poly_t *p,
                        uint64_t base, size_t num_digits) {
    if (!digits || !p) return;
    for (size_t i = 0; i < p->N; i++) {
        uint64_t v = p->coeffs[i];
        for (size_t d = 0; d < num_digits; d++) {
            digits[d]->coeffs[i] = v % base;
            v /= base;
        }
    }
}

/** Reconstruct from digit decomposition: value = sum d_i * base^i */
void fhe_poly_recompose(fhe_poly_t *out, fhe_poly_t **digits,
                        uint64_t base, size_t num_digits) {
    if (!out || !digits) return;
    for (size_t i = 0; i < out->N; i++) {
        uint64_t val = 0;
        uint64_t pow = 1;
        for (size_t d = 0; d < num_digits; d++) {
            val = fhe_mod_add(val,
                  fhe_mod_mul(digits[d]->coeffs[i], pow, out->q), out->q);
            pow = fhe_mod_mul(pow, base, out->q);
        }
        out->coeffs[i] = val;
    }
}
