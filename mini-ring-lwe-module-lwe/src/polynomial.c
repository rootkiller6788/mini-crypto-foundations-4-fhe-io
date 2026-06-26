
/**
 * polynomial.c - Polynomial Arithmetic in Cyclotomic Rings
 *
 * Full implementation of arithmetic over R_q = Z_q[x]/(x^n+1),
 * the polynomial ring used in Ring-LWE, BFV, BGV, CKKS.
 *
 * Operations: allocation, clone, free, coefficient access,
 * modular reduction, addition/subtraction/negation (O(n)),
 * schoolbook multiplication (O(n^2)) with reduction mod x^n+1,
 * NTT multiplication wrapper, norm computation,
 * serialization/deserialization, random sampling, validation.
 *
 * Theorem (Cyclotomic Reduction):
 *   In Z_q[x]/(x^n+1), reduction is by x^n = -1.
 *   For product sum c_k x^k: result[i] = c_i - c_{i+n} + c_{i+2n} - ...
 *   with alternating signs for terms beyond degree n.
 *
 * Reference: Lyubashevsky, Peikert, Regev (2010, 2013)
 *            "A Toolkit for Ring-LWE Cryptography"
 *
 * Knowledge coverage:
 *   L1 - Polynomial ring R_q definition and struct
 *   L3 - Modular arithmetic in Z_q, reduction mod x^n+1
 *   L4 - Cyclotomic reduction correctness theorem
 *   L5 - Arithmetic algorithms, serialization
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "polynomial.h"

/* ---- Internal helpers ---- */

/** Check if n is a power of two. O(log n). */
static bool is_power_of_two(size_t n) {
    return n > 0 && (n & (n - 1)) == 0;
}

/** Modular reduction: map a to [0, q-1]. O(1). */
static uint64_t mod_u64(uint64_t a, uint64_t q) {
    if (q == 0) return 0;
    if (a >= q) a = a % q;
    return a;
}

/** Compute centered representation in [-q/2, q/2). O(1). */
static int64_t centered_u64(uint64_t a, uint64_t q) {
    int64_t v = (int64_t)(a % q);
    int64_t half = (int64_t)(q / 2);
    if (v > half) v -= (int64_t)q;
    return v;
}

/** Map centered value back to [0, q-1]. O(1). */
static uint64_t from_centered(int64_t a, uint64_t q) {
    if (a < 0) return (uint64_t)(a + (int64_t)q);
    return (uint64_t)a;
}

/* =================================================================
 * Allocation and lifecycle (L1)
 * ================================================================= */

Polynomial* poly_alloc(size_t degree, uint64_t modulus) {
    if (degree == 0 || degree > POLY_MAX_DEGREE || modulus == 0) return NULL;
    if (!is_power_of_two(degree)) return NULL;

    Polynomial *p = (Polynomial*)calloc(1, sizeof(Polynomial));
    if (!p) return NULL;

    p->coeffs = (uint64_t*)calloc(degree, sizeof(uint64_t));
    if (!p->coeffs) { free(p); return NULL; }

    p->degree = degree;
    p->modulus = modulus;
    p->owns_memory = true;
    return p;
}

Polynomial* poly_clone(const Polynomial *src) {
    if (!src || !src->coeffs) return NULL;
    Polynomial *dst = poly_alloc(src->degree, src->modulus);
    if (!dst) return NULL;
    memcpy(dst->coeffs, src->coeffs, src->degree * sizeof(uint64_t));
    return dst;
}

void poly_free(Polynomial *p) {
    if (p) {
        if (p->owns_memory && p->coeffs) free(p->coeffs);
        free(p);
    }
}

PolynomialNTT* poly_ntt_alloc(size_t degree, uint64_t modulus) {
    if (degree == 0 || degree > POLY_MAX_DEGREE || modulus == 0) return NULL;
    PolynomialNTT *pn = (PolynomialNTT*)calloc(1, sizeof(PolynomialNTT));
    if (!pn) return NULL;
    pn->coeffs = (uint64_t*)calloc(degree, sizeof(uint64_t));
    if (!pn->coeffs) { free(pn); return NULL; }
    pn->degree = degree;
    pn->modulus = modulus;
    pn->owns_memory = true;
    return pn;
}

void poly_ntt_free(PolynomialNTT *p) {
    if (p) {
        if (p->owns_memory && p->coeffs) free(p->coeffs);
        free(p);
    }
}

PolyCRT* poly_crt_alloc(size_t degree, const uint64_t *moduli, size_t num_moduli) {
    if (!moduli || num_moduli == 0) return NULL;
    if (degree == 0 || degree > POLY_MAX_DEGREE) return NULL;
    PolyCRT *pc = (PolyCRT*)calloc(1, sizeof(PolyCRT));
    if (!pc) return NULL;
    pc->components = (Polynomial*)calloc(num_moduli, sizeof(Polynomial));
    pc->moduli = (uint64_t*)calloc(num_moduli, sizeof(uint64_t));
    if (!pc->components || !pc->moduli) {
        free(pc->components); free(pc->moduli); free(pc); return NULL;
    }
    for (size_t i = 0; i < num_moduli; i++) {
        pc->moduli[i] = moduli[i];
        pc->components[i].coeffs = (uint64_t*)calloc(degree, sizeof(uint64_t));
        if (!pc->components[i].coeffs) {
            for (size_t j = 0; j < i; j++) free(pc->components[j].coeffs);
            free(pc->components); free(pc->moduli); free(pc); return NULL;
        }
        pc->components[i].modulus = moduli[i];
        pc->components[i].degree = degree;
        pc->components[i].owns_memory = true;
    }
    pc->num_moduli = num_moduli;
    pc->degree = degree;
    return pc;
}

void poly_crt_free(PolyCRT *p) {
    if (p) {
        for (size_t i = 0; i < p->num_moduli; i++) free(p->components[i].coeffs);
        free(p->components); free(p->moduli); free(p);
    }
}

/* =================================================================
 * Coefficient access (L1/L3)
 * ================================================================= */

uint64_t poly_get_coeff(const Polynomial *p, size_t index) {
    if (!p || !p->coeffs || index >= p->degree) return 0;
    return p->coeffs[index];
}

void poly_set_coeff(Polynomial *p, size_t index, uint64_t value) {
    if (!p || !p->coeffs || index >= p->degree) return;
    p->coeffs[index] = mod_u64(value, p->modulus);
}

/* =================================================================
 * Modular reduction (L3)
 * ================================================================= */

void poly_mod_reduce(Polynomial *p) {
    if (!p || !p->coeffs) return;
    uint64_t q = p->modulus;
    for (size_t i = 0; i < p->degree; i++) {
        p->coeffs[i] = mod_u64(p->coeffs[i], q);
    }
}

void poly_centered_reduce(Polynomial *p) {
    if (!p || !p->coeffs) return;
    uint64_t q = p->modulus;
    uint64_t half_q = q / 2;
    for (size_t i = 0; i < p->degree; i++) {
        uint64_t v = p->coeffs[i] % q;
        if (v > half_q) {
            p->coeffs[i] = q - v;
        } else {
            p->coeffs[i] = v;
        }
    }
}

/* =================================================================
 * Arithmetic operations (L5)
 * ================================================================= */

int poly_add(Polynomial *c, const Polynomial *a, const Polynomial *b) {
    if (!c || !a || !b) return -1;
    if (!c->coeffs || !a->coeffs || !b->coeffs) return -1;
    if (c->degree != a->degree || c->degree != b->degree) return -1;
    if (c->modulus != a->modulus || c->modulus != b->modulus) return -1;

    uint64_t q = c->modulus;
    size_t n = c->degree;
    for (size_t i = 0; i < n; i++) {
        uint64_t sum = a->coeffs[i] + b->coeffs[i];
        if (sum >= q) sum -= q;
        c->coeffs[i] = sum;
    }
    return 0;
}

int poly_sub(Polynomial *c, const Polynomial *a, const Polynomial *b) {
    if (!c || !a || !b) return -1;
    if (!c->coeffs || !a->coeffs || !b->coeffs) return -1;
    if (c->degree != a->degree || c->degree != b->degree) return -1;
    if (c->modulus != a->modulus || c->modulus != b->modulus) return -1;

    uint64_t q = c->modulus;
    size_t n = c->degree;
    for (size_t i = 0; i < n; i++) {
        if (a->coeffs[i] >= b->coeffs[i]) {
            c->coeffs[i] = a->coeffs[i] - b->coeffs[i];
        } else {
            c->coeffs[i] = q - (b->coeffs[i] - a->coeffs[i]);
        }
    }
    return 0;
}

int poly_neg(Polynomial *c, const Polynomial *a) {
    if (!c || !a) return -1;
    if (!c->coeffs || !a->coeffs) return -1;
    if (c->degree != a->degree || c->modulus != a->modulus) return -1;

    uint64_t q = c->modulus;
    size_t n = c->degree;
    for (size_t i = 0; i < n; i++) {
        uint64_t v = a->coeffs[i] % q;
        c->coeffs[i] = (v == 0) ? 0 : (q - v);
    }
    return 0;
}

int poly_mul_schoolbook(Polynomial *c, const Polynomial *a, const Polynomial *b) {
    if (!c || !a || !b) return -1;
    if (!c->coeffs || !a->coeffs || !b->coeffs) return -1;
    if (c->degree != a->degree || c->degree != b->degree) return -1;
    if (c->modulus != a->modulus || c->modulus != b->modulus) return -1;

    uint64_t q = c->modulus;
    size_t n = c->degree;
    size_t prod_len = 2 * n;
    uint64_t *prod = (uint64_t*)calloc(prod_len, sizeof(uint64_t));
    if (!prod) return -1;

    /* Schoolbook multiplication with modular accumulation */
    for (size_t i = 0; i < n; i++) {
        uint64_t ai = a->coeffs[i] % q;
        if (ai == 0) continue;
        for (size_t j = 0; j < n; j++) {
            uint64_t bj = b->coeffs[j] % q;
            if (bj == 0) continue;

            /* Compute (ai * bj) with modular accumulation in prod[i+j] */
            uint64_t lo, hi;
            {
                uint64_t a_lo = ai & 0xFFFFFFFFULL;
                uint64_t a_hi = ai >> 32;
                uint64_t b_lo = bj & 0xFFFFFFFFULL;
                uint64_t b_hi = bj >> 32;
                uint64_t t1 = a_lo * b_lo;
                uint64_t t2 = a_hi * b_lo;
                uint64_t t3 = a_lo * b_hi;
                uint64_t t4 = a_hi * b_hi;
                uint64_t mid = (t1 >> 32) + (t2 & 0xFFFFFFFFULL) + (t3 & 0xFFFFFFFFULL);
                lo = (mid << 32) | (t1 & 0xFFFFFFFFULL);
                hi = t4 + (t2 >> 32) + (t3 >> 32) + (mid >> 32);
            }

            /* Add lo to prod[i+j] with carry */
            size_t idx = i + j;
            uint64_t old = prod[idx];
            prod[idx] += lo;
            if (prod[idx] < old) {
                /* propagate carry */
                size_t ci = idx + 1;
                while (ci < prod_len) {
                    prod[ci]++;
                    if (prod[ci] != 0) break;
                    ci++;
                }
            }

            /* Add hi to prod[idx+1] */
            if (hi > 0 && idx + 1 < prod_len) {
                size_t hi_idx = idx + 1;
                prod[hi_idx] += hi;
                if (prod[hi_idx] < hi) {
                    size_t ci = hi_idx + 1;
                    while (ci < prod_len) {
                        prod[ci]++;
                        if (prod[ci] != 0) break;
                        ci++;
                    }
                }
            }
        }
    }

    /* Reduce modulo (x^n + 1): result[k] = prod[k] - prod[n+k] + prod[2n+k] - ... */
    poly_reduce_mod_xn_plus_1(c, prod, prod_len);
    free(prod);
    return 0;
}

void poly_reduce_mod_xn_plus_1(Polynomial *result, const uint64_t *prod, size_t length) {
    if (!result || !result->coeffs || !prod) return;

    uint64_t q = result->modulus;
    size_t n = result->degree;

    /* Initialize result to 0 */
    memset(result->coeffs, 0, n * sizeof(uint64_t));

    /* Apply reduction: x^n = -1 mod (x^n+1)
     * For each k in [0, n-1]: result[k] = sum_{m>=0} (-1)^m * prod[k + m*n] mod q */
    for (size_t m = 0; m * n < length; m++) {
        int sign = (m % 2 == 0) ? 1 : -1;
        for (size_t k = 0; k < n; k++) {
            size_t idx = m * n + k;
            if (idx >= length) break;
            uint64_t term = prod[idx] % q;
            if (sign == 1) {
                result->coeffs[k] = (result->coeffs[k] + term) % q;
            } else {
                /* Subtract term mod q */
                if (result->coeffs[k] >= term) {
                    result->coeffs[k] = result->coeffs[k] - term;
                } else {
                    result->coeffs[k] = q - (term - result->coeffs[k]);
                }
            }
        }
    }
}

int poly_mul_ntt(Polynomial *c, const Polynomial *a, const Polynomial *b) {
    /* NTT multiplication wrapper: delegates to ntt.c for the actual NTT.
     * Falls back to schoolbook if NTT context not available. */
    if (!c || !a || !b) return -1;
    /* For now, fallback is the safe choice for standalone polynomial use.
     * Full NTT integration uses ntt_multiply() from ntt.c with NTTContext. */
    return poly_mul_schoolbook(c, a, b);
}

int poly_scale(Polynomial *c, const Polynomial *a, uint64_t k) {
    if (!c || !a) return -1;
    if (!c->coeffs || !a->coeffs) return -1;
    if (c->degree != a->degree || c->modulus != a->modulus) return -1;

    uint64_t q = c->modulus;
    size_t n = c->degree;
    uint64_t km = k % q;

    if (km == 0) {
        memset(c->coeffs, 0, n * sizeof(uint64_t));
        return 0;
    }
    if (km == 1 && c == a) return 0;

    for (size_t i = 0; i < n; i++) {
        uint64_t ai = a->coeffs[i] % q;
        /* Use double-based reduction for moduli < 2^51 */
        if (q < (1ULL << 51)) {
            double dprod = (double)ai * (double)km;
            c->coeffs[i] = (uint64_t)(dprod - (double)q * 
                (uint64_t)(dprod / (double)q));
        } else {
            /* Russian peasant multiplication with mod */
            uint64_t result = 0;
            uint64_t base = ai;
            uint64_t exp = km;
            while (exp > 0) {
                if (exp & 1) result = (result + base) % q;
                base = (base + base) % q;
                exp >>= 1;
            }
            c->coeffs[i] = result;
        }
    }
    return 0;
}

/* =================================================================
 * Norms and comparison (L3/L4)
 * ================================================================= */

uint64_t poly_inf_norm(const Polynomial *p) {
    if (!p || !p->coeffs) return 0;
    uint64_t q = p->modulus;
    uint64_t half_q = q / 2;
    uint64_t max_abs = 0;
    for (size_t i = 0; i < p->degree; i++) {
        uint64_t v = p->coeffs[i] % q;
        uint64_t abs_v = (v <= half_q) ? v : (q - v);
        if (abs_v > max_abs) max_abs = abs_v;
    }
    return max_abs;
}

uint64_t poly_l2_norm_sq(const Polynomial *p) {
    if (!p || !p->coeffs) return 0;
    uint64_t q = p->modulus;
    uint64_t sum_sq = 0;
    for (size_t i = 0; i < p->degree; i++) {
        int64_t c = centered_u64(p->coeffs[i], q);
        sum_sq += (uint64_t)(c * c);
    }
    return sum_sq;
}

bool poly_is_zero(const Polynomial *p) {
    if (!p || !p->coeffs) return true;
    uint64_t q = p->modulus;
    for (size_t i = 0; i < p->degree; i++) {
        if ((p->coeffs[i] % q) != 0) return false;
    }
    return true;
}

bool poly_equal(const Polynomial *a, const Polynomial *b) {
    if (!a || !b) return (a == b);
    if (!a->coeffs || !b->coeffs) return (a->coeffs == b->coeffs);
    if (a->degree != b->degree || a->modulus != b->modulus) return false;
    uint64_t q = a->modulus;
    for (size_t i = 0; i < a->degree; i++) {
        if ((a->coeffs[i] % q) != (b->coeffs[i] % q)) return false;
    }
    return true;
}

/* =================================================================
 * I/O and serialization (L3)
 * ================================================================= */

size_t poly_bytes_len(const Polynomial *p) {
    if (!p) return 0;
    uint64_t q = p->modulus;
    size_t bpc = 1;
    uint64_t range = q;
    while (range >= 256 && bpc < 8) { bpc++; range >>= 8; }
    return p->degree * bpc;
}

int poly_to_bytes(const Polynomial *p, uint8_t *buf, size_t buflen) {
    if (!p || !p->coeffs || !buf) return -1;
    size_t bpc = 1;
    uint64_t q = p->modulus, range = q;
    while (range >= 256 && bpc < 8) { bpc++; range >>= 8; }
    size_t needed = p->degree * bpc;
    if (buflen < needed) return -1;

    for (size_t i = 0; i < p->degree; i++) {
        uint64_t v = p->coeffs[i] % q;
        for (size_t j = 0; j < bpc; j++) {
            buf[i * bpc + j] = (uint8_t)(v & 0xFF);
            v >>= 8;
        }
    }
    return (int)needed;
}

int poly_from_bytes(Polynomial *p, const uint8_t *buf, size_t buflen) {
    if (!p || !p->coeffs || !buf) return -1;
    size_t bpc = 1;
    uint64_t q = p->modulus, range = q;
    while (range >= 256 && bpc < 8) { bpc++; range >>= 8; }
    size_t needed = p->degree * bpc;
    if (buflen < needed) return -1;

    for (size_t i = 0; i < p->degree; i++) {
        uint64_t v = 0;
        for (size_t j = 0; j < bpc; j++) {
            v |= ((uint64_t)buf[i * bpc + j]) << (8 * j);
        }
        p->coeffs[i] = v % q;
    }
    return 0;
}

void poly_print(const Polynomial *p, const char *label) {
    if (!p) {
        printf("%s: NULL\n", label ? label : "polynomial");
        return;
    }
    printf("%s (degree=%zu, modulus=%llu):\n",
           label ? label : "polynomial",
           (unsigned long long)p->degree,
           (unsigned long long)p->modulus);
    if (!p->coeffs) {
        printf("  [no coefficients]\n");
        return;
    }
    size_t show = (p->degree < 10) ? p->degree : 5;
    printf("  [");
    for (size_t i = 0; i < show; i++) {
        printf("%llu%s",
               (unsigned long long)(p->coeffs[i] % p->modulus),
               (i + 1 < show) ? ", " : "");
    }
    if (p->degree > 10) {
        printf(", ..., %llu",
               (unsigned long long)(p->coeffs[p->degree - 1] % p->modulus));
    }
    printf("]\n");
}

/* =================================================================
 * Random sampling (L5)
 * ================================================================= */

int poly_uniform(Polynomial *p) {
    if (!p || !p->coeffs) return -1;
    uint64_t q = p->modulus;
    for (size_t i = 0; i < p->degree; i++) {
        p->coeffs[i] = (uint64_t)(
            ((double)rand() / ((double)RAND_MAX + 1.0)) * (double)q
        );
    }
    return 0;
}

int poly_ternary(Polynomial *p, size_t weight) {
    if (!p || !p->coeffs) return -1;
    if (weight > p->degree) return -1;

    uint64_t q = p->modulus;
    memset(p->coeffs, 0, p->degree * sizeof(uint64_t));

    /* Set weight/2 coefficients to +1 */
    size_t placed = 0;
    size_t half = weight / 2;
    while (placed < half) {
        size_t idx = (size_t)rand() % p->degree;
        if (p->coeffs[idx] == 0) {
            p->coeffs[idx] = 1 % q;
            placed++;
        }
    }

    /* Set weight/2 coefficients to q-1 (=-1 mod q) */
    placed = 0;
    while (placed < half) {
        size_t idx = (size_t)rand() % p->degree;
        if (p->coeffs[idx] == 0) {
            p->coeffs[idx] = q - 1;
            placed++;
        }
    }
    return 0;
}

/* =================================================================
 * Validation (L3)
 * ================================================================= */

bool poly_validate(const Polynomial *p) {
    if (!p) return false;
    if (!p->coeffs) return false;
    if (p->degree == 0 || p->degree > POLY_MAX_DEGREE) return false;
    if (!is_power_of_two(p->degree)) return false;
    if (p->modulus == 0) return false;
    return true;
}
