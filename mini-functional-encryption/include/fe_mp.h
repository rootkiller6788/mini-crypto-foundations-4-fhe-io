/**
 * fe_mp.h — Multi-Precision Integer Arithmetic for FE
 *
 * Functional Encryption relies on finite fields and groups over large primes.
 * This module provides a portable multi-precision integer library for:
 *   - Modular arithmetic: add, sub, mul, inverse, exponentiation
 *   - Prime field GF(p) operations
 *   - Group element representation
 *
 * Knowledge Mapping:
 *   L3: GF(p) field, modular arithmetic, extended Euclidean algorithm
 *   L3: Multi-precision representation (limb array)
 *   L5: Montgomery multiplication, Barrett reduction
 *   L7: Cryptographic big-int for real-world FE parameter sizes
 */

#ifndef FE_MP_H
#define FE_MP_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Number of 64-bit limbs. For 512-bit numbers: 8 limbs. */
#define FE_MP_LIMBS        8
#define FE_MP_BITS         (FE_MP_LIMBS * 64)
#define FE_MP_MAX_STRLEN   (FE_MP_BITS / 3 + 4)

/**
 * L3: Multi-precision integer represented as little-endian array of 64-bit limbs.
 *
 * A 512-bit integer a = Σ_{i=0}^{N-1} a.limbs[i] * 2^{64i}
 *
 * This representation is sufficient for educationally-sized FE parameters
 * (e.g., 256-bit to 512-bit moduli for pairings).
 */
typedef struct fe_mpz {
    uint64_t limbs[FE_MP_LIMBS];
} fe_mpz_t;

/* ---------------------------------------------------------------------------
 * L3: Modular Arithmetic Operations on GF(p)
 * --------------------------------------------------------------------------- */

/**
 * Initialize mpz from a hex string. Returns 0 on success.
 *
 * Example: fe_mpz_from_hex(&a, "17ed48941a08f981") sets a = 0x17ed48941a08f981
 */
int fe_mpz_from_hex(fe_mpz_t *r, const char *hex);

/** Convert mpz to hex string (caller provides buffer of FE_MP_MAX_STRLEN+1). */
void fe_mpz_to_hex(const fe_mpz_t *a, char *buf, size_t buf_len);

/** Initialize from uint64_t. */
void fe_mpz_set_u64(fe_mpz_t *r, uint64_t val);

/** Set r = a (copy). */
void fe_mpz_copy(fe_mpz_t *r, const fe_mpz_t *a);

/** Returns 1 if a == 0, else 0. */
int fe_mpz_is_zero(const fe_mpz_t *a);

/** Returns 1 if a == b, else 0. */
int fe_mpz_equal(const fe_mpz_t *a, const fe_mpz_t *b);

/** Compare: returns -1 if a<b, 0 if a==b, 1 if a>b. */
int fe_mpz_cmp(const fe_mpz_t *a, const fe_mpz_t *b);

/** Number of significant bits (0 for value 0). */
int fe_mpz_bits(const fe_mpz_t *a);

/**
 * L3: Modular addition: r = (a + b) mod p.
 * Assumes 0 ≤ a,b < p. Result in [0, p).
 */
void fe_mpz_mod_add(fe_mpz_t *r, const fe_mpz_t *a,
                    const fe_mpz_t *b, const fe_mpz_t *p);

/**
 * L3: Modular subtraction: r = (a - b) mod p.
 * Result in [0, p).
 */
void fe_mpz_mod_sub(fe_mpz_t *r, const fe_mpz_t *a,
                    const fe_mpz_t *b, const fe_mpz_t *p);

/**
 * L3: Modular multiplication: r = (a * b) mod p.
 *
 * Uses schoolbook multiplication O(N²) followed by Barrett reduction.
 * For an N-limb modulus, this takes ~N² word multiplications.
 *
 * Barrett reduction (1986): precompute μ = ⌊2^{2k} / p⌋ for k = ⌈log₂ p⌉.
 * Then a mod p = a - ⌊(a * μ) ≫ 2k⌋ * p, with at most 2 subtractions.
 */
void fe_mpz_mod_mul(fe_mpz_t *r, const fe_mpz_t *a,
                    const fe_mpz_t *b, const fe_mpz_t *p);

/**
 * L3: Modular inverse: r = a^{-1} mod p (0 < a < p, p prime).
 *
 * Uses extended Euclidean algorithm: find x, y such that a*x + p*y = gcd(a, p) = 1.
 * Then x mod p is the modular inverse.
 *
 * Returns 1 on success, 0 if a ≡ 0 (mod p) (no inverse exists).
 */
int fe_mpz_mod_inv(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p);

/**
 * L3: Modular exponentiation: r = base^exp mod p.
 *
 * Uses square-and-multiply (binary exponentiation), O(log exp) multiplications.
 * This is the workhorse of all public-key cryptography.
 */
void fe_mpz_mod_exp(fe_mpz_t *r, const fe_mpz_t *base,
                    const fe_mpz_t *exp, const fe_mpz_t *p);

/**
 * L5: Montgomery multiplication: r = (a * b * R^{-1}) mod p.
 *
 * Montgomery form: a' = a * R mod p, where R = 2^{64*N} > p.
 * Multiplication in Montgomery form is faster because it avoids division:
 *   c' = a' * b' * R^{-1} mod p
 *
 * This is a core optimization used in production cryptographic libraries
 * (OpenSSL, BoringSSL, libsodium).
 */
void fe_mpz_mont_mul(fe_mpz_t *r, const fe_mpz_t *a,
                     const fe_mpz_t *b, const fe_mpz_t *p,
                     const fe_mpz_t *p_prime);

/** Convert to Montgomery form: r = a * R mod p. */
void fe_mpz_to_mont(fe_mpz_t *r, const fe_mpz_t *a,
                    const fe_mpz_t *p, const fe_mpz_t *R);

/** Convert from Montgomery form: r = a * R^{-1} mod p. */
void fe_mpz_from_mont(fe_mpz_t *r, const fe_mpz_t *a,
                      const fe_mpz_t *p, const fe_mpz_t *p_prime);

/**
 * L5: Barrett reduction precomputation.
 * Given modulus p (k bits), compute μ = floor(2^{2k} / p).
 */
void fe_mpz_barrett_mu(fe_mpz_t *mu, const fe_mpz_t *p);

/**
 * L5: Barrett reduction: r = a mod p.
 * Requires precomputed μ from fe_mpz_barrett_mu.
 */
void fe_mpz_barrett_reduce(fe_mpz_t *r, const fe_mpz_t *a,
                           const fe_mpz_t *p, const fe_mpz_t *mu);

/**
 * L3: Negation: r = (-a) mod p. Result in [0, p).
 */
void fe_mpz_mod_neg(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p);

/**
 * L3: Generate a random element in [0, p). Uses /dev/urandom or equivalent.
 * For educational purposes, may seed deterministically.
 */
void fe_mpz_rand_mod(fe_mpz_t *r, const fe_mpz_t *p);

/**
 * L3: Double a point on the integer line: r = (2*a) mod p.
 */
void fe_mpz_mod_dbl(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p);

/**
 * L3: Square: r = (a*a) mod p.
 * More efficient than general mul (saves ~25% operations).
 */
void fe_mpz_mod_sqr(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *p);

/** Raw addition (no mod): r = a + b, returns carry. */
uint64_t fe_mpz_add(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *b);

/** Raw subtraction: r = a - b, returns borrow (1 if a < b). */
uint64_t fe_mpz_sub(fe_mpz_t *r, const fe_mpz_t *a, const fe_mpz_t *b);

/** Shift left by n bits (n < 64). */
void fe_mpz_shl(fe_mpz_t *r, const fe_mpz_t *a, int n);

/** Shift right by n bits (n < 64). */
void fe_mpz_shr(fe_mpz_t *r, const fe_mpz_t *a, int n);

/** Test bit n: returns 1 if bit n is set. */
int fe_mpz_test_bit(const fe_mpz_t *a, int n);

#endif /* FE_MP_H */
