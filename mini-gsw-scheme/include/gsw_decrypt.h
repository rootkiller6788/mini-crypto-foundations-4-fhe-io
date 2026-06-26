/**
 * gsw_decrypt.h — GSW Decryption Algorithm
 *
 * Implements the GSW decryption procedure. Decryption recovers the
 * plaintext bit from a ciphertext matrix using the secret key.
 *
 * Reference: Gentry-Sahai-Waters §3.4 (CRYPTO 2013)
 *
 * Knowledge Coverage:
 *   L1: GSW decryption definition
 *   L2: Correctness of decryption
 *   L3: Inner product with secret key, noise-tolerant rounding
 *   L4: Decryption correctness theorem proof structure
 */

#ifndef GSW_DECRYPT_H
#define GSW_DECRYPT_H

#include "gsw_core.h"
#include "gsw_lwe.h"
#include <stdint.h>

/* =========================================================================
 * L1/L2: GSW Decryption
 *
 * GSW.Decrypt(sk, C):
 *   Let s = sk (in Z_q^n).
 *   Let s' = Powersof2((1, -s)) — but more directly:
 *   Let c be the penultimate row of C (or a specific column).
 *   Actually, the standard GSW decryption works as follows:
 *
 *   Let w = (0, 0, ..., 0, floor(q/2)) ∈ Z_q^{n+1}.
 *   Compute v = w^T · C  (a vector of length N).
 *   Let x = v[0] (or some specific coordinate).
 *   Return floor((2/q) * x) mod 2.
 *
 * More concretely with our dual representation:
 *   Let t = sk (secret key in Z_q^n).
 *   Consider the first column c of the ciphertext C.
 *   The inner product <(1, -t), c> = μ·q/2 + noise.
 *   If |noise| < q/4, rounding recovers μ correctly.
 *
 * Complexity: O(n * N).
 * ========================================================================= */

/**
 * Decrypt a GSW ciphertext to recover the plaintext bit.
 *
 * The decryption uses the penultimate row of the gadget structure:
 * computes v = <s', c> where c is extracted from the ciphertext
 * and s' = (1, -t), then rounds to recover μ.
 *
 * Theorem (Correctness): If the noise in C is less than q/4,
 *   Decrypt(sk, Encrypt(pk, μ)) = μ with probability 1.
 *
 * @param sk Secret key
 * @param ct Ciphertext
 * @return 0 or 1 (the plaintext bit), or -1 on error
 */
int gsw_decrypt_bit(const gsw_secret_key_t *sk, const gsw_ciphertext_t *ct);

/**
 * Decrypt multiple ciphertexts (encrypted bits) into an integer.
 *
 * Assumes the ciphertexts encrypt the bits of an integer in
 * little-endian order (ct[0] = LSB).
 *
 * @param sk       Secret key
 * @param cts      Array of ciphertexts
 * @param num_bits Number of ciphertexts (= number of bits)
 * @return Decrypted integer, or -1 on error
 */
int64_t gsw_decrypt_integer(const gsw_secret_key_t *sk,
                             gsw_ciphertext_t **cts, size_t num_bits);

/**
 * Decrypt an array of ciphertexts into a byte buffer.
 *
 * Groups ciphertexts into bytes (8 bits each, little-endian within each byte).
 *
 * @param sk        Secret key
 * @param cts       Array of ciphertexts
 * @param num_bytes Number of bytes to recover (requires 8*num_bytes ciphertexts)
 * @param out       Output byte buffer (caller allocates num_bytes)
 * @return 0 on success, -1 on error
 */
int gsw_decrypt_bytes(const gsw_secret_key_t *sk,
                       gsw_ciphertext_t **cts, size_t num_bytes,
                       uint8_t *out);

/* =========================================================================
 * L4: Decryption Correctness Analysis
 * ========================================================================= */

/**
 * Compute the "decryption slack" — the margin between noise and threshold.
 *
 * slack = q/4 - |noise|
 * If slack > 0, decryption is correct.
 * If slack <= 0, decryption may fail (bootstrapping needed).
 *
 * @param sk Secret key
 * @param ct Ciphertext
 * @return The slack (positive = correct, negative/zero = potentially wrong)
 */
int64_t gsw_decrypt_slack(const gsw_secret_key_t *sk, const gsw_ciphertext_t *ct);

/**
 * Verify that a ciphertext correctly decrypts to the expected bit.
 *
 * Encrypts the bit, then checks decryption correctness.
 * Used for testing the encryption/decryption round-trip.
 *
 * @param sk Secret key
 * @param pk Public key
 * @param mu Expected message bit
 * @param gadget Gadget matrix
 * @return 1 if round-trip succeeds, 0 otherwise
 */
int gsw_decrypt_verify_roundtrip(const gsw_secret_key_t *sk,
                                  const gsw_public_key_t *pk,
                                  int mu, const gsw_gadget_t *gadget);

/**
 * Compute the noise bound for a fresh GSW encryption.
 *
 * The noise in a fresh ciphertext is bounded by:
 *   ||e^T · R||_∞ ≤ m · B  where B = tail_bound · sigma
 *
 * This bound determines the initial noise budget before homomorphic
 * operations consume it.
 *
 * @return Initial noise bound (upper bound on infinity-norm)
 */
int64_t gsw_decrypt_initial_noise_bound(void);

#endif /* GSW_DECRYPT_H */
