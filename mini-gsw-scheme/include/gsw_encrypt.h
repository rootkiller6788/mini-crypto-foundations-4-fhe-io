/**
 * gsw_encrypt.h — GSW Encryption Algorithm
 *
 * Implements the GSW encryption procedure. Encryption produces a
 * ciphertext matrix C ∈ Z_q^{(n+1)×N} that encodes a message bit μ.
 *
 * Reference: Gentry-Sahai-Waters §3.3 (CRYPTO 2013)
 * Also: Alperin-Sheriff & Peikert — "Faster Bootstrapping with Polynomial Error"
 *
 * Knowledge Coverage:
 *   L1: GSW encryption definition, ciphertext structure
 *   L2: Semantic security from LWE
 *   L3: Random matrix R, gadget matrix embedding
 *   L4: Correctness: dec(enc(μ)) = μ with overwhelming probability
 *   L5: Dual-Regev encryption as subroutine
 */

#ifndef GSW_ENCRYPT_H
#define GSW_ENCRYPT_H

#include "gsw_core.h"
#include "gsw_keygen.h"
#include "gsw_lwe.h"
#include <stdint.h>

/* =========================================================================
 * L1/L3: GSW Encryption
 *
 * GSW.Encrypt(pk, μ ∈ {0,1}):
 *   1. Let M = [A; b^T] ∈ Z_q^{(n+1)×m} be the public key matrix.
 *      Note: b = t^T A + e^T, so (1, -t^T)·M = e^T ≈ 0.
 *   2. Choose random matrix R ∈ {0,1}^{m×N} where N = (n+1)·ell.
 *   3. Compute C' = M · R + μ · G  (mod q), where G is the gadget matrix.
 *   4. Output C = Flatten(C') = BitDecomp(BitDecomp^{-1}(C')).
 *
 * Decryption principle:
 *   Let s' = (1, -t^T). Then:
 *   s' · C = s' · M · R + μ · s' · G
 *          = e^T · R + μ · s' · G
 *          ≈ μ · s' · G   (since e is small and R is binary)
 *
 * The message μ is recovered from the noise-tolerant encoding s'·G.
 * ========================================================================= */

/**
 * Encrypt a single bit μ ∈ {0,1} under a GSW public key.
 *
 * @param pk     Public key
 * @param mu     Message bit (0 or 1)
 * @param gadget Pre-constructed gadget matrix G
 * @return Newly allocated ciphertext, or NULL on failure
 */
gsw_ciphertext_t *gsw_encrypt_bit(const gsw_public_key_t *pk, int mu,
                                   const gsw_gadget_t *gadget);

/**
 * Encrypt an integer (0 <= msg < q) as a vector of bits.
 *
 * For messages larger than a single bit, GSW can encrypt each bit
 * of the message separately. This function encrypts the binary
 * representation of the integer.
 *
 * @param pk       Public key
 * @param msg      Message integer in [0, q-1]
 * @param gadget   Gadget matrix
 * @param num_bits Output: number of ciphertexts produced
 * @return Array of ciphertexts (one per bit), or NULL on failure
 */
gsw_ciphertext_t **gsw_encrypt_integer(const gsw_public_key_t *pk, gsw_zq_t msg,
                                        const gsw_gadget_t *gadget, size_t *num_bits);

/**
 * Encrypt a byte array in bit-by-bit fashion.
 *
 * Each byte is decomposed into 8 bits, and each bit is encrypted
 * separately. This enables bitwise homomorphic computation on
 * arbitrary data.
 *
 * @param pk       Public key
 * @param data     Byte array to encrypt
 * @param len      Length of data in bytes
 * @param gadget   Gadget matrix
 * @return Array of ciphertexts (len*8 entries), or NULL on failure
 */
gsw_ciphertext_t **gsw_encrypt_bytes(const gsw_public_key_t *pk,
                                      const uint8_t *data, size_t len,
                                      const gsw_gadget_t *gadget);

/**
 * Free a single ciphertext.
 */
void gsw_ciphertext_free(gsw_ciphertext_t *ct);

/**
 * Free an array of ciphertexts.
 *
 * @param cts Ciphertext array
 * @param count Number of ciphertexts
 */
void gsw_ciphertext_free_array(gsw_ciphertext_t **cts, size_t count);

/* =========================================================================
 * L3: Ciphertext Operations (Utility)
 * ========================================================================= */

/**
 * Clone (deep copy) a ciphertext.
 *
 * @return Independent copy of the ciphertext
 */
gsw_ciphertext_t *gsw_ciphertext_clone(const gsw_ciphertext_t *ct);

/**
 * Serialize a ciphertext to a byte buffer.
 *
 * Format: rows(8) | cols(8) | is_flattened(4) | data(rows*cols*8)
 *
 * @param ct     Ciphertext to serialize
 * @param buf    Output buffer (caller allocates)
 * @param buflen Size of buffer (must be >= gsw_ciphertext_serialized_size(ct))
 * @return Number of bytes written, or 0 on failure
 */
size_t gsw_ciphertext_serialize(const gsw_ciphertext_t *ct,
                                 uint8_t *buf, size_t buflen);

/**
 * Compute the serialized size of a ciphertext.
 */
size_t gsw_ciphertext_serialized_size(const gsw_ciphertext_t *ct);

/**
 * Deserialize a ciphertext from a byte buffer.
 *
 * @param buf    Serialized data
 * @param buflen Length of data
 * @return Deserialized ciphertext, or NULL on failure
 */
gsw_ciphertext_t *gsw_ciphertext_deserialize(const uint8_t *buf, size_t buflen);

/**
 * Estimate the noise magnitude in a ciphertext.
 *
 * Noise comes from: LWE error e, random matrix R, and any prior
 * homomorphic operations. This function estimates the current noise
 * level for determining whether bootstrapping is needed.
 *
 * @param ct Ciphertext
 * @param sk Secret key (needed to compute inner product residual)
 * @return Estimated noise magnitude
 */
double gsw_ciphertext_estimate_noise(const gsw_ciphertext_t *ct,
                                      const gsw_secret_key_t *sk);

#endif /* GSW_ENCRYPT_H */
