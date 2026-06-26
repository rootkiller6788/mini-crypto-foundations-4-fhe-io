/**
 * gsw_keygen.h — GSW Key Generation
 *
 * Implements secret key and public key generation for the GSW scheme.
 * The secret key is a random vector in Z_q^n. The public key consists
 * of m = n*ell LWE samples relative to the secret key.
 *
 * Reference: Gentry-Sahai-Waters §3.2 (CRYPTO 2013)
 *
 * Knowledge Coverage:
 *   L1: Secret key / public key definitions for GSW
 *   L2: Key generation from LWE assumption
 *   L3: Public key as LWE instance
 *   L4: Pseudorandomness of LWE public keys (hardness)
 */

#ifndef GSW_KEYGEN_H
#define GSW_KEYGEN_H

#include "gsw_core.h"
#include "gsw_lwe.h"
#include <stdint.h>
#include <stddef.h>

/* =========================================================================
 * L1: Secret Key Generation
 *
 * GSW.SecretKeyGen(1^lambda):
 *   Sample s ← Z_q^n uniformly at random.
 *   Return sk = s.
 *
 * The secret is used for decryption: v = Powersof2((1, -s)) or equivalently
 * the vector t such that t^T·M ≈ 0 for the public key matrix M.
 * ========================================================================= */

/**
 * Generate a fresh GSW secret key.
 *
 * Samples n uniformly random elements from Z_q.
 * Uses a simple LCG for pedagogical randomness (NOT cryptographically secure).
 *
 * Complexity: O(n).
 *
 * @return Newly allocated secret key, or NULL on failure
 */
gsw_secret_key_t *gsw_keygen_secret(void);

/**
 * Generate a fresh GSW secret key with a specific seed.
 *
 * For reproducibility in testing. The seed determines the key via
 * a deterministic expansion (not cryptographic — for testing only).
 *
 * @param seed 64-bit seed value
 * @return Newly allocated secret key
 */
gsw_secret_key_t *gsw_keygen_secret_seeded(uint64_t seed);

/**
 * Free secret key resources.
 */
void gsw_keygen_secret_free(gsw_secret_key_t *sk);

/* =========================================================================
 * L1: Public Key Generation
 *
 * GSW.PublicKeyGen(sk):
 *   Let s = sk (in Z_q^n).
 *   Sample A ← Z_q^{n×m} uniformly.
 *   Sample e ← D_{Z,sigma}^m (discrete Gaussian error vector).
 *   Compute b = A^T · s + e (mod q).
 *   Return pk = (A, b).
 *
 * The public key is an LWE instance. Security relies on the hardness
 * of the decision-LWE problem.
 * ========================================================================= */

/**
 * Generate a public key from a secret key.
 *
 * Creates m = n*ell LWE samples. The matrix A is sampled uniformly,
 * and b = A^T · s + e where e is discrete Gaussian noise.
 *
 * Complexity: O(n * m) = O(n^2 * log q).
 *
 * @param sk Secret key
 * @return Newly allocated public key, or NULL on failure
 */
gsw_public_key_t *gsw_keygen_public(const gsw_secret_key_t *sk);

/**
 * Generate a key pair (sk, pk) together.
 *
 * Convenience function. Writes both outputs.
 *
 * @param sk_out Output secret key pointer (will be allocated)
 * @param pk_out Output public key pointer (will be allocated)
 */
void gsw_keygen_pair(gsw_secret_key_t **sk_out, gsw_public_key_t **pk_out);

/**
 * Free public key resources.
 */
void gsw_keygen_public_free(gsw_public_key_t *pk);

/**
 * Free a key pair.
 */
void gsw_keygen_pair_free(gsw_secret_key_t *sk, gsw_public_key_t *pk);

/* =========================================================================
 * L4: Key Validation and Security Checks
 * ========================================================================= */

/**
 * Verify that a public key is well-formed.
 *
 * Checks:
 *   - Matrix A has correct dimensions (n × m)
 *   - Entries are in valid range [0, q-1]
 *   - No structural degeneracy detected
 *
 * @return 1 if valid, 0 otherwise
 */
int gsw_keygen_validate_public(const gsw_public_key_t *pk);

/**
 * Estimate the effective security level of the key parameters.
 *
 * Based on the LWE estimator methodology (Albrecht et al., 2015),
 * this gives a rough bits-of-security estimate for the chosen (n, q, sigma).
 *
 * @return Estimated security in bits (informational, not rigorous)
 */
int gsw_keygen_estimate_security(void);

/**
 * Check that a public key is non-trivial (not all-zero, has sufficient entropy).
 *
 * @return 1 if the key appears random, 0 if degenerate
 */
int gsw_keygen_is_nontrivial(const gsw_public_key_t *pk);

#endif /* GSW_KEYGEN_H */
