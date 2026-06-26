/**
 * gsw_bootstrapping.h — GSW Bootstrapping
 *
 * Bootstrapping transforms a "leveled" FHE scheme into a "fully" homomorphic
 * one by refreshing ciphertexts whose noise has grown too large. The GSW
 * bootstrapping procedure homomorphically evaluates the decryption circuit.
 *
 * Reference: Gentry — "Fully Homomorphic Encryption Using Ideal Lattices" (STOC 2009)
 *            Brakerski & Vaikuntanathan — "Efficient Fully Homomorphic Encryption
 *            from (Standard) LWE" (FOCS 2011)
 *
 * Knowledge Coverage:
 *   L2: Bootstrapping concept: homomorphic decryption
 *   L4: Circular security assumption
 *   L5: Bootstrapping algorithm
 *   L8: From leveled to fully homomorphic encryption
 */

#ifndef GSW_BOOTSTRAPPING_H
#define GSW_BOOTSTRAPPING_H

#include "gsw_core.h"
#include "gsw_keygen.h"
#include "gsw_encrypt.h"
#include "gsw_homomorphic.h"
#include <stdint.h>

/* =========================================================================
 * L2/L5: Bootstrapping Concept
 *
 * After evaluating a circuit of depth d, a ciphertext accumulates noise.
 * When noise exceeds q/4, decryption fails. Bootstrapping "refreshes" the
 * ciphertext by homomorphically evaluating its own decryption.
 *
 * Procedure:
 *   1. Given ciphertext C encrypting mu (with high noise) and bootstrapping
 *      key BK = {Enc(pk2, sk[i])} (encrypted secret key bits).
 *   2. Homomorphically compute Dec(sk, C) using the encrypted secret key.
 *   3. The output is a fresh ciphertext C' encrypting the same mu but with
 *      low noise (as low as a fresh encryption).
 *
 * Key insight: The decryption circuit has low multiplicative depth
 * (essentially computing a dot product over Z_q, which involves
 *  O(log q) multiplications). If the scheme supports circuits deep enough
 * to evaluate its own decryption, it is "bootstrappable."
 * ========================================================================= */

/**
 * Generate a bootstrapping key.
 *
 * Encrypts each bit of the secret key under a (potentially different)
 * public key. This is the circular-security assumption: the scheme
 * remains secure even when the secret key is encrypted under itself.
 *
 * @param sk     Secret key to encrypt
 * @param pk     Public key used for encryption (may be same key's pk)
 * @param gadget Gadget matrix
 * @return Bootstrapping key, or NULL on failure
 */
gsw_bootstrapping_key_t *gsw_bootstrapping_keygen(const gsw_secret_key_t *sk,
                                                    const gsw_public_key_t *pk,
                                                    const gsw_gadget_t *gadget);

/**
 * Free a bootstrapping key.
 */
void gsw_bootstrapping_key_free(gsw_bootstrapping_key_t *bk);

/**
 * Bootstrap a ciphertext: homomorphically decrypt to reduce noise.
 *
 * This is the core bootstrapping operation. It takes a ciphertext
 * with potentially large noise and produces a fresh ciphertext
 * encrypting the same message.
 *
 * The implementation homomorphically evaluates:
 *   result = floor((<s', c> / (q/2))) mod 2
 * using the encrypted secret key bits.
 *
 * @param ct      Ciphertext to bootstrap (high noise)
 * @param bk      Bootstrapping key (encrypted secret key)
 * @param gadget  Gadget matrix
 * @return Fresh ciphertext encrypting the same message, or NULL on failure
 */
gsw_ciphertext_t *gsw_bootstrap(const gsw_ciphertext_t *ct,
                                 const gsw_bootstrapping_key_t *bk,
                                 const gsw_gadget_t *gadget);

/**
 * Check if a ciphertext needs bootstrapping.
 *
 * Returns 1 if the estimated noise exceeds a safety threshold
 * (e.g., q/8), meaning bootstrapping should be performed soon.
 *
 * @param ct Ciphertext
 * @param sk Secret key (for noise estimation)
 * @return 1 if bootstrapping is recommended, 0 otherwise
 */
int gsw_bootstrap_needed(const gsw_ciphertext_t *ct,
                          const gsw_secret_key_t *sk);

/**
 * Estimate the bootstrapping overhead.
 *
 * Returns the approximate multiplicative depth of the decryption
 * circuit, which determines whether the scheme can bootstrap itself.
 *
 * @return Estimated multiplicative depth of decryption circuit
 */
int gsw_bootstrap_decryption_depth(void);

/**
 * Compute the noise after bootstrapping.
 *
 * After a successful bootstrap, the noise should be comparable to
 * a fresh encryption: bounded by m * B where B = tail_bound * sigma.
 *
 * @return Post-bootstrap noise bound
 */
double gsw_bootstrap_noise_after(void);

/* =========================================================================
 * L8: Fully Homomorphic Encryption via Bootstrapping
 *
 * A leveled FHE can evaluate circuits up to depth L. With bootstrapping,
 * after each "layer" of computation, we refresh the noise, enabling
 * circuits of arbitrary depth.
 * ========================================================================= */

/**
 * Evaluate a circuit with automatic bootstrapping when needed.
 *
 * Monitors noise after each gate and bootstraps if the noise
 * exceeds a threshold. This enables arbitrary-depth computation
 * without manual noise management.
 *
 * @param circuit       Circuit to evaluate
 * @param inputs        Input ciphertexts
 * @param bk            Bootstrapping key
 * @param gadget        Gadget matrix
 * @param num_outputs   Output: number of output ciphertexts
 * @return Output ciphertexts, or NULL on failure
 */
gsw_ciphertext_t **gsw_evaluate_with_bootstrapping(
    const gsw_circuit_t *circuit,
    gsw_ciphertext_t **inputs,
    const gsw_bootstrapping_key_t *bk,
    const gsw_gadget_t *gadget,
    size_t *num_outputs);

#endif /* GSW_BOOTSTRAPPING_H */