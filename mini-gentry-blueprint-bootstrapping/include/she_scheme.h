/*
 * she_scheme.h — Somewhat Homomorphic Encryption (SHE) Scheme
 *
 * Implements an RLWE-based SHE scheme capable of evaluating circuits
 * of bounded multiplicative depth. This is the "base scheme" for
 * Gentry's bootstrapping blueprint.
 *
 * The scheme (simplified Brakerski-Vaikuntanathan variant):
 *
 * KeyGen(1^λ):
 *   s ← χ^n (small secret)
 *   a ← R_q uniform
 *   e ← χ^n (small noise)
 *   pk = (a, b = -(a·s + 2e))  // negate for convenience
 *   sk = s
 *
 * Enc(pk, m ∈ {0,1}):
 *   r, e0, e1 ← χ^n
 *   c0 = b·r + 2e0 + m
 *   c1 = a·r + 2e1
 *   ct = (c0, c1)
 *
 * Dec(sk, ct):
 *   m' = c0 + c1·s (mod q)
 *   return m' mod 2  (i.e., the parity)
 *
 * Correctness requires: |noise| < q/4, where:
 *   noise = 2(e·r + e0 + e1·s)  for fresh ciphertext
 *
 * Knowledge coverage:
 *   L1: SHE scheme, semantic security, correctness condition
 *   L2: Noise growth under homomorphic operations
 *   L3: Ring-based encryption, (c0, c1) representation
 *   L4: Correctness theorem (decryption succeeds iff noise < q/4)
 *   L5: KeyGen, Encrypt, Decrypt algorithms
 *
 * Reference:
 *   Brakerski, Vaikuntanathan (CRYPTO 2011) — "Fully Homomorphic Encryption from RLWE"
 *   Brakerski, Gentry, Vaikuntanathan (ITCS 2012) — "Leveled FHE without Bootstrapping"
 *   Fan, Vercauteren (2012) — "Somewhat Practical Fully Homomorphic Encryption" (FV)
 *
 * Courses: MIT 6.875, CMU 15-859/18.434 (Lattices in Cryptography)
 */

#ifndef SHE_SCHEME_H
#define SHE_SCHEME_H

#include "lattice_crypto.h"

/* ================================================================
 * L1: SHE Parameter Set
 * ================================================================ */

typedef struct {
    int      n;                 /* Ring dimension (power of 2) */
    int64_t  q;                 /* Ciphertext modulus */
    double   sigma;             /* Discrete Gaussian parameter for noise */
    int      B;                 /* Bound on secret/error coefficients */
    int      depth;             /* Maximum multiplicative depth supported */
    double   noise_fresh;       /* Fresh ciphertext noise bound */
    double   noise_max;         /* Maximum noise for correct decryption (~ q/4) */
    int      sec_bits;          /* Estimated security level (bits) */
    /* Precomputed values */
    double   t;                 /* q/2 for encoding */
    double   delta;             /* q/t for encoding */
    int64_t  q_over_4;          /* Precomputed q/4 */
} SHEParams;

/* ================================================================
 * L1: Key Types
 * ================================================================ */

typedef struct {
    PolyRingElement* s;         /* Secret key polynomial */
    int              n;         /* Ring dimension */
} SHESecretKey;

typedef struct {
    PolyRingElement* a;         /* Random element a ← R_q */
    PolyRingElement* b;         /* b = -(a·s + 2e) where e ← χ */
} SHEPublicKey;

typedef struct {
    SHESecretKey* sk;
    SHEPublicKey* pk;
    int           is_owned;     /* Does this struct own the key memory */
} SHEKeyPair;

/* ================================================================
 * L1: Ciphertext
 * ================================================================ */

/*
 * SHECiphertext: An RLWE-based ciphertext (c0, c1) ∈ R_q^2.
 *
 * Encrypts m ∈ {0,1} as:
 *   c0 = b·r + 2e0 + m   (mod q)
 *   c1 = a·r + 2e1       (mod q)
 *
 * Decryption: m = (c0 + c1·s mod q) mod 2.
 *
 * Noise tracking: The inherent noise η satisfies
 *   c0 + c1·s = 2η + m  (mod q)
 * Decryption succeeds when |η| < q/4.
 */
typedef struct {
    PolyRingElement* c0;
    PolyRingElement* c1;
    double           noise;      /* Estimated noise magnitude */
    int              depth_left; /* Remaining multiplicative depth budget */
    int              modulus_bits; /* log₂(q) for modulus switching */
} SHECiphertext;

/* ================================================================
 * L1: Homomorphic Circuit Representation
 * ================================================================ */

typedef enum {
    GATE_ADD = 0,          /* Homomorphic addition (noise additive) */
    GATE_MULT = 1,         /* Homomorphic multiplication (noise multiplicative) */
    GATE_NAND = 2,         /* Homomorphic NAND (MULT then NOT) */
    GATE_REFRESH = 3,      /* Bootstrapping gate (resets noise) */
    GATE_MODSWITCH = 4,    /* Modulus switching (reduces noise growth rate) */
    GATE_KEYSWITCH = 5     /* Key switching (changes encryption key) */
} SHEGateType;

typedef struct {
    SHEGateType type;
    int         input_a;     /* Index of first input wire */
    int         input_b;     /* Index of second input wire (-1 for unary) */
    int         output;       /* Index of output wire */
    char*       label;        /* Optional label */
} SHEGate;

typedef struct {
    SHEGate* gates;
    int       num_gates;
    int       num_inputs;
    int       num_outputs;
    int       max_depth;
    int*      input_indices;
    int*      output_indices;
} SHECircuit;

/* ================================================================
 * L3: SHE Scheme Instance
 * ================================================================ */

typedef struct {
    SHEParams    params;
    int          is_initialized;
    NTTContext*  ntt;              /* NTT context for fast multiplication */
} SHEScheme;

/* ================================================================
 * L5: SHE Scheme Algorithms
 * ================================================================ */

/* Initialize scheme with parameters */
SHEScheme* she_init(const SHEParams* params);

/* Free scheme */
void she_free(SHEScheme* scheme);

/* Parameter validation and auto-tuning */
int she_validate_params(const SHEParams* params, char* err_msg, int msg_len);
int she_auto_tune_params(int sec_bits, int target_depth, SHEParams* out);

/* Key generation */
SHEKeyPair* she_keygen(const SHEScheme* scheme);

/* Encryption: Enc(pk, m) */
SHECiphertext* she_encrypt(const SHEScheme* scheme,
                             const SHEPublicKey* pk,
                             int message);

/* Encryption of a multi-bit message as vector */
SHECiphertext** she_encrypt_bits(const SHEScheme* scheme,
                                    const SHEPublicKey* pk,
                                    const int* messages, int count);

/* Decryption: Dec(sk, ct) */
int she_decrypt(const SHEScheme* scheme,
                 const SHESecretKey* sk,
                 const SHECiphertext* ct);

/* Batch decrypt multiple ciphertexts */
int* she_decrypt_bits(const SHEScheme* scheme,
                       const SHESecretKey* sk,
                       SHECiphertext* const* cts, int count);

/* Check if ciphertext noise is below threshold for correct decryption */
int she_is_decryptable(const SHEScheme* scheme,
                         const SHECiphertext* ct);

/* Get ciphertext noise level */
double she_noise(const SHECiphertext* ct);

/* ================================================================
 * Memory Management
 * ================================================================ */

SHECiphertext* she_ct_copy(const SHECiphertext* ct);
void she_ct_free(SHECiphertext* ct);
void she_keypair_free(SHEKeyPair* kp);
void she_circuit_free(SHECircuit* circuit);

/* ================================================================
 * L1: Noise Budget (shared by noise_model and bootstrapping)
 * ================================================================ */

typedef struct {
    double initial_budget;
    double current_budget;
    double consumed;
    int    operations_done;
    int    bootstraps_done;
} NoiseBudget;

/* ================================================================
 * Print / Debug
 * ================================================================ */

void she_params_print(const SHEParams* params);
void she_ct_print(const SHECiphertext* ct, const char* label);
void she_circuit_print(const SHECircuit* circuit);

/* ================================================================
 * L6: Standard Parameters from Literature
 * ================================================================ */

/* "Toy" parameters: insecure but fast for testing (~64-bit security) */
SHEParams she_params_toy(void);

/* "Small" parameters: moderate security (~80-bit) */
SHEParams she_params_small(void);

/* "Medium" parameters: near-practical security (~100-bit) */
SHEParams she_params_medium(void);

#endif /* SHE_SCHEME_H */
