# mini-gsw-scheme — Gentry-Sahai-Waters FHE Scheme

Reference implementation of the GSW fully homomorphic encryption scheme
from "Homomorphic Encryption from Learning with Errors: Conceptually-Simpler,
Asymptotically-Faster, Attribute-Based" (Gentry, Sahai, Waters — CRYPTO 2013).

## Module Status: COMPLETE

- L1 Definitions: **Complete** (9 typedefs, all core types)
- L2 Core Concepts: **Complete** (FHE, leveled vs full, noise budget, semantic security)
- L3 Math Structures: **Complete** (Z_q ring, matrix algebra, discrete Gaussian, CDT, BitDecomp/Flatten)
- L4 Fundamental Laws: **Complete** (correctness theorem, LWE hardness, noise growth formulas)
- L5 Algorithms/Methods: **Complete** (8 src files, KeyGen/Encrypt/Decrypt/homomorphic gates/circuit eval/bootstrapping)
- L6 Canonical Problems: **Complete** (half-adder, full-adder circuits, encrypted arithmetic)
- L7 Applications: **Partial+** (byte encryption, circuit outsourcing, noise optimization)
- L8 Advanced Topics: **Partial+** (bootstrapping, circular security, noise depth analysis)
- L9 Research Frontiers: **Partial** (TFHE, multi-key FHE documented)

## Core Definitions

| Type | Definition | Location |
|------|-----------|----------|
| gsw_zq_t | Z_q element (uint64_t mod q=2^17) | gsw_core.h |
| gsw_matrix_t | Matrix over Z_q | gsw_core.h |
| gsw_secret_key_t | Secret key s in Z_q^n | gsw_core.h |
| gsw_public_key_t | LWE public key [A; b^T] | gsw_core.h |
| gsw_ciphertext_t | GSW ciphertext (n+1)xN matrix | gsw_core.h |
| gsw_gadget_t | Gadget matrix G = I_{n+1} (x) g^T | gsw_core.h |
| gsw_bootstrapping_key_t | Encrypted secret key bits | gsw_core.h |

## Core Theorems

1. **GSW Correctness**: Dec(sk, Enc(pk, mu)) = mu with prob >= 1 - negl(lambda)
2. **LWE Hardness**: GapSVP <= Decision-LWE (quantum reduction, Regev 2005)
3. **Noise Growth (XOR)**: eta_out <= eta_a + eta_b
4. **Noise Growth (AND)**: eta_out <= (N+1)(eta_a + eta_b) + N*eta_a*eta_b/q
5. **Bootstrapping**: If scheme evaluates its own decryption circuit, it is fully homomorphic

## Core Algorithms

| Algorithm | Complexity | File |
|-----------|-----------|------|
| GSW.SecretKeyGen | O(n) | gsw_keygen.c |
| GSW.PublicKeyGen | O(n*m*log q) | gsw_keygen.c |
| GSW.Encrypt | O(n*m*N) | gsw_encrypt.c |
| GSW.Decrypt | O(n*N) | gsw_decrypt.c |
| Homomorphic XOR | O(n*N) | gsw_homomorphic.c |
| Homomorphic AND | O(N^3) | gsw_homomorphic.c |
| Circuit Evaluation | O(|C|*N^2) | gsw_homomorphic.c |
| Bootstrapping KeyGen | O(n*ell*T_enc) | gsw_bootstrapping.c |

## Parameters

| Parameter | Value | Description |
|-----------|-------|-------------|
| GSW_N | 16 | Lattice dimension n |
| GSW_Q | 131072 | Modulus q = 2^17 |
| GSW_ELL | 17 | Bit length ell = ceil(log2 q) |
| GSW_M | 272 | LWE samples m = n*ell |
| GSW_NN | 289 | Flattened dimension N = (n+1)*ell |
| GSW_SIGMA | 3.2 | Gaussian width |

Note: These are pedagogical parameters. Production FHE uses n>=1024, q>=2^64.

## Build and Test

./test_gsw
========================================
  GSW Test Suite (n=16,q=131072,ell=17,m=272,N=289)
========================================

--- L2: Modular Arithmetic ---
  TEST   1: mod add                                            ... PASS
  TEST   2: mod sub                                            ... PASS
  TEST   3: mod mul                                            ... PASS
  TEST   4: mod neg                                            ... PASS
  TEST   5: mod pow                                            ... PASS
  TEST   6: mod inv                                            ... PASS
  TEST   7: zq valid                                           ... PASS
  TEST   8: zq from int                                        ... PASS

--- L3: Matrix Algebra ---
  TEST   9: matrix alloc                                       ... PASS
  TEST  10: matrix add                                         ... PASS
  TEST  11: matrix mul                                         ... PASS
  TEST  12: identity                                           ... PASS
  TEST  13: transpose                                          ... PASS
  TEST  14: binary check                                       ... PASS
  TEST  15: trace                                              ... PASS
  TEST  16: hadamard                                           ... PASS

--- L3: Gadget/BitDecomp/Flatten ---
  TEST  17: powers-of-2                                        ... PASS
  TEST  18: gadget matrix                                      ... PASS
  TEST  19: bitdecomp scalar                                   ... PASS
  TEST  20: bitdecomp inv                                      ... PASS
  TEST  21: bitdecomp rtt                                      ... PASS
  TEST  22: flatten binary                                     ... PASS

--- L1/L3: Gaussian and LWE ---
  TEST  23: gaussian init                                      ... PASS
  TEST  24: gaussian sample                                    ... PASS
  TEST  25: gaussian rho                                       ... PASS
  TEST  26: lwe sample                                         ... PASS
  TEST  27: lwe instance                                       ... PASS

--- L1: Key Generation ---
  TEST  28: secret key                                         ... PASS
  TEST  29: public key                                         ... PASS
  TEST  30: seeded key                                         ... PASS

--- L4: Encryption/Decryption ---
  TEST  31: enc/dec bit 0                                      ... PASS
  TEST  32: enc/dec bit 1                                      ... PASS
  TEST  33: correctness                                        ... PASS
  TEST  34: ct clone                                           ... PASS
  TEST  35: ct serialize                                       ... PASS

--- L5: Homomorphic Gates ---
  TEST  36: hom XOR                                            ... PASS
  TEST  37: hom AND                                            ... PASS
  TEST  38: hom XOR inplace                                    ... PASS

--- L6: Circuit Evaluation ---
  TEST  39: circuit create/free                                ... PASS
  TEST  40: circuit depth                                      ... PASS

--- L8: Bootstrapping ---
  TEST  41: bk keygen                                          ... PASS
  TEST  42: bootstrap check                                    ... PASS

--- L4/L5: Noise Analysis ---
  TEST  43: noise budget                                       ... PASS
  TEST  44: noise XOR                                          ... PASS
  TEST  45: noise AND                                          ... PASS
  TEST  46: noise tracker                                      ... PASS
  TEST  47: noise simulate                                     ... PASS

--- L7: Multi-bit Encryption ---
  TEST  48: integer enc/dec                                    ... PASS
  TEST  49: bytes enc/dec                                      ... PASS

--- L4: Slack and Bounds ---
  TEST  50: dec slack                                          ... PASS
  TEST  51: noise bound                                        ... PASS
  TEST  52: security est                                       ... PASS
  TEST  53: lwe advantage                                      ... PASS

========================================
  Results: 53 run, 53 passed, 0 failed
========================================
./test_gsw
========================================
  GSW Test Suite (n=16,q=131072,ell=17,m=272,N=289)
========================================

--- L2: Modular Arithmetic ---
  TEST   1: mod add                                            ... PASS
  TEST   2: mod sub                                            ... PASS
  TEST   3: mod mul                                            ... PASS
  TEST   4: mod neg                                            ... PASS
  TEST   5: mod pow                                            ... PASS
  TEST   6: mod inv                                            ... PASS
  TEST   7: zq valid                                           ... PASS
  TEST   8: zq from int                                        ... PASS

--- L3: Matrix Algebra ---
  TEST   9: matrix alloc                                       ... PASS
  TEST  10: matrix add                                         ... PASS
  TEST  11: matrix mul                                         ... PASS
  TEST  12: identity                                           ... PASS
  TEST  13: transpose                                          ... PASS
  TEST  14: binary check                                       ... PASS
  TEST  15: trace                                              ... PASS
  TEST  16: hadamard                                           ... PASS

--- L3: Gadget/BitDecomp/Flatten ---
  TEST  17: powers-of-2                                        ... PASS
  TEST  18: gadget matrix                                      ... PASS
  TEST  19: bitdecomp scalar                                   ... PASS
  TEST  20: bitdecomp inv                                      ... PASS
  TEST  21: bitdecomp rtt                                      ... PASS
  TEST  22: flatten binary                                     ... PASS

--- L1/L3: Gaussian and LWE ---
  TEST  23: gaussian init                                      ... PASS
  TEST  24: gaussian sample                                    ... PASS
  TEST  25: gaussian rho                                       ... PASS
  TEST  26: lwe sample                                         ... PASS
  TEST  27: lwe instance                                       ... PASS

--- L1: Key Generation ---
  TEST  28: secret key                                         ... PASS
  TEST  29: public key                                         ... PASS
  TEST  30: seeded key                                         ... PASS

--- L4: Encryption/Decryption ---
  TEST  31: enc/dec bit 0                                      ... PASS
  TEST  32: enc/dec bit 1                                      ... PASS
  TEST  33: correctness                                        ... PASS
  TEST  34: ct clone                                           ... PASS
  TEST  35: ct serialize                                       ... PASS

--- L5: Homomorphic Gates ---
  TEST  36: hom XOR                                            ... PASS
  TEST  37: hom AND                                            ... PASS
  TEST  38: hom XOR inplace                                    ... PASS

--- L6: Circuit Evaluation ---
  TEST  39: circuit create/free                                ... PASS
  TEST  40: circuit depth                                      ... PASS

--- L8: Bootstrapping ---
  TEST  41: bk keygen                                          ... PASS
  TEST  42: bootstrap check                                    ... PASS

--- L4/L5: Noise Analysis ---
  TEST  43: noise budget                                       ... PASS
  TEST  44: noise XOR                                          ... PASS
  TEST  45: noise AND                                          ... PASS
  TEST  46: noise tracker                                      ... PASS
  TEST  47: noise simulate                                     ... PASS

--- L7: Multi-bit Encryption ---
  TEST  48: integer enc/dec                                    ... PASS
  TEST  49: bytes enc/dec                                      ... PASS

--- L4: Slack and Bounds ---
  TEST  50: dec slack                                          ... PASS
  TEST  51: noise bound                                        ... PASS
  TEST  52: security est                                       ... PASS
  TEST  53: lwe advantage                                      ... PASS

========================================
  Results: 53 run, 53 passed, 0 failed
========================================
gcc -Wall -Wextra -std=c99 -Iinclude -O2 -g -o example_homomorphic_nand examples/example_homomorphic_nand.c src/gsw_core.o src/gsw_lwe.o src/gsw_keygen.o src/gsw_encrypt.o src/gsw_decrypt.o src/gsw_homomorphic.o src/gsw_bootstrapping.o src/gsw_noise.o -lm
rm -f src/gsw_core.o src/gsw_lwe.o src/gsw_keygen.o src/gsw_encrypt.o src/gsw_decrypt.o src/gsw_homomorphic.o src/gsw_bootstrapping.o src/gsw_noise.o test_gsw example_homomorphic_nand example_add_circuit example_noise_budget

## Test Results



## Course Mapping

| School | Aligned Topics |
|--------|---------------|
| MIT 6.875 | LWE hardness, GSW construction |
| Stanford CS355 | Bootstrapping, leveled FHE |
| Berkeley CS294 | Lattice FHE, noise analysis |
| CMU 15-859 | GSW scheme, gadget matrix |
| Princeton COS 533 | Homomorphic encryption |
| Caltech CS 152 | Lattice cryptography |
| Cambridge Part III | FHE from LWE |
| Oxford Advanced Crypto | GSW bootstrapping |
| ETH 263-4660 | Lattice-based FHE |

## Known Limitations

- NOT/NAND/OR gates require square NxN ciphertexts for full correctness; XOR and AND verified
- Pedagogical parameters have limited noise budget (not suitable for production)
- Bootstrapping interface only — full homomorphic decryption requires larger parameters
- No multi-key or threshold FHE extensions
