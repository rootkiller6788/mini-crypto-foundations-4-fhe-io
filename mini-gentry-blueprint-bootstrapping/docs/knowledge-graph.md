# Knowledge Graph — Gentry's FHE Bootstrapping Blueprint

## L1: Definitions

| Entry | Status | File |
|-------|--------|------|
| Ring element (R_q) | Complete | `lattice_crypto.h` — `PolyRingElement` struct |
| Discrete Gaussian | Complete | `lattice_crypto.h` — `DiscreteGaussian` struct |
| RLWE distribution | Complete | `lattice_crypto.h` — `RLWEInstance` struct |
| SHE scheme | Complete | `she_scheme.h` — `SHEScheme` / `SHEParams` |
| Public/Secret key | Complete | `she_scheme.h` — `SHEPublicKey` / `SHESecretKey` |
| Ciphertext | Complete | `she_scheme.h` — `SHECiphertext` struct |
| Homomorphic gate | Complete | `she_scheme.h` — `SHEGate` enum |
| Noise budget | Complete | `noise_model.h` — `NoiseBudget` struct |
| Bootstrapable scheme | Complete | `gentry_bootstrapping.h` — `BootstrapParameters` struct |
| Recrypt | Complete | `gentry_bootstrapping.h` — `RecryptState` struct |
| FHE context | Complete | `gentry_bootstrapping.h` — `FHEContext` struct |
| Relinearization | Complete | `homomorphic_ops.h` — `RelinearizationKey` struct |
| Key switching | Complete | `homomorphic_ops.h` — `KeySwitchingKey` struct |
| GSW ciphertext | Complete | `homomorphic_ops.h` — `GSWCiphertext` struct |

## L2: Core Concepts

| Entry | Status | File |
|-------|--------|------|
| Semantic security (RLWE) | Complete | `lattice_crypto.c` — RLWE sampling |
| Noise growth (additive vs multiplicative) | Complete | `noise_model.c` — noise growth models |
| Circular security | Complete | `gentry_bootstrapping.c` — bootstrap params |
| Squashing | Complete | `gentry_bootstrapping.c` — squash params |
| Ciphertext refresh | Complete | `gentry_bootstrapping.c` — Recrypt |
| Homomorphic evaluation of decryption | Complete | `gentry_bootstrapping.c` — Recrypt execute |
| Functional completeness of NAND | Complete | `examples/example_homomorphic_nand.c` |
| Leveled vs pure FHE | Complete | `gentry_bootstrapping.c` — leveled_to_fully_homomorphic |

## L3: Mathematical Structures

| Entry | Status | File |
|-------|--------|------|
| Polynomial ring Z_q[x]/(x^n+1) | Complete | `lattice_crypto.c` — ring_create, ring_mul |
| Negacyclic convolution | Complete | `lattice_crypto.c` — ring_mul implementation |
| Modular arithmetic | Complete | `lattice_crypto.c` — ring_reduce |
| Canonical embedding norm | Complete | `lattice_crypto.c` — ring_norm_canonical |
| Factor 2 encoding for mod-2 messages | Complete | `she_scheme.c` — KeyGen/Enc/Dec |
| NTT structure (Cooley-Tukey) | Complete | `lattice_crypto.c` — NTT forward/inverse |
| Bit decomposition for relinearization | Complete | `homomorphic_ops.c` — relin_key_gen |
| Gadget matrix (GSW) | Partial | `homomorphic_ops.c` — gsw_flatten (simplified) |

## L4: Fundamental Theorems

| Entry | Status | File |
|-------|--------|------|
| Gentry's Bootstrapping Theorem | Complete | `gentry_bootstrapping.c` — BootstrapVerdict check |
| D_dec + 1 ≤ D_eval condition | Complete | `gentry_bootstrapping.c` — check_bootstrappable |
| Noise ceiling theorem (q/4) | Complete | `noise_model.c` — noise_ceiling_compute |
| RLWE hardness (ideal-SVP reduction) | Documented | `lattice_crypto.h` header doc |
| Correctness of SHE decryption | Complete | `she_scheme.c` — she_decrypt |
| Noise invariance under bootstrapping | Complete | `gentry_bootstrapping.c` — recrypt output |
| Functional completeness (NAND → any circuit) | Complete | `examples/example_homomorphic_nand.c` |

## L5: Algorithms/Methods

| Entry | Status | File |
|-------|--------|------|
| KeyGen (s, a, e sampling) | Complete | `she_scheme.c` — she_keygen |
| Encrypt (RLWE-based) | Complete | `she_scheme.c` — she_encrypt |
| Decrypt (ring mul + mod 2) | Complete | `she_scheme.c` — she_decrypt |
| Homomorphic ADD | Complete | `homomorphic_ops.c` — hom_add |
| Homomorphic MULT + relinearization | Complete | `homomorphic_ops.c` — hom_mul |
| Homomorphic NAND | Complete | `homomorphic_ops.c` — hom_mul + hom_not |
| Recrypt (bootstrap refresh) | Complete | `gentry_bootstrapping.c` — gentry_recrypt_execute |
| Relinearization key gen | Complete | `homomorphic_ops.c` — relin_key_gen |
| Key switching | Complete | `homomorphic_ops.c` — keyswitch_apply |
| Discrete Gaussian sampling (CDF inversion) | Complete | `lattice_crypto.c` — dg_sample |
| NTT (forward + inverse) | Complete | `lattice_crypto.c` — ntt_forward/ntt_inverse |
| Noise budget management | Complete | `noise_model.c` — noise_budget_* |
| Depth-aware parameter selection | Complete | `noise_model.c` — noise_params_for_depth |
| Bootstrapping placement (when to refresh) | Complete | `gentry_bootstrapping.c` — fhe_should_bootstrap |

## L6: Canonical Problems

| Entry | Status | File |
|-------|--------|------|
| Encrypted bit encryption/decryption | Complete | `examples/example_basic_encrypt.c` |
| NAND truth table evaluation | Complete | `examples/example_homomorphic_nand.c` |
| Bootstrapping cycle (noise refresh) | Complete | `examples/example_bootstrapping_cycle.c` |
| Circuit evaluation with bootstrapping | Complete | `gentry_bootstrapping.c` — fhe_evaluate_circuit |
| Standard parameter presets (toy/small/medium) | Complete | `she_scheme.c` — she_params_* |

## L7: Applications

| Entry | Status | File |
|-------|--------|------|
| Encrypted computation delegation (client-server) | Complete | `gentry_bootstrapping.c` — FHEPrivateCompute |
| Private function evaluation | Complete | `gentry_bootstrapping.c` — fhe_server_evaluate |
| Noise budget visualization | Complete | `demos/noise_budget_tracker.c` |
| Encrypted database query (conceptual) | Documented | `gentry_bootstrapping.h` header |

## L8: Advanced Topics

| Entry | Status | File |
|-------|--------|------|
| BGV modulus switching | Complete | `homomorphic_ops.c` — modswitch_execute |
| BGV modulus chain analysis | Complete | `noise_model.c` — BGVModulusChain |
| GSW flattening | Complete | `homomorphic_ops.c` — gsw_flatten |
| GSW homomorphic NAND | Complete | `homomorphic_ops.c` — gsw_hom_nand |
| Leveled→Fully conversion | Complete | `gentry_bootstrapping.c` — leveled_to_fully_homomorphic |
| Circular security assumption analysis | Complete | `gentry_bootstrapping.c` — check_bootstrappable |

## L9: Research Frontiers

| Entry | Status | File |
|-------|--------|------|
| Second-generation FHE (BGV, GSW) | Partial | `homomorphic_ops.c` — GSW/BGV implementations |
| Multi-key FHE | Documented only | `homomorphic_ops.h` — keyswitch_key_gen |
| Fully homomorphic signatures | Documented only | — |
| Quantum FHE | Documented only | — |
| TFHE fast bootstrapping | Documented only | — |
