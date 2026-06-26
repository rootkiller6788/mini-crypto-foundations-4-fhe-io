
# Knowledge Graph — mini-functional-encryption

## L1: Definitions

| # | Concept | Status | Location |
|---|---------|--------|----------|
| 1 | FE scheme: (Setup, KeyGen, Encrypt, Decrypt) | Complete | `fe_core.h` §L1 |
| 2 | Master Public Key (mpk), Master Secret Key (msk) | Complete | `fe_core.h` typedef fe_mpk_t, fe_msk_t |
| 3 | Function-specific secret key (sk_f) | Complete | `fe_core.h` typedef fe_sk_t |
| 4 | Ciphertext, Message, Result types | Complete | `fe_core.h` typedefs |
| 5 | IBE: (Setup, Extract, Encrypt, Decrypt) | Complete | `fe_ibe.h` §L1 |
| 6 | ABE: KP-ABE, CP-ABE definitions | Complete | `fe_abe.h` §L1 |
| 7 | IPE: Inner product function family | Complete | `fe_inner_product.h` §L1 |
| 8 | LWE problem definition | Complete | `fe_lwe.h` §L1 |
| 9 | IND-CPA security game for FE | Complete | `fe_security.h` §L1 |
| 10 | Identity, Attribute, Access Structure definitions | Complete | `fe_ibe.h`, `fe_abe.h` |

## L2: Core Concepts

| # | Concept | Status | Location |
|---|---------|--------|----------|
| 1 | IND-CPA vs simulation-based security | Complete | `fe_security.h` §L2 |
| 2 | Adaptive vs selective security | Complete | `fe_security.h` §L2 |
| 3 | Function privacy property | Complete | `fe_inner_product.h` §L2 |
| 4 | Collusion resistance | Complete | `fe_lwe.h` §L8 |
| 5 | Non-triviality condition (f(m0)=f(m1)) | Complete | `fe_security.h` §L2 |
| 6 | Ciphertext-policy vs Key-policy ABE | Complete | `fe_core.h` enum fe_scheme_type_t |
| 7 | Fujisaki-Okamoto transform for CCA | Complete | `fe_ibe.h` §L5 |
| 8 | Re-randomizable keys | Complete | `fe_inner_product.h` §L2 |

## L3: Mathematical Structures

| # | Structure | Status | Location |
|---|-----------|--------|----------|
| 1 | Multi-precision integer (limb array) | Complete | `fe_mp.h` typedef fe_mpz_t |
| 2 | Modular arithmetic (add/sub/mul/inv/exp) | Complete | `fe_mp.h`, `fe_mp.c` |
| 3 | Extended Euclidean algorithm | Complete | `fe_mp.c` fe_mpz_mod_inv |
| 4 | Square-and-multiply exponentiation | Complete | `fe_mp.c` fe_mpz_mod_exp |
| 5 | Elliptic curve point (affine, GF(p)) | Complete | `fe_pairing.h` fe_ec_point_t |
| 6 | Curve equation E: y^2 = x^3 + ax + b | Complete | `fe_pairing.h` fe_ec_params_t |
| 7 | Point addition / doubling / scalar mul | Complete | `fe_pairing.c` |
| 8 | Bilinear pairing parameters | Complete | `fe_pairing.h` fe_pairing_params_t |
| 9 | GF(p^2) extension field arithmetic | Complete | `fe_pairing.h` fe_fp2_t |
| 10 | LWE matrix/vector over Z_q | Complete | `fe_lwe.h` |
| 11 | LSSS matrix (share-generating) | Complete | `fe_abe.h` fe_abe_lsss_t |
| 12 | Access tree (AND/OR/Threshold nodes) | Complete | `fe_abe.h` fe_abe_node_t |
| 13 | Vector space Z_p^n for IPE | Complete | `fe_inner_product.h` fe_ipe_vector_t |

## L4: Fundamental Theorems

| # | Theorem | Status | Location |
|---|---------|--------|----------|
| 1 | Boneh-Franklin IBE correctness | Complete | `fe_ibe_boneh_franklin.c` header comment |
| 2 | Boneh-Franklin security reduction to BDH | Partial | `fe_ibe.h` header doc |
| 3 | ABE security reduction to DBDH | Partial | `fe_abe.h` header doc |
| 4 | IPE security reduction to DDH | Partial | `fe_inner_product.h` header doc |
| 5 | GVW FE security reduction to LWE | Partial | `fe_lwe.h` header doc |
| 6 | Impossibility: SIM-security for general FE | Partial | `fe_security.h` §L2 |
| 7 | Hybrid argument for IND-CPA proofs | Complete | `fe_security_games.c` |
| 8 | Bilinearity correctness proof | Complete | `fe_ibe.c` correctness derivation |

## L5: Algorithms and Methods

| # | Algorithm | Status | Location |
|---|-----------|--------|----------|
| 1 | Boneh-Franklin Setup/Extract/Encrypt/Decrypt | Complete | `fe_ibe_boneh_franklin.c` |
| 2 | MapToPoint hash H1: {0,1}* -> G1* | Complete | `fe_ibe_boneh_franklin.c` |
| 3 | Barrett reduction (division-free mod) | Complete | `fe_mp.c` fe_mpz_barrett_reduce |
| 4 | Montgomery multiplication (CIOS) | Complete | `fe_mp.c` fe_mpz_mont_mul |
| 5 | Miller's algorithm (Weil pairing) | Partial | `fe_pairing.c` fe_pairing_weil |
| 6 | Shamir secret sharing (k-of-n) | Complete | `fe_abe.c` fe_abe_shamir_share |
| 7 | Access tree satisfaction evaluation | Complete | `fe_abe.c` fe_abe_tree_satisfies |
| 8 | Tree-to-LSSS conversion | Complete | `fe_abe.c` fe_abe_tree_to_lsss |
| 9 | Lagrange interpolation (secret reconstruction) | Complete | `fe_abe.c` fe_abe_shamir_reconstruct |
| 10 | Baby-step giant-step discrete log | Complete | `fe_inner_product.c` fe_ipe_dlog_small |
| 11 | GVW linear FE from LWE | Complete | `fe_lwe.c` |
| 12 | Two-to-one recoding (collusion resistance) | Complete | `fe_lwe.c` fe_lwe_recoding_2to1 |
| 13 | Security game state machine | Complete | `fe_security_games.c` |
| 14 | Bit-security estimation | Complete | `fe_security_games.c` fe_sec_estimate_bits |

## L6: Canonical Problems

| # | Problem | Status | Location |
|---|---------|--------|----------|
| 1 | Encrypted email without PKI (IBE) | Complete | `examples/example_ibe.c` |
| 2 | Medical records access control (ABE) | Complete | `examples/example_abe.c` |
| 3 | Privacy-preserving statistics (IPE) | Complete | `examples/example_inner_product.c` |
| 4 | Key distribution problem | Complete | `demos/demo_fe.c` |
| 5 | Secret sharing for threshold policies | Complete | `examples/example_abe.c` |

## L7: Applications

| # | Application | Status | Location |
|---|-------------|--------|----------|
| 1 | Encrypted email (Boneh & Franklin §6) | Complete | `examples/example_ibe.c` |
| 2 | HIPAA-compliant cloud health data sharing | Complete | `examples/example_abe.c` |
| 3 | Privacy-preserving risk scoring | Complete | `examples/example_inner_product.c` |
| 4 | Key size selection (NIST SP 800-57) | Complete | `fe_security_games.c` fe_sec_recommended_sizes |
| 5 | Multi-authority access control | Partial | `fe_abe.h` notation §L8 |

## L8: Advanced Topics

| # | Topic | Status | Location |
|---|-------|--------|----------|
| 1 | Collusion-resistant FE | Complete | `fe_lwe.c` fe_lwe_recoding_2to1 |
| 2 | Multi-input functional encryption | Partial | `fe_core.h` FE_TYPE_MIFE |
| 3 | Function-private IPE | Complete | `fe_inner_product.c` fe_ipe_rerandomize_key |
| 4 | Lattice-based FE (post-quantum) | Complete | `fe_lwe.c` |
| 5 | Hidden Vector Encryption (HVE) | Partial | `fe_core.h` FE_TYPE_HVE |

## L9: Research Frontiers

| # | Frontier | Status | Location |
|---|----------|--------|----------|
| 1 | Indistinguishability Obfuscation (iO) from FE | Documented | `docs/gap-report.md` |
| 2 | Post-quantum FE from LWE | Partial | `fe_lwe.h` §L9 |
| 3 | Compact FE for circuits | Documented | `docs/gap-report.md` |
| 4 | FE combiners and transformations | Documented | `docs/gap-report.md` |
