# Knowledge Graph — mini-attribute-based-encryption

## L1 — Definitions (Complete)

| # | Definition | C struct / typedef | Location |
|---|-----------|-------------------|----------|
| 1 | Attribute-Based Encryption (ABE) | `ABEInstance`, `ABESchemeType` | `abe_core.h:62-64`, `abe_core.h:255-266` |
| 2 | KP-ABE (Key-Policy ABE) | `KPABE_SK`, `KPABE_CT` | `abe_kpabe.h:92-112` |
| 3 | CP-ABE (Ciphertext-Policy ABE) | `CPABE_SK`, `CPABE_CT` | `abe_cpabe.h:98-126` |
| 4 | Attribute | `Attribute` | `abe_core.h:74-77` |
| 5 | Attribute Set S ⊆ U | `AttributeSet` | `abe_core.h:85-89` |
| 6 | Attribute Universe U | `AttributeUniverse` | `abe_core.h:108-112` |
| 7 | Access Structure A ⊆ 2^U | `AccessPolicy` | `abe_policy.h:66-71` |
| 8 | Monotone Access Structure | `policy_evaluate()` | `abe_policy.c` |
| 9 | Secret Sharing | `Share`, `shamir_generate_shares()` | `abe_secret_sharing.h:52-75` |
| 10 | (k,n)-Threshold Secret Sharing | Shamir (k,n) generation | `abe_secret_sharing.c` |
| 11 | Bilinear Pairing e: G₁×G₁→G_T | `BilinearGroup`, `bilinear_pairing()` | `abe_core.h:151-158` |
| 12 | LSSS (Linear Secret Sharing Scheme) | `LSSS` | `abe_policy.h:175-183` |

## L2 — Core Concepts (Complete)

| # | Concept | Implementation | Location |
|---|---------|---------------|----------|
| 1 | Policy as Access Tree | `AccessPolicy`, `PolicyNode` | `abe_policy.c` |
| 2 | Threshold Gates (AND/OR/k-of-n) | `policy_add_and/or/threshold_gate()` | `abe_policy.c` |
| 3 | Policy Evaluation | `policy_evaluate()` | `abe_policy.c` |
| 4 | Collusion Resistance | Separate random r_j per attribute | `abe_cpabe.c:cpabe_keygen()` |
| 5 | Selective Security Model | Challenge set declaration | (header documentation) |
| 6 | Dual ABE Semantics (KP vs CP) | `abe_compare_schemes()`, `abe_recommend_scheme()` | `abe_cpabe.c` |
| 7 | Random Oracle H: {0,1}* → G₁ | `hash_attribute_to_group()` | `abe_core.c` |
| 8 | Master Key / Public Key separation | `CPABE_MPK/MSK`, `KPABE_MPK/MSK` | `abe_cpabe.h`, `abe_kpabe.h` |

## L3 — Mathematical Structures (Complete)

| # | Structure | C type | Location |
|---|-----------|--------|----------|
| 1 | Bilinear Group (G₁, G_T, e, g, p) | `BilinearGroup` | `abe_core.h:151-158` |
| 2 | Group Element modulo p | `GroupElement` | `abe_core.h:171-174` |
| 3 | Access Tree DAG | `AccessPolicy` + `PolicyNode` | `abe_policy.h:52-71` |
| 4 | LSSS Matrix M ∈ Z_p^{ℓ×n} | `LSSS` | `abe_policy.h:175-183` |
| 5 | Polynomial Ring Z_p[x] | `lagrange_interpolate_polynomial()` | `abe_secret_sharing.c` |
| 6 | Lagrange Basis Polynomials | `lagrange_basis()` | `abe_secret_sharing.c` |
| 7 | Vandermonde Matrix (threshold LSSS) | `lsss_add_row()` | `abe_policy.c` |
| 8 | DNF Representation | `PolicyDNF` | `abe_policy.h:278-286` |

## L4 — Fundamental Laws (Complete)

| # | Theorem | Verification | Location |
|---|---------|-------------|----------|
| 1 | KP-ABE Correctness | `kpabe_self_test()` | `abe_kpabe.c` |
| 2 | CP-ABE Correctness | `cpabe_self_test()` | `abe_cpabe.c` |
| 3 | Shamir Information-Theoretic Security | `test_generate_and_reconstruct()` | `tests/test_secret_sharing.c` |
| 4 | Lagrange Uniqueness Theorem | `test_polynomial_interpolation()` | `tests/test_secret_sharing.c` |
| 5 | Beimel's Theorem (Monotone AS → LSSS) | `policy_to_lsss()` | `abe_policy.c` |
| 6 | Lagrange Reconstruction from LSSS | `lsss_reconstruct_coeffs()` | `abe_policy.c` |
| 7 | IND-CPA Security under DBDH | (Documented in headers) | `abe_cpabe.h` |
| 8 | Bilinear Pairing Correctness | `test_bilinear_pairing()` | `tests/test_abe.c` |

## L5 — Algorithms/Methods (Complete)

| # | Algorithm | Function | Location |
|---|-----------|----------|----------|
| 1 | CP-ABE Setup | `cpabe_setup()` | `abe_cpabe.c` |
| 2 | CP-ABE KeyGen | `cpabe_keygen()` | `abe_cpabe.c` |
| 3 | CP-ABE Encrypt | `cpabe_encrypt()` | `abe_cpabe.c` |
| 4 | CP-ABE Decrypt | `cpabe_decrypt()` | `abe_cpabe.c` |
| 5 | KP-ABE Setup | `kpabe_setup()` | `abe_kpabe.c` |
| 6 | KP-ABE KeyGen | `kpabe_keygen()` | `abe_kpabe.c` |
| 7 | KP-ABE Encrypt | `kpabe_encrypt()` | `abe_kpabe.c` |
| 8 | KP-ABE Decrypt | `kpabe_decrypt()` | `abe_kpabe.c` |
| 9 | Shamir Share Generation | `shamir_generate_shares()` | `abe_secret_sharing.c` |
| 10 | Shamir Reconstruction | `shamir_reconstruct()` | `abe_secret_sharing.c` |
| 11 | Lagrange Coefficients (at 0) | `lagrange_coefficients_zero()` | `abe_secret_sharing.c` |
| 12 | Lagrange Basis | `lagrange_basis()` | `abe_secret_sharing.c` |
| 13 | Polynomial Interpolation | `lagrange_interpolate_polynomial()` | `abe_secret_sharing.c` |
| 14 | Tree to LSSS Conversion | `policy_to_lsss()` | `abe_policy.c` |
| 15 | Gaussian Elimination over Z_p | `gauss_zp()` | `abe_policy.c` |
| 16 | DNF Enumeration | `policy_to_dnf()` | `abe_policy.c` |
| 17 | Miller-Rabin Primality Test | `is_prime()` | `abe_core.c` |
| 18 | Modular Exponentiation | `mod_pow()` | `abe_core.c` |
| 19 | Extended Euclidean Algorithm | `extended_gcd()` | `abe_core.c` |
| 20 | Tree Secret Distribution | `policy_distribute_secret()` | `abe_secret_sharing.c` |

## L6 — Canonical Problems (Complete)

| # | Problem | Example | Location |
|---|---------|---------|----------|
| 1 | Encrypted file sharing with access policies | Healthcare records (CP-ABE) | `examples/example_healthcare.c` |
| 2 | Cloud data access control | Classified documents (CP-ABE) | `examples/example_military.c` |
| 3 | Content distribution with role-based access | Corporate documents (KP-ABE) | `examples/example_corporate.c` |

## L7 — Applications (Complete)

| # | Application | Domain | Keywords |
|---|-------------|--------|----------|
| 1 | Healthcare record access control under HIPAA | Healthcare | `universe_create_healthcare()`, `policy_create_medical_record()` |
| 2 | Military classified document compartments | Defense | `universe_create_military()`, `policy_create_classified_doc()` |
| 3 | Corporate RBAC-based document control | Enterprise | `universe_create_corporate()`, `policy_create_kofn()` |

## L8 — Advanced Topics (Partial)

| # | Topic | Status | Reference |
|---|-------|--------|-----------|
| 1 | Waters (2011) LSSS-based CP-ABE | Documented, partial impl | `abe_policy.c: policy_to_lsss()` |
| 2 | Lewko-Waters (2010) Decentralizing ABE | Documented only | `abe_secret_sharing.h` |
| 3 | Multi-authority ABE | Documented only | — |
| 4 | Large-universe CP-ABE | Not implemented | — |
| 5 | Attribute-based signatures | Not implemented | — |

## L9 — Research Frontiers (Partial)

| # | Topic | Status |
|---|-------|--------|
| 1 | Post-quantum ABE (lattice-based) | Documented only |
| 2 | Revocable ABE | Documented only |
| 3 | Attribute-based fully homomorphic encryption | Documented only |
| 4 | Multi-input functional encryption | Not covered |
| 5 | Adaptively secure ABE from standard assumptions | Documented only |
