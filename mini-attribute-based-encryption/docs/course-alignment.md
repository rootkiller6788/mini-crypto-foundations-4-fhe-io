# Course Alignment — mini-attribute-based-encryption

## Nine-School Course Mapping

### MIT — 6.875 Cryptography & Cryptanalysis

| Topic | Location in this module |
|-------|------------------------|
| Bilinear maps and pairings | `include/abe_core.h` — `BilinearGroup`, `bilinear_pairing()` |
| Identity-based encryption (IBE) | `include/abe_core.h` — ABE as generalization of IBE |
| Attribute-based encryption | Full CP-ABE and KP-ABE implementations |
| Selective vs full security models | Documented in `abe_cpabe.h`, `abe_kpabe.h` |
| Generic group model analysis | `src/abe_core.c` — educational bilinear group simulation |

### Stanford — CS355 Advanced Cryptography

| Topic | Location in this module |
|-------|------------------------|
| Access structures and secret sharing | `include/abe_secret_sharing.h`, `include/abe_policy.h` |
| Linear Secret Sharing Schemes (LSSS) | `include/abe_policy.h` — `LSSS`, `policy_to_lsss()` |
| Monotone span programs | LSSS as equivalent to monotone span programs |
| Pairing-based cryptography | Full bilinear pairing API |
| ABE security proofs (DBDH) | Documented in scheme headers |

### Berkeley — CS276 Cryptography

| Topic | Location in this module |
|-------|------------------------|
| Secret sharing schemes | `src/abe_secret_sharing.c` — Shamir (k,n)-threshold |
| Lagrange interpolation | `lagrange_basis()`, `lagrange_coefficients_zero()` |
| Access control via cryptography | ABE as cryptographic RBAC |
| Cryptographic definitions | L1 definitions in all headers |
| Encryption schemes | CP-ABE and KP-ABE as public-key encryption variants |

### CMU — 15-859 Advanced Cryptography

| Topic | Location in this module |
|-------|------------------------|
| Bilinear groups and assumptions | `BilinearGroup`, DBDH assumption |
| Waters' hash and proof techniques | `hash_attribute_to_group()` |
| Dual system encryption methodology | Documented in `abe_cpabe.h` comments |
| LSSS-based constructions | `policy_to_lsss()`, `lsss_reconstruct_coeffs()` |
| Complexity of cryptographic operations | Complexity annotations in all APIs |

### Princeton — COS 522 Computational Complexity

| Topic | Location in this module |
|-------|------------------------|
| Access structure complexity | `policy_count_leaves()`, `policy_max_depth()` |
| Monotone complexity theory | Monotone access structure definitions |
| Secret sharing lower bounds | Information-theoretic bounds in `abe_secret_sharing.h` |
| Circuit complexity connections | Access tree as Boolean circuit over attributes |

### Caltech — CS 151 Complexity Theory

| Topic | Location in this module |
|-------|------------------------|
| Monotone circuit model | Access tree with threshold gates |
| Lower bound methods | Documented complexity bounds |
| Boolean function representation | DNF conversion (`policy_to_dnf()`) |

### Cambridge — Part II Cryptography

| Topic | Location in this module |
|-------|------------------------|
| Secret sharing fundamentals | Shamir scheme full implementation |
| Polynomial-based cryptography | Lagrange interpolation, polynomial evaluation |
| Access structures in cryptography | `AccessPolicy` with threshold gates |
| Pairing-based cryptography | Bilinear group and pairing operations |

### Oxford — Advanced Cryptography

| Topic | Location in this module |
|-------|------------------------|
| Functional encryption | ABE as special case of FE |
| Pairing-based constructions | Full CP-ABE and KP-ABE schemes |
| Adaptive security | Documented security models |
| LSSS and span programs | `LSSS` data structure and operations |
| Predicate encryption | ABE as predicate encryption with key-policy / ciphertext-policy |

### ETH — 252-0400 Cryptography

| Topic | Location in this module |
|-------|------------------------|
| Bilinear maps theory | `BilinearGroup` with non-degeneracy and bilinearity |
| Cryptographic assumptions | DBDH, generic group model |
| Formal security definitions | IND-CPA definitions in scheme headers |
| Constructive cryptography | ABE as constructive access control |
| Proof techniques | Correctness proofs in implementation comments |
