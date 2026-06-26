# mini-attribute-based-encryption

**Attribute-Based Encryption (ABE)** — Fine-grained cryptographic access control where decryption keys and ciphertexts are associated with attributes and access policies.

## Module Status: COMPLETE ✅

- **L1-L6: Complete**
- **L7: Complete** (3 applications: healthcare, military, corporate)
- **L8: Partial** (LSSS-based ABE from Waters 2011 documented)
- **L9: Partial** (research frontiers documented)

## Quick Start

```bash
make test      # Run all tests (40+ assertions)
make examples  # Run end-to-end examples
make demos     # Run policy tree visualization
```

## Nine-Layer Knowledge Coverage

| Level | Name | Status | Key Items |
|-------|------|--------|-----------|
| **L1** | Definitions | **Complete** | ABE, KP-ABE, CP-ABE, Attribute Universe, Access Structure, Monotone AS, LSSS, Bilinear Pairing, (k,n)-Threshold SSS, Shamir Scheme |
| **L2** | Core Concepts | **Complete** | Policy representation (access trees), Secret sharing-based encryption, Collusion resistance, Selective security, Dual scheme semantics (KP vs CP) |
| **L3** | Math Structures | **Complete** | Bilinear groups (G₁, G_T, e), Access tree DAG, LSSS matrix over Z_p, Polynomial ring Z_p[x], Lagrange basis, Vandermonde matrix |
| **L4** | Fundamental Laws | **Complete** | Correctness theorems (KP-ABE/CP-ABE decryption), IND-CPA security under DBDH, Shamir info-theoretic security, Lagrange uniqueness, Beimel's theorem |
| **L5** | Algorithms | **Complete** | BSW CP-ABE (Setup/KeyGen/Encrypt/Decrypt), GPSW KP-ABE, Tree-to-LSSS conversion, Gaussian elimination over Z_p, DNF enumeration |
| **L6** | Canonical Problems | **Complete** | Encrypted file sharing with access policies, Cloud data access control, Pay-TV content distribution |
| **L7** | Applications | **Complete** | Healthcare (HIPAA-compliant record sharing), Military (classified document compartments), Corporate (RBAC-based document control) |
| **L8** | Advanced Topics | **Partial** | Waters (2011) LSSS-based CP-ABE, Decentralizing ABE (Lewko-Waters 2010), Multi-authority ABE |
| **L9** | Research Frontiers | **Partial** | Post-quantum ABE, Revocable ABE, Attribute-based signatures, Functional encryption generalizations |

## Core Definitions (L1)

- **ABE**: Public-key encryption where ciphertexts AND keys are labeled with attributes/policies
- **KP-ABE** (Goyal et al. 2006): Keys embed policies, ciphertexts have attribute sets
- **CP-ABE** (BSW 2007): Ciphertexts embed policies, keys have attribute sets
- **Access Structure** A ⊆ 2^U \ {∅}: Collection of authorized attribute subsets
- **LSSS**: (M, ρ) matrix representation of monotone access structures
- **Bilinear Pairing** e: G₁ × G₁ → G_T: e(g^a, g^b) = e(g,g)^{ab}

## Core Theorems (L4)

1. **KP-ABE Correctness**: If S satisfies P, Decrypt(Encrypt(m,S), SK_P) = m
2. **CP-ABE Correctness**: If S satisfies P, Decrypt(Encrypt(m,P), SK_S) = m  
3. **Shamir's Theorem** (1979): (k,n)-threshold SSS is information-theoretically secure for < k shares
4. **Lagrange Uniqueness**: Any k distinct points determine a unique polynomial of degree ≤ k-1
5. **Beimel's Theorem** (1996): Every monotone access structure has an LSSS representation
6. **DBDH Security**: CP-ABE/KP-ABE are IND-CPA secure under the Decisional Bilinear Diffie-Hellman assumption

## Core Algorithms (L5)

| Algorithm | Scheme | Complexity |
|-----------|--------|------------|
| `cpabe_setup` | CP-ABE | O(1) |
| `cpabe_keygen` | CP-ABE | O(\|S\|) |
| `cpabe_encrypt` | CP-ABE | O(\|P\|) |
| `cpabe_decrypt` | CP-ABE | O(\|S ∩ leaves(P)\|) pairings |
| `kpabe_setup` | KP-ABE | O(\|U\|) |
| `kpabe_keygen` | KP-ABE | O(\|P\|) |
| `kpabe_encrypt` | KP-ABE | O(\|S\|) |
| `kpabe_decrypt` | KP-ABE | O(\|S ∩ leaves(P)\|) pairings |
| `shamir_generate_shares` | SSS | O(k·n) |
| `lagrange_coefficients_zero` | Lagrange | O(m²) |
| `policy_to_lsss` | LSSS | O(\|P\|) |
| `lsss_reconstruct_coeffs` | Gaussian elim | O(ℓ·n²) |
| `policy_to_dnf` | DNF | O(2^{\|leaves\|}) |

## File Structure

```
mini-attribute-based-encryption/
├── Makefile                # `make test` builds and runs all tests
├── README.md               # This file
├── include/                # 5 header files (1342 lines)
│   ├── abe_core.h          # Core types: Attribute, BilinearGroup, ABEInstance
│   ├── abe_policy.h        # Access trees, LSSS matrix, DNF, policy ops
│   ├── abe_secret_sharing.h # Shamir SSS, Lagrange interpolation
│   ├── abe_cpabe.h         # CP-ABE (BSW 2007) scheme API
│   └── abe_kpabe.h         # KP-ABE (GPSW 2006) scheme API
├── src/                    # 5 implementation files (2932 lines)
│   ├── abe_core.c          # Core: PRNG, modular arithmetic, attribute mgmt, pairing
│   ├── abe_policy.c        # Policy trees, LSSS conversion, Gaussian elimination, DNF
│   ├── abe_secret_sharing.c # Shamir, Lagrange, tree secret distribution
│   ├── abe_cpabe.c         # CP-ABE: Setup, KeyGen, Encrypt, Decrypt
│   └── abe_kpabe.c         # KP-ABE: Setup, KeyGen, Encrypt, Decrypt
├── tests/                  # 5 test files (895 lines)
├── examples/               # 3 end-to-end examples
├── demos/                  # Policy tree visualization
├── benches/                # Bilinear pairing benchmark
└── docs/                   # Knowledge documentation
```

## Course Alignment (L1-L9)

| School | Course | Topics Covered |
|--------|--------|---------------|
| **MIT** | 6.875 Cryptography & Cryptanalysis | ABE constructions, bilinear maps, pairings |
| **Stanford** | CS355 Advanced Cryptography | LSSS, access structures, attribute-based crypto |
| **Berkeley** | CS276 Cryptography | Secret sharing, threshold schemes, ABE |
| **CMU** | 15-859 Advanced Cryptography | Bilinear groups, pairing-based cryptography |
| **Princeton** | COS 522 Computational Complexity | Access structure complexity, LSSS lower bounds |
| **Caltech** | CS 151 Complexity Theory | Monotone circuit / access structure connections |
| **Cambridge** | Part II Cryptography | Secret sharing, Lagrange interpolation |
| **Oxford** | Advanced Cryptography | ABE, functional encryption, pairings |
| **ETH** | 252-0400 Cryptography | Bilinear maps, ABE security proofs |

## Key References

1. Sahai & Waters (2005) "Fuzzy Identity-Based Encryption", EUROCRYPT
2. Goyal, Pandey, Sahai, Waters (2006) "ABE for Fine-Grained Access Control", ACM CCS
3. Bethencourt, Sahai, Waters (2007) "Ciphertext-Policy ABE", IEEE S&P
4. Waters (2011) "CP-ABE from LSSS", ACM CCS
5. Shamir (1979) "How to Share a Secret", CACM
6. Beimel (1996) "Secure Schemes for Secret Sharing and Key Distribution", PhD Thesis
7. Lewko & Waters (2010) "Decentralizing ABE", CRYPTO
