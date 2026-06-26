# Course Tree — mini-attribute-based-encryption

## Prerequisite Dependencies

```
                              ┌─────────────────────┐
                              │ mini-crypto-         │
                              │ foundations-1-       │
                              │ symmetric-crypto     │
                              └──────────┬──────────┘
                                         │
                              ┌──────────▼──────────┐
                              │ mini-crypto-         │
                              │ foundations-2-       │
                              │ public-key-crypto    │
                              └──────────┬──────────┘
                                         │
                    ┌────────────────────┼────────────────────┐
                    │                    │                    │
         ┌──────────▼──────────┐ ┌──────▼──────┐ ┌──────────▼──────────┐
         │ mini-complexity-    │ │ mini-algebra │ │ mini-crypto-         │
         │ foundations         │ │ -foundations │ │ foundations-3-       │
         │ (NP-completeness)   │ │ (groups,     │ │ IBE                  │
         │                     │ │  pairings)   │ │                      │
         └──────────┬──────────┘ └──────┬──────┘ └──────────┬──────────┘
                    │                    │                    │
                    └────────────────────┼────────────────────┘
                                         │
                              ┌──────────▼──────────┐
                              │ mini-attribute-     │
                              │ based-encryption    │ ◄── THIS MODULE
                              └──────────┬──────────┘
                                         │
                    ┌────────────────────┼────────────────────┐
                    │                    │                    │
         ┌──────────▼──────────┐ ┌──────▼──────┐ ┌──────────▼──────────┐
         │ mini-functional-    │ │ mini-fhe-   │ │ mini-predicate-     │
         │ encryption          │ │ foundations │ │ encryption          │
         └─────────────────────┘ └─────────────┘ └─────────────────────┘
```

## Internal Module Dependency Tree

```
abe_core.h ────────────────► abe_secret_sharing.h
    │                              │
    │                              ▼
    ├──────────────────────► abe_policy.h
    │                         │     │
    │                         │     ▼
    │                         │   abe_cpabe.h ──► abe_core.h
    │                         │   abe_kpabe.h ──► abe_core.h
    │                         │
    ▼                         ▼
abe_core.c               abe_secret_sharing.c
    │                         │
    ├─────────────────────────┤
    │                         │
    ▼                         ▼
abe_policy.c ◄──────── abe_secret_sharing.c
    │
    ├──────────────────► abe_cpabe.c
    └──────────────────► abe_kpabe.c
```

## Knowledge Dependency Chain

1. **Modular arithmetic** (Z_p) → `mod_add`, `mod_mul`, `mod_pow`, `mod_inv`
2. **Bilinear groups** → `BilinearGroup`, `bilinear_pairing()`
3. **Polynomials over Z_p** → `lagrange_basis()`, `polynomial_evaluate()`
4. **Secret sharing** → `shamir_generate_shares()`, `shamir_reconstruct()`
5. **Access trees** → `AccessPolicy`, `policy_evaluate()`
6. **LSSS matrices** → `policy_to_lsss()`, `lsss_reconstruct_coeffs()`
7. **CP-ABE** → `cpabe_setup()` → `cpabe_keygen()` → `cpabe_encrypt()` → `cpabe_decrypt()`
8. **KP-ABE** → `kpabe_setup()` → `kpabe_keygen()` → `kpabe_encrypt()` → `kpabe_decrypt()`

## Algorithm Dependency

```
mod_pow ──────────────► mod_mul ──────────────► mod_add
    │                      │                      │
    ▼                      ▼                      ▼
bilinear_pairing    lagrange_basis    shamir_generate_shares
    │                      │                      │
    ▼                      ▼                      ▼
cpabe_encrypt       lsss_reconstruct    policy_distribute_secret
    │                      │                      │
    ▼                      ▼                      ▼
cpabe_decrypt       shamir_reconstruct   cpabe_keygen
```

## Test Coverage Tree

```
test_abe
  ├── Attribute Set operations
  ├── Attribute Universe operations
  ├── Modular arithmetic
  ├── PRNG reproducibility
  ├── Hash functions
  ├── Bilinear group creation
  ├── Bilinear pairing
  └── ABE instance lifecycle

test_policy
  ├── AND policy evaluation
  ├── OR policy evaluation
  ├── Threshold policy evaluation
  ├── Medical record policy
  ├── LSSS authorization check
  ├── Policy statistics
  └── DNF conversion

test_secret_sharing
  ├── Shamir generate + reconstruct
  ├── Custom x-coordinates
  ├── Lagrange basis
  ├── Lagrange coefficients
  ├── Polynomial interpolation
  ├── Horner evaluation
  ├── Tree secret distribution
  └── Reconstruct with precomputed coeffs

test_cpabe
  ├── Setup + verify
  ├── Key generation
  ├── Encryption
  ├── Self-test
  └── Scheme comparison

test_kpabe
  ├── Setup + verify
  ├── Key generation
  ├── Encryption
  ├── String encryption
  └── Self-test
```
