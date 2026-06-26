# mini-crypto-foundations-4-fhe-io

**FHE, ABE, FE, iO & Lattice-Based Cryptography** — from-scratch, zero-dependency C implementations
of post-quantum public-key cryptosystems built on worst-case lattice hardness assumptions.

This module covers the fourth pillar of modern cryptography foundations:
Learning With Errors (LWE) → Fully Homomorphic Encryption (FHE) → Functional Encryption (FE) →
Attribute-Based Encryption (ABE) → Indistinguishability Obfuscation (iO).
Every scheme is implemented from first principles: polynomial rings, NTT, discrete Gaussians,
GSW matrix ciphertexts, Gentry's bootstrapping theorem, and circuit obfuscation.

**Core breakthroughs**: Gentry 2009 (FHE from ideal lattices), Regev 2005 (LWE hardness),
GSW 2013 (simpler FHE from LWE), Garg et al. 2013 (candidate iO), Sahai-Waters 2005 (ABE).

## Sub-Modules

| Sub-Module | Topics | Key Courses |
|------------|--------|-------------|
| [mini-learning-with-errors-lwe](mini-learning-with-errors-lwe/) | LWE problem, Regev's PKE, discrete Gaussians, lattice foundations (SVP/CVP/SIS) | MIT 6.876, Stanford CS355 |
| [mini-ring-lwe-module-lwe](mini-ring-lwe-module-lwe/) | Ring-LWE, Module-LWE, NTT, cyclotomic polynomial rings, error sampling, parameter selection | MIT 6.876, Stanford CS355 |
| [mini-fully-homomorphic-encryption](mini-fully-homomorphic-encryption/) | FHE core: RLWE ciphertexts, GSW scheme, noise budget, bootstrapping, NTT math primitives | MIT 6.876/18.426, Stanford CS355 |
| [mini-gentry-blueprint-bootstrapping](mini-gentry-blueprint-bootstrapping/) | Gentry's 2009 bootstrapping theorem, RLWE primitives, noise growth model, SHE scheme | MIT 6.876, Stanford CS355 |
| [mini-gsw-scheme](mini-gsw-scheme/) | GSW FHE scheme: matrix ciphertexts, asymmetric noise growth, homomorphic NAND, leveled FHE | MIT 6.876, Stanford CS355 |
| [mini-attribute-based-encryption](mini-attribute-based-encryption/) | KP-ABE, CP-ABE, access trees, LSSS, Shamir secret sharing, Lagrange interpolation | MIT 6.876, Stanford CS355 |
| [mini-functional-encryption](mini-functional-encryption/) | FE core, IBE (Boneh-Franklin), Inner Product Encryption, bilinear pairings, LWE-based FE | MIT 6.876, Stanford CS355 |
| [mini-indistinguishability-obfuscation](mini-indistinguishability-obfuscation/) | iO definitions, VBB vs iO, circuit model, Barak's impossibility, functional equivalence | MIT 6.876, Stanford CS355 |

## Design Philosophy

- **Lattice-first approach** — Every scheme is built from scratch on LWE/RLWE/Module-LWE hardness assumptions, with explicit worst-case-to-average-case reduction paths.
- **Noise as a first-class resource** — FHE ciphertexts track noise budgets like fuel gauges; bootstrapping refills them. Noise growth analysis is integral, not an afterthought.
- **Theorem-driven implementation** — Each module centers on a proof-of-concept C implementation of the defining theorem (Gentry's bootstrapping, GSW NAND, Regev's PKE, Boneh-Franklin IBE).
- **Zero external dependencies** — Pure C (C99) with only `libc` and `libm`. All cryptographic primitives (NTT, Gaussian sampling, multi-precision arithmetic, pairing) are self-contained.

## Building

```bash
cd mini-attribute-based-encryption
make          # Build library, tests, and examples
make test     # Run test suite
make examples # Run example programs
```

Every sub-module is self-contained with its own `Makefile`. Build and run from the sub-module directory.

## Project Structure

```
mini-crypto-foundations-4-fhe-io/
├── .gitignore                                  # Build + IDE + OS artifacts
├── README.md                                   # This file (English)
├── README-CN.md                                # Chinese version
├── mini-learning-with-errors-lwe/              # LWE problem, Regev's PKE, Gaussian sampling
│   ├── include/                                # lwe_core.h, lwe_distributions.h, lwe_encryption.h, lwe_lattice.h
│   ├── src/                                    # Core + encryption + lattice + advanced implementations
│   ├── tests/                                  # Comprehensive test suite
│   ├── examples/                               # Demo: basic, encrypt, lattice
│   └── docs/                                   # Knowledge graph, coverage, course alignment
├── mini-ring-lwe-module-lwe/                   # Ring-LWE, Module-LWE, NTT, polynomial arithmetic
│   ├── include/                                # polynomial.h, ntt.h, rlwe.h, module_lwe.h, error_sampler.h, params.h
│   ├── src/                                    # Polynomial ops, NTT, RLWE/MLWE schemes, error sampling
│   ├── tests/                                  # Per-component tests (poly, NTT, RLWE, MLWE)
│   ├── examples/                               # Demo: RLWE basic, MLWE, noise analysis
│   └── docs/                                   # Knowledge graph, coverage, course alignment
├── mini-fully-homomorphic-encryption/          # FHE core types, GSW scheme, bootstrapping, NTT math
│   ├── include/                                # fhe_core.h, fhe_math.h, fhe_scheme.h, fhe_bootstrapping.h
│   ├── src/                                    # Core FHE, NTT math, GSW scheme, bootstrapping
│   ├── tests/                                  # Unified FHE test suite
│   ├── examples/                               # Demo: basic encrypt, NAND circuit, bootstrapping
│   └── docs/                                   # Knowledge graph, coverage, course alignment
├── mini-gentry-blueprint-bootstrapping/        # Gentry's 2009 bootstrapping theorem, RLWE, SHE
│   ├── include/                                # gentry_bootstrapping.h, homomorphic_ops.h, lattice_crypto.h, noise_model.h, she_scheme.h
│   ├── src/                                    # Bootstrapping, homomorphic ops, lattice crypto, noise, SHE
│   ├── tests/                                  # SHE + bootstrapping tests
│   └── docs/                                   # Knowledge graph, coverage, course alignment
├── mini-gsw-scheme/                            # GSW FHE: matrix ciphertexts, leveled FHE, noise analysis
│   ├── include/                                # gsw_core.h, gsw_keygen.h, gsw_encrypt.h, gsw_decrypt.h, gsw_homomorphic.h, gsw_bootstrapping.h, gsw_lwe.h, gsw_noise.h
│   ├── src/                                    # Full GSW pipeline implementation
│   ├── tests/                                  # GSW unit + integration tests
│   └── docs/                                   # Knowledge graph, coverage, course alignment
├── mini-attribute-based-encryption/            # KP-ABE, CP-ABE, access policies, secret sharing
│   ├── include/                                # abe_core.h, abe_cpabe.h, abe_kpabe.h, abe_policy.h, abe_secret_sharing.h
│   ├── src/                                    # Core ABE, CP-ABE, KP-ABE, policy trees, secret sharing
│   ├── tests/                                  # ABE, CP-ABE, KP-ABE, policy, secret sharing tests
│   ├── examples/                               # Demo: healthcare, corporate, military access policies
│   └── docs/                                   # Knowledge graph, coverage, course alignment
├── mini-functional-encryption/                 # FE, IBE, Inner Product Encryption, pairings, LWE-FE
│   ├── include/                                # fe_core.h, fe_ibe.h, fe_abe.h, fe_inner_product.h, fe_lwe.h, fe_pairing.h, fe_security.h, fe_mp.h
│   ├── src/                                    # FE core, IBE, ABE, IPE, pairings, LWE-FE, security
│   ├── tests/                                  # FE component tests
│   └── docs/                                   # Knowledge graph, coverage, course alignment
└── mini-indistinguishability-obfuscation/      # iO definitions, VBB vs iO, circuit model
    ├── include/                                # io_core.h, circuit.h
    ├── src/                                    # iO core game, circuit model
    ├── tests/                                  # iO + circuit tests
    ├── examples/                               # Demo: circuit basics, iO game, Barak VBB, Tseitin
    └── docs/                                   # Knowledge graph, coverage, course alignment
```

## References

- Gentry (2009). "Fully Homomorphic Encryption Using Ideal Lattices." STOC.
- Regev (2005). "On Lattices, Learning with Errors, Random Linear Codes, and Cryptography." STOC.
- Gentry, Sahai, Waters (2013). "Homomorphic Encryption from Learning with Errors." CRYPTO.
- Garg, Gentry, Halevi, Raykova, Sahai, Waters (2013). "Candidate Indistinguishability Obfuscation." FOCS.
- Sahai, Waters (2005). "Fuzzy Identity-Based Encryption." EUROCRYPT.
- Boneh, Franklin (2001). "Identity-Based Encryption from the Weil Pairing." CRYPTO.
- Lyubashevsky, Peikert, Regev (2010/2013). "On Ideal Lattices and LWE." / "A Toolkit for Ring-LWE."
- Gorbunov, Vaikuntanathan, Wee (2015). "Functional Encryption from LWE." STOC.
- Goldreich. *Foundations of Cryptography*, Vol I/II.
- Arora & Barak (2009). *Computational Complexity: A Modern Approach*, Chapter 9.

## License

MIT
