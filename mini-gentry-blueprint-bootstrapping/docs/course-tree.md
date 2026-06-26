# Course Tree — mini-gentry-blueprint-bootstrapping

## Prerequisites (What You Need Before This Module)

```
Lattices and Number Theory
├── Modular arithmetic (Z_q)
├── Polynomial rings Z[x]/(x^n+1)
├── Discrete Gaussian distribution
└── Ideal lattices / RLWE problem

Cryptography Fundamentals
├── Semantic security (IND-CPA)
├── Public-key encryption syntax
├── Hardness assumptions
└── Security parameter concept

Complexity Theory
├── Circuit complexity basics
├── Functional completeness of NAND
├── Polynomial-time computation
└── Depth of Boolean circuits
```

## Module Internal Dependencies

```
lattice_crypto.h/c (Foundation)
├── PolyRingElement, DiscreteGaussian, NTT
├── RLWEInstance
└── Ring arithmetic, norms

she_scheme.h/c (SHE Base Scheme)
├── Depends: lattice_crypto
├── SHEParams, SHEScheme, key types
└── KeyGen, Encrypt, Decrypt

noise_model.h/c (Noise Analysis)
├── Depends: she_scheme
├── NoiseBudget, NoiseGrowthModel
└── BGVModulusChain

homomorphic_ops.h/c (Homomorphic Evaluation)
├── Depends: she_scheme
├── ADD, MULT, NAND gates
├── Relinearization, key switching
├── Modulus switching, GSW
└── Circuit evaluation

gentry_bootstrapping.h/c (Bootstrapping)
├── Depends: all above
├── Bootstrappability check
├── Recrypt algorithm
├── FHE circuit evaluation
└── Private compute delegation
```

## What This Module Enables (Downstream)

```
mini-gentry-blueprint-bootstrapping
├── Practical FHE libraries (SEAL, HElib, TFHE)
├── Privacy-preserving computation systems
├── Encrypted database query engines
├── Secure multi-party computation (MPC + FHE)
├── Homomorphic machine learning inference
└── Verifiable computation
```

## Research Frontiers (L9)

- **TFHE** (Chillotti-Gama-Georgieva-Izabachene, ASIACRYPT 2016): Gate bootstrapping in <0.1s
- **Multi-Key FHE** (López-Alt-Tromer-Vaikuntanathan, STOC 2012): Computation on data encrypted under different keys
- **FHE + Indistinguishability Obfuscation** (Canetti et al., 2015)
- **Quantum FHE** (Broadbent-Jeffery, CRYPTO 2015)
- **FHE for RAM programs** (Gentry-Halevi-Raykova-Wichs, 2014)
