# Course Tree ? mini-learning-with-errors-lwe

## Prerequisites

This module depends on the following knowledge:

`
Linear Algebra (vector spaces, matrix mult)
    |
    v
Abstract Algebra (Z_q ring, modular arithmetic)
    |
    v
Lattice Theory (discrete subgroups, basis, determinant)
    |                    |
    v                    v
SVP / CVP (NP-hard)    Gram-Schmidt, Minkowski bounds
    |                    |
    v                    v
SIS (Ajtai 1996)      LLL Reduction (1982)
    |
    v
LWE (Regev 2005)
    |
    +---> Regev PKE (2005/2009)
    |         |
    |         +---> Homomorphic Addition
    |         +---> Multi-bit encryption
    |         +---> LWE-based commitment
    |
    +---> Ring-LWE (Lyubashevsky-Peikert-Regev 2010)
    |         |
    |         +---> Polynomial arith in Z_q[x]/(x^n+1)
    |         +---> MLWE -> Kyber (NIST PQC 2022)
    |
    +---> BGV Modulus Switching (2012)
    |         |
    |         +---> Leveled FHE
    |
    +---> Noise Flooding (Ducas-Stehle 2016)
              |
              +---> Circuit-private FHE
`

## Internal Dependencies

`
lwe_core.h (fundamental types, Z_q ops)
    |
    +---> lwe_distributions.h (PRNG, Gaussian sampling)
    |         |
    |         +---> lwe_encryption.h (Regev PKE, homomorphic ops)
    |
    +---> lwe_lattice.h (lattice problems)
              |
              +---> lwe_core.h (uses Z_q vectors for CVP/BDD)
`

## Course Sequence

1. Start with lwe_core.h: definitions, Z_q arithmetic, linear algebra
2. Then lwe_distributions.h: randomness, Gaussian sampling
3. Then lwe_encryption.h: Regev's scheme, homomorphic ops
4. Advanced: lwe_lattice.h: lattice problems -> LWE hardness
5. Research: lwe_advanced.c: modulus switching, Ring-LWE, noise flooding
