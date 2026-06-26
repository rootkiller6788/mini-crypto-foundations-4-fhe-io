# Course Dependency Tree: mini-fully-homomorphic-encryption

## Prerequisites (What This Module Depends On)
```
[mini-boolean-circuits-model] --- provides circuit representation
[mini-lattice-cryptography]    --- provides RLWE hardness assumption
[mini-complexity-foundations]  --- provides complexity class definitions
```

## Postrequisites (What Depends On This Module)
```
[mini-pcp-theorem]           --- uses FHE in some PCP constructions
[mini-quantum-complexity]    --- quantum attacks on lattice crypto
[mini-crypto-foundations]    --- broader cryptographic applications
```

## Knowledge Dependency Graph (Internal)
```
L1: Definitions
  |-- L2: Core Concepts (IND-CPA, noise budget)
       |-- L3: Math Structures (R_q ring, NTT, RNS)
            |-- L4: Fundamental Theorems (correctness, bootstrapping)
                 |-- L5: Algorithms (KeyGen, Enc, Dec, GSW ops)
                      |-- L6: Canonical Problems (NAND universality)
                           |-- L7: Applications (private DB, ML inference)
                                |-- L8: Advanced (FHEW, modulus switching)
                                     |-- L9: Research Frontiers (CKKS, multi-key)
```

## Key Theorems Chain
1. **RLWE Hardness** (LPR 2013) -> LWE-based encryption -> IND-CPA security
2. **Decryption Correctness** -> noise bound q/(2p) -> noise budget concept
3. **Gentry Bootstrapping** (STOC 2009) -> recrypt -> FHE from SHE
4. **GSW Asymmetric Noise** (CRYPTO 2013) -> leveled FHE without modulus switch
5. **FHEW Fast Bootstrapping** (EUROCRYPT 2015) -> practical FHE
