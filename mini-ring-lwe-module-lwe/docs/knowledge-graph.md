# Knowledge Graph: mini-ring-lwe-module-lwe

## L1 - Definitions (Complete)
- Polynomial ring R_q = Z_q[x]/(x^n+1)
- Polynomial struct (degree, modulus, coefficients)
- NTT representation (evaluation form)
- CRT decomposition for multi-modulus
- RLWE public/secret key
- RLWE ciphertext (c0, c1)
- Module element (vector of polynomials)
- MLWE public/secret key
- MLWE ciphertext (u vector + v scalar)
- Error distributions: Gaussian, binomial, ternary
- Ring-LWE problem (search and decision)
- Module-LWE problem (search and decision)

## L2 - Core Concepts (Complete)
- Worst-case to average-case reduction (Ideal-SVP to RLWE)
- Module-LWE as interpolation between LWE and Ring-LWE
- NTT as CRT isomorphism for efficient multiplication
- Noise: the decryption feasibility constraint
- Computational hardness assumptions
- Public-key encryption from RLWE
- IND-CPA security model
- Post-quantum security

## L3 - Math Structures (Complete)
- Z_q[x]/(x^n+1) as free Z_q-module of rank n
- Cyclotomic polynomial x^n+1 and its factorization mod q
- Primitive 2n-th roots of unity mod q
- NTT isomorphism: R_q ≅ Z_q^n via evaluation
- R_q^k as module over R_q
- Module element: vector of k ring elements
- Gaussian measure on Z and its discretization
- Centered binomial distribution
- Ternary distribution with Hamming weight

## L4 - Fundamental Laws (Complete)
- Cyclotomic reduction: x^n = -1 (mod x^n+1)
- RLWE correctness: decryption succeeds iff noise < q/4
- NTT convolution theorem
- MLWE correctness (generalized from RLWE)
- RLWE hardness reduction (LPR'13, Theorem 5.1)
- MLWE hardness reduction (Langlois-Stehle 2015)
- Negacyclic convolution via NTT with pre/post-twist

## L5 - Algorithms (Complete)
- Schoolbook polynomial multiplication O(n^2)
- Cooley-Tukey DIT forward NTT O(n log n)
- Gentleman-Sande DIF inverse NTT O(n log n)
- NTT-domain pointwise multiplication
- RLWE key generation
- RLWE encryption
- RLWE decryption
- MLWE key generation
- MLWE encryption
- MLWE decryption
- CDT Gaussian sampling
- Binomial sampling (psi_k)
- Ternary sampling with Hamming weight

## L6 - Canonical Problems (Complete)
- RLWE search problem
- RLWE decision problem
- MLWE search/decision problem
- Parameter selection (NIST security levels)
- Kyber-512/768/1024 parameter presets
- NewHope parameter presets
- LPR parameter presets

## L7 - Applications (Complete)
- Additive homomorphic encryption from RLWE
- FHE building block (noise-limited homomorphic addition)
- Noise growth tracking
- Demo: basic RLWE encryption lifecycle
- Demo: MLWE encryption with Kyber params
- Demo: noise growth analysis

## L8 - Advanced Topics (Partial)
- BKZ lattice reduction model
- core-SVP hardness estimate
- Noise capacity estimation
- Homomorphic capacity computation
- Module rank amplification

## L9 - Research Frontiers (Partial)
- NIST PQC standardization (Kyber, Dilithium)
- FHE based on MLWE (BGV, BFV, CKKS)
- Tight security reductions
- Side-channel resistant implementations
- Hardware acceleration of NTT
