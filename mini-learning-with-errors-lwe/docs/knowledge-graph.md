# Knowledge Graph ? mini-learning-with-errors-lwe

## L1: Definitions
- [C] LWE_Params (n, q, m, alpha, B) ? fundamental security/correctness parameters
- [C] LWE_SecretKey ? secret vector s in Z_q^n
- [C] LWE_Matrix / LWE_Vector ? matrix and vector types over Z_q
- [C] LWE_Instance ? (A, b = A*s + e), public LWE sample
- [C] LWE_Ciphertext ? (c1, c2) from Regev encryption
- [C] LWE_PublicKey ? (A, b) for encryption
- [C] DiscreteGaussianParams ? D_{Z,sigma} parameters
- [C] MLWE_Params ? Module-LWE (basis of Kyber)
- [C] LatticeBasis ? basis B in Z^{n*n} defining a lattice
- [C] SIS_Instance / BDD_Instance ? canonical hardness problems
- [C] Ring-LWE polynomial R_q = Z_q[x]/(x^n+1)

## L2: Core Concepts
- [C] Search-LWE vs Decision-LWE (search recovers s, decision distinguishes)
- [C] Noise budget: encryption noise vs decryption ceiling (q/4)
- [C] Homomorphic addition: ciphertext addition = plaintext XOR
- [C] LWE -> lattice reduction: worst-case to average-case (Regev 2005)
- [C] Ring-LWE as efficient LWE variant (polynomial rings)
- [C] Normal-form LWE: secret from error distribution (equivalently hard)
- [C] IND-CPA security under LWE assumption

## L3: Mathematical Structures
- [C] Z_q ring: modular add, mul, sub, inv (extended Euclidean algorithm)
- [C] Z_q-vector spaces: vector addition, scalar multiplication
- [C] Matrix algebra over Z_q: mat-vec, vec-mat, mat-mul products
- [C] Centered representation [-q/2, q/2) for decryption
- [C] Gram-Schmidt orthogonalization over reals
- [C] Lattice: discrete subgroup {B*x : x in Z^n}
- [C] Polynomial ring R_q = Z_q[x]/(x^n + 1)

## L4: Fundamental Laws
- [C] Regev correctness theorem: |error| < q/4 => correct decryption
- [C] Noise growth: additive (B_sum = B_1 + B_2)
- [C] Minkowski bound: lambda_1(L) <= sqrt(n) * det(L)^{1/n}
- [C] Gaussian heuristic: lambda_1(L) ~ sqrt(n/(2*pi*e)) * det(L)^{1/n}
- [C] Lovasz condition for LLL: ||b*_i||^2 <= 2 * ||b*_{i+1}||^2
- [C] LLL approximation: ||b_1|| <= 2^{(n-1)/2} * lambda_1(L)
- [C] Security estimation via BKZ block size (Core-SVP model)

## L5: Algorithms/Methods
- [C] Regev KeyGen: sample s, A, e -> pk=(A,b=As+e), sk=s
- [C] Regev Enc: r<{0,1}^m, c1=r^T*A, c2=r^T*b+mu*floor(q/2)
- [C] Regev Dec: d=c2-<c1,s>, compare |d_centered| to q/4
- [C] Homomorphic XOR: add c1 vectors, add c2 scalars
- [C] PRNG: 64-bit LCG (Knuth params)
- [C] Discrete Gaussian sampling: rejection sampling (Knuth-Yao style)
- [C] SVP enumeration: Schnorr-Euchner (exponential, demo n<=30)
- [C] CVP Babai nearest plane: O(n^3) with approximation 2^{n/2}
- [C] BDD Babai rounding: solve B*c=t via Gaussian elimination
- [C] LLL reduction: polynomial-time basis reduction (delta=0.75)
- [C] Modulus switching: scale ciphertext to smaller modulus
- [C] Noise flooding: statistical rerandomization

## L6: Canonical Problems
- [C] SVP: Shortest Vector Problem (NP-hard under randomized reductions)
- [C] CVP: Closest Vector Problem
- [C] BDD: Bounded Distance Decoding (LWE decryption is BDD)
- [C] SIS: Short Integer Solution (Ajtai 1996, dual of LWE)
- [C] LWE: Learning With Errors (Regev 2005, search and decision variants)
- [C] Ring-LWE: LWE over polynomial rings
- [C] Bit encryption as LWE application

## L7: Applications
- [C] Post-quantum public-key encryption (Regev's scheme)
- [C] LWE-based bit commitment scheme (commit = Enc)
- [C] Sample-then-extract paradigm (error recovery)
- [C] Homomorphic encryption building block (leveled FHE foundation)
- [C] NIST PQC standardization (Kyber uses MLWE)

## L8: Advanced Topics
- [C] Modulus switching (BGV 2012) for leveled FHE
- [C] Ring-LWE polynomial arithmetic (schoolbook, Horner)
- [C] LLL reduction as cryptanalytic tool
- [C] Noise flooding for circuit privacy
- [P] NTT-based polynomial multiplication (documented, not implemented)

## L9: Research Frontiers
- [P] Meta-complexity of LWE: fine-grained vs polynomial hardness
- [P] Quantum attacks on LWE (Grover speedup on BKW, no polynomial break)
- [P] GSW fully homomorphic encryption scheme
- [P] TFHE: fast fully homomorphic encryption over torus
