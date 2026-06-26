# Knowledge Graph: Fully Homomorphic Encryption (mini-FHE)

## L1: Definitions
- **Ciphertext**: RLWE ciphertext (c0, c1) in R_q^2; GSW matrix ciphertext in Z_q^{(n+1)x(n+1)ell}
- **Secret Key**: Small-norm element s in R_q (ternary {-1,0,1} or Gaussian)
- **Public Key**: LWE sample (a, b = -a*s + p*e) in R_q^2
- **Evaluation Key**: Encryptions of s^2 under s for relinearization
- **Plaintext**: Element m in R_p (p=2 for binary, larger p for integer arithmetic)
- **Noise**: Error term e from discrete Gaussian D_{Z,sigma}, grows with homomorphic ops

## L2: Core Concepts
- **IND-CPA Security**: Adversary cannot distinguish Enc(m0) from Enc(m1)
- **Compactness**: |ct| = poly(lambda), independent of evaluated circuit size
- **Noise Budget**: Quantifies remaining homomorphic capacity before decryption fails
- **Circuit Privacy**: Ciphertext hides the evaluated circuit (not just the input)
- **Semantic Security**: Equivalent to IND-CPA; what the scheme guarantees

## L3: Mathematical Structures
- **Polynomial Ring R_q**: Z_q[x]/(x^N+1), power-of-two cyclotomic, N = 2^k
- **Negacyclic Convolution**: x^N = -1; multiplication uses wrap-around with sign flip
- **NTT over Finite Fields**: O(N log N) multiplication via Chinese Remainder Theorem
- **RNS Decomposition**: q = prod q_i for multi-precision-free arithmetic
- **Canonical Embedding**: Maps R_q to C^N, expansion factor bounds noise growth

## L4: Fundamental Theorems
- **Decryption Correctness**: Dec(sk, Enc(pk, m)) = m if ||noise||_inf < q/(2p)
- **RLWE Hardness Reduction**: (a, a*s + e) indistinguishable from uniform under ideal-SVP
- **Gentry Bootstrapping Theorem**: SHE that evaluates own decryption -> FHE
- **GSW Correctness**: C*sk = mu*sk + e, noise growth polynomial not exponential
- **Modulus Switching**: ct scaled to smaller modulus reduces noise proportionally

## L5: Algorithms/Methods
- **KeyGen**: Sample s, a, e; compute b = -a*s + p*e
- **Encrypt**: c0 = a*u + p*e0 + Delta*m; c1 = b*u + p*e1
- **Decrypt**: z = c0 + c1*s; m = round(z * p / q)
- **GSW HomNAND**: C_nand = I_N - C1 * G^{-1}(C2)
- **GSW HomAdd**: C_add = C1 + C2
- **NTT Multiplication**: Twist -> NTT -> Pointwise -> INTT -> Untwist
- **CDT Gaussian Sampling**: Precomputed CDF + binary search
- **RNS Reconstruction**: Garner's algorithm for CRT
- **Digit Decomposition**: Base-B decomposition for key switching
- **FHEW Bootstrapping**: Accumulator + blind rotation + extraction

## L6: Canonical Problems
- **NAND Gate Evaluation**: Functionally complete; any circuit via NAND gates
- **XOR from NAND**: 4 NAND gates = XOR; demonstrates circuit construction
- **Circuit Depth vs Noise**: Exponential noise growth limits level depth

## L7: Applications
- **Private Database Search**: Query encrypted database, get encrypted result
- **Encrypted ML Inference**: Evaluate neural network on encrypted input
- **Private Set Intersection**: Compute intersection without revealing sets
- **Blockchain Confidential Transactions**: Verify transactions without revealing amounts

## L8: Advanced Topics
- **FHEW/TFHE Gate Bootstrapping**: < 1 second per NAND gate
- **Modulus Switching Chain**: Leveled FHE via modulus ladder
- **Key Switching**: Convert between encryption keys for multi-user FHE
- **Circular Security**: Encrypting secret key under itself; needed for bootstrapping

## L9: Research Frontiers
- **CKKS Scheme**: Approximate arithmetic over real/complex numbers (HE for ML)
- **Multi-Key FHE**: Computation on ciphertexts encrypted under different keys
- **Threshold FHE**: Distributed decryption requiring t-of-n parties
- **Quantum-Secure FHE**: Post-quantum security from lattice assumptions
