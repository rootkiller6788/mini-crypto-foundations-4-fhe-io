# Knowledge Graph: mini-gsw-scheme

## L1: Definitions
- GSW ciphertext as matrix [gsw_core.h]
- Gadget matrix G = I_{n+1} ⊗ g^T [gsw_core.h]
- Secret key s ∈ Z_q^n [gsw_core.h]
- Public key as LWE instance [gsw_core.h]
- Bootstrapping key [gsw_core.h]
- LWE sample (a, b = <a,s> + e) [gsw_lwe.h]
- GSW encryption μ → C ∈ Z_q^{(n+1)×N} [gsw_encrypt.h]
- GSW decryption C → μ [gsw_decrypt.h]
- Homomorphic NAND as functionally complete gate [gsw_homomorphic.h]

## L2: Core Concepts
- Fully Homomorphic Encryption [gsw_core.h, gsw_bootstrapping.h]
- Leveled vs Fully Homomorphic [gsw_bootstrapping.h]
- Noise budget [gsw_noise.h]
- Semantic security from LWE [gsw_encrypt.h]
- Circular security [gsw_bootstrapping.h]
- Bootstrapping concept [gsw_bootstrapping.h]

## L3: Mathematical Structures
- Ring Z_q with modular arithmetic [gsw_core.c]
- Matrices over Z_q [gsw_core.c]
- Discrete Gaussian distribution D_{Z,σ} [gsw_lwe.c]
- BitDecomp / Powersof2 encoding [gsw_core.c]
- Flatten operation [gsw_core.c]
- Gadget matrix construction [gsw_core.c]
- CDT sampling method [gsw_lwe.c]

## L4: Fundamental Laws
- GSW correctness theorem [gsw_decrypt.c]
- LWE hardness reduction [gsw_lwe.c]
- Noise growth formulas [gsw_noise.c]
- Decryption correctness bound [gsw_decrypt.c]
- Initial noise bound [gsw_decrypt.c]

## L5: Algorithms/Methods
- GSW.SecretKeyGen [gsw_keygen.c]
- GSW.PublicKeyGen [gsw_keygen.c]
- GSW.Encrypt [gsw_encrypt.c]
- GSW.Decrypt [gsw_decrypt.c]
- Homomorphic XOR [gsw_homomorphic.c]
- Homomorphic AND [gsw_homomorphic.c]
- Homomorphic NAND [gsw_homomorphic.c]
- Homomorphic NOT [gsw_homomorphic.c]
- Homomorphic OR [gsw_homomorphic.c]
- Boolean circuit evaluation [gsw_homomorphic.c]
- Bootstrapping key generation [gsw_bootstrapping.c]
- Noise simulation [gsw_noise.c]
- CDT Gaussian sampling [gsw_lwe.c]

## L6: Canonical Problems
- Encrypted NAND evaluation [tests, examples]
- Encrypted half-adder circuit [tests, src/gsw_homomorphic.c]
- Encrypted full-adder circuit [tests, src/gsw_homomorphic.c]
- Encrypted integer arithmetic [tests]

## L7: Applications
- Private database queries (byte encryption) [src/gsw_encrypt.c, tests]
- Encrypted computation outsourcing (circuit eval) [src/gsw_homomorphic.c]
- Noise budget optimization [src/gsw_noise.c]

## L8: Advanced Topics
- Bootstrapping procedure [src/gsw_bootstrapping.c]
- Circular security assumption [src/gsw_bootstrapping.c]
- Noise growth analysis with depth tracking [src/gsw_noise.c]

## L9: Research Frontiers
- TFHE / FHEW (documented)  
- Multi-key FHE (documented)
- Threshold FHE (documented)
