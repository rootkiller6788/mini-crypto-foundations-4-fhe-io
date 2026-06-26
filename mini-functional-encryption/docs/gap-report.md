
# Gap Report — mini-functional-encryption

## Identified Gaps

### Priority 1 (High)

1. **Miller's Algorithm completeness** — Current Weil/Tate pairing implementation
   is educational (simplified function evaluation). Full Miller loop with function
   evaluation on curve points needed for production-grade pairings.
   - Reference: Miller (1986) "Short Programs for Functions on Curves"
   - Estimated effort: 200 lines

2. **Full GVW predicate encryption** — Current LWE FE implements only linear
   functions. Extending to general circuits using the full GVW construction
   requires matrix branching programs and extended trapdoor machinery.
   - Reference: Gorbunov-Vaikuntanathan-Wee, STOC 2015
   - Estimated effort: 400 lines

### Priority 2 (Medium)

3. **Waters IBE / Dual System Encryption** — The dual system proof technique
   (Waters, CRYPTO 2009) enables adaptive security for IBE from standard
   assumptions. Not yet implemented.
   - Estimated effort: 300 lines

4. **Multi-Authority ABE** — Current ABE assumes a single trusted authority.
   Multi-authority ABE (Chase, TCC 2007) allows independent attribute authorities.
   - Estimated effort: 250 lines

5. **SWU Hash-to-Curve** — Current MapToPoint uses a simplified hash.
   Shallue-van de Woestijne encoding (2006) provides a constant-time
   deterministic hash to elliptic curves.
   - Estimated effort: 150 lines

### Priority 3 (Low)

6. **iO from FE** — The connection between indistinguishability obfuscation
   and functional encryption (Bitansky-Vaikuntanathan, FOCS 2015) is documented
   but not implemented.
   - Estimated effort: Documentation only

7. **Compact FE** — Achieving FE with ciphertext size sublinear in circuit
   size remains an active area. Not implemented.
   - Reference: Ananth-Sahai, EUROCRYPT 2017
   - Estimated effort: Research frontier — documentation

8. **Attribute-based signatures (ABS)** — The dual of ABE: signatures that
   reveal only a subset of attributes. Not implemented.
   - Estimated effort: 200 lines

## Research Frontiers (L9)

The following topics are documented for reference but not implemented:

1. Indistinguishability Obfuscation (iO) — Candidate constructions from
   multilinear maps (GGH13, CLT13) and recent breakthroughs (Jain-Lin-Sahai 2021)

2. Post-Quantum FE — LWE-based FE for all circuits (GVW15), lattice trapdoors
   (MP12), and the transition to quantum-resistant primitives

3. FE for RAM programs and Turing machines — Beyond circuits to unbounded
   computation (Ananth-Chen-Chung-Lin, CRYPTO 2016)

4. FE combiners — Universal FE from any FE scheme (Ananth-Jain-Sahai, TCC 2017)
