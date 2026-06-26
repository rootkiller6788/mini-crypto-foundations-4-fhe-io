/*
 * abe_core.h — Attribute-Based Encryption: Core Definitions & Structures
 *
 * L1 Definitions:
 *   - Attribute-Based Encryption (ABE): A public-key encryption scheme where
 *     both ciphertexts and secret keys are associated with attributes/access
 *     policies, and decryption succeeds iff a specified relation holds.
 *   - KP-ABE (Key-Policy ABE): Secret keys embed access policies; ciphertexts
 *     are labeled with attribute sets. Decryption succeeds iff the attribute
 *     set satisfies the key's policy.
 *   - CP-ABE (Ciphertext-Policy ABE): Ciphertexts embed access policies;
 *     secret keys are labeled with attribute sets. Decryption succeeds iff
 *     the attribute set satisfies the ciphertext's policy.
 *   - Attribute Universe U: The finite set of all possible attributes.
 *   - Attribute Set S ⊆ U: A subset of attributes assigned to a user
 *     (KP-ABE ciphertext or CP-ABE key).
 *   - Access Structure A ⊆ 2^U \\ {∅}: A collection of non-empty subsets
 *     of attributes. A set S is "authorized" if S ∈ A.
 *   - Monotone Access Structure: If S ∈ A and S ⊆ S', then S' ∈ A.
 *
 * L2 Core Concepts:
 *   - Policy representation: Access trees with (k-of-n) threshold gates
 *   - Linear Secret Sharing Scheme (LSSS): Matrix-based representation of
 *     monotone access structures, enabling efficient secret reconstruction.
 *   - Bilinear pairing: e: G₁ × G₁ → G_T, a non-degenerate bilinear map
 *     satisfying e(g^a, g^b) = e(g, g)^(ab).
 *   - Selective security: The adversary must declare the challenge
 *     attribute set/policy before seeing the public parameters.
 *   - Collusion resistance: Multiple users cannot combine their keys
 *     to decrypt a ciphertext that none could decrypt individually.
 *
 * L3 Mathematical Structures:
 *   - Bilinear Group: (G₁, G_T, e, g, p) where p is prime order
 *   - Access Tree: Rooted tree where leaves are attributes and internal
 *     nodes are threshold gates (AND = n-of-n, OR = 1-of-n).
 *   - LSSS Matrix: (M, ρ) where M ∈ Z_p^{ℓ × n} is the share-generating
 *     matrix and ρ: [ℓ] → U maps rows to attributes.
 *
 * Reference: Sahai & Waters (2005) "Fuzzy IBE"; Goyal et al. (2006) "KP-ABE";
 *            Bethencourt, Sahai, Waters (2007) "CP-ABE"; Waters (2011) "CP-ABE
 *            from LSSS"
 * Textbooks: Katz & Lindell §14; Goldreich §5.4; Boneh & Shoup Ch.16
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276, CMU 15-859
 */

#ifndef ABE_CORE_H
#define ABE_CORE_H

#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* ── Fundamental Constants ─────────────────────────────────────── */

#define ABE_MAX_ATTRIBUTES      256     /* Maximum attributes in universe */
#define ABE_MAX_ATTR_NAME_LEN    64     /* Maximum attribute name length */
#define ABE_MAX_POLICY_NODES    512     /* Maximum nodes in access tree */
#define ABE_MAX_LSSS_ROWS       256     /* Maximum rows in LSSS matrix */
#define ABE_MAX_LSSS_COLS       128     /* Maximum columns in LSSS matrix */
#define ABE_SECURITY_PARAM      128     /* Default security parameter λ */

typedef enum {
    ABE_SCHEME_KPABE = 0,
    ABE_SCHEME_CPABE = 1,
} ABESchemeType;

/* ── Attribute ─────────────────────────────────────────────────── */

/*
 * An attribute is a string identifier from the attribute universe.
 * Examples: "role:doctor", "department:cardiology", "clearance:top-secret",
 *           "hospital:mass-general", "specialty:neurosurgeon"
 */
typedef struct {
    char name[ABE_MAX_ATTR_NAME_LEN];  /* null-terminated attribute name */
    int  id;                           /* numeric ID (0..n_attrs-1) */
} Attribute;

/* ── Attribute Set ──────────────────────────────────────────────── */

/*
 * A set of attributes (S ⊆ U). Represented as a sorted array of attribute
 * IDs for efficient subset testing and reconstruction operations.
 */
typedef struct {
    int*  attr_ids;    /* sorted array of attribute IDs */
    int   n_attrs;     /* number of attributes in the set */
    int   capacity;    /* allocated capacity */
} AttributeSet;

/* Creation and management */
AttributeSet* attrset_create(int capacity);
void          attrset_add(AttributeSet* s, int attr_id);
void          attrset_add_name(AttributeSet* s, const char* name,
                               const Attribute* universe, int n_universe);
int           attrset_contains(const AttributeSet* s, int attr_id);
int           attrset_contains_name(const AttributeSet* s, const char* name,
                                     const Attribute* universe, int n_universe);
int           attrset_is_subset(const AttributeSet* subset,
                                const AttributeSet* superset);
AttributeSet* attrset_clone(const AttributeSet* s);
void          attrset_free(AttributeSet* s);
void          attrset_print(const AttributeSet* s, const Attribute* universe,
                            int n_universe);

/* ── Attribute Universe ─────────────────────────────────────────── */

typedef struct {
    Attribute* attrs;      /* array of all attributes */
    int        n_attrs;    /* number of attributes in the universe */
    int        capacity;   /* allocated capacity */
} AttributeUniverse;

AttributeUniverse* universe_create(int capacity);
int  universe_add_attribute(AttributeUniverse* u, const char* name);
int  universe_get_id(const AttributeUniverse* u, const char* name);
const char* universe_get_name(const AttributeUniverse* u, int id);
int  universe_contains(const AttributeUniverse* u, int id);
void universe_free(AttributeUniverse* u);
void universe_print(const AttributeUniverse* u);

/*
 * Pre-built example universes for common application domains:
 *   - Healthcare: role, department, hospital, specialty
 *   - Military: clearance level, branch, mission, compartment
 *   - Corporate: department, role, project, location
 */
AttributeUniverse* universe_create_healthcare(void);
AttributeUniverse* universe_create_military(void);
AttributeUniverse* universe_create_corporate(void);

/* ── Bilinear Group Parameters ─────────────────────────────────── */

/*
 * Bilinear pairing: e: G₁ × G₁ → G_T
 *
 * G₁ is a cyclic group of prime order p, with generator g.
 * The pairing is:
 *   - Bilinear: e(g^a, g^b) = e(g, g)^(ab)  ∀a, b ∈ Z_p
 *   - Non-degenerate: e(g, g) ≠ 1 (generates G_T)
 *   - Computable: e(·, ·) can be computed efficiently
 *
 * This module uses a simplified representation suitable for educational
 * demonstration. Real implementations require pairing-friendly curves
 * (e.g., BN254, BLS12-381, BLS12-377).
 *
 * We represent group elements as modular integers modulo a large prime p,
 * and simulate the pairing as e(x, y) ≡ g_target^{(log_g(x) · log_g(y)) mod p}
 * where log computations use small exponents for tractability.
 */
typedef struct {
    int   prime_bits;          /* bit-length of group order p */
    long long p;               /* group order (prime) */
    long long g;               /* generator of G₁ */
    long long g_target;        /* generator of G_T */
    /* For simulation with small exponents: use precomputed exponentiations */
    int    small_exponent;     /* flag: use small exponent lookup */
} BilinearGroup;

BilinearGroup* bilinear_group_create(int prime_bits);
BilinearGroup* bilinear_group_create_small(void); /* educational small group */
void           bilinear_group_free(BilinearGroup* bg);
void           bilinear_group_print(const BilinearGroup* bg);

/* ── Group Element ──────────────────────────────────────────────── */

/*
 * Represent group elements as values modulo p (or p_target for GT).
 * In a real system these would be points on an elliptic curve.
 */
typedef struct {
    long long value;         /* the group element value */
    long long modulus;       /* the modulus (p for G₁, p_target for G_T) */
} GroupElement;

GroupElement* ge_create(long long value, long long modulus);
GroupElement* ge_clone(const GroupElement* g);
void          ge_free(GroupElement* g);

/* Group operations */
GroupElement* ge_add(const GroupElement* a, const GroupElement* b);
GroupElement* ge_mul(const GroupElement* a, const GroupElement* b);
GroupElement* ge_pow(const GroupElement* base, long long exponent);
GroupElement* ge_neg(const GroupElement* a);
int           ge_equal(const GroupElement* a, const GroupElement* b);
long long     ge_modpow(long long base, long long exp, long long mod);

/* ── Policy Node Types ──────────────────────────────────────────── */

typedef enum {
    NODE_LEAF = 0,       /* leaf node: an attribute */
    NODE_AND  = 1,       /* AND gate: all children must be satisfied */
    NODE_OR   = 2,       /* OR gate: at least one child must be satisfied */
    NODE_THRESHOLD = 3,  /* (k,n)-threshold: at least k of n children */
} NodeType;

/* ── Bilinear Pairing Operation ─────────────────────────────────── */

/*
 * e(g^a, g^b) = g_target^(a * b)  (simulated)
 *
 * In our modular arithmetic model:
 *   pairing(base^a, base^b) → target^(a * b mod p)
 */
long long bilinear_pairing(long long a_exp, long long b_exp,
                           const BilinearGroup* bg);

/*
 * Multilinear extension for composite operations:
 *   ∏ e(A_i, B_i) → target^(sum(a_i * b_i))
 * Used in ABE decryption to combine multiple pairing operations.
 */
long long bilinear_product_pairing(const long long* a_exps,
                                    const long long* b_exps,
                                    int n_pairs,
                                    const BilinearGroup* bg);

/* ── Big Integer Helpers ─────────────────────────────────────────── */

long long mod_add(long long a, long long b, long long m);
long long mod_sub(long long a, long long b, long long m);
long long mod_mul(long long a, long long b, long long m);
long long mod_inv(long long a, long long m);
int       is_prime(long long n);
long long mod_pow(long long base, long long exp, long long mod);

/* ── Randomness ─────────────────────────────────────────────────── */

/*
 * Cryptographically, ABE needs random elements in Z_p.
 * For educational purposes, we use a deterministic PRNG seeded from
 * a user-provided seed (allows reproducible testing).
 */
void     abe_seed_prng(unsigned int seed);
long long abe_rand_mod_p(long long p);
int      abe_rand_int(void);

/* ── Hash-to-Group ────────────────────────────────────────────────── */

/*
 * H: {0,1}* → G₁
 * Model a random oracle that maps attribute strings to group elements.
 * In our simplified model: H(attr) = g^(SHA256-like hash of attr mod p)
 * We use a simple polynomial hash for educational clarity.
 */
long long hash_attribute_to_group(const char* attr_name, const BilinearGroup* bg);
long long hash_string_to_zp(const char* str, long long p);

/* ── Scheme Instance ─────────────────────────────────────────────── */

/*
 * Generic ABE instance holding all parameters.
 * Specific schemes (KP-ABE, CP-ABE) extend this with their KeyGen/Enc/Dec.
 */
typedef struct {
    ABESchemeType    scheme_type;
    BilinearGroup*   group;
    AttributeUniverse* universe;
    /* Master Secret Key (MSK) / Master Public Key (MPK) components */
    long long        alpha;    /* master secret exponent */
    long long        beta;     /* master secret exponent */
    long long        g_alpha;  /* g^alpha (in MPK) */
    long long        g_beta;   /* g^beta (in MPK) */
    /* For CP-ABE: additional hash parameter */
    long long        h;        /* additional generator or parameter */
} ABEInstance;

ABEInstance* abe_instance_create(ABESchemeType type, BilinearGroup* bg,
                                  AttributeUniverse* universe);
void         abe_instance_setup(ABEInstance* abe);
void         abe_instance_free(ABEInstance* abe);

#endif /* ABE_CORE_H */
