/*
 * abe_core.c — Attribute-Based Encryption Core: Definitions & Structures
 *
 * Implements the fundamental data structures and operations for ABE:
 *   - Attribute sets and universe management
 *   - Bilinear group parameters and group element arithmetic
 *   - Modular arithmetic helpers
 *   - PRNG for reproducible randomness
 *   - Hash-to-group mapping
 *   - ABE instance lifecycle
 *
 * L1 Definitions: Attribute, AttributeSet, AttributeUniverse, BilinearGroup,
 *                  GroupElement, ABEInstance
 * L2 Core Concepts: Bilinear pairing model, attribute management
 * L3 Mathematical Structures: Modular arithmetic in Z_p, bilinear groups
 *
 * Reference: Sahai & Waters (2005); Goyal et al. (2006); BSW (2007)
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276, CMU 15-859
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "abe_core.h"

/* ====== Internal PRNG State ====== */

static unsigned int abe_prng_state_val = 0xB00B1E5F;

/* Simple 32-bit LCG (Linear Congruential Generator) for reproducibility.
 * Parameters from Numerical Recipes: a = 1664525, c = 1013904223, m = 2^32 */
#define ABE_LCG_A 1664525u
#define ABE_LCG_C 1013904223u

void abe_seed_prng(unsigned int seed) {
    abe_prng_state_val = seed;
}

static unsigned int abe_prng_next_val(void) {
    abe_prng_state_val = abe_prng_state_val * ABE_LCG_A + ABE_LCG_C;
    return abe_prng_state_val;
}

int abe_rand_int(void) {
    return (int)(abe_prng_next_val() & 0x7FFFFFFF);
}

long long abe_rand_mod_p(long long p) {
    unsigned long long raw;
    raw = ((unsigned long long)abe_prng_next_val() << 32) | abe_prng_next_val();
    return (long long)(raw % (unsigned long long)p);
}

/* ====== Modular Arithmetic ====== */

long long mod_add(long long a, long long b, long long m) {
    long long r = (a % m + b % m) % m;
    return (r < 0) ? r + m : r;
}

long long mod_sub(long long a, long long b, long long m) {
    long long r = (a % m - b % m) % m;
    return (r < 0) ? r + m : r;
}

long long mod_mul(long long a, long long b, long long m) {
    int sign = 1;
    if (a < 0) { a = -a; sign = -sign; }
    if (b < 0) { b = -b; sign = -sign; }
    a %= m; b %= m;
    long long result = 0;
    long long base = a;
    long long multiplier = b;
    while (multiplier > 0) {
        if (multiplier & 1) {
            result = (result + base) % m;
        }
        base = (base + base) % m;
        multiplier >>= 1;
    }
    if (sign < 0) result = (m - result) % m;
    return result;
}

long long extended_gcd(long long a, long long b, long long* x, long long* y) {
    if (b == 0) {
        *x = 1;
        *y = 0;
        return a;
    }
    long long x1, y1;
    long long g = extended_gcd(b, a % b, &x1, &y1);
    *x = y1;
    *y = x1 - (a / b) * y1;
    return g;
}

long long mod_inverse_fermat(long long a, long long p) {
    return mod_pow(a, p - 2, p);
}

long long mod_inv(long long a, long long m) {
    a = ((a % m) + m) % m;
    long long x, y;
    long long g = extended_gcd(a, m, &x, &y);
    if (g != 1) return 0;
    return ((x % m) + m) % m;
}

int is_prime(long long n) {
    if (n < 2) return 0;
    if (n == 2 || n == 3) return 1;
    if (n % 2 == 0) return 0;
    long long d = n - 1;
    int r = 0;
    while ((d & 1) == 0) {
        d >>= 1;
        r++;
    }
    long long bases[] = {2, 3, 5, 7, 11, 13, 17};
    int n_bases = 7;
    for (int i = 0; i < n_bases; i++) {
        long long a = bases[i];
        if (a >= n - 1) continue;
        long long x = mod_pow(a, d, n);
        if (x == 1 || x == n - 1) continue;
        int composite = 1;
        for (int j = 0; j < r - 1; j++) {
            x = mod_mul(x, x, n);
            if (x == n - 1) {
                composite = 0;
                break;
            }
        }
        if (composite) return 0;
    }
    return 1;
}

long long mod_pow(long long base, long long exp, long long mod) {
    if (mod == 1) return 0;
    long long result = 1;
    base = ((base % mod) + mod) % mod;
    long long e = exp;
    while (e > 0) {
        if (e & 1) {
            result = mod_mul(result, base, mod);
        }
        base = mod_mul(base, base, mod);
        e >>= 1;
    }
    return result;
}

/* ====== Attribute Set ====== */

static int abe_compare_int(const void* a, const void* b) {
    return (*(int*)a - *(int*)b);
}

AttributeSet* attrset_create(int capacity) {
    AttributeSet* s = (AttributeSet*)malloc(sizeof(AttributeSet));
    assert(s != NULL);
    s->capacity = capacity > 0 ? capacity : 16;
    s->attr_ids = (int*)malloc(sizeof(int) * s->capacity);
    assert(s->attr_ids != NULL);
    s->n_attrs = 0;
    return s;
}

void attrset_add(AttributeSet* s, int attr_id) {
    if (attrset_contains(s, attr_id)) return;
    if (s->n_attrs >= s->capacity) {
        s->capacity *= 2;
        s->attr_ids = (int*)realloc(s->attr_ids, sizeof(int) * s->capacity);
        assert(s->attr_ids != NULL);
    }
    s->attr_ids[s->n_attrs++] = attr_id;
    qsort(s->attr_ids, s->n_attrs, sizeof(int), abe_compare_int);
}

void attrset_add_name(AttributeSet* s, const char* name,
                       const Attribute* universe, int n_universe) {
    for (int i = 0; i < n_universe; i++) {
        if (strcmp(universe[i].name, name) == 0) {
            attrset_add(s, universe[i].id);
            return;
        }
    }
}

int attrset_contains(const AttributeSet* s, int attr_id) {
    int lo = 0, hi = s->n_attrs - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (s->attr_ids[mid] == attr_id) return 1;
        if (s->attr_ids[mid] < attr_id) lo = mid + 1;
        else hi = mid - 1;
    }
    return 0;
}

int attrset_contains_name(const AttributeSet* s, const char* name,
                           const Attribute* universe, int n_universe) {
    for (int i = 0; i < n_universe; i++) {
        if (strcmp(universe[i].name, name) == 0) {
            return attrset_contains(s, universe[i].id);
        }
    }
    return 0;
}

int attrset_is_subset(const AttributeSet* subset, const AttributeSet* superset) {
    for (int i = 0; i < subset->n_attrs; i++) {
        if (!attrset_contains(superset, subset->attr_ids[i])) return 0;
    }
    return 1;
}

AttributeSet* attrset_clone(const AttributeSet* s) {
    AttributeSet* clone = attrset_create(s->n_attrs);
    for (int i = 0; i < s->n_attrs; i++) {
        attrset_add(clone, s->attr_ids[i]);
    }
    return clone;
}

void attrset_free(AttributeSet* s) {
    if (s) {
        free(s->attr_ids);
        free(s);
    }
}

void attrset_print(const AttributeSet* s, const Attribute* universe,
                    int n_universe) {
    printf("AttributeSet (|S|=%d): {", s->n_attrs);
    for (int i = 0; i < s->n_attrs; i++) {
        const char* name = "?";
        for (int j = 0; j < n_universe; j++) {
            if (universe[j].id == s->attr_ids[i]) {
                name = universe[j].name;
                break;
            }
        }
        printf("%s%s", name, (i < s->n_attrs - 1) ? ", " : "");
    }
    printf("}\n");
}

/* ====== Attribute Universe ====== */

AttributeUniverse* universe_create(int capacity) {
    AttributeUniverse* u = (AttributeUniverse*)malloc(sizeof(AttributeUniverse));
    assert(u != NULL);
    u->capacity = capacity > 0 ? capacity : 32;
    u->attrs = (Attribute*)calloc(u->capacity, sizeof(Attribute));
    assert(u->attrs != NULL);
    u->n_attrs = 0;
    return u;
}

int universe_add_attribute(AttributeUniverse* u, const char* name) {
    for (int i = 0; i < u->n_attrs; i++) {
        if (strcmp(u->attrs[i].name, name) == 0) return u->attrs[i].id;
    }
    if (u->n_attrs >= u->capacity) {
        u->capacity *= 2;
        u->attrs = (Attribute*)realloc(u->attrs, sizeof(Attribute) * u->capacity);
        assert(u->attrs != NULL);
        memset(&u->attrs[u->n_attrs], 0,
               sizeof(Attribute) * (u->capacity - u->n_attrs));
    }
    int id = u->n_attrs;
    strncpy(u->attrs[id].name, name, ABE_MAX_ATTR_NAME_LEN - 1);
    u->attrs[id].name[ABE_MAX_ATTR_NAME_LEN - 1] = '\0';
    u->attrs[id].id = id;
    u->n_attrs++;
    return id;
}

int universe_get_id(const AttributeUniverse* u, const char* name) {
    for (int i = 0; i < u->n_attrs; i++) {
        if (strcmp(u->attrs[i].name, name) == 0) return u->attrs[i].id;
    }
    return -1;
}

const char* universe_get_name(const AttributeUniverse* u, int id) {
    if (id >= 0 && id < u->n_attrs) return u->attrs[id].name;
    return NULL;
}

int universe_contains(const AttributeUniverse* u, int id) {
    return (id >= 0 && id < u->n_attrs);
}

void universe_free(AttributeUniverse* u) {
    if (u) {
        free(u->attrs);
        free(u);
    }
}

void universe_print(const AttributeUniverse* u) {
    printf("AttributeUniverse (|U|=%d):\n", u->n_attrs);
    for (int i = 0; i < u->n_attrs; i++) {
        printf("  [%d] \"%s\"\n", u->attrs[i].id, u->attrs[i].name);
    }
}

AttributeUniverse* universe_create_healthcare(void) {
    AttributeUniverse* u = universe_create(20);
    universe_add_attribute(u, "role:doctor");
    universe_add_attribute(u, "role:nurse");
    universe_add_attribute(u, "role:admin");
    universe_add_attribute(u, "role:researcher");
    universe_add_attribute(u, "department:cardiology");
    universe_add_attribute(u, "department:neurology");
    universe_add_attribute(u, "department:oncology");
    universe_add_attribute(u, "department:pediatrics");
    universe_add_attribute(u, "hospital:mass-general");
    universe_add_attribute(u, "hospital:johns-hopkins");
    universe_add_attribute(u, "hospital:mayo-clinic");
    universe_add_attribute(u, "hospital:cleveland-clinic");
    universe_add_attribute(u, "specialty:neurosurgeon");
    universe_add_attribute(u, "specialty:cardiologist");
    universe_add_attribute(u, "specialty:oncologist");
    return u;
}

AttributeUniverse* universe_create_military(void) {
    AttributeUniverse* u = universe_create(20);
    universe_add_attribute(u, "clearance:top-secret");
    universe_add_attribute(u, "clearance:secret");
    universe_add_attribute(u, "clearance:confidential");
    universe_add_attribute(u, "clearance:unclassified");
    universe_add_attribute(u, "branch:army");
    universe_add_attribute(u, "branch:navy");
    universe_add_attribute(u, "branch:air-force");
    universe_add_attribute(u, "branch:marines");
    universe_add_attribute(u, "mission:alpha");
    universe_add_attribute(u, "mission:bravo");
    universe_add_attribute(u, "mission:charlie");
    universe_add_attribute(u, "compartment:sigint");
    universe_add_attribute(u, "compartment:humint");
    universe_add_attribute(u, "compartment:geoint");
    universe_add_attribute(u, "rank:officer");
    return u;
}

AttributeUniverse* universe_create_corporate(void) {
    AttributeUniverse* u = universe_create(20);
    universe_add_attribute(u, "department:engineering");
    universe_add_attribute(u, "department:finance");
    universe_add_attribute(u, "department:legal");
    universe_add_attribute(u, "department:hr");
    universe_add_attribute(u, "department:sales");
    universe_add_attribute(u, "department:marketing");
    universe_add_attribute(u, "role:manager");
    universe_add_attribute(u, "role:director");
    universe_add_attribute(u, "role:vp");
    universe_add_attribute(u, "role:ceo");
    universe_add_attribute(u, "project:alpha");
    universe_add_attribute(u, "project:beta");
    universe_add_attribute(u, "location:us-east");
    universe_add_attribute(u, "location:us-west");
    universe_add_attribute(u, "location:eu");
    return u;
}

/* ====== Bilinear Group ====== */

BilinearGroup* bilinear_group_create(int prime_bits) {
    BilinearGroup* bg = (BilinearGroup*)malloc(sizeof(BilinearGroup));
    assert(bg != NULL);
    bg->prime_bits = prime_bits;
    bg->small_exponent = 1;
    if (prime_bits <= 16) {
        bg->p = 65521;
        bg->g = 3;
        bg->g_target = 5;
    } else if (prime_bits <= 32) {
        bg->p = 2147483647LL;
        bg->g = 7;
        bg->g_target = 11;
    } else {
        bg->p = 2305843009213693951LL;
        bg->g = 37;
        bg->g_target = 41;
    }
    return bg;
}

BilinearGroup* bilinear_group_create_small(void) {
    return bilinear_group_create(16);
}

void bilinear_group_free(BilinearGroup* bg) {
    free(bg);
}

void bilinear_group_print(const BilinearGroup* bg) {
    printf("BilinearGroup: p=%lld (bits=%d), G1 gen=%lld, GT gen=%lld\n",
           bg->p, bg->prime_bits, bg->g, bg->g_target);
    printf("  Pairing e: G1 x G1 -> GT (bilinear, non-degenerate, computable)\n");
}

/* ====== Group Element ====== */

GroupElement* ge_create(long long value, long long modulus) {
    GroupElement* ge = (GroupElement*)malloc(sizeof(GroupElement));
    assert(ge != NULL);
    ge->value = ((value % modulus) + modulus) % modulus;
    ge->modulus = modulus;
    return ge;
}

GroupElement* ge_clone(const GroupElement* g) {
    return ge_create(g->value, g->modulus);
}

void ge_free(GroupElement* g) {
    free(g);
}

GroupElement* ge_add(const GroupElement* a, const GroupElement* b) {
    assert(a->modulus == b->modulus);
    return ge_create(mod_add(a->value, b->value, a->modulus), a->modulus);
}

GroupElement* ge_mul(const GroupElement* a, const GroupElement* b) {
    assert(a->modulus == b->modulus);
    return ge_create(mod_mul(a->value, b->value, a->modulus), a->modulus);
}

GroupElement* ge_pow(const GroupElement* base, long long exponent) {
    return ge_create(mod_pow(base->value, exponent, base->modulus), base->modulus);
}

GroupElement* ge_neg(const GroupElement* a) {
    return ge_create((a->modulus - a->value) % a->modulus, a->modulus);
}

int ge_equal(const GroupElement* a, const GroupElement* b) {
    return (a->modulus == b->modulus) && (a->value == b->value);
}

long long ge_modpow(long long base, long long exp, long long mod) {
    return mod_pow(base, exp, mod);
}

/* ====== Bilinear Pairing ====== */

long long bilinear_pairing(long long a_exp, long long b_exp,
                           const BilinearGroup* bg) {
    long long product = mod_mul(a_exp, b_exp, bg->p);
    return mod_pow(bg->g_target, product, bg->p);
}

long long bilinear_product_pairing(const long long* a_exps,
                                    const long long* b_exps,
                                    int n_pairs,
                                    const BilinearGroup* bg) {
    long long sum = 0;
    for (int i = 0; i < n_pairs; i++) {
        long long prod = mod_mul(a_exps[i], b_exps[i], bg->p);
        sum = mod_add(sum, prod, bg->p);
    }
    return mod_pow(bg->g_target, sum, bg->p);
}

/* ====== Hash Functions ====== */

static unsigned long abe_hash_djb2(const char* str) {
    unsigned long hash = 5381;
    int c;
    while ((c = *str++)) {
        hash = ((hash << 5) + hash) + c;
    }
    return hash;
}

long long hash_string_to_zp(const char* str, long long p) {
    unsigned long h = abe_hash_djb2(str);
    return (long long)(h % (unsigned long long)p);
}

long long hash_attribute_to_group(const char* attr_name, const BilinearGroup* bg) {
    long long exponent = hash_string_to_zp(attr_name, bg->p);
    return mod_pow(bg->g, exponent, bg->p);
}

/* ====== ABE Instance ====== */

ABEInstance* abe_instance_create(ABESchemeType type, BilinearGroup* bg,
                                  AttributeUniverse* universe) {
    ABEInstance* abe = (ABEInstance*)malloc(sizeof(ABEInstance));
    assert(abe != NULL);
    abe->scheme_type = type;
    abe->group = bg;
    abe->universe = universe;
    abe->alpha = 0;
    abe->beta = 0;
    abe->g_alpha = 0;
    abe->g_beta = 0;
    abe->h = 0;
    return abe;
}

void abe_instance_setup(ABEInstance* abe) {
    abe->alpha = (abe_rand_mod_p(abe->group->p) % (abe->group->p - 1)) + 1;
    abe->beta  = (abe_rand_mod_p(abe->group->p) % (abe->group->p - 1)) + 1;
    abe->g_alpha = mod_pow(abe->group->g, abe->alpha, abe->group->p);
    abe->g_beta  = mod_pow(abe->group->g, abe->beta, abe->group->p);
    abe->h = abe->g_beta;
}

void abe_instance_free(ABEInstance* abe) {
    free(abe);
}
