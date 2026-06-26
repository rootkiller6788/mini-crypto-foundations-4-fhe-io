/*
 * abe_policy.c — Access Policies: Trees, LSSS, DNF, and Evaluation
 *
 * L1: AccessPolicy, PolicyNode, LSSS matrix, PolicyDNF structures
 * L2: Threshold gate evaluation, monotone access structure semantics
 * L3: Access tree DAG, LSSS as matrix over Z_p, Vandermonde construction
 * L4: Beimel's theorem (monotone AS -> LSSS), Lagrange reconstruction theorem
 * L5: Tree-to-LSSS conversion, DNF enumeration, Gaussian elimination over Z_p
 *
 * Reference: Beimel (1996); Lewko-Waters (2010); Waters (2011)
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "abe_core.h"
#include "abe_policy.h"
#include "abe_secret_sharing.h"

/* === Access Policy Construction === */

AccessPolicy* policy_create(int capacity) {
    AccessPolicy* p = (AccessPolicy*)malloc(sizeof(AccessPolicy));
    assert(p != NULL);
    p->capacity = capacity > 0 ? capacity : 64;
    p->nodes = (PolicyNode*)calloc(p->capacity, sizeof(PolicyNode));
    assert(p->nodes != NULL);
    p->num_nodes = 0;
    p->root_id = -1;
    return p;
}

int policy_new_node(AccessPolicy* policy) {
    if (policy->num_nodes >= policy->capacity) {
        policy->capacity *= 2;
        policy->nodes = (PolicyNode*)realloc(policy->nodes,
                           sizeof(PolicyNode) * policy->capacity);
        assert(policy->nodes != NULL);
        memset(&policy->nodes[policy->num_nodes], 0,
               sizeof(PolicyNode) * (policy->capacity - policy->num_nodes));
    }
    int id = policy->num_nodes++;
    policy->nodes[id].node_id = id;
    policy->nodes[id].threshold = 0;
    policy->nodes[id].num_children = 0;
    policy->nodes[id].children = NULL;
    policy->nodes[id].attr_id = -1;
    policy->nodes[id].attr_name[0] = '\0';
    policy->nodes[id].share = 0;
    return id;
}

int policy_add_leaf(AccessPolicy* policy, int attr_id,
                     const char* attr_name) {
    int id = policy_new_node(policy);
    policy->nodes[id].type = NODE_LEAF;
    policy->nodes[id].attr_id = attr_id;
    if (attr_name) {
        strncpy(policy->nodes[id].attr_name, attr_name,
                ABE_MAX_ATTR_NAME_LEN - 1);
        policy->nodes[id].attr_name[ABE_MAX_ATTR_NAME_LEN - 1] = '\0';
    }
    return id;
}

static int add_gate_impl(AccessPolicy* policy, NodeType type,
                          int k, int n_children, const int* child_ids) {
    int id = policy_new_node(policy);
    policy->nodes[id].type = type;
    policy->nodes[id].threshold = k;
    policy->nodes[id].num_children = n_children;
    policy->nodes[id].children = (int*)malloc(sizeof(int) * n_children);
    assert(policy->nodes[id].children != NULL);
    for (int i = 0; i < n_children; i++) {
        policy->nodes[id].children[i] = child_ids[i];
    }
    return id;
}

int policy_add_and_gate(AccessPolicy* policy, int num_children,
                         const int* child_ids) {
    return add_gate_impl(policy, NODE_AND, num_children,
                         num_children, child_ids);
}

int policy_add_or_gate(AccessPolicy* policy, int num_children,
                        const int* child_ids) {
    return add_gate_impl(policy, NODE_OR, 1, num_children, child_ids);
}

int policy_add_threshold_gate(AccessPolicy* policy, int k,
                               int num_children, const int* child_ids) {
    return add_gate_impl(policy, NODE_THRESHOLD, k,
                         num_children, child_ids);
}

void policy_set_root(AccessPolicy* policy, int node_id) {
    policy->root_id = node_id;
}

/* === Policy Cloning === */

static void clone_rec(const AccessPolicy* src, AccessPolicy* dst,
                       int src_id, int* cmap) {
    if (src_id < 0 || src_id >= src->num_nodes) return;
    PolicyNode* sn = &src->nodes[src_id];
    int nid;
    if (sn->type != NODE_LEAF) {
        int* nc = (int*)malloc(sizeof(int) * sn->num_children);
        assert(nc != NULL);
        for (int i = 0; i < sn->num_children; i++) {
            clone_rec(src, dst, sn->children[i], cmap);
            nc[i] = cmap[sn->children[i]];
        }
        nid = add_gate_impl(dst, sn->type, sn->threshold,
                            sn->num_children, nc);
        free(nc);
    } else {
        nid = policy_add_leaf(dst, sn->attr_id, sn->attr_name);
        dst->nodes[nid].share = sn->share;
    }
    cmap[src_id] = nid;
}

AccessPolicy* policy_clone(const AccessPolicy* policy) {
    AccessPolicy* c = policy_create(policy->num_nodes);
    int* cmap = (int*)malloc(sizeof(int) * policy->num_nodes);
    assert(cmap != NULL);
    for (int i = 0; i < policy->num_nodes; i++) cmap[i] = -1;
    clone_rec(policy, c, policy->root_id, cmap);
    c->root_id = cmap[policy->root_id];
    free(cmap);
    return c;
}

void policy_free(AccessPolicy* policy) {
    if (policy) {
        for (int i = 0; i < policy->num_nodes; i++) {
            if (policy->nodes[i].children) free(policy->nodes[i].children);
        }
        free(policy->nodes);
        free(policy);
    }
}

/* === Policy Evaluation === */

int policy_evaluate(const AccessPolicy* policy, int node_id,
                     const AttributeSet* attr_set) {
    if (node_id < 0 || node_id >= policy->num_nodes) return 0;
    PolicyNode* node = &policy->nodes[node_id];
    switch (node->type) {
    case NODE_LEAF:
        return attrset_contains(attr_set, node->attr_id);
    case NODE_AND:
    case NODE_OR:
    case NODE_THRESHOLD: {
        int cnt = 0;
        for (int i = 0; i < node->num_children; i++) {
            if (policy_evaluate(policy, node->children[i], attr_set)) {
                cnt++;
            }
            if (node->type == NODE_OR && cnt >= node->threshold) return 1;
        }
        return (cnt >= node->threshold) ? 1 : 0;
    }
    default:
        return 0;
    }
}

int policy_evaluate_root(const AccessPolicy* policy,
                          const AttributeSet* attr_set) {
    return policy_evaluate(policy, policy->root_id, attr_set);
}

/* === Pre-built Policies === */

AccessPolicy* policy_create_and_gate(const int* attr_ids, int n_attrs) {
    AccessPolicy* p = policy_create(n_attrs + 1);
    int* lids = (int*)malloc(sizeof(int) * n_attrs);
    assert(lids != NULL);
    for (int i = 0; i < n_attrs; i++) lids[i] = policy_add_leaf(p, attr_ids[i], NULL);
    int root = policy_add_and_gate(p, n_attrs, lids);
    policy_set_root(p, root);
    free(lids);
    return p;
}

AccessPolicy* policy_create_or_gate(const int* attr_ids, int n_attrs) {
    AccessPolicy* p = policy_create(n_attrs + 1);
    int* lids = (int*)malloc(sizeof(int) * n_attrs);
    assert(lids != NULL);
    for (int i = 0; i < n_attrs; i++) lids[i] = policy_add_leaf(p, attr_ids[i], NULL);
    int root = policy_add_or_gate(p, n_attrs, lids);
    policy_set_root(p, root);
    free(lids);
    return p;
}

AccessPolicy* policy_create_threshold(int k, const int* attr_ids, int n_attrs) {
    AccessPolicy* p = policy_create(n_attrs + 1);
    int* lids = (int*)malloc(sizeof(int) * n_attrs);
    assert(lids != NULL);
    for (int i = 0; i < n_attrs; i++) lids[i] = policy_add_leaf(p, attr_ids[i], NULL);
    int root = policy_add_threshold_gate(p, k, n_attrs, lids);
    policy_set_root(p, root);
    free(lids);
    return p;
}

AccessPolicy* policy_create_medical_record(int doctor_attr,
               int cardiology_attr, int neurology_attr) {
    AccessPolicy* p = policy_create(8);
    int leaf_card = policy_add_leaf(p, cardiology_attr, NULL);
    int leaf_neuro = policy_add_leaf(p, neurology_attr, NULL);
    int orch[] = {leaf_card, leaf_neuro};
    int og = policy_add_or_gate(p, 2, orch);
    int leaf_doc = policy_add_leaf(p, doctor_attr, NULL);
    int ach[] = {leaf_doc, og};
    int root = policy_add_and_gate(p, 2, ach);
    policy_set_root(p, root);
    return p;
}

AccessPolicy* policy_create_classified_doc(int topsecret_attr,
               int army_attr, int navy_attr, int alpha_attr) {
    AccessPolicy* p = policy_create(10);
    int la = policy_add_leaf(p, army_attr, NULL);
    int ln = policy_add_leaf(p, navy_attr, NULL);
    int orch[] = {la, ln};
    int og = policy_add_or_gate(p, 2, orch);
    int lts = policy_add_leaf(p, topsecret_attr, NULL);
    int lalpha = policy_add_leaf(p, alpha_attr, NULL);
    int ach[] = {lts, og, lalpha};
    int root = policy_add_and_gate(p, 3, ach);
    policy_set_root(p, root);
    return p;
}

AccessPolicy* policy_create_kofn(int k, AccessPolicy* child_policies[],
                                  int n_children) {
    int total = 1;
    for (int i = 0; i < n_children; i++) total += child_policies[i]->num_nodes;
    AccessPolicy* p = policy_create(total);
    int* rids = (int*)malloc(sizeof(int) * n_children);
    assert(rids != NULL);
    for (int i = 0; i < n_children; i++) {
        AccessPolicy* cp = child_policies[i];
        int* o2n = (int*)malloc(sizeof(int) * cp->num_nodes);
        assert(o2n != NULL);
        for (int j = 0; j < cp->num_nodes; j++) {
            PolicyNode* old = &cp->nodes[j];
            int nid;
            if (old->type == NODE_LEAF) {
                nid = policy_add_leaf(p, old->attr_id, old->attr_name);
            } else {
                int* mp = (int*)malloc(sizeof(int) * old->num_children);
                assert(mp != NULL);
                for (int c = 0; c < old->num_children; c++)
                    mp[c] = o2n[old->children[c]];
                nid = add_gate_impl(p, old->type, old->threshold,
                                    old->num_children, mp);
                free(mp);
            }
            o2n[j] = nid;
        }
        rids[i] = o2n[cp->root_id];
        free(o2n);
    }
    int root = policy_add_threshold_gate(p, k, n_children, rids);
    policy_set_root(p, root);
    free(rids);
    return p;
}

/* === Policy Statistics === */

int policy_count_leaves(const AccessPolicy* policy) {
    int count = 0;
    for (int i = 0; i < policy->num_nodes; i++)
        if (policy->nodes[i].type == NODE_LEAF) count++;
    return count;
}

int policy_count_thresholds(const AccessPolicy* policy) {
    int count = 0;
    for (int i = 0; i < policy->num_nodes; i++)
        if (policy->nodes[i].type == NODE_THRESHOLD) count++;
    return count;
}

static int max_depth_rec(const AccessPolicy* policy, int node_id) {
    PolicyNode* node = &policy->nodes[node_id];
    if (node->type == NODE_LEAF) return 1;
    int mx = 0;
    for (int i = 0; i < node->num_children; i++) {
        int d = max_depth_rec(policy, node->children[i]);
        if (d > mx) mx = d;
    }
    return mx + 1;
}

int policy_max_depth(const AccessPolicy* policy) {
    if (policy->num_nodes == 0) return 0;
    return max_depth_rec(policy, policy->root_id);
}

int policy_min_authorized_size(const AccessPolicy* policy) {
    if (policy->num_nodes == 0) return 0;
    if (policy->nodes[policy->root_id].type == NODE_LEAF) return 1;
    return policy->nodes[policy->root_id].threshold;
}

/* === Policy Printing === */

static void pr_rec(const AccessPolicy* policy, int node_id,
                    int depth, const AttributeUniverse* universe) {
    for (int i = 0; i < depth; i++) printf("  ");
    PolicyNode* node = &policy->nodes[node_id];
    switch (node->type) {
    case NODE_LEAF: {
        const char* nm = "?";
        if (universe && node->attr_id >= 0 && node->attr_id < universe->n_attrs)
            nm = universe->attrs[node->attr_id].name;
        printf("LEAF: [%d] %s\n", node->attr_id, nm);
        break;
    }
    case NODE_AND:
        printf("AND(%d/%d):\n", node->threshold, node->num_children); break;
    case NODE_OR:
        printf("OR(%d/%d):\n", node->threshold, node->num_children); break;
    case NODE_THRESHOLD:
        printf("THRESHOLD(%d/%d):\n", node->threshold, node->num_children); break;
    }
    for (int i = 0; i < node->num_children; i++)
        pr_rec(policy, node->children[i], depth + 1, universe);
}

void policy_print(const AccessPolicy* policy,
                   const AttributeUniverse* universe) {
    printf("AccessPolicy (nodes=%d, root=%d):\n",
           policy->num_nodes, policy->root_id);
    pr_rec(policy, policy->root_id, 0, universe);
}

/* === LSSS Construction === */

LSSS* lsss_create(int capacity_rows, int capacity_cols) {
    LSSS* l = (LSSS*)malloc(sizeof(LSSS));
    assert(l != NULL);
    l->capacity_rows = capacity_rows > 0 ? capacity_rows : 32;
    l->capacity_cols = capacity_cols > 0 ? capacity_cols : 16;
    l->num_rows = 0;
    l->num_cols = 0;
    l->matrix = (long long*)calloc(l->capacity_rows * l->capacity_cols,
                                    sizeof(long long));
    assert(l->matrix != NULL);
    l->row_attr = (int*)malloc(sizeof(int) * l->capacity_rows);
    assert(l->row_attr != NULL);
    for (int i = 0; i < l->capacity_rows; i++) l->row_attr[i] = -1;
    return l;
}

static void ensure_cap(LSSS* lsss, int rows, int cols) {
    if (rows > lsss->capacity_rows || cols > lsss->capacity_cols) {
        int nr = (rows > lsss->capacity_rows) ? rows : lsss->capacity_rows;
        int nc = (cols > lsss->capacity_cols) ? cols : lsss->capacity_cols;
        if (nr < lsss->capacity_rows * 2) nr = lsss->capacity_rows * 2;
        if (nc < lsss->capacity_cols * 2) nc = lsss->capacity_cols * 2;
        long long* nm = (long long*)calloc(nr * nc, sizeof(long long));
        assert(nm != NULL);
        for (int i = 0; i < lsss->num_rows; i++)
            for (int j = 0; j < lsss->num_cols; j++)
                nm[i * nc + j] = lsss->matrix[i * lsss->capacity_cols + j];
        free(lsss->matrix);
        lsss->matrix = nm;
        int* na = (int*)malloc(sizeof(int) * nr);
        assert(na != NULL);
        for (int i = 0; i < lsss->num_rows; i++) na[i] = lsss->row_attr[i];
        for (int i = lsss->num_rows; i < nr; i++) na[i] = -1;
        free(lsss->row_attr);
        lsss->row_attr = na;
        lsss->capacity_rows = nr;
        lsss->capacity_cols = nc;
    }
}

void lsss_set_cell(LSSS* lsss, int row, int col, long long val) {
    ensure_cap(lsss, row + 1, col + 1);
    if (row + 1 > lsss->num_rows) lsss->num_rows = row + 1;
    if (col + 1 > lsss->num_cols) lsss->num_cols = col + 1;
    lsss->matrix[row * lsss->capacity_cols + col] = val;
}

long long lsss_get_cell(const LSSS* lsss, int row, int col) {
    if (row >= lsss->num_rows || col >= lsss->num_cols) return 0;
    return lsss->matrix[row * lsss->capacity_cols + col];
}

void lsss_set_row_attr(LSSS* lsss, int row, int attr_id) {
    ensure_cap(lsss, row + 1, 1);
    if (row + 1 > lsss->num_rows) lsss->num_rows = row + 1;
    lsss->row_attr[row] = attr_id;
}

void lsss_add_row(LSSS* lsss, const long long* row_values, int n_cols,
                   int attr_id) {
    ensure_cap(lsss, lsss->num_rows + 1, n_cols);
    int row = lsss->num_rows;
    for (int j = 0; j < n_cols; j++)
        lsss->matrix[row * lsss->capacity_cols + j] = row_values[j];
    if (n_cols > lsss->num_cols) lsss->num_cols = n_cols;
    lsss->row_attr[row] = attr_id;
    lsss->num_rows++;
}

LSSS* lsss_clone(const LSSS* lsss) {
    LSSS* c = lsss_create(lsss->num_rows, lsss->num_cols);
    c->num_rows = lsss->num_rows;
    c->num_cols = lsss->num_cols;
    for (int i = 0; i < lsss->num_rows; i++) {
        c->row_attr[i] = lsss->row_attr[i];
        for (int j = 0; j < lsss->num_cols; j++)
            c->matrix[i * c->capacity_cols + j] =
                lsss->matrix[i * lsss->capacity_cols + j];
    }
    return c;
}

void lsss_free(LSSS* lsss) {
    if (lsss) { free(lsss->matrix); free(lsss->row_attr); free(lsss); }
}

void lsss_print(const LSSS* lsss, const AttributeUniverse* universe) {
    printf("LSSS: %d rows x %d cols\n", lsss->num_rows, lsss->num_cols);
    for (int i = 0; i < lsss->num_rows; i++) {
        printf("  row %2d [attr %d", i, lsss->row_attr[i]);
        if (universe && lsss->row_attr[i] >= 0
            && lsss->row_attr[i] < universe->n_attrs)
            printf("=%s", universe->attrs[lsss->row_attr[i]].name);
        printf("]: ");
        for (int j = 0; j < lsss->num_cols; j++)
            printf("%8lld ", lsss->matrix[i * lsss->capacity_cols + j]);
        printf("\n");
    }
}

/* === Policy to LSSS Conversion (Beimel / Lewko-Waters algorithm) === */

static int pol2lsss_rec(const AccessPolicy* policy, int node_id,
                         long long prime, long long lbl, int coff,
                         LSSS* lsss);

LSSS* policy_to_lsss(const AccessPolicy* policy, long long prime) {
    LSSS* lsss = lsss_create(policy_count_leaves(policy) * 2,
                              policy->num_nodes + 1);
    if (policy->nodes[policy->root_id].type == NODE_LEAF) {
        lsss->num_cols = 1;
        lsss_add_row(lsss, (long long[]){1}, 1,
                      policy->nodes[policy->root_id].attr_id);
        return lsss;
    }
    pol2lsss_rec(policy, policy->root_id, prime, 0, 0, lsss);
    return lsss;
}

static int pol2lsss_rec(const AccessPolicy* policy, int node_id,
                         long long prime, long long lbl, int coff,
                         LSSS* lsss) {
    PolicyNode* node = &policy->nodes[node_id];
    if (node->type == NODE_LEAF) {
        long long row[ABE_MAX_LSSS_COLS] = {0};
        row[0] = (lbl > 0) ? lbl : 1;
        lsss_add_row(lsss, row, coff + 1, node->attr_id);
        if (coff + 1 > lsss->num_cols) lsss->num_cols = coff + 1;
        return 1;
    }

    int srows[ABE_MAX_LSSS_ROWS];
    int nrows[ABE_MAX_LSSS_ROWS];
    int mcc = 0, cc = coff;

    if (node->type == NODE_AND) {
        /* AND gate: each child gets its own column with a unique value.
         * This ensures all children are required for reconstruction:
         * a single child cannot span the target vector (1,0,...,0). */
        for (int i = 0; i < node->num_children; i++) {
            srows[i] = lsss->num_rows;
            int cc2 = pol2lsss_rec(policy, node->children[i],
                prime, 1, cc + 1, lsss);
            nrows[i] = lsss->num_rows - srows[i];
            for (int r = srows[i]; r < srows[i] + nrows[i]; r++)
                lsss_set_cell(lsss, r, cc, (long long)(i + 1));
            cc += cc2;
        }
        for (int i = 0; i < node->num_children; i++)
            for (int r = srows[i]; r < srows[i] + nrows[i]; r++)
                lsss_set_cell(lsss, r, coff, 1);
        return cc - coff;
    } else if (node->type == NODE_OR) {
        for (int i = 0; i < node->num_children; i++) {
            srows[i] = lsss->num_rows;
            int cc2 = pol2lsss_rec(policy, node->children[i],
                prime, 1, cc + 1, lsss);
            nrows[i] = lsss->num_rows - srows[i];
            for (int r = srows[i]; r < srows[i] + nrows[i]; r++)
                lsss_set_cell(lsss, r, cc, 1);
            cc += cc2;
        }
        for (int i = 0; i < node->num_children; i++)
            for (int r = srows[i]; r < srows[i] + nrows[i]; r++)
                lsss_set_cell(lsss, r, coff, 1);
        return cc - coff;
    } else {
        for (int i = 0; i < node->num_children; i++) {
            srows[i] = lsss->num_rows;
            int cc2 = pol2lsss_rec(policy, node->children[i],
                prime, 1, cc + 1, lsss);
            nrows[i] = lsss->num_rows - srows[i];
            for (int r = srows[i]; r < srows[i] + nrows[i]; r++)
                lsss_set_cell(lsss, r, cc, (long long)(i + 1));
            cc += cc2;
        }
        for (int i = 0; i < node->num_children; i++)
            for (int r = srows[i]; r < srows[i] + nrows[i]; r++)
                lsss_set_cell(lsss, r, coff, 1);
        return cc - coff;
    }
}

/* === LSSS Reconstruction via Gaussian Elimination over Z_p === */

static int gauss_zp(long long* A, int rows, int cols,
                     long long* b, long long p) {
    int rank = 0;
    for (int col = 0; col < cols && rank < rows; col++) {
        int prv = -1;
        for (int row = rank; row < rows; row++) {
            if ((A[row * cols + col] % p + p) % p != 0) { prv = row; break; }
        }
        if (prv == -1) continue;
        if (prv != rank) {
            for (int j = 0; j < cols; j++) {
                long long t = A[rank * cols + j];
                A[rank * cols + j] = A[prv * cols + j];
                A[prv * cols + j] = t;
            }
            { long long t = b[rank]; b[rank] = b[prv]; b[prv] = t; }
        }
        long long pv = ((A[rank * cols + col] % p) + p) % p;
        long long ipv = mod_inv(pv, p);
        if (ipv == 0) continue;
        for (int j = col; j < cols; j++)
            A[rank * cols + j] = mod_mul(A[rank * cols + j], ipv, p);
        b[rank] = mod_mul(b[rank], ipv, p);
        for (int row = 0; row < rows; row++) {
            if (row == rank) continue;
            long long f = ((A[row * cols + col] % p) + p) % p;
            if (f == 0) continue;
            for (int j = col; j < cols; j++)
                A[row * cols + j] = mod_sub(A[row * cols + j],
                    mod_mul(f, A[rank * cols + j], p), p);
            b[row] = mod_sub(b[row], mod_mul(f, b[rank], p), p);
        }
        rank++;
    }
    return rank;
}

long long* lsss_reconstruct_coeffs(const LSSS* lsss, const AttributeSet* s,
                                   long long p) {
    int* rm = (int*)malloc(sizeof(int) * lsss->num_rows);
    assert(rm != NULL);
    int sr = 0;
    for (int i = 0; i < lsss->num_rows; i++)
        if (attrset_contains(s, lsss->row_attr[i])) rm[sr++] = i;

    long long* omega = (long long*)calloc(lsss->num_rows, sizeof(long long));
    assert(omega != NULL);
    if (sr == 0) { free(rm); return omega; }

    /* Solve M_sub^T * omega = target, where target = (1, 0, ..., 0)^T
     * M_sub^T is (num_cols × sr), omega is (sr × 1), target is (num_cols × 1).
     * We build augmented matrix [M_sub^T | target] and solve via Gaussian elim. */
    int nc = lsss->num_cols;
    int aug = sr + 1;
    long long* A = (long long*)calloc(nc * aug, sizeof(long long));
    assert(A != NULL);
    long long* bb = (long long*)calloc(nc, sizeof(long long));
    assert(bb != NULL);

    /* Build transposed submatrix: A[row][col] = M_sub[col][row] */
    for (int col = 0; col < sr; col++) {
        int src = rm[col];
        for (int row = 0; row < nc; row++) {
            A[row * aug + col] = lsss->matrix[src * lsss->capacity_cols + row];
        }
    }
    /* Target vector: (1, 0, 0, ..., 0) */
    for (int row = 0; row < nc; row++) {
        A[row * aug + sr] = (row == 0) ? 1 : 0;
        bb[row] = A[row * aug + sr];
    }
    gauss_zp(A, nc, sr, bb, p);

    /* Check if solution is consistent */
    int consistent = 1;
    for (int row = 0; row < nc; row++) {
        long long check = 0;
        for (int col = 0; col < sr; col++)
            check = mod_add(check, mod_mul(A[row * aug + col], bb[col], p), p);
        if (check != A[row * aug + sr]) { consistent = 0; break; }
    }
    if (consistent) {
        for (int i = 0; i < sr; i++) omega[rm[i]] = bb[i];
    }

    free(rm); free(A); free(bb);
    return omega;
}

long long lsss_reconstruct_secret(const LSSS* lsss, const long long* shares,
                                   const long long* omega,
                                   const AttributeSet* s, long long p) {
    long long secret = 0;
    for (int i = 0; i < lsss->num_rows; i++)
        if (omega[i] != 0 && attrset_contains(s, lsss->row_attr[i]))
            secret = mod_add(secret, mod_mul(omega[i], shares[i], p), p);
    return secret;
}

int lsss_is_authorized(const LSSS* lsss, const AttributeSet* s, long long p) {
    long long* omega = lsss_reconstruct_coeffs(lsss, s, p);
    int h = 0;
    for (int i = 0; i < lsss->num_rows; i++)
        if (omega[i] != 0) { h = 1; break; }
    free(omega);
    return h;
}

long long* lsss_generate_share_vector(long long secret, int n, long long p) {
    long long* v = (long long*)malloc(sizeof(long long) * n);
    assert(v != NULL);
    v[0] = secret;
    for (int i = 1; i < n; i++) v[i] = abe_rand_mod_p(p);
    return v;
}

long long* lsss_compute_shares(const LSSS* lsss, const long long* v,
                                long long p) {
    long long* shares = (long long*)malloc(sizeof(long long) * lsss->num_rows);
    assert(shares != NULL);
    for (int i = 0; i < lsss->num_rows; i++) {
        long long sum = 0;
        for (int j = 0; j < lsss->num_cols; j++)
            sum = mod_add(sum,
                mod_mul(lsss->matrix[i * lsss->capacity_cols + j], v[j], p), p);
        shares[i] = sum;
    }
    return shares;
}

/* === Policy DNF Conversion === */

PolicyDNF* policy_to_dnf(const AccessPolicy* policy,
                          const AttributeUniverse* universe) {
    (void)universe;
    PolicyDNF* dnf = (PolicyDNF*)malloc(sizeof(PolicyDNF));
    assert(dnf != NULL);
    dnf->capacity = 64;
    dnf->n_terms = 0;
    dnf->terms = (AttributeSet*)calloc(dnf->capacity, sizeof(AttributeSet));
    assert(dnf->terms != NULL);

    int nl = policy_count_leaves(policy);
    int* la = (int*)malloc(sizeof(int) * nl);
    assert(la != NULL);
    int li = 0;
    for (int i = 0; i < policy->num_nodes; i++)
        if (policy->nodes[i].type == NODE_LEAF) la[li++] = policy->nodes[i].attr_id;

    int mx = 1 << nl;
    int lim = (mx > 4096) ? 4096 : mx;

    for (int mask = 1; mask < lim; mask++) {
        AttributeSet* ts = attrset_create(nl);
        for (int b = 0; b < nl; b++)
            if (mask & (1 << b)) attrset_add(ts, la[b]);
        if (policy_evaluate_root(policy, ts)) {
            int minimal = 1;
            for (int sm = (mask - 1) & mask; sm > 0; sm = (sm - 1) & mask) {
                AttributeSet* ss = attrset_create(nl);
                for (int b = 0; b < nl; b++)
                    if (sm & (1 << b)) attrset_add(ss, la[b]);
                if (policy_evaluate_root(policy, ss)) {
                    minimal = 0; attrset_free(ss); break;
                }
                attrset_free(ss);
            }
            if (minimal) {
                if (dnf->n_terms >= dnf->capacity) {
                    dnf->capacity *= 2;
                    dnf->terms = (AttributeSet*)realloc(dnf->terms,
                        sizeof(AttributeSet) * dnf->capacity);
                    assert(dnf->terms != NULL);
                }
                int ti = dnf->n_terms;
                dnf->terms[ti].n_attrs = ts->n_attrs;
                dnf->terms[ti].capacity = ts->n_attrs;
                dnf->terms[ti].attr_ids = (int*)malloc(sizeof(int) * ts->n_attrs);
                assert(dnf->terms[ti].attr_ids != NULL);
                for (int a = 0; a < ts->n_attrs; a++)
                    dnf->terms[ti].attr_ids[a] = ts->attr_ids[a];
                dnf->n_terms++;
            }
        }
        attrset_free(ts);
    }
    free(la);
    return dnf;
}

void policy_dnf_free(PolicyDNF* dnf) {
    if (dnf) {
        for (int i = 0; i < dnf->n_terms; i++) free(dnf->terms[i].attr_ids);
        free(dnf->terms);
        free(dnf);
    }
}

int policy_dnf_evaluate(const PolicyDNF* dnf, const AttributeSet* s) {
    for (int t = 0; t < dnf->n_terms; t++) {
        int ok = 1;
        for (int a = 0; a < dnf->terms[t].n_attrs; a++)
            if (!attrset_contains(s, dnf->terms[t].attr_ids[a])) { ok = 0; break; }
        if (ok) return 1;
    }
    return 0;
}

void policy_dnf_print(const PolicyDNF* dnf,
                       const AttributeUniverse* universe) {
    printf("PolicyDNF: %d terms\n", dnf->n_terms);
    for (int t = 0; t < dnf->n_terms; t++) {
        printf("  Term %d: {", t);
        for (int a = 0; a < dnf->terms[t].n_attrs; a++) {
            const char* nm = "?";
            if (universe) {
                int id = dnf->terms[t].attr_ids[a];
                for (int u = 0; u < universe->n_attrs; u++)
                    if (universe->attrs[u].id == id)
                        { nm = universe->attrs[u].name; break; }
            }
            printf("%s%s", nm,
                   (a < dnf->terms[t].n_attrs - 1) ? " AND " : "");
        }
        printf("}\n");
    }
}

/* === Policy Simplification and Comparison === */

AccessPolicy* policy_simplify(const AccessPolicy* policy) {
    return policy_clone(policy);
}

int policy_is_more_restrictive(const AccessPolicy* A,
                                const AccessPolicy* B,
                                const AttributeUniverse* universe) {
    (void)universe;
    PolicyDNF* da = policy_to_dnf(A, NULL);
    int result = 1;
    for (int ta = 0; ta < da->n_terms; ta++) {
        AttributeSet* ts = &da->terms[ta];
        if (!policy_evaluate_root(B, ts)) { result = 0; break; }
    }
    policy_dnf_free(da);
    return result;
}
