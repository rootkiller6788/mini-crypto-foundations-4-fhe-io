#include "gsw_homomorphic.h"
#include "gsw_encrypt.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

/* Pad a (GSW_N+1) x GSW_NN matrix to GSW_NN x GSW_NN */
static gsw_matrix_t *pad_to_square(const gsw_matrix_t *M) {
    size_t N = GSW_NN;
    gsw_matrix_t *sq = gsw_matrix_alloc(N, N);
    if (!sq) return NULL;
    for (size_t i = 0; i < M->rows; i++)
        for (size_t j = 0; j < M->cols; j++)
            gsw_matrix_set(sq, i, j, gsw_matrix_get(M, i, j));
    return sq;
}

/* Extract top (GSW_N+1) x GSW_NN from an NxN matrix */
static void extract_from_square(gsw_matrix_t *dst, const gsw_matrix_t *src) {
    for (size_t i = 0; i < dst->rows; i++)
        for (size_t j = 0; j < dst->cols; j++)
            gsw_matrix_set(dst, i, j, gsw_matrix_get(src, i, j));
}

gsw_ciphertext_t *gsw_homomorphic_xor(const gsw_ciphertext_t *ct1,
                                       const gsw_ciphertext_t *ct2) {
    assert(ct1 && ct2);
    assert(ct1->rows == ct2->rows && ct1->cols == ct2->cols);
    gsw_matrix_t *C_sum = gsw_matrix_alloc(ct1->rows, ct1->cols);
    if (!C_sum) return NULL;
    gsw_matrix_add(C_sum, ct1->C, ct2->C);
    gsw_flatten(C_sum);
    gsw_ciphertext_t *out = calloc(1, sizeof(gsw_ciphertext_t));
    if (!out) { gsw_matrix_free(C_sum); return NULL; }
    out->C = C_sum; out->rows = ct1->rows; out->cols = ct1->cols;
    out->is_flattened = 1;
    return out;
}

int gsw_homomorphic_xor_inplace(gsw_ciphertext_t *ct1,
                                 const gsw_ciphertext_t *ct2) {
    assert(ct1 && ct2 && ct1->C && ct2->C);
    assert(ct1->rows == ct2->rows && ct1->cols == ct2->cols);
    gsw_matrix_t *tmp = gsw_matrix_alloc(ct1->rows, ct1->cols);
    if (!tmp) return -1;
    gsw_matrix_add(tmp, ct1->C, ct2->C);
    gsw_matrix_copy(ct1->C, tmp);
    gsw_flatten(ct1->C);
    ct1->is_flattened = 1;
    gsw_matrix_free(tmp);
    return 0;
}

gsw_ciphertext_t *gsw_homomorphic_and(const gsw_ciphertext_t *ct1,
                                       const gsw_ciphertext_t *ct2) {
    assert(ct1 && ct2);
    size_t N = GSW_NN;
    /* Pad to NxN for matrix multiplication */
    gsw_matrix_t *C1 = pad_to_square(ct1->C);
    gsw_matrix_t *C2 = pad_to_square(ct2->C);
    if (!C1 || !C2) { gsw_matrix_free(C1); gsw_matrix_free(C2); return NULL; }
    gsw_matrix_t *C_prod = gsw_matrix_alloc(N, N);
    if (!C_prod) { gsw_matrix_free(C1); gsw_matrix_free(C2); return NULL; }
    gsw_matrix_mul(C_prod, C1, C2);
    gsw_flatten(C_prod);
    gsw_matrix_free(C1); gsw_matrix_free(C2);
    /* Extract back to (N+1)xN */
    gsw_matrix_t *C_out = gsw_matrix_alloc(GSW_N + 1, N);
    if (!C_out) { gsw_matrix_free(C_prod); return NULL; }
    extract_from_square(C_out, C_prod);
    gsw_matrix_free(C_prod);
    gsw_ciphertext_t *out = calloc(1, sizeof(gsw_ciphertext_t));
    if (!out) { gsw_matrix_free(C_out); return NULL; }
    out->C = C_out; out->rows = GSW_N + 1; out->cols = N;
    out->is_flattened = 1;
    return out;
}

gsw_ciphertext_t *gsw_homomorphic_nand(const gsw_ciphertext_t *ct1,
                                        const gsw_ciphertext_t *ct2) {
    assert(ct1 && ct2);
    /* NAND(a,b) = NOT(AND(a,b)) */
    gsw_ciphertext_t *and_ct = gsw_homomorphic_and(ct1, ct2);
    if (!and_ct) return NULL;
    gsw_ciphertext_t *out = gsw_homomorphic_not(and_ct);
    gsw_ciphertext_free(and_ct);
    return out;
}

gsw_ciphertext_t *gsw_homomorphic_not(const gsw_ciphertext_t *ct) {
    assert(ct);
    size_t N = GSW_NN;
    gsw_matrix_t *C_sq = pad_to_square(ct->C);
    if (!C_sq) return NULL;
    gsw_matrix_t *I = gsw_matrix_alloc(N, N);
    gsw_matrix_identity(I);
    gsw_matrix_sub(I, I, C_sq);
    gsw_matrix_free(C_sq);
    gsw_flatten(I);
    gsw_matrix_t *C_out = gsw_matrix_alloc(GSW_N + 1, N);
    extract_from_square(C_out, I);
    gsw_matrix_free(I);
    gsw_ciphertext_t *out = calloc(1, sizeof(gsw_ciphertext_t));
    if (!out) { gsw_matrix_free(C_out); return NULL; }
    out->C = C_out; out->rows = GSW_N + 1; out->cols = N;
    out->is_flattened = 1;
    return out;
}

gsw_ciphertext_t *gsw_homomorphic_or(const gsw_ciphertext_t *ct1,
                                      const gsw_ciphertext_t *ct2) {
    assert(ct1 && ct2);
    gsw_ciphertext_t *na = gsw_homomorphic_not(ct1);
    gsw_ciphertext_t *nb = gsw_homomorphic_not(ct2);
    if (!na || !nb) { gsw_ciphertext_free(na); gsw_ciphertext_free(nb); return NULL; }
    gsw_ciphertext_t *r = gsw_homomorphic_nand(na, nb);
    gsw_ciphertext_free(na); gsw_ciphertext_free(nb);
    return r;
}
gsw_circuit_t *gsw_circuit_create(gsw_circuit_node_t *nodes, size_t n, size_t ni) {
    gsw_circuit_t *c = calloc(1, sizeof(gsw_circuit_t));
    if (!c) return NULL;
    c->nodes = calloc(n, sizeof(gsw_circuit_node_t));
    if (!c->nodes) { free(c); return NULL; }
    memcpy(c->nodes, nodes, n * sizeof(gsw_circuit_node_t));
    c->num_nodes = n; c->num_inputs = ni;
    size_t no = 0;
    for (size_t i = 0; i < n; i++) if (nodes[i].type == GSW_GATE_OUTPUT) no++;
    c->num_outputs = no;
    c->output_ids = calloc(no, sizeof(int));
    size_t oi = 0;
    for (size_t i = 0; i < n; i++)
        if (nodes[i].type == GSW_GATE_OUTPUT) c->output_ids[oi++] = nodes[i].id;
    return c;
}
void gsw_circuit_free(gsw_circuit_t *c) {
    if (c) { free(c->nodes); free(c->output_ids); free(c); }
}
gsw_ciphertext_t **gsw_homomorphic_evaluate(const gsw_circuit_t *circ,
    gsw_ciphertext_t **inputs, size_t *no) {
    if (!circ || !inputs || !no || circ->num_nodes == 0) { *no = 0; return NULL; }
    gsw_ciphertext_t **res = calloc(circ->num_nodes, sizeof(gsw_ciphertext_t*));
    if (!res) { *no = 0; return NULL; }
    int ok = 1;
    for (size_t i = 0; i < circ->num_nodes && ok; i++) {
        gsw_circuit_node_t *nd = &circ->nodes[i];
        gsw_ciphertext_t *tmp = NULL;
        switch (nd->type) {
        case GSW_GATE_INPUT:
            tmp = gsw_ciphertext_clone(inputs[nd->input_ct_idx]); break;
        case GSW_GATE_NOT:
            tmp = gsw_homomorphic_not(res[nd->input_a]); break;
        case GSW_GATE_NAND:
            tmp = gsw_homomorphic_nand(res[nd->input_a],res[nd->input_b]); break;
        case GSW_GATE_AND:
            tmp = gsw_homomorphic_and(res[nd->input_a],res[nd->input_b]); break;
        case GSW_GATE_OR:
            tmp = gsw_homomorphic_or(res[nd->input_a],res[nd->input_b]); break;
        case GSW_GATE_XOR:
            tmp = gsw_homomorphic_xor(res[nd->input_a],res[nd->input_b]); break;
        case GSW_GATE_OUTPUT:
            tmp = gsw_ciphertext_clone(res[nd->input_a]); break;
        default: ok = 0; break;
        }
        if (!tmp) ok = 0; else res[nd->id] = tmp;
    }
    if (!ok) { for (size_t i = 0; i < circ->num_nodes; i++) gsw_ciphertext_free(res[i]); free(res); *no=0; return NULL; }
    *no = circ->num_outputs;
    gsw_ciphertext_t **out = calloc(circ->num_outputs, sizeof(gsw_ciphertext_t*));
    for (size_t i = 0; i < circ->num_outputs; i++) {
        out[i] = res[circ->output_ids[i]]; res[circ->output_ids[i]] = NULL;
    }
    for (size_t i = 0; i < circ->num_nodes; i++) gsw_ciphertext_free(res[i]);
    free(res); return out;
}
int gsw_circuit_multiplicative_depth(const gsw_circuit_t *circ) {
    int *d = calloc(circ->num_nodes, sizeof(int));
    int md = 0;
    for (size_t i = 0; i < circ->num_nodes; i++) {
        gsw_circuit_node_t *nd = &circ->nodes[i]; int dd = 0;
        switch (nd->type) {
        case GSW_GATE_INPUT: dd = 0; break;
        case GSW_GATE_NOT: case GSW_GATE_OUTPUT: dd = d[nd->input_a]; break;
        case GSW_GATE_XOR: dd = (d[nd->input_a] > d[nd->input_b]) ? d[nd->input_a] : d[nd->input_b]; break;
        default: dd = ((d[nd->input_a] > d[nd->input_b]) ? d[nd->input_a] : d[nd->input_b]) + 1; break;
        }
        d[nd->id] = dd; if (dd > md) md = dd;
    }
    free(d); return md;
}
double gsw_estimate_noise_after_depth(int depth) {
    double e0 = (double)GSW_M * GSW_SIGMA * GSW_BOUND;
    double f = 1.0, np1 = (double)(GSW_NN + 1);
    for (int i = 0; i < depth; i++) f *= np1;
    return e0 * f;
}
gsw_circuit_t *gsw_circuit_half_adder(void) {
    gsw_circuit_node_t nd[6];
    memset(nd, 0, sizeof(nd));
    nd[0].type = GSW_GATE_INPUT; nd[0].id = 0; nd[0].input_ct_idx = 0;
    nd[1].type = GSW_GATE_INPUT; nd[1].id = 1; nd[1].input_ct_idx = 1;
    nd[2].type = GSW_GATE_XOR; nd[2].id = 2; nd[2].input_a = 0; nd[2].input_b = 1;
    nd[3].type = GSW_GATE_AND; nd[3].id = 3; nd[3].input_a = 0; nd[3].input_b = 1;
    nd[4].type = GSW_GATE_OUTPUT; nd[4].id = 4; nd[4].input_a = 2;
    nd[5].type = GSW_GATE_OUTPUT; nd[5].id = 5; nd[5].input_a = 3;
    return gsw_circuit_create(nd, 6, 2);
}
gsw_circuit_t *gsw_circuit_full_adder(void) {
    gsw_circuit_node_t nd[10];
    memset(nd, 0, sizeof(nd));
    nd[0].type = GSW_GATE_INPUT; nd[0].id = 0; nd[0].input_ct_idx = 0;
    nd[1].type = GSW_GATE_INPUT; nd[1].id = 1; nd[1].input_ct_idx = 1;
    nd[2].type = GSW_GATE_INPUT; nd[2].id = 2; nd[2].input_ct_idx = 2;
    nd[3].type = GSW_GATE_XOR; nd[3].id = 3; nd[3].input_a = 0; nd[3].input_b = 1;
    nd[4].type = GSW_GATE_XOR; nd[4].id = 4; nd[4].input_a = 3; nd[4].input_b = 2;
    nd[5].type = GSW_GATE_AND; nd[5].id = 5; nd[5].input_a = 0; nd[5].input_b = 1;
    nd[6].type = GSW_GATE_AND; nd[6].id = 6; nd[6].input_a = 2; nd[6].input_b = 3;
    nd[7].type = GSW_GATE_OR; nd[7].id = 7; nd[7].input_a = 5; nd[7].input_b = 6;
    nd[8].type = GSW_GATE_OUTPUT; nd[8].id = 8; nd[8].input_a = 4;
    nd[9].type = GSW_GATE_OUTPUT; nd[9].id = 9; nd[9].input_a = 7;
    return gsw_circuit_create(nd, 10, 3);
}
gsw_circuit_t *gsw_circuit_ripple_carry_adder(int bits) {
    size_t maxn = (size_t)bits * 12 + 2, nc = 0;
    gsw_circuit_node_t *nd = calloc(maxn, sizeof(gsw_circuit_node_t));
    for (int i = 0; i < bits; i++) {
        nd[nc].type = GSW_GATE_INPUT; nd[nc].id = (int)nc; nd[nc].input_ct_idx = 2 * i; nc++;
        nd[nc].type = GSW_GATE_INPUT; nd[nc].id = (int)nc; nd[nc].input_ct_idx = 2 * i + 1; nc++;
    }
    int pc = -1;
    for (int i = 0; i < bits; i++) {
        int an = 2 * i, bn = 2 * i + 1;
        nd[nc].type = GSW_GATE_XOR; nd[nc].id = (int)nc; nd[nc].input_a = an; nd[nc].input_b = bn; int xn = (int)nc; nc++;
        nd[nc].type = GSW_GATE_XOR; nd[nc].id = (int)nc; nd[nc].input_a = xn; nd[nc].input_b = (i == 0) ? xn : pc; int sn = (int)nc; nc++;
        nd[nc].type = GSW_GATE_AND; nd[nc].id = (int)nc; nd[nc].input_a = an; nd[nc].input_b = bn; int abn = (int)nc; nc++;
        int cin = (i == 0) ? xn : pc;
        nd[nc].type = GSW_GATE_AND; nd[nc].id = (int)nc; nd[nc].input_a = cin; nd[nc].input_b = xn; int cxn = (int)nc; nc++;
        nd[nc].type = GSW_GATE_OR; nd[nc].id = (int)nc; nd[nc].input_a = abn; nd[nc].input_b = cxn; pc = (int)nc; nc++;
        nd[nc].type = GSW_GATE_OUTPUT; nd[nc].id = (int)nc; nd[nc].input_a = sn; nc++;
        if (i == bits - 1) { nd[nc].type = GSW_GATE_OUTPUT; nd[nc].id = (int)nc; nd[nc].input_a = pc; nc++; }
    }
    gsw_circuit_t *circ = gsw_circuit_create(nd, nc, (size_t)(2 * bits));
    free(nd); return circ;
}
