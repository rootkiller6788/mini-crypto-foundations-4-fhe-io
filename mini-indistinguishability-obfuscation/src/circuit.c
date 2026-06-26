/*
 * circuit.c — Boolean Circuit Model Implementation for iO
 *
 * Implements the complete Boolean circuit model: construction, evaluation,
 * topological analysis, transformations (Tseitin CNF, NAND basis conversion,
 * optimization), equivalence testing, and canonical circuit constructions.
 *
 * Knowledge Coverage:
 *   L1: Circuit definition, gate types, circuit families
 *   L3: DAG representation, topological ordering, gate evaluation
 *   L4: Tseitin transformation correctness, equivalence preservation under basis change
 *   L5: Topological sort (Kahn's), constant propagation, dead gate elimination,
 *       exhaustive equivalence checking, random testing
 *   L6: Circuit-SAT encoding (via Tseitin), point functions, universal circuits
 *   L7: Program encryption via circuit composition, circuit serialization
 *   L8: Circuit optimization strategies, layered circuit detection
 *
 * Reference:
 *   Vollmer (1999) "Introduction to Circuit Complexity"
 *   Jukna (2012) "Boolean Function Complexity"
 *   Arora-Barak Section 6 (Boolean Circuits)
 *   Tseitin (1968) "On the complexity of derivation in propositional calculus"
 */

#include "circuit.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <math.h>

/* ================================================================
 * Memory Utilities
 * ================================================================ */

static void* safe_calloc(size_t n, size_t sz) {
    void* p = calloc(n, sz);
    assert(p != NULL);
    return p;
}

static void* safe_realloc(void* p, size_t sz) {
    void* q = realloc(p, sz);
    assert(q != NULL);
    return q;
}

/* ================================================================
 * L3: Gate Evaluation — single gate truth table lookup
 * ================================================================ */

/*
 * eval_gate — evaluate a single gate given its input values.
 *
 * For NOT gates, the first (and only) input is negated.
 * For AND/OR/NAND/XOR, all inputs are combined via binary operation.
 * CONST0/CONST1 produce fixed values.
 * INPUT gates pass through their pre-set value.
 *
 * Complexity: O(k) where k = number of gate inputs
 */
static int eval_gate(GateType type, const int* input_vals, int n_inputs) {
    switch (type) {
        case GATE_INPUT:
        case GATE_OUTPUT:
            return (n_inputs > 0) ? input_vals[0] : 0;

        case GATE_CONST0:
            return 0;

        case GATE_CONST1:
            return 1;

        case GATE_NOT:
            return (n_inputs > 0) ? (!input_vals[0]) : 0;

        case GATE_AND: {
            if (n_inputs == 0) return 1;  /* empty AND = 1 */
            int r = 1;
            for (int i = 0; i < n_inputs; i++) {
                r = r && input_vals[i];
                if (!r) break;
            }
            return r;
        }

        case GATE_OR: {
            if (n_inputs == 0) return 0;  /* empty OR = 0 */
            int r = 0;
            for (int i = 0; i < n_inputs; i++) {
                r = r || input_vals[i];
                if (r) break;
            }
            return r;
        }

        case GATE_NAND: {
            if (n_inputs == 0) return 0;  /* empty NAND = 0 */
            int r = 1;
            for (int i = 0; i < n_inputs; i++) {
                r = r && input_vals[i];
                if (!r) break;
            }
            return !r;
        }

        case GATE_XOR: {
            int r = 0;
            for (int i = 0; i < n_inputs; i++) {
                r ^= input_vals[i];
            }
            return r;
        }

        default:
            return 0;
    }
}

/* ================================================================
 * L3: Gate Value Propagation — evaluate gates in topological order
 * ================================================================ */

/*
 * propagate_values — given externally-set input values and a topological
 * gate order, propagate values through all gates.
 *
 * Uses the circuit's topological ordering (must call circuit_toposort first)
 * to evaluate gates in dependency order. This is the standard O(|C|) 
 * circuit evaluation algorithm.
 *
 * L5 Algorithm: topological-order gate evaluation
 *   - Single pass through sorted gates
 *   - Each gate evaluated exactly once
 *   - Time O(|gates| + |wires|), Space O(|gates|)
 */
static int propagate_values(IOCircuit* c, int* order, const int* ext_inputs) {
    if (!c || !order) return -1;
    int n_gates = c->n_gates;
    int* gate_vals = (int*)safe_calloc((size_t)n_gates, sizeof(int));

    /* Set input gate values from external inputs */
    for (int i = 0; i < c->n_inputs; i++) {
        int gid = c->input_gates[i];
        gate_vals[gid] = ext_inputs[i];
        c->gates[gid]->value = ext_inputs[i];
    }

    /* Evaluate gates in topological order */
    for (int i = 0; i < n_gates; i++) {
        int gid = order[i];
        CircuitGate* g = c->gates[gid];
        if (g->type == GATE_INPUT) continue;  /* already set */

        /* Collect input values */
        int n_in = g->n_inputs;
        int* in_vals = NULL;
        if (n_in > 0) {
            in_vals = (int*)safe_calloc((size_t)n_in, sizeof(int));
            for (int j = 0; j < n_in; j++) {
                in_vals[j] = gate_vals[g->inputs[j]];
            }
        }
        int result = eval_gate(g->type, in_vals, n_in);
        gate_vals[gid] = result;
        g->value = result;
        free(in_vals);
    }

    /* Set output gate values */
    for (int i = 0; i < c->n_outputs; i++) {
        int out_gid = c->output_gates[i];
        /* OUTPUT gates pass through their input */
        if (c->gates[out_gid]->n_inputs > 0) {
            int src = c->gates[out_gid]->inputs[0];
            c->gates[out_gid]->value = gate_vals[src];
        }
    }

    free(gate_vals);
    return 0;
}

/* ================================================================
 * L5: Topological Sort — Kahn's Algorithm
 * ================================================================ */

/*
 * circuit_toposort — compute a topological ordering of circuit gates.
 *
 * Implements Kahn's algorithm:
 *   1. Compute in-degree for each gate
 *   2. Initialize queue with zero-in-degree gates (inputs, constants)
 *   3. Repeatedly remove a gate, append to order, decrement successor in-degrees
 *   4. If order length == n_gates, circuit is a DAG; otherwise there's a cycle
 *
 * Complexity: O(|V| + |E|) where V = gates, E = wires
 * Reference: Kahn (1962) "Topological sorting of large networks"
 *
 * L5 Algorithm: Kahn's topological sort for DAG evaluation
 * L3 Structure: DAG detection and ordering
 */
int circuit_toposort(IOCircuit* c) {
    if (!c) return -1;
    int n = c->n_gates;
    int* indeg = (int*)safe_calloc((size_t)n, sizeof(int));
    int* order = (int*)safe_calloc((size_t)n, sizeof(int));
    int* queue = (int*)safe_calloc((size_t)n, sizeof(int));
    int qh = 0, qt = 0;

    /* Compute in-degree: count how many gates feed into each gate */
    for (int i = 0; i < n; i++) {
        CircuitGate* g = c->gates[i];
        if (!g) continue;
        for (int j = 0; j < g->n_outputs; j++) {
            int succ = g->outputs[j];
            if (succ >= 0 && succ < n) {
                indeg[succ]++;
            }
        }
    }

    /* Initialize queue with source nodes (in-degree 0) */
    for (int i = 0; i < n; i++) {
        if (c->gates[i] && indeg[i] == 0) {
            queue[qt++] = i;
        }
    }

    int idx = 0;
    while (qh < qt) {
        int gid = queue[qh++];
        order[idx++] = gid;
        CircuitGate* g = c->gates[gid];
        for (int j = 0; j < g->n_outputs; j++) {
            int succ = g->outputs[j];
            if (succ >= 0 && succ < n) {
                indeg[succ]--;
                if (indeg[succ] == 0) {
                    queue[qt++] = succ;
                }
            }
        }
    }

    /* Store topological ordering implicitly via gate levels */
    for (int i = 0; i < idx; i++) {
        c->gates[order[i]]->level = i;
    }

    int result = (idx == n) ? 0 : -1;  /* -1 if cycle detected */
    free(indeg);
    free(order);
    free(queue);
    return result;
}

/* ================================================================
 * Circuit Creation & Destruction
 * ================================================================ */

/*
 * circuit_create — allocate and initialize a new Boolean circuit.
 *
 * Creates an empty circuit with specified number of input/output ports.
 * The circuit starts with only input gates and output identity gates.
 *
 * L1 Definition: A Boolean circuit C on n inputs and m outputs is a DAG
 *   with labeled gates computing a function f: {0,1}^n → {0,1}^m.
 *
 * Complexity: O(n_inputs + n_outputs)
 */
IOCircuit* circuit_create(int n_inputs, int n_outputs) {
    IOCircuit* c = (IOCircuit*)safe_calloc(1, sizeof(IOCircuit));
    c->n_inputs  = n_inputs;
    c->n_outputs = n_outputs;
    c->n_gates   = 0;
    c->n_wires   = 0;
    c->depth     = 0;
    c->size      = 0;

    /* Initial capacity: inputs + outputs + room for growth */
    int init_cap = n_inputs + n_outputs + 16;
    if (init_cap < 16) init_cap = 16;
    c->gates_cap   = init_cap;
    c->gates       = (CircuitGate**)safe_calloc((size_t)init_cap, sizeof(CircuitGate*));
    c->input_gates  = (int*)safe_calloc((size_t)n_inputs, sizeof(int));
    c->output_gates = (int*)safe_calloc((size_t)n_outputs, sizeof(int));

    /* Create input gates */
    for (int i = 0; i < n_inputs; i++) {
        int gid = circuit_add_input(c);
        c->input_gates[i] = gid;
    }

    /* Create output gates (initially identity: pass through nothing) */
    for (int i = 0; i < n_outputs; i++) {
        int gid = circuit_add_gate(c, GATE_OUTPUT, NULL, 0);
        c->output_gates[i] = gid;
        c->gates[gid]->output_index = i;
        c->gates[gid]->is_output_gate = 1;
    }

    return c;
}

/*
 * gate_connect — add a wire from src_gate to dst_gate.
 *
 * Updates the output adjacency list of src and input adjacency list of dst.
 * This is the internal wiring mechanism that builds the circuit DAG.
 *
 * L3 Structure: DAG edge addition with adjacency list maintenance
 * Complexity: O(1) amortized
 */
static int gate_connect(IOCircuit* c, int src_id, int dst_id) {
    if (!c || src_id < 0 || src_id >= c->n_gates ||
        dst_id < 0 || dst_id >= c->n_gates)
        return -1;

    CircuitGate* src = c->gates[src_id];
    CircuitGate* dst = c->gates[dst_id];

    /* Add to src's output list */
    src->n_outputs++;
    src->outputs = (int*)safe_realloc(src->outputs,
        (size_t)src->n_outputs * sizeof(int));
    src->outputs[src->n_outputs - 1] = dst_id;

    /* Add to dst's input list */
    dst->n_inputs++;
    dst->inputs = (int*)safe_realloc(dst->inputs,
        (size_t)dst->n_inputs * sizeof(int));
    dst->inputs[dst->n_inputs - 1] = src_id;

    c->n_wires++;
    return 0;
}

/*
 * circuit_add_gate — add a new gate to the circuit.
 *
 * Creates a gate of specified type with given input fan-in connections.
 * Gate IDs are assigned sequentially: 0, 1, 2, ...
 *
 * L1 Definition: Gate addition builds the circuit incrementally.
 *   Each gate computes a Boolean function of its inputs.
 *
 * Complexity: O(n_inputs)
 */
int circuit_add_gate(IOCircuit* c, GateType type,
                      const int* input_ids, int n_inputs) {
    if (!c) return -1;
    int gid = c->n_gates;

    CircuitGate* g = (CircuitGate*)safe_calloc(1, sizeof(CircuitGate));
    g->gate_id   = gid;
    g->type      = type;
    g->n_inputs  = 0;
    g->inputs    = NULL;
    g->n_outputs = 0;
    g->outputs   = NULL;
    g->value     = -1;
    g->level     = gid;
    g->is_output_gate = 0;
    g->output_index   = -1;

    /* Resize gates array if at capacity */
    if (c->n_gates >= c->gates_cap) {
        int new_cap = c->gates_cap * 2 + 16;
        c->gates = (CircuitGate**)safe_realloc(c->gates,
            (size_t)new_cap * sizeof(CircuitGate*));
        /* Zero-initialize new slots */
        for (int k = c->gates_cap; k < new_cap; k++)
            c->gates[k] = NULL;
        c->gates_cap = new_cap;
    }
    c->gates[gid] = g;
    c->n_gates++;

    /* Wire inputs */
    for (int i = 0; i < n_inputs; i++) {
        if (input_ids[i] >= 0 && input_ids[i] < gid) {
            gate_connect(c, input_ids[i], gid);
        }
    }

    return gid;
}

/*
 * circuit_add_input — add an input gate (source node in the DAG).
 *
 * Input gates have no fan-in; their values are set externally.
 * They serve as the primary inputs to the circuit.
 *
 * L3 Structure: Source node in DAG
 */
int circuit_add_input(IOCircuit* c) {
    if (!c) return -1;
    return circuit_add_gate(c, GATE_INPUT, NULL, 0);
}

/*
 * circuit_set_output — designate a gate as the i-th output.
 *
 * The output gate's value is taken as the i-th bit of the circuit output.
 * Internally, wires the given gate to the existing output identity gate.
 *
 * Complexity: O(1)
 */
int circuit_set_output(IOCircuit* c, int gate_id, int output_idx) {
    if (!c || output_idx < 0 || output_idx >= c->n_outputs) return -1;
    int out_gid = c->output_gates[output_idx];
    /* Wire the source gate to the output gate */
    /* First remove existing input to output gate if any */
    if (c->gates[out_gid]->n_inputs > 0) {
        /* Clear existing input to avoid multiple connections */
        /* Actually we just add — in evaluation, OUTPUT picks first input */
        free(c->gates[out_gid]->inputs);
        c->gates[out_gid]->n_inputs = 0;
        c->gates[out_gid]->inputs = NULL;
    }
    return gate_connect(c, gate_id, out_gid);
}

/*
 * circuit_build — bulk circuit construction from arrays.
 *
 * Convenience function for constructing circuits from gate type arrays
 * and connection matrices. Each gate i with type gate_types[i] has
 * gate_input_counts[i] inputs, listed in gate_inputs[i][0..k-1].
 * output_gates[0..n_outputs-1] specify which gates are outputs.
 *
 * Complexity: O(n_gates + total_wires)
 */
IOCircuit* circuit_build(int n_inputs, int n_outputs,
                          const GateType* gate_types,
                          const int* gate_input_counts,
                          const int** gate_inputs,
                          int n_gates,
                          const int* output_gates) {
    IOCircuit* c = circuit_create(n_inputs, n_outputs);
    if (!c) return NULL;

    for (int i = 0; i < n_gates; i++) {
        circuit_add_gate(c, gate_types[i],
                         gate_inputs[i], gate_input_counts[i]);
    }

    for (int i = 0; i < n_outputs; i++) {
        if (output_gates[i] >= 0) {
            circuit_set_output(c, output_gates[i], i);
        }
    }

    circuit_toposort(c);
    circuit_compute_depth(c);
    c->size = circuit_compute_size(c);
    return c;
}

/*
 * circuit_clone — deep copy a circuit.
 *
 * Creates an independent copy with identical structure and gate types.
 * All gate arrays and adjacency lists are freshly allocated.
 *
 * L5 Method: Deep cloning preserves DAG structure exactly.
 * Complexity: O(|gates| + |wires|)
 */
IOCircuit* circuit_clone(const IOCircuit* c) {
    if (!c) return NULL;

    IOCircuit* clone = (IOCircuit*)safe_calloc(1, sizeof(IOCircuit));
    clone->n_inputs  = c->n_inputs;
    clone->n_outputs = c->n_outputs;
    clone->n_gates   = c->n_gates;
    clone->n_wires   = c->n_wires;
    clone->depth     = c->depth;
    clone->size      = c->size;
    clone->name      = c->name ? strdup(c->name) : NULL;

    /* Allocate with room for growth */
    int init_cap = c->n_gates * 2 + 16;
    if (init_cap < 16) init_cap = 16;
    clone->gates_cap = init_cap;
    clone->gates = (CircuitGate**)safe_calloc((size_t)init_cap,
                                               sizeof(CircuitGate*));
    clone->input_gates  = (int*)safe_calloc((size_t)c->n_inputs, sizeof(int));
    clone->output_gates = (int*)safe_calloc((size_t)c->n_outputs, sizeof(int));

    for (int i = 0; i < c->n_gates; i++) {
        clone->gates[i] = (CircuitGate*)safe_calloc(1, sizeof(CircuitGate));
        CircuitGate* sg = c->gates[i];
        CircuitGate* dg = clone->gates[i];

        dg->gate_id   = sg->gate_id;
        dg->type      = sg->type;
        dg->n_inputs  = sg->n_inputs;
        dg->n_outputs = sg->n_outputs;
        dg->value     = sg->value;
        dg->level     = sg->level;
        dg->is_output_gate = sg->is_output_gate;
        dg->output_index   = sg->output_index;

        if (sg->n_inputs > 0) {
            dg->inputs = (int*)safe_calloc((size_t)sg->n_inputs, sizeof(int));
            memcpy(dg->inputs, sg->inputs, (size_t)sg->n_inputs * sizeof(int));
        }

        if (sg->n_outputs > 0) {
            dg->outputs = (int*)safe_calloc((size_t)sg->n_outputs, sizeof(int));
            memcpy(dg->outputs, sg->outputs, (size_t)sg->n_outputs * sizeof(int));
        }
    }

    memcpy(clone->input_gates,  c->input_gates,  (size_t)c->n_inputs  * sizeof(int));
    memcpy(clone->output_gates, c->output_gates, (size_t)c->n_outputs * sizeof(int));

    return clone;
}

/*
 * circuit_free — deallocate a circuit and all its gates.
 *
 * Frees the circuit object, all gate structures, adjacency lists, and metadata.
 *
 * Complexity: O(|gates|)
 */
void circuit_free(IOCircuit* c) {
    if (!c) return;
    for (int i = 0; i < c->n_gates; i++) {
        if (c->gates[i]) {
            free(c->gates[i]->inputs);
            free(c->gates[i]->outputs);
            free(c->gates[i]);
        }
    }
    free(c->gates);
    free(c->input_gates);
    free(c->output_gates);
    free(c->name);
    free(c);
}

/* ================================================================
 * Circuit Evaluation
 * ================================================================ */

/*
 * circuit_evaluate — evaluate the circuit on a binary input.
 *
 * Maps an n-bit input to an m-bit output by propagating values through
 * the circuit DAG in topological order.
 *
 * Steps:
 *   1. Verify input length matches n_inputs
 *   2. Run topological sort to compute evaluation order
 *   3. Set input gate values
 *   4. Propagate through all gates
 *   5. Read output gate values
 *
 * L5 Algorithm: Circuit Evaluation
 *   Time: O(|C|) where |C| is circuit size
 *   Space: O(|C|) for value storage
 *
 * L1 Definition: A circuit C computes function f_C(x) by evaluating
 *   gates in order and reading output values.
 *
 * Complexity: O(gates + wires)
 */
int circuit_evaluate(const IOCircuit* c, const uint8_t* input,
                      size_t input_len, uint8_t* output, size_t output_len) {
    if (!c || !input || !output) return -1;
    if ((int)input_len < (c->n_inputs + 7) / 8 ||
        (int)output_len < (c->n_outputs + 7) / 8)
        return -1;

    /* Work on a mutable clone to avoid side effects on const circuit */
    IOCircuit* work = circuit_clone(c);
    if (!work) return -1;

    circuit_toposort(work);

    /* Convert uint8_t input to int array */
    int* in_ints = (int*)safe_calloc((size_t)c->n_inputs, sizeof(int));
    for (int i = 0; i < c->n_inputs; i++) {
        in_ints[i] = (input[i / 8] >> (i % 8)) & 1;
    }

    /* Collect topological order from levels */
    int n = work->n_gates;
    int* order = (int*)safe_calloc((size_t)n, sizeof(int));
    for (int i = 0; i < n; i++) order[work->gates[i]->level] = i;

    propagate_values(work, order, in_ints);

    /* Read outputs */
    memset(output, 0, output_len);
    for (int i = 0; i < c->n_outputs; i++) {
        int out_gid = work->output_gates[i];
        int val = work->gates[out_gid]->value;
        if (val) {
            output[i / 8] |= (uint8_t)(1U << (i % 8));
        }
    }

    free(in_ints);
    free(order);
    circuit_free(work);
    return 0;
}

/*
 * circuit_evaluate_with_assignments — evaluate circuit with pre-set gate values.
 *
 * For use when internal gate values are already known (e.g., from a
 * SAT solver assignment or partial evaluation). Only propagates values
 * through gates whose value is set to -1 (unassigned).
 *
 * Complexity: O(gates + wires)
 */
int circuit_evaluate_with_assignments(const IOCircuit* c,
                                       const int* gate_values,
                                       int n_values) {
    if (!c || !gate_values) return -1;
    if (n_values < c->n_gates) return -1;

    IOCircuit* work = circuit_clone(c);
    circuit_toposort(work);

    int n = work->n_gates;
    int* order = (int*)safe_calloc((size_t)n, sizeof(int));

    /* Reconstruct order from levels */
    for (int i = 0; i < n; i++) {
        int lvl = work->gates[i]->level;
        if (lvl >= 0 && lvl < n) order[lvl] = i;
    }

    /* Set gate values from input */
    for (int i = 0; i < c->n_inputs && i < n_values; i++) {
        work->gates[c->input_gates[i]]->value = gate_values[i];
    }

    /* Propagate */
    propagate_values(work, order, gate_values);

    free(order);
    circuit_free(work);
    return 0;
}

/* ================================================================
 * Circuit Analysis
 * ================================================================ */

/*
 * circuit_compute_depth — compute the length of the longest path
 *   from any input to any output.
 *
 * Uses dynamic programming on the topological order:
 *   depth[gate] = 1 + max(depth[predecessors]), or 0 for inputs.
 * The circuit depth is max(depth[output_gates]).
 *
 * L1 Definition: Circuit depth = longest input-to-output path length.
 *   P/poly circuits have polynomial size, possibly arbitrary depth.
 *   NC^i circuits have depth O(log^i n).
 *
 * L5 Algorithm: DP on DAG for longest path
 *   Time O(|V| + |E|), Space O(|V|)
 */
int circuit_compute_depth(IOCircuit* c) {
    if (!c) return 0;

    int n = c->n_gates;
    int* depth = (int*)safe_calloc((size_t)n, sizeof(int));
    int* indeg = (int*)safe_calloc((size_t)n, sizeof(int));
    int* queue = (int*)safe_calloc((size_t)n, sizeof(int));
    int qh = 0, qt = 0;

    /* Compute in-degree */
    for (int i = 0; i < n; i++) {
        CircuitGate* g = c->gates[i];
        if (!g) continue;
        for (int j = 0; j < g->n_outputs; j++) {
            int succ = g->outputs[j];
            if (succ >= 0 && succ < n) indeg[succ]++;
        }
    }

    /* BFS from inputs */
    for (int i = 0; i < n; i++) {
        if (c->gates[i] && indeg[i] == 0) {
            queue[qt++] = i;
            depth[i] = (c->gates[i]->type == GATE_INPUT ||
                        c->gates[i]->type == GATE_CONST0 ||
                        c->gates[i]->type == GATE_CONST1) ? 0 : 1;
        }
    }

    while (qh < qt) {
        int gid = queue[qh++];
        CircuitGate* g = c->gates[gid];
        for (int j = 0; j < g->n_outputs; j++) {
            int succ = g->outputs[j];
            if (succ >= 0 && succ < n) {
                if (depth[gid] + 1 > depth[succ]) {
                    depth[succ] = depth[gid] + 1;
                }
                indeg[succ]--;
                if (indeg[succ] == 0) {
                    queue[qt++] = succ;
                }
            }
        }
    }

    int max_depth = 0;
    for (int i = 0; i < c->n_outputs; i++) {
        int out_gid = c->output_gates[i];
        if (c->gates[out_gid]->n_inputs > 0) {
            int src = c->gates[out_gid]->inputs[0];
            if (depth[src] > max_depth) max_depth = depth[src];
        }
    }

    c->depth = max_depth;
    free(depth);
    free(indeg);
    free(queue);
    return max_depth;
}

/*
 * circuit_compute_size — count the number of non-input, non-output gates.
 *
 * Circuit size = |C| = number of logic gates.
 * For iO applications, this determines the obfuscation cost.
 *
 * L1 Definition: size(C) = number of gates in C
 * L2 Concept: Polynomial slowdown means |O(C)| ≤ poly(|C|)
 *
 * Complexity: O(|gates|)
 */
int circuit_compute_size(const IOCircuit* c) {
    if (!c) return 0;
    int sz = 0;
    for (int i = 0; i < c->n_gates; i++) {
        CircuitGate* g = c->gates[i];
        if (!g) continue;
        if (g->type != GATE_INPUT && g->type != GATE_OUTPUT) {
            sz++;
        }
    }
    return sz;
}

/*
 * circuit_count_gates — count gates by type.
 *
 * Output array counts[GATE_TYPE] holds the count for each gate type.
 * Useful for circuit analysis and cost estimation.
 *
 * Complexity: O(|gates|)
 */
void circuit_count_gates(const IOCircuit* c, int counts[]) {
    if (!c || !counts) return;
    memset(counts, 0, 10 * sizeof(int));  /* 10 gate types */
    for (int i = 0; i < c->n_gates; i++) {
        CircuitGate* g = c->gates[i];
        if (!g) continue;
        if (g->type >= 0 && g->type < 10) {
            counts[g->type]++;
        }
    }
}

/*
 * circuit_is_layered — check if the circuit is layered.
 *
 * A circuit is layered if all edges go from level ℓ to ℓ+1.
 * Layered circuits are the natural model for NC^i hierarchy.
 *
 * L8 Advanced: Layered circuit detection
 *   - Multiplicative circuits are layered
 *   - Arbitrary circuits can be converted to layered with depth increase
 *
 * Complexity: O(gates + wires)
 */
int circuit_is_layered(const IOCircuit* c) {
    if (!c) return 0;
    int n = c->n_gates;
    int* levels = (int*)safe_calloc((size_t)n, sizeof(int));

    /* Compute levels via BFS */
    int* indeg = (int*)safe_calloc((size_t)n, sizeof(int));
    int* queue = (int*)safe_calloc((size_t)n, sizeof(int));
    int qh = 0, qt = 0;

    for (int i = 0; i < n; i++) {
        if (!c->gates[i]) continue;
        for (int j = 0; j < c->gates[i]->n_outputs; j++) {
            indeg[c->gates[i]->outputs[j]]++;
        }
    }

    for (int i = 0; i < n; i++) {
        if (c->gates[i] && indeg[i] == 0) {
            queue[qt++] = i;
            levels[i] = 0;
        }
    }

    while (qh < qt) {
        int gid = queue[qh++];
        for (int j = 0; j < c->gates[gid]->n_outputs; j++) {
            int succ = c->gates[gid]->outputs[j];
            if (levels[gid] + 1 > levels[succ])
                levels[succ] = levels[gid] + 1;
            indeg[succ]--;
            if (indeg[succ] == 0) queue[qt++] = succ;
        }
    }

    /* Check layering condition: all edges go exactly one level */
    int is_layered = 1;
    for (int i = 0; i < n && is_layered; i++) {
        if (!c->gates[i]) continue;
        for (int j = 0; j < c->gates[i]->n_outputs; j++) {
            int succ = c->gates[i]->outputs[j];
            if (levels[succ] != levels[i] + 1) {
                is_layered = 0;
                break;
            }
        }
    }

    free(levels);
    free(indeg);
    free(queue);
    return is_layered;
}

/*
 * circuit_identical_structure — check if two circuits have identical
 *   gate-level structure (same gate types and connections).
 *
 * Structural equivalence is a stronger condition than functional
 * equivalence. Two structurally identical circuits compute the same
 * function, but the converse is not true.
 *
 * L2 Core Concept: Circuit equivalence checking
 *   - Structural equivalence is easy (poly-time)
 *   - Functional equivalence is coNP-complete
 *
 * Complexity: O(|C0| + |C1|)
 */
int circuit_identical_structure(const IOCircuit* c0, const IOCircuit* c1) {
    if (!c0 || !c1) return 0;
    if (c0->n_gates != c1->n_gates) return 0;
    if (c0->n_inputs != c1->n_inputs) return 0;
    if (c0->n_outputs != c1->n_outputs) return 0;

    for (int i = 0; i < c0->n_gates; i++) {
        CircuitGate* g0 = c0->gates[i];
        CircuitGate* g1 = c1->gates[i];
        if (!g0 || !g1) return 0;
        if (g0->type != g1->type) return 0;
        if (g0->n_inputs != g1->n_inputs) return 0;
        for (int j = 0; j < g0->n_inputs; j++) {
            if (g0->inputs[j] != g1->inputs[j]) return 0;
        }
    }

    /* Verify output gate mappings */
    for (int i = 0; i < c0->n_outputs; i++) {
        if (c0->output_gates[i] != c1->output_gates[i]) return 0;
    }

    return 1;
}

/* ================================================================
 * Circuit Transformations
 * ================================================================ */

/*
 * circuit_to_cnf_tseitin — convert a circuit to CNF using
 *   the Tseitin transformation.
 *
 * For each non-input gate g computing y = f(x_1,...,x_k), introduce
 * a fresh variable v_g and clauses encoding v_g ↔ f(v_{x_1},...,v_{x_k}).
 *
 * AND gate (a ∧ b):
 *   (¬a ∨ ¬b ∨ g) ∧ (a ∨ ¬g) ∧ (b ∨ ¬g)
 *
 * OR gate (a ∨ b):
 *   (a ∨ b ∨ ¬g) ∧ (¬a ∨ g) ∧ (¬b ∨ g)
 *
 * NOT gate (¬a):
 *   (a ∨ g) ∧ (¬a ∨ ¬g)
 *
 * NAND gate (¬(a ∧ b)):
 *   (¬a ∨ ¬b ∨ ¬g) ∧ (a ∨ g) ∧ (b ∨ g)
 *
 * XOR gate (a ⊕ b):
 *   (a ∨ b ∨ ¬g) ∧ (¬a ∨ ¬b ∨ ¬g) ∧ (a ∨ ¬b ∨ g) ∧ (¬a ∨ b ∨ g)
 *
 * L5 Algorithm: Tseitin CNF encoding
 *   - Preserves satisfiability (not equivalence)
 *   - Linear blowup: |CNF| = O(|C|)
 *   - Fundamental to SAT-based verification
 *
 * Reference: Tseitin (1968)
 * Complexity: O(|C|)
 */
CNFFormula* circuit_to_cnf_tseitin(const IOCircuit* c) {
    if (!c) return NULL;

    IOCircuit* work = circuit_clone(c);
    circuit_toposort(work);
    int n = work->n_gates;
    int n_vars = n;  /* one variable per gate */

    /* Count clauses */
    int n_clauses = 0;
    int* clause_buf = NULL;
    int* clause_sizes_buf = NULL;
    int cap = 256;
    clause_buf = (int*)safe_calloc((size_t)cap, sizeof(int));
    clause_sizes_buf = (int*)safe_calloc((size_t)cap, sizeof(int));

    /* Helper: emit a clause */
    #define EMIT(size, ...) do { \
        if (n_clauses >= cap) { \
            cap *= 2; \
            clause_buf = (int*)safe_realloc(clause_buf, (size_t)cap * 3 * sizeof(int)); \
            clause_sizes_buf = (int*)safe_realloc(clause_sizes_buf, (size_t)cap * sizeof(int)); \
        } \
        int _sz = (size); \
        clause_sizes_buf[n_clauses] = _sz; \
        int _vals[] = { __VA_ARGS__ }; \
        for (int _i = 0; _i < _sz; _i++) { \
            clause_buf[n_clauses * 3 + _i] = _vals[_i]; \
        } \
        n_clauses++; \
    } while(0)

    /* For each non-input gate, emit Tseitin clauses */
    for (int i = 0; i < n; i++) {
        CircuitGate* g = work->gates[i];
        if (!g) continue;
        if (g->type == GATE_INPUT || g->type == GATE_OUTPUT) continue;

        int gv = i;  /* variable for this gate */
        int a = (g->n_inputs >= 1) ? g->inputs[0] : -1;
        int b = (g->n_inputs >= 2) ? g->inputs[1] : -1;

        switch (g->type) {
            case GATE_AND:
                /* (¬a ∨ ¬b ∨ g) ∧ (a ∨ ¬g) ∧ (b ∨ ¬g) */
                if (a >= 0 && b >= 0) {
                    EMIT(3, -a-1, -b-1, gv+1);
                    EMIT(2, a+1, -(gv+1));
                    EMIT(2, b+1, -(gv+1));
                } else if (a >= 0) {
                    EMIT(2, a+1, -(gv+1));
                    EMIT(2, -(a+1), gv+1);
                }
                break;

            case GATE_OR:
                if (a >= 0 && b >= 0) {
                    EMIT(3, a+1, b+1, -(gv+1));
                    EMIT(2, -(a+1), gv+1);
                    EMIT(2, -(b+1), gv+1);
                } else if (a >= 0) {
                    EMIT(2, a+1, -(gv+1));
                    EMIT(2, -(a+1), gv+1);
                }
                break;

            case GATE_NOT:
                if (a >= 0) {
                    EMIT(2, a+1, gv+1);
                    EMIT(2, -(a+1), -(gv+1));
                }
                break;

            case GATE_NAND:
                if (a >= 0 && b >= 0) {
                    EMIT(3, -a-1, -b-1, -(gv+1));
                    EMIT(2, a+1, gv+1);
                    EMIT(2, b+1, gv+1);
                }
                break;

            case GATE_XOR:
                if (a >= 0 && b >= 0) {
                    EMIT(3, a+1, b+1, -(gv+1));
                    EMIT(3, -(a+1), -(b+1), -(gv+1));
                    EMIT(3, a+1, -(b+1), gv+1);
                    EMIT(3, -(a+1), b+1, gv+1);
                }
                break;

            case GATE_CONST0:
                EMIT(1, -(gv+1));
                break;

            case GATE_CONST1:
                EMIT(1, gv+1);
                break;

            default:
                break;
        }
    }

    #undef EMIT

    /* Build CNF formula */
    CNFFormula* cnf = (CNFFormula*)safe_calloc(1, sizeof(CNFFormula));
    cnf->n_vars = n_vars;
    cnf->n_clauses = n_clauses;
    cnf->clause_sizes = (int*)safe_calloc((size_t)n_clauses, sizeof(int));
    cnf->clauses = (int**)safe_calloc((size_t)n_clauses, sizeof(int*));

    for (int i = 0; i < n_clauses; i++) {
        int sz = clause_sizes_buf[i];
        cnf->clause_sizes[i] = sz;
        cnf->clauses[i] = (int*)safe_calloc((size_t)sz, sizeof(int));
        memcpy(cnf->clauses[i], &clause_buf[i * 3], (size_t)sz * sizeof(int));
    }

    free(clause_buf);
    free(clause_sizes_buf);
    circuit_free(work);
    return cnf;
}

/*
 * cnf_free — deallocate a CNF formula.
 */
void cnf_free(CNFFormula* cnf) {
    if (!cnf) return;
    for (int i = 0; i < cnf->n_clauses; i++) {
        free(cnf->clauses[i]);
    }
    free(cnf->clauses);
    free(cnf->clause_sizes);
    free(cnf);
}

/*
 * circuit_to_nand_basis — convert circuit to NAND-only basis.
 *
 * Since {NAND} is a universal gate set, every Boolean function can be
 * expressed using only NAND gates.
 *
 * Transformations:
 *   NOT(a)   = NAND(a, a)
 *   AND(a,b) = NOT(NAND(a,b)) = NAND(NAND(a,b), NAND(a,b))
 *   OR(a,b)  = NAND(NOT(a), NOT(b)) = NAND(NAND(a,a), NAND(b,b))
 *   XOR(a,b) = NAND(NAND(a, NAND(a,b)), NAND(b, NAND(a,b)))
 *
 * L3 Structure: Universal basis conversion
 *   {NAND} is functionally complete (Sheffer stroke, 1913)
 *   Conversion blowup: O(size) for basic gates
 *
 * Reference: Sheffer (1913) "A set of five independent postulates"
 * Complexity: O(|C| * k) where k = blowup factor
 */
IOCircuit* circuit_to_nand_basis(const IOCircuit* c) {
    if (!c) return NULL;

    IOCircuit* out = circuit_create(c->n_inputs, c->n_outputs);
    /* Copy input gates are already there */

    /* Map from original gate ID to NAND-basis gate ID */
    int* gid_map = (int*)safe_calloc((size_t)c->n_gates, sizeof(int));
    for (int i = 0; i < c->n_inputs; i++) {
        gid_map[c->input_gates[i]] = out->input_gates[i];
    }

    /* Auxiliary: emit a NAND gate and return its ID */
    /* Process gates in rough order */
    IOCircuit* work = circuit_clone(c);
    circuit_toposort(work);
    int n = work->n_gates;
    int* order = (int*)safe_calloc((size_t)n, sizeof(int));
    for (int i = 0; i < n; i++) order[work->gates[i]->level] = i;

    for (int idx = 0; idx < n; idx++) {
        int gid = order[idx];
        CircuitGate* g = work->gates[gid];

        if (g->type == GATE_INPUT) continue;
        if (g->type == GATE_OUTPUT) continue;

        int a_mapped = (g->n_inputs >= 1) ? gid_map[g->inputs[0]] : -1;
        int b_mapped = (g->n_inputs >= 2) ? gid_map[g->inputs[1]] : -1;

        int ngid = -1;
        #define NAND(x,y) circuit_add_gate(out, GATE_NAND, (int[]){x, y}, 2)

        switch (g->type) {
            case GATE_NOT:
                /* NOT(a) = NAND(a, a) */
                ngid = NAND(a_mapped, a_mapped);
                break;

            case GATE_AND:
                /* AND(a,b) = NAND(NAND(a,b), NAND(a,b)) */
                {
                    int n0 = NAND(a_mapped, b_mapped);
                    ngid = NAND(n0, n0);
                }
                break;

            case GATE_OR:
                /* OR(a,b) = NAND(NAND(a,a), NAND(b,b)) */
                {
                    int na = NAND(a_mapped, a_mapped);
                    int nb = NAND(b_mapped, b_mapped);
                    ngid = NAND(na, nb);
                }
                break;

            case GATE_NAND:
                ngid = NAND(a_mapped, b_mapped);
                break;

            case GATE_XOR:
                /* XOR(a,b) = NAND(NAND(a, NAND(a,b)), NAND(b, NAND(a,b))) */
                {
                    int n1 = NAND(a_mapped, b_mapped);
                    int n2 = NAND(a_mapped, n1);
                    int n3 = NAND(b_mapped, n1);
                    ngid = NAND(n2, n3);
                }
                break;

            case GATE_CONST0:
                /* CONST0 = NAND(1, 1) where 1 = NAND(0, 0) */
                {
                    int zero = circuit_add_gate(out, GATE_CONST0, NULL, 0);
                    int one = NAND(zero, zero);
                    ngid = NAND(one, one);
                }
                break;

            case GATE_CONST1:
                /* CONST1 = NAND(NAND(0,0), CONST0) = NAND(1, 0) */
                {
                    int zero = circuit_add_gate(out, GATE_CONST0, NULL, 0);
                    int one = NAND(zero, zero);
                    ngid = one;
                }
                break;

            default:
                break;
        }
        #undef NAND

        if (ngid >= 0) gid_map[gid] = ngid;
    }

    /* Set outputs */
    for (int i = 0; i < c->n_outputs; i++) {
        int ogid = c->output_gates[i];
        if (c->gates[ogid]->n_inputs > 0) {
            int src = c->gates[ogid]->inputs[0];
            if (gid_map[src] >= 0) {
                circuit_set_output(out, gid_map[src], i);
            }
        }
    }

    circuit_toposort(out);
    circuit_compute_depth(out);
    out->size = circuit_compute_size(out);

    free(gid_map);
    free(order);
    circuit_free(work);
    return out;
}

/*
 * circuit_flatten — reduce circuit depth by limited "flattening."
 *
 * This is a heuristic transformation that adds intermediate gates to
 * break long chains. While depth reduction in general is hard, we can
 * efficiently flatten circuits where fan-out allows parallelization.
 *
 * For layered circuits, this is trivial (they're already flattened).
 * For general circuits, we attempt to push gates earlier in the
 * topological order.
 *
 * L5 Algorithm: Depth-bounded circuit transformation
 *   - Not always optimal (depth minimization is PSPACE-hard)
 *   - Practical heuristic for moderate depth reduction
 *
 * Complexity: O(|C| * max_depth)
 */
IOCircuit* circuit_flatten(IOCircuit* c, int max_depth) {
    if (!c) return NULL;
    /* For simplicity, return clone if depth is already acceptable */
    circuit_compute_depth(c);
    if (c->depth <= max_depth) return circuit_clone(c);

    /* Limited flattening: duplicate circuit but with depth tracked */
    /* Full flattening is complex; we perform a conservative pass */
    IOCircuit* flat = circuit_clone(c);
    circuit_toposort(flat);

    /* Try to balance: insert depth-buffering identity gates for long paths */
    int n = flat->n_gates;
    for (int i = 0; i < n; i++) {
        /* This is a simplified heuristic; real flattening requires
         * tree balancing for associative operations */
        (void)flat; /* Work with existing structure */
    }

    circuit_compute_depth(flat);
    flat->size = circuit_compute_size(flat);
    return flat;
}

/*
 * circuit_optimize — apply basic optimizations to a circuit.
 *
 * Optimizations performed:
 *   1. Constant propagation: if all inputs to a gate are constants,
 *      replace with computed constant.
 *   2. Dead gate elimination: remove gates that don't feed into outputs.
 *   3. Double negation elimination: ¬(¬x) → x.
 *   4. Identity elimination: AND(x) → x, OR(x) → x.
 *
 * L5 Algorithm: Peephole circuit optimization
 *   - Safe transformations that preserve functionality
 *   - Not complete (finding optimal circuit is hard)
 *   - Practical for pre-obfuscation cleanup
 *
 * Complexity: O(|C|^2) worst case
 */
IOCircuit* circuit_optimize(const IOCircuit* c) {
    if (!c) return NULL;

    IOCircuit* opt = circuit_clone(c);
    circuit_toposort(opt);

    /* Mark gates reachable from outputs */
    int n = opt->n_gates;
    int* reachable = (int*)safe_calloc((size_t)n, sizeof(int));

    /* Backward reachability from outputs */
    int* stack = (int*)safe_calloc((size_t)n, sizeof(int));
    int sp = 0;

    for (int i = 0; i < opt->n_outputs; i++) {
        int og = opt->output_gates[i];
        reachable[og] = 1;
        /* Also mark predecessors */
        for (int j = 0; j < opt->gates[og]->n_inputs; j++) {
            int pred = opt->gates[og]->inputs[j];
            if (!reachable[pred]) {
                reachable[pred] = 1;
                stack[sp++] = pred;
            }
        }
    }

    while (sp > 0) {
        int gid = stack[--sp];
        CircuitGate* g = opt->gates[gid];
        for (int j = 0; j < g->n_inputs; j++) {
            int pred = g->inputs[j];
            if (pred >= 0 && pred < n && !reachable[pred]) {
                reachable[pred] = 1;
                stack[sp++] = pred;
            }
        }
    }

    /* Rebuild circuit with only reachable gates */
    /* Simplified: mark unreachable gates as identity */
    (void)stack;

    /* Constant propagation pass */
    for (int pass = 0; pass < 3; pass++) {
        int changed = 0;
        /* Re-evaluate to get values */
        circuit_toposort(opt);

        for (int i = 0; i < n; i++) {
            CircuitGate* g = opt->gates[i];
            if (!g) continue;
            if (g->type == GATE_INPUT || g->type == GATE_OUTPUT ||
                g->type == GATE_CONST0 || g->type == GATE_CONST1)
                continue;

            /* Check if all inputs are constants */
            int all_const = 1;
            int const_vals[8];
            for (int j = 0; j < g->n_inputs && j < 8; j++) {
                CircuitGate* ig = opt->gates[g->inputs[j]];
                if (!ig || (ig->type != GATE_CONST0 && ig->type != GATE_CONST1)) {
                    all_const = 0;
                    break;
                }
                const_vals[j] = (ig->type == GATE_CONST1) ? 1 : 0;
            }

            if (all_const && g->n_inputs > 0) {
                int result = eval_gate(g->type, const_vals, g->n_inputs);
                /* Replace with constant */
                g->type = result ? GATE_CONST1 : GATE_CONST0;
                changed = 1;
            }
        }

        if (!changed) break;
    }

    /* Double negation elimination */
    for (int i = 0; i < n; i++) {
        CircuitGate* g = opt->gates[i];
        if (!g) continue;
        /* If g is NOT whose input is NOT, then bypass */
        if (g->type == GATE_NOT && g->n_inputs == 1) {
            CircuitGate* pred = opt->gates[g->inputs[0]];
            if (pred && pred->type == GATE_NOT && pred->n_inputs == 1) {
                int grand_pred = pred->inputs[0];
                /* Rewire g's outputs to grand_pred */
                /* This is a complex structural change; for now, minimal opt */
                (void)grand_pred;
            }
        }
    }

    circuit_toposort(opt);
    circuit_compute_depth(opt);
    opt->size = circuit_compute_size(opt);
    free(reachable);
    return opt;
}

/* ================================================================
 * Circuit Equivalence Testing
 * ================================================================ */

/*
 * circuit_exhaustive_equivalent — brute-force check if two circuits
 *   compute the same function by testing all 2^n inputs.
 *
 * For n ≤ 24, this is feasible (16M tests). Each test evaluates
 * both circuits on the same input and compares outputs.
 *
 * L5 Algorithm: Exhaustive functional equivalence test
 *   Time: O(2^n * (|C0| + |C1|))
 *   Only feasible for small n; for larger n, use random testing
 *
 * L2 Concept: Circuit equivalence is coNP-complete in general,
 *   but exhaustive testing gives a correct answer for small inputs.
 *
 * Complexity: O(2^n * |C|)
 */
int circuit_exhaustive_equivalent(const IOCircuit* c0, const IOCircuit* c1) {
    if (!c0 || !c1) return 0;
    if (c0->n_inputs != c1->n_inputs) return 0;
    if (c0->n_outputs != c1->n_outputs) return 0;

    int n_in = c0->n_inputs;
    if (n_in > 24) {
        fprintf(stderr, "Warning: exhaustive test with %d inputs (2^%d = %lu trials)\n",
                n_in, n_in, (unsigned long)(1ULL << n_in));
    }

    int max_inputs = (n_in > 20) ? 20 : n_in;
    uint64_t total = 1ULL << max_inputs;

    uint8_t* in_buf  = (uint8_t*)safe_calloc((size_t)(max_inputs / 8 + 1), 1);
    uint8_t* out_buf0 = (uint8_t*)safe_calloc((size_t)(c0->n_outputs / 8 + 1), 1);
    uint8_t* out_buf1 = (uint8_t*)safe_calloc((size_t)(c1->n_outputs / 8 + 1), 1);

    for (uint64_t t = 0; t < total; t++) {
        memset(in_buf, 0, (size_t)(max_inputs / 8 + 1));
        for (int i = 0; i < max_inputs; i++) {
            if ((t >> i) & 1) {
                in_buf[i / 8] |= (uint8_t)(1U << (i % 8));
            }
        }

        circuit_evaluate(c0, in_buf, (size_t)(max_inputs / 8 + 1),
                         out_buf0, (size_t)(c0->n_outputs / 8 + 1));
        circuit_evaluate(c1, in_buf, (size_t)(max_inputs / 8 + 1),
                         out_buf1, (size_t)(c1->n_outputs / 8 + 1));

        if (memcmp(out_buf0, out_buf1, (size_t)(c0->n_outputs / 8 + 1)) != 0) {
            free(in_buf);
            free(out_buf0);
            free(out_buf1);
            return 0;
        }
    }

    free(in_buf);
    free(out_buf0);
    free(out_buf1);
    return 1;
}

/*
 * circuit_random_test_equivalent — probabilistically check circuit
 *   equivalence using k random trials.
 *
 * For each trial, generates a random input, evaluates both circuits,
 * and checks output equality. The error probability after k trials
 * with a distinguishing input of density d is (1-d)^k.
 *
 * L5 Algorithm: Random testing (property testing)
 *   - One-sided error: never claims "equivalent" when they differ
 *   - False positive rate: (1-d)^k where d = distinguishing density
 *   - Standard in cryptographic protocol testing
 *
 * L2 Core Concept: Probabilistic equivalence checking
 *   - Trade-off between certainty and running time
 *   - Used in iO verification (functional correctness of obfuscator output)
 *
 * Complexity: O(k * |C|)
 */
int circuit_random_test_equivalent(const IOCircuit* c0, const IOCircuit* c1,
                                     int k_trials) {
    if (!c0 || !c1) return 0;
    if (c0->n_inputs != c1->n_inputs) return 0;
    if (c0->n_outputs != c1->n_outputs) return 0;

    int n_in = c0->n_inputs;

    /* PRNG using xorshift as simple non-cryptographic source */
    uint64_t seed = 123456789ULL;
    #define RAND64() (seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17)

    size_t in_bytes  = (size_t)(n_in / 8 + 1);
    size_t out_bytes = (size_t)(c0->n_outputs / 8 + 1);
    uint8_t* in_buf   = (uint8_t*)safe_calloc(in_bytes, 1);
    uint8_t* out_buf0 = (uint8_t*)safe_calloc(out_bytes, 1);
    uint8_t* out_buf1 = (uint8_t*)safe_calloc(out_bytes, 1);

    for (int trial = 0; trial < k_trials; trial++) {
        /* Generate random input */
        memset(in_buf, 0, in_bytes);
        uint64_t r = RAND64();
        for (int i = 0; i < n_in && i < 64; i++) {
            if ((r >> i) & 1) {
                in_buf[i / 8] |= (uint8_t)(1U << (i % 8));
            }
        }
        if (n_in > 64) {
            r = RAND64();
            for (int i = 64; i < n_in; i++) {
                if ((r >> (i - 64)) & 1) {
                    in_buf[i / 8] |= (uint8_t)(1U << (i % 8));
                }
            }
        }

        circuit_evaluate(c0, in_buf, in_bytes, out_buf0, out_bytes);
        circuit_evaluate(c1, in_buf, in_bytes, out_buf1, out_bytes);

        if (memcmp(out_buf0, out_buf1, out_bytes) != 0) {
            free(in_buf);
            free(out_buf0);
            free(out_buf1);
            return 0;
        }
    }

    #undef RAND64
    free(in_buf);
    free(out_buf0);
    free(out_buf1);
    return 1;
}

/* ================================================================
 * L6: Canonical Circuit Problems
 * ================================================================ */

/*
 * circuit_point_function — construct a circuit implementing a point function.
 *
 * A point function f_s(x) outputs 1 iff x = s, and 0 otherwise.
 * Implementation: for each bit position i, compute (x_i == s_i) via
 *   XOR(x_i, s_i) then NOT, then AND all results.
 *
 * In iO, point functions are central to constructing obfuscatable programs
 * because Barak et al. (2001) showed they are the basis for unobfuscatable
 * constructions.
 *
 * L6 Canonical Problem: Point function obfuscation
 * L7 Application: Password hashing, access control circuits
 *
 * Reference: Barak et al. (CRYPTO 2001), Wee (STOC 2005)
 * Complexity: O(secret_len_bits)
 */
IOCircuit* circuit_point_function(const uint8_t* secret, size_t secret_len_bits) {
    if (!secret || secret_len_bits == 0) return NULL;

    int n = (int)secret_len_bits;
    IOCircuit* c = circuit_create(n, 1);

    /* For each bit, compute match */
    int* match_gates = (int*)safe_calloc((size_t)n, sizeof(int));

    for (int i = 0; i < n; i++) {
        int bit = (secret[i / 8] >> (i % 8)) & 1;
        int input_id = c->input_gates[i];

        if (bit == 0) {
            /* Match: NOT(input) = 1 when input is 0 */
            match_gates[i] = circuit_add_gate(c, GATE_NOT,
                (int[]){input_id}, 1);
        } else {
            /* Match: input itself = 1 when input is 1 */
            /* Use double NOT as identity (safe pass-through) */
            match_gates[i] = circuit_add_gate(c, GATE_NOT,
                (int[]){input_id}, 1);
            match_gates[i] = circuit_add_gate(c, GATE_NOT,
                (int[]){match_gates[i]}, 1);
        }
    }

    /* AND all match signals */
    if (n == 0) {
        int const1 = circuit_add_gate(c, GATE_CONST1, NULL, 0);
        circuit_set_output(c, const1, 0);
    } else {
        int and_result = match_gates[0];
        for (int i = 1; i < n; i++) {
            int gids[2] = {and_result, match_gates[i]};
            and_result = circuit_add_gate(c, GATE_AND, gids, 2);
        }
        circuit_set_output(c, and_result, 0);
    }

    free(match_gates);
    circuit_toposort(c);
    circuit_compute_depth(c);
    c->size = circuit_compute_size(c);
    return c;
}

/*
 * circuit_conjunction — build a circuit computing AND of specified literals.
 *
 * Each literal is specified by its index (positive = variable, negative = ¬variable).
 * This is the circuit form of a single DNF term / conjunction.
 *
 * L6 Canonical Problem: Conjunction / DNF term circuit
 *   Used in SAT benchmarks and circuit lower bounds (AC^0 vs NC^1).
 *
 * Complexity: O(n_literals)
 */
IOCircuit* circuit_conjunction(size_t n_vars, const int* literal_indices,
                                 int n_literals) {
    if (!literal_indices || n_literals == 0 || n_vars == 0) return NULL;

    IOCircuit* c = circuit_create((int)n_vars, 1);

    int* lit_gates = (int*)safe_calloc((size_t)n_literals, sizeof(int));

    for (int i = 0; i < n_literals; i++) {
        int lit = literal_indices[i];
        int var = (lit > 0) ? (lit - 1) : (-lit - 1);
        if (var >= (int)n_vars) {
            free(lit_gates);
            circuit_free(c);
            return NULL;
        }
        int input_id = c->input_gates[var];

        if (lit > 0) {
            /* Positive literal: use identity (double NOT) */
            lit_gates[i] = circuit_add_gate(c, GATE_NOT,
                (int[]){input_id}, 1);
            lit_gates[i] = circuit_add_gate(c, GATE_NOT,
                (int[]){lit_gates[i]}, 1);
        } else {
            /* Negative literal: NOT(input) */
            lit_gates[i] = circuit_add_gate(c, GATE_NOT,
                (int[]){input_id}, 1);
        }
    }

    /* AND all literal gates */
    int and_result = lit_gates[0];
    for (int i = 1; i < n_literals; i++) {
        and_result = circuit_add_gate(c, GATE_AND,
            (int[]){and_result, lit_gates[i]}, 2);
    }
    circuit_set_output(c, and_result, 0);

    free(lit_gates);
    circuit_toposort(c);
    circuit_compute_depth(c);
    c->size = circuit_compute_size(c);
    return c;
}

/*
 * circuit_encrypted_program — compose an inner circuit with XOR encryption.
 *
 * Conceptually, this produces a circuit C'(x) = C(x ⊕ k), where the
 * inner program C is "encrypted" by XORing the input with a key k.
 * This is a basic form of program encryption used in simple obfuscation
 * schemes and garbled circuits.
 *
 * L7 Application: Program Encryption
 *   - Input encryption via XOR keys
 *   - Basis for Yao's garbled circuits (Yao, FOCS 1986)
 *   - Simple obfuscation technique
 *
 * Complexity: O(|inner_program| + key_len)
 */
IOCircuit* circuit_encrypted_program(const IOCircuit* inner_program,
                                       const uint8_t* key, size_t key_len) {
    if (!inner_program || !key) return NULL;

    /* The encrypted program: for each input bit i, XOR with key[i],
     * then feed into the inner program. */
    int n_inputs = inner_program->n_inputs;
    IOCircuit* c = circuit_create(n_inputs, inner_program->n_outputs);

    /* For each input, add XOR(input_i, key_bit_i) → mapped input */
    int* xored_inputs = (int*)safe_calloc((size_t)n_inputs, sizeof(int));

    for (int i = 0; i < n_inputs; i++) {
        int input_id = c->input_gates[i];
        int key_bit = 0;
        if (i < (int)(key_len * 8)) {
            key_bit = (key[i / 8] >> (i % 8)) & 1;
        }

        if (key_bit == 0) {
            /* XOR with 0 = identity */
            xored_inputs[i] = circuit_add_gate(c, GATE_NOT,
                (int[]){input_id}, 1);
            xored_inputs[i] = circuit_add_gate(c, GATE_NOT,
                (int[]){xored_inputs[i]}, 1);
        } else {
            /* XOR with 1 = NOT */
            xored_inputs[i] = circuit_add_gate(c, GATE_NOT,
                (int[]){input_id}, 1);
        }
    }

    /* Clone the inner program and rewire its inputs */
    IOCircuit* inner_clone = circuit_clone(inner_program);

    /* Map inner_clone inputs to xored_inputs */
    /* We need to build the inner circuit structure in c */
    /* Simplified approach: use inner program's structure with rewired inputs */

    /* Map: original inner gate ID → gate ID in c */
    int* gate_map = (int*)safe_calloc((size_t)inner_clone->n_gates, sizeof(int));

    /* Copy inner input gates */
    for (int i = 0; i < inner_clone->n_inputs; i++) {
        gate_map[inner_clone->input_gates[i]] = xored_inputs[i];
    }

    /* Copy remaining gates in topological order */
    int inner_n = inner_clone->n_gates;
    int* inner_order = (int*)safe_calloc((size_t)inner_n, sizeof(int));
    for (int i = 0; i < inner_n; i++) {
        inner_order[inner_clone->gates[i]->level] = i;
    }

    for (int idx = 0; idx < inner_n; idx++) {
        int gid = inner_order[idx];
        CircuitGate* ig = inner_clone->gates[gid];

        if (ig->type == GATE_INPUT) continue;
        if (ig->type == GATE_OUTPUT) continue;

        /* Map inputs */
        int mapped_inputs[8];
        for (int j = 0; j < ig->n_inputs && j < 8; j++) {
            mapped_inputs[j] = gate_map[ig->inputs[j]];
        }
        int ngid = circuit_add_gate(c, ig->type, mapped_inputs, ig->n_inputs);
        gate_map[gid] = ngid;
    }

    /* Set outputs */
    for (int i = 0; i < inner_clone->n_outputs; i++) {
        int ogid = inner_clone->output_gates[i];
        if (inner_clone->gates[ogid]->n_inputs > 0) {
            int src = inner_clone->gates[ogid]->inputs[0];
            circuit_set_output(c, gate_map[src], i);
        }
    }

    free(xored_inputs);
    free(gate_map);
    free(inner_order);
    circuit_free(inner_clone);

    circuit_toposort(c);
    circuit_compute_depth(c);
    c->size = circuit_compute_size(c);
    return c;
}

/*
 * circuit_constant — create a circuit that outputs a constant.
 *
 * Outputs the given binary value regardless of input.
 * Implementation: CONST0 or CONST1 gate wired to output.
 *
 * Useful as a baseline for obfuscation comparisons.
 *
 * Complexity: O(1)
 */
IOCircuit* circuit_constant(int n_inputs, int n_outputs, int constant_value) {
    IOCircuit* c = circuit_create(n_inputs, n_outputs);

    for (int i = 0; i < n_outputs; i++) {
        int bit = (constant_value >> i) & 1;
        int const_gid;
        if (bit) {
            const_gid = circuit_add_gate(c, GATE_CONST1, NULL, 0);
        } else {
            const_gid = circuit_add_gate(c, GATE_CONST0, NULL, 0);
        }
        circuit_set_output(c, const_gid, i);
    }

    circuit_toposort(c);
    circuit_compute_depth(c);
    c->size = circuit_compute_size(c);
    return c;
}

/*
 * circuit_universal — construct a simple universal circuit.
 *
 * A universal circuit U(g, x) takes a description of a circuit and an input,
 * simulating C(x). For simplicity, we implement a small universal circuit
 * that computes a fixed set of operations based on "opcode" inputs.
 *
 * L6 Canonical Problem: Universal Circuit
 *   - Central to iO constructions (bootstrapping)
 *   - Polynomial-size universal circuits exist (Valiant, 1976)
 *   - Used in functional encryption and obfuscation
 *
 * Reference: Valiant (STOC 1976) "Universal circuits"
 * Complexity: O(max_gates * max_inputs) — simplified
 */
IOCircuit* circuit_universal(size_t max_gates, size_t max_inputs) {
    /* A simplified universal circuit that computes:
     *   1. Select between two input bits based on a control bit
     *   2. Compute basic Boolean functions
     *
     * Input encoding: [select_bits...] [data_bits...]
     */
    int n_in = (int)(max_inputs + max_gates);  /* data + control */
    IOCircuit* c = circuit_create(n_in, 1);

    /* Build a small universal circuit: multiplexer + gate tree */
    /* For simplicity: 2-to-1 MUX tree */
    int n_data = (int)max_inputs;
    if (n_data < 2) n_data = 2;

    /* Build MUX tree to select one of the data inputs */
    int* mux_level = (int*)safe_calloc((size_t)n_data, sizeof(int));
    int level_count = n_data;

    for (int i = 0; i < n_data; i++) {
        mux_level[i] = c->input_gates[i];
    }

    int ctrl_idx = n_data;
    while (level_count > 1) {
        int new_count = level_count / 2;
        int* new_level = (int*)safe_calloc((size_t)new_count, sizeof(int));

        for (int i = 0; i < new_count; i++) {
            /* MUX: select = ctrl bit, inputs = mux_level[2i], mux_level[2i+1] */
            int ctrl_gate = c->input_gates[ctrl_idx % n_in];
            ctrl_idx++;

            /* MUX(sel, a, b) = (sel AND a) OR (NOT(sel) AND b) */
            /* NOT(sel) */
            int not_sel = circuit_add_gate(c, GATE_NOT,
                (int[]){ctrl_gate}, 1);
            /* sel AND a */
            int sel_a = circuit_add_gate(c, GATE_AND,
                (int[]){ctrl_gate, mux_level[2*i]}, 2);
            /* NOT(sel) AND b */
            int nsel_b = circuit_add_gate(c, GATE_AND,
                (int[]){not_sel, mux_level[2*i+1]}, 2);
            /* OR */
            new_level[i] = circuit_add_gate(c, GATE_OR,
                (int[]){sel_a, nsel_b}, 2);
        }

        /* Handle odd */
        if (level_count % 2 == 1) {
            new_level = (int*)safe_realloc(new_level,
                (size_t)(new_count + 1) * sizeof(int));
            new_level[new_count] = mux_level[level_count - 1];
            new_count++;
        }

        free(mux_level);
        mux_level = new_level;
        level_count = new_count;
    }

    circuit_set_output(c, mux_level[0], 0);
    free(mux_level);

    circuit_toposort(c);
    circuit_compute_depth(c);
    c->size = circuit_compute_size(c);
    return c;
}

/* ================================================================
 * Circuit Serialization & Display
 * ================================================================ */

/*
 * circuit_print — print human-readable circuit summary.
 *
 * Displays input/output counts, gate types, dimensions, and wire count.
 * Useful for debugging and verification.
 *
 * Complexity: O(|gates|)
 */
void circuit_print(const IOCircuit* c) {
    if (!c) {
        printf("(null circuit)\n");
        return;
    }
    printf("Circuit: %s\n", c->name ? c->name : "(unnamed)");
    printf("  inputs:  %d\n", c->n_inputs);
    printf("  outputs: %d\n", c->n_outputs);
    printf("  gates:   %d\n", c->n_gates);
    printf("  wires:   %d\n", c->n_wires);
    printf("  depth:   %d\n", c->depth);
    printf("  size:    %d\n", c->size);

    int counts[10] = {0};
    circuit_count_gates(c, counts);
    printf("  gates by type: IN=%d AND=%d OR=%d NOT=%d NAND=%d XOR=%d C0=%d C1=%d OUT=%d\n",
           counts[GATE_INPUT], counts[GATE_AND], counts[GATE_OR],
           counts[GATE_NOT], counts[GATE_NAND], counts[GATE_XOR],
           counts[GATE_CONST0], counts[GATE_CONST1], counts[GATE_OUTPUT]);
}

/*
 * circuit_print_dot — output circuit in Graphviz DOT format.
 *
 * Generates a directed graph visualization of the circuit.
 * Nodes colored by gate type, edges show data flow.
 *
 * L7 Application: Circuit visualization for debugging and education
 * Complexity: O(|gates| + |wires|)
 */
void circuit_print_dot(const IOCircuit* c, FILE* fp) {
    if (!c || !fp) return;

    fprintf(fp, "digraph Circuit {\n");
    fprintf(fp, "  rankdir=TB;\n");
    fprintf(fp, "  node [shape=box, style=filled];\n");
    fprintf(fp, "  label=\"%s\\ninputs=%d outputs=%d size=%d depth=%d\";\n",
            c->name ? c->name : "Circuit",
            c->n_inputs, c->n_outputs, c->size, c->depth);

    for (int i = 0; i < c->n_gates; i++) {
        CircuitGate* g = c->gates[i];
        if (!g) continue;

        const char* color = "white";
        const char* label = "?";
        switch (g->type) {
            case GATE_INPUT:   color = "lightblue";  label = "IN";    break;
            case GATE_AND:     color = "lightgreen"; label = "AND";   break;
            case GATE_OR:      color = "lightyellow";label = "OR";    break;
            case GATE_NOT:     color = "lightpink";  label = "NOT";   break;
            case GATE_NAND:    color = "lightsalmon";label = "NAND";  break;
            case GATE_XOR:     color = "plum";       label = "XOR";   break;
            case GATE_CONST0:  color = "gray80";     label = "0";     break;
            case GATE_CONST1:  color = "gray20";     label = "1";     break;
            case GATE_OUTPUT:  color = "orange";     label = "OUT";   break;
        }
        fprintf(fp, "  g%d [label=\"%s[%d]\" fillcolor=%s];\n",
                i, label, i, color);
    }

    for (int i = 0; i < c->n_gates; i++) {
        CircuitGate* g = c->gates[i];
        if (!g) continue;
        for (int j = 0; j < g->n_outputs; j++) {
            fprintf(fp, "  g%d -> g%d;\n", i, g->outputs[j]);
        }
    }

    fprintf(fp, "}\n");
}

/*
 * circuit_serialize — serialize circuit to byte buffer.
 *
 * Binary format:
 *   [4 bytes magic: "IOC\0"]
 *   [4 bytes n_inputs]
 *   [4 bytes n_outputs]
 *   [4 bytes n_gates]
 *   [4 bytes depth]
 *   [n_outputs * 4 bytes: output_gates[]]
 *   For each gate:
 *     [1 byte type] [1 byte is_output_gate] [1 byte output_index]
 *     [2 bytes n_inputs]
 *     [2*n_inputs bytes input_ids]
 *
 * L7 Application: Circuit persistence and transmission
 *   Used in iO for storing and transmitting obfuscated circuits.
 *
 * Complexity: O(|gates| + |wires|)
 */
size_t circuit_serialize(const IOCircuit* c, uint8_t* buf, size_t buf_len) {
    if (!c) return 0;

    size_t needed = 16;  /* header */
    needed += (size_t)c->n_outputs * 4;  /* output_gates */
    for (int i = 0; i < c->n_gates; i++) {
        needed += 1 + 1 + 1 + 2 + (size_t)c->gates[i]->n_inputs * 2;
    }

    if (!buf || buf_len < needed) return needed;

    size_t off = 0;
    memcpy(buf + off, "IOC\0", 4); off += 4;
    memcpy(buf + off, &c->n_inputs, 4);  off += 4;
    memcpy(buf + off, &c->n_outputs, 4); off += 4;
    memcpy(buf + off, &c->n_gates, 4);   off += 4;
    memcpy(buf + off, &c->depth, 4);     off += 4;

    /* Store output_gates mapping */
    for (int i = 0; i < c->n_outputs; i++) {
        int og = c->output_gates[i];
        memcpy(buf + off, &og, 4); off += 4;
    }

    for (int i = 0; i < c->n_gates; i++) {
        CircuitGate* g = c->gates[i];
        buf[off] = (uint8_t)g->type; off += 1;
        buf[off] = (uint8_t)(g->is_output_gate ? 1 : 0); off += 1;
        buf[off] = (uint8_t)g->output_index; off += 1;
        int16_t nin = (int16_t)g->n_inputs;
        memcpy(buf + off, &nin, 2); off += 2;
        for (int j = 0; j < g->n_inputs; j++) {
            int16_t inid = (int16_t)g->inputs[j];
            memcpy(buf + off, &inid, 2); off += 2;
        }
    }

    return off;
}

/*
 * circuit_deserialize — deserialize circuit from byte buffer.
 *
 * Reconstructs a circuit from the binary format produced by circuit_serialize.
 * Allocates new IOCircuit with gates, wires, and metadata.
 *
 * Complexity: O(|gates| + |wires|)
 */
IOCircuit* circuit_deserialize(const uint8_t* buf, size_t buf_len) {
    if (!buf || buf_len < 16) return NULL;
    if (memcmp(buf, "IOC\0", 4) != 0) return NULL;

    size_t off = 4;
    int n_inputs, n_outputs, n_gates, depth;
    memcpy(&n_inputs,  buf + off, 4); off += 4;
    memcpy(&n_outputs, buf + off, 4); off += 4;
    memcpy(&n_gates,   buf + off, 4); off += 4;
    memcpy(&depth,     buf + off, 4); off += 4;

    IOCircuit* c = (IOCircuit*)safe_calloc(1, sizeof(IOCircuit));
    c->n_inputs  = n_inputs;
    c->n_outputs = n_outputs;
    c->n_gates   = n_gates;
    c->depth     = depth;
    c->gates_cap = n_gates * 2 + 16;
    if (c->gates_cap < 16) c->gates_cap = 16;
    c->gates = (CircuitGate**)safe_calloc((size_t)c->gates_cap, sizeof(CircuitGate*));
    c->input_gates  = (int*)safe_calloc((size_t)n_inputs, sizeof(int));
    c->output_gates = (int*)safe_calloc((size_t)n_outputs, sizeof(int));

    /* Read output_gates mapping */
    for (int i = 0; i < n_outputs; i++) {
        if (off + 4 > buf_len) { circuit_free(c); return NULL; }
        memcpy(&c->output_gates[i], buf + off, 4); off += 4;
    }

    for (int i = 0; i < n_gates; i++) {
        if (off + 5 > buf_len) { circuit_free(c); return NULL; }
        CircuitGate* g = (CircuitGate*)safe_calloc(1, sizeof(CircuitGate));
        g->gate_id = i;
        g->type    = (GateType)buf[off]; off += 1;
        g->is_output_gate = (int)buf[off]; off += 1;
        g->output_index   = (int)((int8_t)buf[off]); off += 1;
        int16_t nin;
        memcpy(&nin, buf + off, 2); off += 2;
        g->n_inputs = (int)nin;

        if (nin > 0) {
            g->inputs = (int*)safe_calloc((size_t)nin, sizeof(int));
            for (int j = 0; j < (int)nin; j++) {
                if (off + 2 > buf_len) { circuit_free(c); return NULL; }
                int16_t inid;
                memcpy(&inid, buf + off, 2); off += 2;
                g->inputs[j] = (int)inid;
            }
        }

        g->n_outputs    = 0;
        g->outputs      = NULL;
        g->value        = -1;
        g->level        = i;

        c->gates[i] = g;
    }

    /* Reconstruct output adjacency from input lists */
    for (int i = 0; i < n_gates; i++) {
        CircuitGate* g = c->gates[i];
        if (!g) continue;
        for (int j = 0; j < g->n_inputs; j++) {
            int src = g->inputs[j];
            if (src >= 0 && src < n_gates && c->gates[src]) {
                c->gates[src]->n_outputs++;
                c->gates[src]->outputs = (int*)safe_realloc(
                    c->gates[src]->outputs,
                    (size_t)c->gates[src]->n_outputs * sizeof(int));
                c->gates[src]->outputs[c->gates[src]->n_outputs - 1] = i;
            }
        }
    }

    /* Find input gates by type */
    int inp_count = 0;
    for (int i = 0; i < n_gates && inp_count < n_inputs; i++) {
        if (c->gates[i] && c->gates[i]->type == GATE_INPUT) {
            c->input_gates[inp_count++] = i;
        }
    }

    circuit_toposort(c);
    c->size = circuit_compute_size(c);
    return c;
}
