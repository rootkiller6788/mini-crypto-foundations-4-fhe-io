/*
 * circuit.h — Boolean Circuit Model for iO
 *
 * L3 Mathematical Structure:
 *   Boolean circuit = directed acyclic graph (DAG) where:
 *     - Source nodes: input variables x_1,...,x_n
 *     - Internal nodes: logic gates (AND, OR, NOT, NAND, XOR)
 *     - Sink nodes: output bits y_1,...,y_m
 *     - Edges directed from inputs to outputs
 *
 * L1 Definitions:
 *   - Circuit size, depth, fan-in, fan-out
 *   - Universal gate sets ({AND, OR, NOT} is functionally complete)
 *   - Circuit family {C_n}_{n in N} with size poly(n)
 *
 * L6 Canonical Problems:
 *   - Circuit-SAT: does there exist x such that C(x) = 1?
 *   - Circuit equivalence: for all x, C0(x) = C1(x)?
 *
 * For iO, circuits serve as the program model.
 * Obfuscation takes a circuit and produces an indistinguishable
 * obfuscated circuit preserving input-output functionality.
 *
 * Reference:
 *   Vollmer (1999) "Introduction to Circuit Complexity"
 *   Jukna (2012) "Boolean Function Complexity"
 *   Arora-Barak Section 6
 */

#ifndef CIRCUIT_H
#define CIRCUIT_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/* ================================================================
 * L3: Gate Type Definition
 * ================================================================ */

typedef enum {
    GATE_INPUT,
    GATE_AND,
    GATE_OR,
    GATE_NOT,
    GATE_NAND,
    GATE_XOR,
    GATE_CONST0,
    GATE_CONST1,
    GATE_OUTPUT
} GateType;

typedef struct CircuitGate CircuitGate;

struct CircuitGate {
    int           gate_id;
    GateType      type;
    int           n_inputs;
    int*          inputs;
    int           n_outputs;
    int*          outputs;
    int           value;
    int           level;
    int           is_output_gate;
    int           output_index;
};

/* ================================================================
 * L3: Boolean Circuit Structure (DAG)
 * ================================================================ */

typedef struct IOCircuit {
    int           n_inputs;
    int           n_outputs;
    int           n_gates;
    int           n_wires;
    CircuitGate** gates;
    int           gates_cap;  /* allocated capacity of gates[] */
    int           depth;
    int           size;
    int*          input_gates;
    int*          output_gates;
    char*         name;
} IOCircuit;

/* ================================================================
 * Circuit Creation & Manipulation
 * ================================================================ */

IOCircuit* circuit_create(int n_inputs, int n_outputs);
int circuit_add_gate(IOCircuit* c, GateType type, const int* input_ids, int n_inputs);
int circuit_add_input(IOCircuit* c);
int circuit_set_output(IOCircuit* c, int gate_id, int output_idx);
IOCircuit* circuit_build(int n_inputs, int n_outputs,
                          const GateType* gate_types,
                          const int* gate_input_counts,
                          const int** gate_inputs,
                          int n_gates,
                          const int* output_gates);
IOCircuit* circuit_clone(const IOCircuit* c);
void circuit_free(IOCircuit* c);

/* ================================================================
 * Circuit Evaluation
 * ================================================================ */

int circuit_evaluate(const IOCircuit* c, const uint8_t* input,
                     size_t input_len, uint8_t* output, size_t output_len);
int circuit_evaluate_with_assignments(const IOCircuit* c,
                                       const int* gate_values, int n_values);

/* ================================================================
 * Circuit Analysis
 * ================================================================ */

int circuit_toposort(IOCircuit* c);
int circuit_compute_depth(IOCircuit* c);
int circuit_compute_size(const IOCircuit* c);
void circuit_count_gates(const IOCircuit* c, int counts[]);
int circuit_is_layered(const IOCircuit* c);
int circuit_identical_structure(const IOCircuit* c0, const IOCircuit* c1);

/* ================================================================
 * Circuit Transformations
 * ================================================================ */

typedef struct {
    int   n_vars;
    int   n_clauses;
    int** clauses;
    int*  clause_sizes;
} CNFFormula;

CNFFormula* circuit_to_cnf_tseitin(const IOCircuit* c);
void cnf_free(CNFFormula* cnf);
IOCircuit* circuit_to_nand_basis(const IOCircuit* c);
IOCircuit* circuit_flatten(IOCircuit* c, int max_depth);
IOCircuit* circuit_optimize(const IOCircuit* c);

/* ================================================================
 * Circuit Equivalence & Testing
 * ================================================================ */

int circuit_exhaustive_equivalent(const IOCircuit* c0, const IOCircuit* c1);
int circuit_random_test_equivalent(const IOCircuit* c0, const IOCircuit* c1,
                                    int k_trials);

/* ================================================================
 * L6: Canonical Circuit Problems
 * ================================================================ */

IOCircuit* circuit_point_function(const uint8_t* secret, size_t secret_len_bits);
IOCircuit* circuit_conjunction(size_t n_vars, const int* literal_indices,
                                int n_literals);
IOCircuit* circuit_encrypted_program(const IOCircuit* inner_program,
                                      const uint8_t* key, size_t key_len);
IOCircuit* circuit_constant(int n_inputs, int n_outputs, int constant_value);
IOCircuit* circuit_universal(size_t max_gates, size_t max_inputs);

/* ================================================================
 * Circuit Serialization & Display
 * ================================================================ */

void circuit_print(const IOCircuit* c);
void circuit_print_dot(const IOCircuit* c, FILE* fp);
size_t circuit_serialize(const IOCircuit* c, uint8_t* buf, size_t buf_len);
IOCircuit* circuit_deserialize(const uint8_t* buf, size_t buf_len);

#endif /* CIRCUIT_H */
