#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include "gsw_core.h"
#include "gsw_keygen.h"
#include "gsw_encrypt.h"
#include "gsw_decrypt.h"
#include "gsw_homomorphic.h"
#include "gsw_noise.h"

int main(void) {
  printf("=== GSW Noise Budget Demo ===\n");
  printf("Analyzes noise growth and budget management.\n\n");
  printf("Parameters: n=%d, q=%d, ell=%d, m=%d, N=%d\n",
         GSW_N, GSW_Q, GSW_ELL, GSW_M, GSW_NN);
  int64_t init_bound=gsw_decrypt_initial_noise_bound();
  printf("Initial noise bound: %lld\n", (long long)init_bound);
  printf("Noise threshold (q/4): %d\n", GSW_Q/4);
  int budget=gsw_noise_budget_initial();
  printf("Initial multiplicative budget: %d levels\n\n", budget);
  printf("Noise growth formulas:\n");
  printf("  XOR: eta_out = eta_a + eta_b\n");
  printf("  AND: eta_out <= (N+1)(eta_a+eta_b) + N*eta_a*eta_b/q\n\n");
  printf("Simulating noise through half-adder circuit:\n");
  gsw_circuit_t *ha=gsw_circuit_half_adder();
  double input_noise=(double)init_bound;
  gsw_noise_tracker_t *nt=gsw_noise_simulate_circuit(ha, input_noise);
  gsw_noise_tracker_report(nt);
  gsw_noise_tracker_free(nt);
  gsw_circuit_free(ha);
  printf("\nNote: Pedagogical parameters are intentionally small.\n");
  printf("Real FHE uses n>=1024, q>=2^64 for usable noise budget.\n");
  return 0;
}