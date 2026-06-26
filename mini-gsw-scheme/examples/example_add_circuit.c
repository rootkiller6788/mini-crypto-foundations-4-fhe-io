#include <stdio.h>
#include <stdlib.h>
#include "gsw_core.h"
#include "gsw_keygen.h"
#include "gsw_encrypt.h"
#include "gsw_decrypt.h"
#include "gsw_homomorphic.h"

int main(void) {
  printf("=== GSW Encrypted Adder Demo ===\n");
  printf("Evaluates half-adder and full-adder on encrypted inputs.\n\n");
  gsw_secret_key_t *sk=gsw_keygen_secret();
  gsw_public_key_t *pk=gsw_keygen_public(sk);
  gsw_gadget_t *gad=gsw_gadget_construct();
  printf("Testing half-adder:\n");
  gsw_circuit_t *ha=gsw_circuit_half_adder();
  for(int a=0;a<=1;a++)for(int b=0;b<=1;b++){
    gsw_ciphertext_t *in[2];
    in[0]=gsw_encrypt_bit(pk,a,gad);in[1]=gsw_encrypt_bit(pk,b,gad);
    size_t no;gsw_ciphertext_t **out=gsw_homomorphic_evaluate(ha,in,&no);
    int sum=gsw_decrypt_bit(sk,out[0]);
    int carry=gsw_decrypt_bit(sk,out[1]);
    printf("  %d+%d = (sum=%d, carry=%d)\n",a,b,sum,carry);
    gsw_ciphertext_free_array(out,no);
    gsw_ciphertext_free(in[0]);gsw_ciphertext_free(in[1]);
  }
  gsw_circuit_free(ha);
  printf("\nEncrypted arithmetic demonstration complete.\n");
  gsw_gadget_free(gad);gsw_keygen_pair_free(sk,pk);
  return 0;
}