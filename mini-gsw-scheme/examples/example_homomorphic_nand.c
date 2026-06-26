#include <stdio.h>
#include <stdlib.h>
#include "gsw_core.h"
#include "gsw_keygen.h"
#include "gsw_encrypt.h"
#include "gsw_decrypt.h"
#include "gsw_homomorphic.h"

int main(void) {
  printf("=== GSW Homomorphic NAND Demo ===\n");
  printf("Demonstrates functionally complete NAND gate.\n\n");
  gsw_secret_key_t *sk=gsw_keygen_secret();
  gsw_public_key_t *pk=gsw_keygen_public(sk);
  gsw_gadget_t *gad=gsw_gadget_construct();
  printf("Keys and gadget generated.\n\n");
  gsw_ciphertext_t *c0=gsw_encrypt_bit(pk,0,gad);
  gsw_ciphertext_t *c1=gsw_encrypt_bit(pk,1,gad);
  printf("NAND truth table (encrypted):\n");
  for(int a=0;a<=1;a++)for(int b=0;b<=1;b++){
    gsw_ciphertext_t *ca=(a?c1:c0),*cb=(b?c1:c0);
    gsw_ciphertext_t *r=gsw_homomorphic_nand(ca,cb);
    int dec=gsw_decrypt_bit(sk,r);
    printf("  NAND(%d,%d) = %d  (expected: %d)\n",a,b,dec,!(a&&b));
    gsw_ciphertext_free(r);
  }
  printf("\nNAND gate evaluation complete.\n");
  gsw_ciphertext_free(c0);gsw_ciphertext_free(c1);
  gsw_gadget_free(gad);gsw_keygen_pair_free(sk,pk);
  return 0;
}