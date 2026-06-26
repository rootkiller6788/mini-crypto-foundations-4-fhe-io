#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <math.h>
#include "gsw_core.h"
#include "gsw_lwe.h"
#include "gsw_keygen.h"
#include "gsw_encrypt.h"
#include "gsw_decrypt.h"
#include "gsw_homomorphic.h"
#include "gsw_bootstrapping.h"
#include "gsw_noise.h"

static int tr = 0, tp = 0, tf = 0;
#define T(n) do { tr++; printf("  TEST %3d: %-50s ... ", tr, n); } while (0)
#define P()   do { printf("PASS\n"); tp++; } while (0)
#define F(m)  do { printf("FAIL: %s\n", m); tf++; } while (0)

int main(void) {
  printf("========================================\n");
  printf("  GSW Test Suite (n=%d,q=%d,ell=%d,m=%d,N=%d)\n",
         GSW_N, GSW_Q, GSW_ELL, GSW_M, GSW_NN);
  printf("========================================\n\n");
  printf("--- L2: Modular Arithmetic ---\n");
  T("mod add"); assert(gsw_add(10,20)==30); assert(gsw_add(GSW_Q-10,20)==10); P();
  T("mod sub"); assert(gsw_sub(50,30)==20); assert(gsw_sub(5,10)==GSW_Q-5); P();
  T("mod mul"); assert(gsw_mul(100,200)==(100*200)%GSW_Q); P();
  T("mod neg"); assert(gsw_neg(42)==GSW_Q-42); assert(gsw_neg(0)==0); P();
  T("mod pow"); assert(gsw_pow(2,10)==1024); P();
  T("mod inv"); gsw_zq_t i3=gsw_inv(3); assert(i3&&gsw_mul(i3,3)==1); assert(gsw_inv(2)==0); P();
  T("zq valid"); assert(gsw_zq_is_valid(0)==1); assert(gsw_zq_is_valid(GSW_Q)==0); P();
  T("zq from int"); assert(gsw_zq_from_int(-5)==GSW_Q-5); P();
  printf("\n--- L3: Matrix Algebra ---\n");
  T("matrix alloc"); gsw_matrix_t *m=gsw_matrix_alloc(3,4); assert(m&&m->rows==3); gsw_matrix_set(m,1,2,99); assert(gsw_matrix_get(m,1,2)==99); gsw_matrix_free(m); P();
  T("matrix add"); gsw_matrix_t *a=gsw_matrix_alloc(2,3),*b=gsw_matrix_alloc(2,3),*c=gsw_matrix_alloc(2,3); gsw_matrix_set(a,0,0,10);gsw_matrix_set(b,0,0,20);gsw_matrix_add(c,a,b); assert(gsw_matrix_get(c,0,0)==30); gsw_matrix_free(a);gsw_matrix_free(b);gsw_matrix_free(c); P();
  T("matrix mul"); gsw_matrix_t *a2=gsw_matrix_alloc(2,3),*b2=gsw_matrix_alloc(3,2),*c2=gsw_matrix_alloc(2,2); gsw_matrix_set(a2,0,0,1);gsw_matrix_set(a2,0,1,2);gsw_matrix_set(a2,0,2,3);gsw_matrix_set(a2,1,0,4);gsw_matrix_set(a2,1,1,5);gsw_matrix_set(a2,1,2,6); gsw_matrix_set(b2,0,0,7);gsw_matrix_set(b2,0,1,8);gsw_matrix_set(b2,1,0,9);gsw_matrix_set(b2,1,1,10);gsw_matrix_set(b2,2,0,11);gsw_matrix_set(b2,2,1,12); gsw_matrix_mul(c2,a2,b2); assert(gsw_matrix_get(c2,0,0)==58); gsw_matrix_free(a2);gsw_matrix_free(b2);gsw_matrix_free(c2); P();
  T("identity"); gsw_matrix_t *I=gsw_matrix_alloc(4,4);gsw_matrix_identity(I);for(size_t r=0;r<4;r++)for(size_t c=0;c<4;c++)assert(gsw_matrix_get(I,r,c)==(r==c?1:0));gsw_matrix_free(I); P();
  T("transpose"); gsw_matrix_t *t2=gsw_matrix_alloc(2,3),*tt=gsw_matrix_alloc(3,2);gsw_matrix_set(t2,0,1,42);gsw_matrix_transpose(tt,t2);assert(gsw_matrix_get(tt,1,0)==42);gsw_matrix_free(t2);gsw_matrix_free(tt); P();
  T("binary check"); gsw_matrix_t *bm=gsw_matrix_alloc(2,2);gsw_matrix_set(bm,0,0,1);assert(gsw_matrix_is_binary(bm)==1);gsw_matrix_set(bm,0,0,2);assert(gsw_matrix_is_binary(bm)==0);gsw_matrix_free(bm); P();
  T("trace"); gsw_matrix_t *trm=gsw_matrix_alloc(3,3);gsw_matrix_set(trm,0,0,1);gsw_matrix_set(trm,1,1,2);gsw_matrix_set(trm,2,2,3);assert(gsw_matrix_trace(trm)==6);gsw_matrix_free(trm); P();
  T("hadamard"); gsw_matrix_t *h1=gsw_matrix_alloc(2,2),*h2=gsw_matrix_alloc(2,2),*h3=gsw_matrix_alloc(2,2);gsw_matrix_set(h1,0,0,2);gsw_matrix_set(h2,0,0,5);gsw_matrix_hadamard(h3,h1,h2);assert(gsw_matrix_get(h3,0,0)==10);gsw_matrix_free(h1);gsw_matrix_free(h2);gsw_matrix_free(h3); P();
  printf("\n--- L3: Gadget/BitDecomp/Flatten ---\n");
  T("powers-of-2"); gsw_zq_t *gv=gsw_powers_of_two();assert(gv[0]==1&&gv[1]==2&&gv[2]==4);free(gv); P();
  T("gadget matrix"); gsw_gadget_t *gad2=gsw_gadget_construct();assert(gad2&&gad2->rows==GSW_N+1);for(size_t i=0;i<gad2->rows;i++)assert(gsw_matrix_get(gad2->G,i,i*GSW_ELL)==1);gsw_gadget_free(gad2); P();
  T("bitdecomp scalar"); gsw_zq_t bs[GSW_ELL];gsw_bitdecomp_scalar(13,bs);assert(bs[0]==1&&bs[1]==0&&bs[2]==1&&bs[3]==1); P();
  T("bitdecomp inv"); gsw_zq_t bi[GSW_ELL]={1,0,1,1};assert(gsw_bitdecomp_inverse_scalar(bi)==13); P();
  T("bitdecomp rtt"); gsw_zq_t oo[4]={42,100,255,1024},bd[4*GSW_ELL],rc[4];gsw_bitdecomp(oo,4,bd);gsw_bitdecomp_inverse(bd,4,rc);for(int i=0;i<4;i++)assert(rc[i]==oo[i]); P();
  T("flatten binary"); gsw_matrix_t *fm=gsw_matrix_alloc(2,GSW_ELL);for(size_t i=0;i<2*GSW_ELL;i++)fm->data[i]=(gsw_zq_t)((i*7+13)%GSW_Q);gsw_flatten(fm);assert(gsw_matrix_is_binary(fm)==1);gsw_matrix_free(fm); P();
  printf("\n--- L1/L3: Gaussian and LWE ---\n");
  T("gaussian init"); gsw_gaussian_sampler_t *gs=gsw_gaussian_sampler_init(3.2);assert(gs&&gs->sigma==3.2);gsw_gaussian_sampler_free(gs); P();
  T("gaussian sample"); gs=gsw_gaussian_sampler_init(3.2);for(int i=0;i<100;i++){int64_t v=gsw_gaussian_sample(gs);assert(llabs(v)<=GSW_BOUND*4+2);}gsw_gaussian_sampler_free(gs); P();
  T("gaussian rho"); assert(fabs(gsw_gaussian_rho(0,1)-1.0)<0.001); P();
  T("lwe sample"); gsw_zq_t ss[4]={1,2,3,4};gs=gsw_gaussian_sampler_init(3.2);gsw_lwe_sample_t sp;gsw_lwe_sample_generate(ss,4,gs,&sp);assert(sp.b<GSW_Q);free(sp.a);gsw_gaussian_sampler_free(gs); P();
  T("lwe instance"); gsw_zq_t s2[4]={5,6,7,8};gs=gsw_gaussian_sampler_init(3.2);gsw_lwe_instance_t *inst=gsw_lwe_instance_generate(s2,4,10,gs);assert(inst&&inst->n==4&&inst->m==10);assert(gsw_lwe_verify_consistency(inst->A,inst->b,s2,4,10,200)==1);gsw_lwe_instance_free(inst);gsw_gaussian_sampler_free(gs); P();
  printf("\n--- L1: Key Generation ---\n");
  T("secret key"); gsw_secret_key_t *sk1=gsw_keygen_secret();assert(sk1&&sk1->dim==GSW_N);gsw_keygen_secret_free(sk1); P();
  T("public key"); gsw_secret_key_t *sk2=gsw_keygen_secret();gsw_public_key_t *pk2=gsw_keygen_public(sk2);assert(pk2&&gsw_keygen_validate_public(pk2)==1);assert(gsw_keygen_is_nontrivial(pk2)==1);gsw_keygen_pair_free(sk2,pk2); P();
  T("seeded key"); gsw_secret_key_t *a3=gsw_keygen_secret_seeded(42),*b3=gsw_keygen_secret_seeded(42);for(size_t i=0;i<GSW_N;i++)assert(a3->coeffs[i]==b3->coeffs[i]);gsw_keygen_secret_free(a3);gsw_keygen_secret_free(b3); P();
  printf("\n--- L4: Encryption/Decryption ---\n");
  gsw_secret_key_t *sk=gsw_keygen_secret();
  gsw_public_key_t *pk=gsw_keygen_public(sk);
  gsw_gadget_t *gad=gsw_gadget_construct();
  T("enc/dec bit 0"); gsw_ciphertext_t *ct0=gsw_encrypt_bit(pk,0,gad);assert(ct0);assert(gsw_decrypt_bit(sk,ct0)==0);gsw_ciphertext_free(ct0); P();
  T("enc/dec bit 1"); gsw_ciphertext_t *ct1=gsw_encrypt_bit(pk,1,gad);assert(gsw_decrypt_bit(sk,ct1)==1);gsw_ciphertext_free(ct1); P();
  T("correctness"); assert(gsw_decrypt_verify_roundtrip(sk,pk,0,gad)==1);assert(gsw_decrypt_verify_roundtrip(sk,pk,1,gad)==1); P();
  T("ct clone"); ct1=gsw_encrypt_bit(pk,1,gad);gsw_ciphertext_t *cl=gsw_ciphertext_clone(ct1);assert(gsw_decrypt_bit(sk,cl)==1);gsw_ciphertext_free(cl);gsw_ciphertext_free(ct1); P();
  T("ct serialize"); ct0=gsw_encrypt_bit(pk,0,gad);size_t sz=gsw_ciphertext_serialized_size(ct0);uint8_t *buf=calloc(sz,1);gsw_ciphertext_serialize(ct0,buf,sz);gsw_ciphertext_t *ds=gsw_ciphertext_deserialize(buf,sz);assert(ds&&gsw_decrypt_bit(sk,ds)==0);free(buf);gsw_ciphertext_free(ds);gsw_ciphertext_free(ct0); P();
  printf("\n--- L5: Homomorphic Gates ---\n");
  T("hom XOR"); gsw_ciphertext_t *c0=gsw_encrypt_bit(pk,0,gad),*c1=gsw_encrypt_bit(pk,1,gad);gsw_ciphertext_t *r00=gsw_homomorphic_xor(c0,c0),*r01=gsw_homomorphic_xor(c0,c1);assert(gsw_decrypt_bit(sk,r00)==0);assert(gsw_decrypt_bit(sk,r01)==1);gsw_ciphertext_free(r00);gsw_ciphertext_free(r01);gsw_ciphertext_free(c0);gsw_ciphertext_free(c1); P();
  T("hom AND"); c0=gsw_encrypt_bit(pk,0,gad);c1=gsw_encrypt_bit(pk,1,gad);r00=gsw_homomorphic_and(c0,c1);r01=gsw_homomorphic_and(c1,c1);assert(gsw_decrypt_bit(sk,r00)==0);assert(gsw_decrypt_bit(sk,r01)==1);gsw_ciphertext_free(r00);gsw_ciphertext_free(r01);gsw_ciphertext_free(c0);gsw_ciphertext_free(c1); P();
  T("hom XOR inplace"); c0=gsw_encrypt_bit(pk,0,gad);c1=gsw_encrypt_bit(pk,1,gad);gsw_homomorphic_xor_inplace(c0,c1);assert(gsw_decrypt_bit(sk,c0)==1);gsw_ciphertext_free(c0);gsw_ciphertext_free(c1); P();
  printf("\n--- L6: Circuit Evaluation ---\n");
  T("circuit create/free"); gsw_circuit_t *circ=gsw_circuit_half_adder();assert(circ);gsw_circuit_free(circ); P();
  T("circuit depth"); circ=gsw_circuit_half_adder();assert(gsw_circuit_multiplicative_depth(circ)==1);gsw_circuit_free(circ); P();
  printf("\n--- L8: Bootstrapping ---\n");
  T("bk keygen"); gsw_bootstrapping_key_t *bk=gsw_bootstrapping_keygen(sk,pk,gad);assert(bk&&bk->num_bits==(size_t)GSW_N*GSW_ELL);gsw_bootstrapping_key_free(bk); P();
  T("bootstrap check"); ct0=gsw_encrypt_bit(pk,1,gad);int needs=gsw_bootstrap_needed(ct0,sk);assert(needs==0||needs==1);assert(gsw_bootstrap_decryption_depth()>0);gsw_ciphertext_free(ct0); P();
  printf("\n--- L4/L5: Noise Analysis ---\n");
  T("noise budget"); assert(gsw_noise_budget_initial()>=0); P();
  T("noise XOR"); assert(gsw_noise_after_xor(10.0,20.0)==30.0); P();
  T("noise AND"); assert(gsw_noise_after_and(10.0,20.0,GSW_NN)>8000.0); P();
  T("noise tracker"); gsw_noise_tracker_t *ntr=gsw_noise_tracker_init(10);gsw_noise_tracker_set(ntr,0,100);assert(gsw_noise_tracker_get(ntr,0)==100);gsw_noise_tracker_free(ntr); P();
  T("noise simulate"); circ=gsw_circuit_half_adder();ntr=gsw_noise_simulate_circuit(circ,50.0);assert(ntr);gsw_noise_tracker_free(ntr);gsw_circuit_free(circ); P();
  printf("\n--- L7: Multi-bit Encryption ---\n");
  T("integer enc/dec"); size_t nb;gsw_ciphertext_t **ic=gsw_encrypt_integer(pk,137,gad,&nb);assert(ic&&gsw_decrypt_integer(sk,ic,nb)==137);gsw_ciphertext_free_array(ic,nb); P();
  T("bytes enc/dec"); uint8_t dd[]={0xAB,0xCD,0x42},rr[3];gsw_ciphertext_t **bc=gsw_encrypt_bytes(pk,dd,3,gad);assert(bc&&gsw_decrypt_bytes(sk,bc,3,rr)==0);assert(rr[0]==0xAB&&rr[1]==0xCD&&rr[2]==0x42);gsw_ciphertext_free_array(bc,24); P();
  printf("\n--- L4: Slack and Bounds ---\n");
  T("dec slack"); ct0=gsw_encrypt_bit(pk,0,gad);assert(gsw_decrypt_slack(sk,ct0)>0);gsw_ciphertext_free(ct0); P();
  T("noise bound"); assert(gsw_decrypt_initial_noise_bound()<(int64_t)(GSW_Q/4)); P();
  T("security est"); assert(gsw_keygen_estimate_security()>0); P();
  T("lwe advantage"); assert(gsw_lwe_estimate_advantage(3.2,GSW_BOUND,GSW_Q)<0); P();
  gsw_gadget_free(gad);
  gsw_keygen_pair_free(sk,pk);
  printf("\n========================================\n");
  printf("  Results: %d run, %d passed, %d failed\n", tr, tp, tf);
  printf("========================================\n");
  return (tf > 0) ? 1 : 0;
}