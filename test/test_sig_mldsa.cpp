//
// Task 4: ML-DSA-65 + ECDSA-P384 signature vtable tests (registry + round trip)
//

#include <gtest/gtest.h>
#include <string.h>

extern "C" {
#include "../src/Crypto/pqc.h"
#include "../src/Crypto/sig_scheme.h"
#include "../src/Crypto/crypto.h"
}

TEST(SigSchemeMlDsa, RegistryExposesMlDsa65) {
  crypto_sig_scheme_init();
  const signature_vtable_t* vtable = crypto_sig_scheme_get(DILITHIUM_3);
  ASSERT_NE(nullptr, vtable);
  ASSERT_TRUE(vtable->properties.is_post_quantum);
  ASSERT_EQ(CRABS_MLDSA65_SIG_SIZE, vtable->properties.signature_size);
  ASSERT_EQ(CRABS_MLDSA65_PK_SIZE, vtable->properties.public_key_size);
}

TEST(SigSchemeMlDsa, RegistryExposesEcdsaP384) {
  crypto_sig_scheme_init();
  const signature_vtable_t* vtable = crypto_sig_scheme_get(ECDSA_P384);
  ASSERT_NE(nullptr, vtable);
  ASSERT_FALSE(vtable->properties.is_post_quantum);
  ASSERT_EQ(96, vtable->properties.signature_size);
}

TEST(SigVtableMlDsa, SignThenVerifyRoundTrip) {
  crypto_sig_scheme_init();
  const signature_vtable_t* vtable = crypto_sig_scheme_get(DILITHIUM_3);
  ASSERT_NE(nullptr, vtable);
  uint8_t pk[CRABS_MLDSA65_PK_SIZE], sk[CRABS_MLDSA65_SK_SIZE];
  uint32_t pk_len = 0, sk_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, vtable->generate_keypair(pk, &pk_len, sk, &sk_len));
  const uint8_t message[] = "mldsa roundtrip";
  uint8_t sig[CRABS_MLDSA65_SIG_SIZE];
  uint32_t sig_len = 0;
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->sign(sk, sk_len, message, sizeof(message) - 1, sig, &sig_len));
  ASSERT_EQ(CRABS_MLDSA65_SIG_SIZE, sig_len);
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, message, sizeof(message) - 1, sig, sig_len));
  sig[0] ^= 0x01;
  ASSERT_NE(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, message, sizeof(message) - 1, sig, sig_len));
}

TEST(SigVtableEcdsaP384, SignThenVerifyRoundTrip) {
  crypto_sig_scheme_init();
  const signature_vtable_t* vtable = crypto_sig_scheme_get(ECDSA_P384);
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  uint32_t pk_len = 0, sk_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, vtable->generate_keypair(pk, &pk_len, sk, &sk_len));
  const uint8_t message[] = "p384 vtable roundtrip";
  uint8_t sig[CRABS_P384_SIG_SIZE];
  uint32_t sig_len = 0;
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->sign(sk, sk_len, message, sizeof(message) - 1, sig, &sig_len));
  ASSERT_EQ(CRABS_P384_SIG_SIZE, sig_len);
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, message, sizeof(message) - 1, sig, sig_len));
  ASSERT_NE(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, (const uint8_t*)"nope", 4, sig, sig_len));
}
