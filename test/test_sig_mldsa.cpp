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
  ASSERT_NE(nullptr, vtable);
  uint8_t pk[CRABS_MLDSA65_PK_SIZE], sk[CRABS_MLDSA65_SK_SIZE];
  // Incoming lengths are caller-declared buffer capacity, matching the
  // secp256k1 wrapper convention; the fixed-size wrapper overwrites both
  // to the exact scheme sizes.
  uint32_t pk_len = CRABS_MLDSA65_PK_SIZE, sk_len = CRABS_MLDSA65_SK_SIZE;
  ASSERT_EQ(CRABS_SUCCESS, vtable->generate_keypair(pk, &pk_len, sk, &sk_len));
  ASSERT_EQ(CRABS_MLDSA65_PK_SIZE, pk_len);
  ASSERT_EQ(CRABS_MLDSA65_SK_SIZE, sk_len);
  const uint8_t message[] = "mldsa roundtrip";
  uint8_t sig[CRABS_MLDSA65_SIG_SIZE];
  uint32_t sig_len = CRABS_MLDSA65_SIG_SIZE;
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->sign(sk, sk_len, message, sizeof(message) - 1, sig, &sig_len));
  ASSERT_EQ(CRABS_MLDSA65_SIG_SIZE, sig_len);
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, message, sizeof(message) - 1, sig, sig_len));
  sig[0] ^= 0x01;
  // Tampered signatures fail with UNAUTHORIZED (see pqc.c verify mapping).
  ASSERT_EQ(CRABS_ERR_UNAUTHORIZED,
            vtable->verify(pk, pk_len, message, sizeof(message) - 1, sig, sig_len));
}

TEST(SigVtableEcdsaP384, SignThenVerifyRoundTrip) {
  crypto_sig_scheme_init();
  const signature_vtable_t* vtable = crypto_sig_scheme_get(ECDSA_P384);
  ASSERT_NE(nullptr, vtable);
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  // Same capacity-in, exact-size-out contract as the ML-DSA wrapper.
  uint32_t pk_len = CRABS_P384_PK_SIZE, sk_len = CRABS_P384_SK_SIZE;
  ASSERT_EQ(CRABS_SUCCESS, vtable->generate_keypair(pk, &pk_len, sk, &sk_len));
  ASSERT_EQ(CRABS_P384_PK_SIZE, pk_len);
  ASSERT_EQ(CRABS_P384_SK_SIZE, sk_len);
  const uint8_t message[] = "p384 vtable roundtrip";
  uint8_t sig[CRABS_P384_SIG_SIZE];
  uint32_t sig_len = CRABS_P384_SIG_SIZE;
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->sign(sk, sk_len, message, sizeof(message) - 1, sig, &sig_len));
  ASSERT_EQ(CRABS_P384_SIG_SIZE, sig_len);
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, message, sizeof(message) - 1, sig, sig_len));
  ASSERT_NE(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, (const uint8_t*)"nope", 4, sig, sig_len));
}
