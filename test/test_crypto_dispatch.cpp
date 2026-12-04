//
// Phase 2 Task 1: scheme-generic signature dispatch tests (crypto_dispatch)
//

#include <gtest/gtest.h>
#include <string.h>

extern "C" {
#include "../src/Crypto/crypto_dispatch.h"
#include "../src/Crypto/pqc.h"
#include "../src/Crypto/sig_scheme.h"
}

TEST(CryptoDispatch, SignVerifyRoundTripAllThreeSchemes) {
  const signature_scheme_e schemes[] = {ECDSA_SECP256K1, ECDSA_P384, DILITHIUM_3};
  for (uint32_t idx = 0; idx < 3; idx++) {
    signature_scheme_e scheme = schemes[idx];
    uint8_t pk[CRABS_MAX_PUBLIC_KEY], sk[CRABS_MAX_SECRET_KEY];
    uint32_t pk_len = 0, sk_len = 0;
    ASSERT_EQ(CRABS_SUCCESS,
              crypto_dispatch_keygen(scheme, pk, sizeof(pk), &pk_len,
                                     sk, sizeof(sk), &sk_len));
    ASSERT_EQ(crypto_dispatch_public_key_size(scheme), pk_len);
    ASSERT_EQ(crypto_dispatch_secret_key_size(scheme), sk_len);
    const uint8_t message[] = "dispatch roundtrip";
    uint8_t sig[CRABS_MAX_SIG_SIZE];
    uint32_t sig_len = 0;
    ASSERT_EQ(CRABS_SUCCESS,
              crypto_dispatch_sign(scheme, sk, sk_len, message, sizeof(message) - 1,
                                   sig, sizeof(sig), &sig_len));
    ASSERT_EQ(crypto_dispatch_signature_size(scheme), sig_len);
    ASSERT_EQ(CRABS_SUCCESS,
              crypto_dispatch_verify(scheme, pk, pk_len, message, sizeof(message) - 1,
                                     sig, sig_len));
    ASSERT_NE(CRABS_SUCCESS,
              crypto_dispatch_verify(scheme, pk, pk_len, (const uint8_t*)"no", 2,
                                     sig, sig_len));
    // Tampered signature refuses.
    uint8_t damaged[CRABS_MAX_SIG_SIZE];
    memcpy(damaged, sig, sig_len);
    damaged[sig_len / 2] ^= 0x01;
    ASSERT_NE(CRABS_SUCCESS,
              crypto_dispatch_verify(scheme, pk, pk_len, message, sizeof(message) - 1,
                                     damaged, sig_len));
  }
}

TEST(CryptoDispatch, SizesMatchPrimitives) {
  ASSERT_EQ((uint32_t)CRABS_SIG_SIZE, crypto_dispatch_signature_size(ECDSA_SECP256K1));
  ASSERT_EQ((uint32_t)CRABS_P384_SIG_SIZE, crypto_dispatch_signature_size(ECDSA_P384));
  ASSERT_EQ((uint32_t)CRABS_MLDSA65_SIG_SIZE, crypto_dispatch_signature_size(DILITHIUM_3));
  ASSERT_EQ((uint32_t)CRABS_P384_PK_SIZE, crypto_dispatch_public_key_size(ECDSA_P384));
  ASSERT_EQ((uint32_t)CRABS_MLDSA65_PK_SIZE, crypto_dispatch_public_key_size(DILITHIUM_3));
  ASSERT_EQ(0U, crypto_dispatch_signature_size(SCHEME_UNSPECIFIED));
  ASSERT_EQ(0U, crypto_dispatch_public_key_size(SCHEME_CUSTOM));
}

TEST(CryptoDispatch, UnknownSchemeAndShortCapsRefused) {
  uint8_t pk[CRABS_MAX_PUBLIC_KEY], sk[CRABS_MAX_SECRET_KEY];
  uint32_t pk_len = 0, sk_len = 0;
  ASSERT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_dispatch_keygen(SCHEME_UNSPECIFIED, pk, sizeof(pk), &pk_len,
                                   sk, sizeof(sk), &sk_len));
  ASSERT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_dispatch_keygen(ECDSA_P384, pk, 4 /*too small*/, &pk_len,
                                   sk, sizeof(sk), &sk_len));
  ASSERT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_dispatch_keygen(ECDSA_P384, pk, sizeof(pk), &pk_len,
                                   sk, 4 /*too small*/, &sk_len));
  // exact-size sign buffers accepted; short sig_cap refused
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_dispatch_keygen(ECDSA_P384, pk, sizeof(pk), &pk_len,
                                   sk, sizeof(sk), &sk_len));
  const uint8_t message[] = "cap check";
  uint8_t sig[CRABS_MAX_SIG_SIZE];
  uint32_t sig_len = 0;
  ASSERT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_dispatch_sign(ECDSA_P384, sk, sk_len, message, sizeof(message) - 1,
                                 sig, 4, &sig_len));
  ASSERT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_dispatch_sign(ECDSA_P384, sk, 3 /*wrong sk_len*/, message,
                                 sizeof(message) - 1, sig, sizeof(sig), &sig_len));
}

TEST(CryptoDispatch, LengthsZeroedOnFailure) {
  uint8_t pk[CRABS_MAX_PUBLIC_KEY], sk[CRABS_MAX_SECRET_KEY];
  // Seed stale sizes so the assertions below prove the refusal itself
  // zeroes the output lengths, not leftover zeros from initialization.
  uint32_t pk_len = 0xABCD, sk_len = 0xABCD;
  ASSERT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_dispatch_keygen(ECDSA_P384, pk, sizeof(pk), &pk_len,
                                   sk, 4 /*sk_cap too small*/, &sk_len));
  ASSERT_EQ(0U, pk_len);
  ASSERT_EQ(0U, sk_len);

  // Refused sign (short sig_cap) zeroes the signature length too.
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_dispatch_keygen(ECDSA_P384, pk, sizeof(pk), &pk_len,
                                   sk, sizeof(sk), &sk_len));
  const uint8_t message[] = "zeroing check";
  uint8_t sig[CRABS_MAX_SIG_SIZE];
  uint32_t sig_len = 0xABCD;
  ASSERT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_dispatch_sign(ECDSA_P384, sk, sk_len, message,
                                 sizeof(message) - 1, sig, 4, &sig_len));
  ASSERT_EQ(0U, sig_len);
}

// Phase 3b Task 5a: derive a P-384 public half from its secret scalar — the
// seam the CLI's scheme-aware 'key import' uses so a custodied P-384 secret
// re-derives its own identity half (the counterpart of
// crypto_ecdsa_derive_public_key on secp256k1).
// Phase 3b Task 5a: derive a P-384 public half from its secret scalar — the
// seam the CLI's scheme-aware 'key import' uses so a custodied P-384 secret
// re-derives its own identity half (the counterpart of
// crypto_ecdsa_derive_public_key on secp256k1).
TEST(CryptoDispatch, P384DerivePublicKeyMatchesKeypairAndSigns) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));

  uint8_t derived[CRABS_P384_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_derive_public_key(sk, derived));
  // Deterministic derivation: the derived half IS the keypair's half.
  ASSERT_EQ(0, memcmp(pk, derived, CRABS_P384_PK_SIZE));
  // The derived half passes the scheme's native validator.
  ASSERT_TRUE(crypto_p384_validate_public_key(derived));
  // A signature minted under the secret verifies against the derived half.
  const uint8_t message[] = "p384 derive roundtrip";
  uint8_t sig[CRABS_P384_SIG_SIZE];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_p384_sign(sk, message, sizeof(message) - 1, sig));
  EXPECT_TRUE(crypto_p384_verify(derived, message, sizeof(message) - 1, sig));

  // Refusals: NULL buffers refuse with the param error.
  uint8_t scratch[CRABS_P384_PK_SIZE];
  EXPECT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_p384_derive_public_key(NULL, scratch));
  EXPECT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_p384_derive_public_key(sk, NULL));

  // The zero scalar and the all-0xFF scalar (above secp384r1's group order,
  // which sits just under 2^384) both refuse; the range gate rejects them
  // before any point arithmetic runs.
  uint8_t zero_sk[CRABS_P384_SK_SIZE];
  memset(zero_sk, 0, sizeof(zero_sk));
  uint8_t huge_sk[CRABS_P384_SK_SIZE];
  memset(huge_sk, 0xFF, sizeof(huge_sk));
  memset(scratch, 0xAA, sizeof(scratch));
  EXPECT_NE(CRABS_SUCCESS, crypto_p384_derive_public_key(zero_sk, scratch));
  EXPECT_NE(CRABS_SUCCESS, crypto_p384_derive_public_key(huge_sk, scratch));
}
