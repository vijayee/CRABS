//
// ECIES-P-384 envelope transport helpers (enc_alg 0x01 plumbing layer).
// These are transport-helper tests (seal/open round trip, wrong key,
// tamper, truncation) — not envelope-shape tests.
//
#include <gtest/gtest.h>
#include <cstring>
#include <cstdint>

extern "C" {
#include "../src/Crypto/crypto.h"  // crypto_random_bytes; pulls in pqc.h
}

TEST(EciesP384, SealOpenRoundTrip) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  const uint8_t secret[] = "p384 ecies payload";
  uint8_t sealed[64 + CRABS_ECIES_P384_OVERHEAD];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_ecies_p384_encrypt(pk, secret, sizeof(secret) - 1,
                                      sealed, &sealed_len));
  ASSERT_EQ((size_t)(CRABS_ECIES_P384_OVERHEAD + sizeof(secret) - 1), sealed_len);
  uint8_t opened[64];
  size_t opened_len = 0;
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_ecies_p384_decrypt(sk, sealed, sealed_len,
                                      opened, sizeof(opened), &opened_len));
  ASSERT_EQ(sizeof(secret) - 1, opened_len);
  ASSERT_EQ(0, memcmp(opened, secret, opened_len));
}

TEST(EciesP384, WrongKeyIsUnauthorized) {
  // Distinct pk buffers — reusing one pk buffer for both keypairs would
  // silently overwrite the recipient key before encrypting.
  uint8_t recipient_pk[CRABS_P384_PK_SIZE], recipient_sk[CRABS_P384_SK_SIZE];
  uint8_t other_pk[CRABS_P384_PK_SIZE], other_sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(recipient_pk, recipient_sk));
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(other_pk, other_sk));
  const uint8_t secret[] = "wrong-key victim";
  uint8_t sealed[64 + CRABS_ECIES_P384_OVERHEAD];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_ecies_p384_encrypt(recipient_pk, secret, sizeof(secret) - 1, sealed, &sealed_len));
  uint8_t opened[64];
  size_t opened_len = 0;
  ASSERT_EQ(CRABS_ERR_UNAUTHORIZED,
            crypto_ecies_p384_decrypt(other_sk, sealed, sealed_len,
                                      opened, sizeof(opened), &opened_len));
}

TEST(EciesP384, TamperIsUnauthorized) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  const uint8_t secret[] = "tamper check";
  uint8_t sealed[64 + CRABS_ECIES_P384_OVERHEAD];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_ecies_p384_encrypt(pk, secret, sizeof(secret) - 1, sealed, &sealed_len));
  sealed[60] ^= 0x01;  // inside the header (eph_pub 49 + iv 12 = 61 bytes)
  uint8_t opened[64];
  size_t opened_len = 0;
  ASSERT_EQ(CRABS_ERR_UNAUTHORIZED,
            crypto_ecies_p384_decrypt(sk, sealed, sealed_len,
                                      opened, sizeof(opened), &opened_len));
}

TEST(EciesP384, TruncatedInputRejected) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  const uint8_t secret[] = "truncation probe";
  uint8_t sealed[64 + CRABS_ECIES_P384_OVERHEAD];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_ecies_p384_encrypt(pk, secret, sizeof(secret) - 1, sealed, &sealed_len));
  uint8_t opened[64];
  size_t opened_len = 0;
  // One byte off the end is structurally indistinguishable from a shorter
  // legitimate payload — the AEAD tag check fails, so it surfaces as the
  // same UNAUTHORIZED family as tamper/wrong-key.
  ASSERT_EQ(CRABS_ERR_UNAUTHORIZED,
            crypto_ecies_p384_decrypt(sk, sealed, sealed_len - 1,
                                      opened, sizeof(opened), &opened_len));
  // Below the fixed-header floor the input is malformed: CRYPTOGRAPHIC_ERROR.
  uint8_t probe[64];
  memset(probe, 0x5a, sizeof(probe));
  ASSERT_EQ(CRABS_ERR_CRYPTOGRAPHIC_ERROR,
            crypto_ecies_p384_decrypt(sk, sealed, CRABS_ECIES_P384_OVERHEAD - 1,
                                      probe, sizeof(probe), &opened_len));
  // probe untouched (no partial release before AEAD success)
  ASSERT_EQ(0x5a, probe[0]);
  (void)sealed_len;
}
