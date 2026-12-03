#include <gtest/gtest.h>
#include <cstring>
#include <cstdint>

extern "C" {
#include "../src/Crypto/pqc.h"
}

static void require_ok(crabs_error_e rc) { ASSERT_EQ(CRABS_SUCCESS, rc); }

TEST(CryptoPq, MlKemKeypairSizes) {
  uint8_t pk[CRABS_MLKEM768_PK_SIZE];
  uint8_t sk[CRABS_MLKEM768_SK_SIZE];
  require_ok(crypto_mlkem768_keypair(pk, sk));
  bool first_two_bytes_nonzero = (pk[0] != 0) || (pk[1] != 0);
  ASSERT_TRUE(first_two_bytes_nonzero);
  ASSERT_TRUE(memcmp(pk, sk, 32) != 0);
}

TEST(CryptoPq, MlKemEncapsulateDecapsulateRoundTrip) {
  uint8_t pk[CRABS_MLKEM768_PK_SIZE], sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(pk, sk));
  uint8_t ct_a[CRABS_MLKEM768_CT_SIZE], ss_a[CRABS_MLKEM768_SS_SIZE];
  uint8_t ct_b[CRABS_MLKEM768_CT_SIZE], ss_b[CRABS_MLKEM768_SS_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_encapsulate(pk, ct_a, ss_a));
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_encapsulate(pk, ct_b, ss_b));
  ASSERT_TRUE(memcmp(ct_a, ct_b, CRABS_MLKEM768_CT_SIZE) != 0);
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_decapsulate(sk, ct_a, ss_b));
  ASSERT_EQ(0, memcmp(ss_a, ss_b, CRABS_MLKEM768_SS_SIZE));
}

TEST(CryptoPq, MlKemWrongKeyYieldsDifferentSecret) {
  uint8_t pk[CRABS_MLKEM768_PK_SIZE], sk[CRABS_MLKEM768_SK_SIZE];
  uint8_t other_pk[CRABS_MLKEM768_PK_SIZE], other_sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(pk, sk));
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(other_pk, other_sk));
  uint8_t ct[CRABS_MLKEM768_CT_SIZE], ss_enc[CRABS_MLKEM768_SS_SIZE];
  uint8_t ss_dec[CRABS_MLKEM768_SS_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_encapsulate(pk, ct, ss_enc));
  // FIPS 203 decapsulation is silent: a wrong sk yields implicitly-rejected
  // ss (not an error). The security guard is that it never matches the true
  // shared secret — downstream AEAD tag checks detect the mismatch.
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_decapsulate(other_sk, ct, ss_dec));
  ASSERT_TRUE(memcmp(ss_enc, ss_dec, CRABS_MLKEM768_SS_SIZE) != 0);
}

// Same silent-rejection contract for ciphertext tampering: success rc, but
// ss must differ from the encapsulator's.
TEST(CryptoPq, MlKemTamperedCtImplicitlyRejected) {
  uint8_t pk[CRABS_MLKEM768_PK_SIZE], sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(pk, sk));
  uint8_t ct[CRABS_MLKEM768_CT_SIZE], ss_enc[CRABS_MLKEM768_SS_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_encapsulate(pk, ct, ss_enc));
  uint8_t tampered_ct[CRABS_MLKEM768_CT_SIZE];
  memcpy(tampered_ct, ct, sizeof(tampered_ct));
  tampered_ct[0] ^= 0x01;
  uint8_t ss_dec[CRABS_MLKEM768_SS_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_decapsulate(sk, tampered_ct, ss_dec));
  ASSERT_TRUE(memcmp(ss_enc, ss_dec, CRABS_MLKEM768_SS_SIZE) != 0);
}

TEST(CryptoPq, HkdfMatchesKnownVectorRfc5869Case1) {
  const uint8_t ikm[22] = {0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
                           0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b};
  const uint8_t salt[13] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c};
  const uint8_t info[10] = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9};
  uint8_t out[42];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt),
                               info, sizeof(info), out, sizeof(out)));
  const uint8_t expected_okm[42] = {
    0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,
    0x2f,0x2a,0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,
    0xec,0xc4,0xc5,0xbf,0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65};
  ASSERT_EQ(0, memcmp(out, expected_okm, sizeof(out)));
}

// NULL salt means zero salt per RFC 5869; empty info means no info.
// OKM = HKDF-SHA256(22*0x0b, salt="", info="", L=32).
TEST(CryptoPq, HkdfNullSaltZeroInfo) {
  const uint8_t ikm[22] = {0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
                           0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b};
  uint8_t out[32];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_hkdf_sha256(ikm, sizeof(ikm), NULL, 0, NULL, 0, out, sizeof(out)));
  const uint8_t expected_okm[32] = {
    0x8d,0xa4,0xe7,0x75,0xa5,0x63,0xc1,0x8f,0x71,0x5f,0x80,0x2a,0x06,0x3c,
    0x5a,0x31,0xb8,0xa1,0x1f,0x5c,0x5e,0xe1,0x87,0x9e,0xc3,0x45,0x4e,0x5f,
    0x3c,0x73,0x8d,0x2d};
  ASSERT_EQ(0, memcmp(out, expected_okm, sizeof(out)));
}
