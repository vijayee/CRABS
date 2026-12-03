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

// ============================================================
// P-384 classical baseline (keypair / ECDH / raw ECDSA)
// ============================================================

// The raw signature is r||s, so each component is exactly half of
// CRABS_P384_SIG_SIZE (= 48 bytes, the P-384 scalar width).
static_assert(CRABS_P384_SIG_SIZE % 2 == 0, "r||s halves must split evenly");
constexpr size_t kHalfSigBytes = CRABS_P384_SIG_SIZE / 2;

// P-384 group order, big-endian. Its top byte is 0xff and the whole value is
// exactly kHalfSigBytes wide, so no leading-zero padding is involved.
constexpr uint8_t kP384Order[kHalfSigBytes] = {
  0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
  0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
  0xc7,0x63,0x4d,0x81,0xf4,0x37,0x2d,0xdf,0x58,0x1a,0x0d,0xb2,
  0x48,0xb0,0xa7,0x7a,0xec,0xec,0x19,0x6a,0xcc,0xc5,0x29,0x73};

TEST(CryptoPq384, KeypairProducesCompressedPublicKey) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  ASSERT_TRUE(pk[0] == 0x02 || pk[0] == 0x03);
  ASSERT_TRUE((sk[0] | sk[1]) != 0);
}

TEST(CryptoPq384, EcdhAgreesBothDirections) {
  uint8_t pk_a[CRABS_P384_PK_SIZE], sk_a[CRABS_P384_SK_SIZE];
  uint8_t pk_b[CRABS_P384_PK_SIZE], sk_b[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk_a, sk_a));
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk_b, sk_b));
  uint8_t secret_ab[CRABS_P384_ECDH_SIZE], secret_ba[CRABS_P384_ECDH_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_ecdh(sk_a, pk_b, secret_ab));
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_ecdh(sk_b, pk_a, secret_ba));
  ASSERT_EQ(0, memcmp(secret_ab, secret_ba, CRABS_P384_ECDH_SIZE));
}

TEST(CryptoPq384, EcdhRejectsInvalidPeerKey) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  uint8_t garbage[CRABS_P384_PK_SIZE];
  memset(garbage, 0x04, sizeof(garbage));   // invalid prefix byte + non-point X
  uint8_t secret[CRABS_P384_ECDH_SIZE];
  ASSERT_NE(CRABS_SUCCESS, crypto_p384_ecdh(sk, garbage, secret));
}

TEST(CryptoPq384, SignVerifyRoundTripAndRejection) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  const uint8_t message[] = "p384 roundtrip";
  uint8_t sig[CRABS_P384_SIG_SIZE];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_p384_sign(sk, message, sizeof(message) - 1, sig));
  ASSERT_TRUE(crypto_p384_verify(pk, message, sizeof(message) - 1, sig));
  ASSERT_FALSE(crypto_p384_verify(pk, (const uint8_t*)"tampered", 8, sig));
  uint8_t damaged[CRABS_P384_SIG_SIZE];
  memcpy(damaged, sig, sizeof(damaged));
  damaged[10] ^= 0x01;
  ASSERT_FALSE(crypto_p384_verify(pk, message, sizeof(message) - 1, damaged));
}

// Low-S discipline (BIP-62): every emitted signature must satisfy
// s <= order/2. half-order's leading byte is 0x7f (rest 0xff), so low-S
// exactly corresponds to s[0] <= 0x7f.
TEST(CryptoPq384, SignEmitsLowS) {
  for (int attempt_count = 0; attempt_count < 32; ++attempt_count) {
    uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
    ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
    const uint8_t message[] = "low-s probe";
    uint8_t sig[CRABS_P384_SIG_SIZE];
    ASSERT_EQ(CRABS_SUCCESS, crypto_p384_sign(sk, message, sizeof(message) - 1, sig));
    ASSERT_TRUE(sig[kHalfSigBytes] <= 0x7f);
  }
}

// (r, n-s) is mathematically valid ECDSA but must be rejected by the
// fail-closed low-S precheck on verify.
TEST(CryptoPq384, VerifyRejectsHighS) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  const uint8_t message[] = "high-s probe";
  uint8_t sig[CRABS_P384_SIG_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_sign(sk, message, sizeof(message) - 1, sig));
  uint8_t s_component[kHalfSigBytes];
  memcpy(s_component, sig + kHalfSigBytes, kHalfSigBytes);
  // s_high = order - s_component (unsigned big-endian subtract with borrow).
  unsigned borrow_count = 0;
  for (int byte_index = (int)kHalfSigBytes - 1; byte_index >= 0; --byte_index) {
    unsigned diff = (unsigned)kP384Order[byte_index] - (unsigned)s_component[byte_index] - borrow_count;
    s_component[byte_index] = (uint8_t)(diff & 0xff);
    borrow_count = (diff >> 8) & 0x01;
  }
  uint8_t high_s_sig[CRABS_P384_SIG_SIZE];
  memcpy(high_s_sig, sig, kHalfSigBytes);
  memcpy(high_s_sig + kHalfSigBytes, s_component, kHalfSigBytes);
  ASSERT_FALSE(crypto_p384_verify(pk, message, sizeof(message) - 1, high_s_sig));
}

// Degenerate scalars (all-zero sk) must fail cleanly, not produce keys or
// secrets derived from them.
TEST(CryptoPq384, ZeroSecretKeyRejected) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  uint8_t zero_sk[CRABS_P384_SK_SIZE] = {0};
  uint8_t sig[CRABS_P384_SIG_SIZE];
  const uint8_t message[] = "zero sk";
  ASSERT_NE(CRABS_SUCCESS,
            crypto_p384_sign(zero_sk, message, sizeof(message) - 1, sig));
  uint8_t peer_pk[CRABS_P384_PK_SIZE], peer_sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(peer_pk, peer_sk));
  uint8_t secret[CRABS_P384_ECDH_SIZE];
  ASSERT_NE(CRABS_SUCCESS, crypto_p384_ecdh(zero_sk, peer_pk, secret));
}

// Private scalars are only valid in [1, order-1]: sk == order (the smallest
// out-of-range value above zero) must be rejected by both sign and ECDH.
// The order is exactly kHalfSigBytes wide and its top byte is 0xff, so its
// big-endian form fills the sk buffer without leading-zero padding.
TEST(CryptoPq384, OrderRangeSkRejected) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  uint8_t order_sk[CRABS_P384_SK_SIZE];
  static_assert(sizeof(kP384Order) == CRABS_P384_SK_SIZE,
                "P-384 order must be exactly the scalar width");
  memcpy(order_sk, kP384Order, sizeof(order_sk));
  uint8_t sig[CRABS_P384_SIG_SIZE];
  const uint8_t message[] = "order-range sk";
  ASSERT_NE(CRABS_SUCCESS,
            crypto_p384_sign(order_sk, message, sizeof(message) - 1, sig));
  uint8_t peer_pk[CRABS_P384_PK_SIZE], peer_sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(peer_pk, peer_sk));
  uint8_t secret[CRABS_P384_ECDH_SIZE];
  ASSERT_NE(CRABS_SUCCESS, crypto_p384_ecdh(order_sk, peer_pk, secret));
}
