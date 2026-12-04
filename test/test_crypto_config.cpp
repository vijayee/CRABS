//
// Task 5 (PQC design 2026-12-03 §config): crypto_config_t write/accept split.
// Defaults write the classical P-384 baseline while accepting every
// implemented read path; narrower pins refuse newer modes.
//

#include <gtest/gtest.h>
extern "C" {
#include "Crypto/crypto_config.h"
#include "Crypto/crypto.h"     // CRABS_ENVELOPE_ENC_* bytes (no longer via crypto_config.h)
#include "Crypto/sig_scheme.h"
}

TEST(CryptoConfig, DefaultsWriteClassicP384) {
  crypto_config_t config = crypto_config_default();
  ASSERT_EQ(CRABS_ENVELOPE_ALG_ECIES_P384,  config.envelope_write);
  ASSERT_EQ(CRABS_CONTENT_ALG_ABE_ONLY,     config.content_write);
  ASSERT_EQ(ECDSA_P384,                     config.sig_write_scheme);
  // Accept side: everything implemented is readable.
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x03, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_P384_ECIES));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_HYBRID_MLKEM));
  ASSERT_TRUE(crypto_config_content_accepts(&config, CRABS_CONTENT_ALG_ABE_ONLY));
  ASSERT_TRUE(crypto_config_content_accepts(&config, CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, ECDSA_SECP256K1));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, ECDSA_P384));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, DILITHIUM_3));
}

TEST(CryptoConfig, AcceptMasksGateIndividualModes) {
  crypto_config_t config = crypto_config_default();
  config.envelope_accept_mask &= ~(1u << CRABS_ACCEPT_BIT_ENVELOPE_HYBRID_MLKEM);
  config.sig_accept_mask &= ~(1u << CRABS_SIG_ACCEPT_BIT_MLDSA65);
  ASSERT_FALSE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_HYBRID_MLKEM));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_P384_ECIES));
  ASSERT_FALSE(crypto_config_sig_accepts(&config, DILITHIUM_3));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, ECDSA_P384));
}

TEST(CryptoConfig, ClassicOnlyPinRefusesEverythingPq) {
  crypto_config_t config = crypto_config_classic_only();
  ASSERT_FALSE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_HYBRID_MLKEM));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x03, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_FALSE(crypto_config_content_accepts(&config, CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED));
  ASSERT_FALSE(crypto_config_sig_accepts(&config, DILITHIUM_3));
  ASSERT_EQ(CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3, config.envelope_write);
}

// PQ is opt-in per spec: pq_preferred flips the WRITE side only; the accept
// masks inherit from default, so classical read paths stay permitted.
TEST(CryptoConfig, PqPreferredWritesPqButInheritsClassicAccepts) {
  crypto_config_t config = crypto_config_pq_preferred();
  ASSERT_EQ(CRABS_ENVELOPE_ALG_HYBRID_MLKEM,       config.envelope_write);
  ASSERT_EQ(CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED,   config.content_write);
  ASSERT_EQ(DILITHIUM_3,                           config.sig_write_scheme);
  // Inherited accept masks (load-bearing): classical modes still readable.
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x03, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_P384_ECIES));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, ECDSA_SECP256K1));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, ECDSA_P384));
  ASSERT_TRUE(crypto_config_content_accepts(&config, CRABS_CONTENT_ALG_ABE_ONLY));
  // The PQ write targets are themselves readable too.
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_HYBRID_MLKEM));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, DILITHIUM_3));
  ASSERT_TRUE(crypto_config_content_accepts(&config, CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED));
}

// Unknown wire values must fail closed.
TEST(CryptoConfig, UnknownModesFailClosed) {
  crypto_config_t config = crypto_config_default();
  // Garbage format_version: between (0x02) and past (0x05) the known versions.
  ASSERT_FALSE(crypto_config_envelope_accepts(&config, 0x02, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_FALSE(crypto_config_envelope_accepts(&config, 0x05, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  // Known format_version but unknown enc_alg.
  ASSERT_FALSE(crypto_config_envelope_accepts(&config, 0x04, 0x7F));
  // Unregistered signature scheme.
  ASSERT_FALSE(crypto_config_sig_accepts(&config, ED25519));
}

// NULL config: every predicate refuses.
TEST(CryptoConfig, NullConfigFailsClosed) {
  ASSERT_FALSE(crypto_config_envelope_accepts(NULL, 0x03, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_FALSE(crypto_config_content_accepts(NULL, CRABS_CONTENT_ALG_ABE_ONLY));
  ASSERT_FALSE(crypto_config_sig_accepts(NULL, ECDSA_SECP256K1));
}

// ============================================================
// Packed 15-byte image (crypto_config_pack / crypto_config_unpack)
// ============================================================
// The image is the single transport the wasm and N-API bindings share, so
// the round trip is load-bearing: every field survives, byte-exact offsets
// match crypto_config.h, and wrong-length inputs refuse.

static void ExpectConfigsEqual(const crypto_config_t& expected,
                               const crypto_config_t& actual) {
  ASSERT_EQ((int)expected.envelope_write, (int)actual.envelope_write);
  ASSERT_EQ(expected.envelope_accept_mask, actual.envelope_accept_mask);
  ASSERT_EQ((int)expected.content_write, (int)actual.content_write);
  ASSERT_EQ(expected.content_accept_mask, actual.content_accept_mask);
  ASSERT_EQ((int)expected.sig_write_scheme, (int)actual.sig_write_scheme);
  ASSERT_EQ(expected.sig_accept_mask, actual.sig_accept_mask);
}

TEST(CryptoConfig, PackUnpackRoundTripDefault) {
  crypto_config_t original = crypto_config_default();
  uint8_t packed[CRABS_CRYPTO_CONFIG_PACKED_SIZE];
  crypto_config_pack(&original, packed);

  crypto_config_t restored = crypto_config_classic_only();  // poison with a different shape
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_config_unpack(packed, CRABS_CRYPTO_CONFIG_PACKED_SIZE, &restored));
  ExpectConfigsEqual(original, restored);
}

// Every named preset survives the image round trip unchanged.
TEST(CryptoConfig, PackUnpackRoundTripPresets) {
  const crypto_config_t presets[] = {
      crypto_config_default(),
      crypto_config_classic_only(),
      crypto_config_pq_preferred(),
  };
  for (const crypto_config_t& original : presets) {
    uint8_t packed[CRABS_CRYPTO_CONFIG_PACKED_SIZE];
    crypto_config_pack(&original, packed);
    crypto_config_t restored;
    ASSERT_EQ(CRABS_SUCCESS,
              crypto_config_unpack(packed, sizeof(packed), &restored));
    ExpectConfigsEqual(original, restored);
  }
}

// Packed byte offsets (only observable via the default: distinctive values
// on every field confirm the offsets, not just total length).
TEST(CryptoConfig, PackOffsetsLittleEndian) {
  crypto_config_t config = crypto_config_pq_preferred();
  config.envelope_accept_mask   = 0xA1B2C3D4u;
  config.content_accept_mask    = 0x01020304u;
  config.sig_accept_mask        = 0xFFFFFFFFu;
  config.sig_write_scheme       = DILITHIUM_3;
  config.envelope_write         = CRABS_ENVELOPE_ALG_HYBRID_MLKEM;
  config.content_write          = CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED;
  uint8_t packed[CRABS_CRYPTO_CONFIG_PACKED_SIZE];
  crypto_config_pack(&config, packed);

  ASSERT_EQ((uint8_t)CRABS_ENVELOPE_ALG_HYBRID_MLKEM, packed[0]);
  ASSERT_EQ(0xD4u, packed[1]);  // u32 little-endian: low byte first
  ASSERT_EQ(0xC3u, packed[2]);
  ASSERT_EQ(0xB2u, packed[3]);
  ASSERT_EQ(0xA1u, packed[4]);
  ASSERT_EQ((uint8_t)CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED, packed[5]);
  ASSERT_EQ(0x04u, packed[6]);
  ASSERT_EQ(0x03u, packed[7]);
  ASSERT_EQ(0x02u, packed[8]);
  ASSERT_EQ(0x01u, packed[9]);
  ASSERT_EQ((uint8_t)DILITHIUM_3, packed[10]);
  ASSERT_EQ(0xFFu, packed[11]);
  ASSERT_EQ(0xFFu, packed[12]);
  ASSERT_EQ(0xFFu, packed[13]);
  ASSERT_EQ(0xFFu, packed[14]);
}

TEST(CryptoConfig, UnpackRefusesWrongLengthAndNull) {
  crypto_config_t config;
  uint8_t packed[CRABS_CRYPTO_CONFIG_PACKED_SIZE] = {0};
  // Too short, too long, and NULL image/state all refuse.
  EXPECT_EQ(CRABS_ERR_INVALID_PARAM, crypto_config_unpack(packed, CRABS_CRYPTO_CONFIG_PACKED_SIZE - 1, &config));
  EXPECT_EQ(CRABS_ERR_INVALID_PARAM, crypto_config_unpack(packed, CRABS_CRYPTO_CONFIG_PACKED_SIZE + 1, &config));
  EXPECT_EQ(CRABS_ERR_INVALID_PARAM, crypto_config_unpack(NULL, CRABS_CRYPTO_CONFIG_PACKED_SIZE, &config));
  EXPECT_EQ(CRABS_ERR_INVALID_PARAM, crypto_config_unpack(packed, CRABS_CRYPTO_CONFIG_PACKED_SIZE, NULL));
}

// Phase 3b Task 4: the V4-secp write alg (id 3) is a DISTINCT value from the
// frozen V3 alg, packs/unpacks byte-exact through the 15-byte image (both
// bindings carry it), and its READ-side mapping stays the EXISTING
// V4_SECP256K1 accept bit — id 3 is a write selector only.
TEST(CryptoConfig, V4SecpWriteAlgIdPacksAndMapsToExistingReadBit) {
  ASSERT_EQ(3, (int)CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4);
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4;
  uint8_t packed[CRABS_CRYPTO_CONFIG_PACKED_SIZE];
  crypto_config_pack(&config, packed);
  ASSERT_EQ((uint8_t)3, packed[0]);
  crypto_config_t unpacked;
  ASSERT_EQ(CRABS_SUCCESS, crypto_config_unpack(packed, sizeof(packed), &unpacked));
  ASSERT_EQ(CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4, unpacked.envelope_write);
  // Read mapping: v4 + enc_alg 0x00 rides the existing bit (v3 still maps
  // to its own).
  crypto_config_t only_v4_secp = crypto_config_default();
  only_v4_secp.envelope_accept_mask = 1u << CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1;
  ASSERT_TRUE(crypto_config_envelope_accepts(&only_v4_secp, 0x04, 0x00));
  ASSERT_FALSE(crypto_config_envelope_accepts(&only_v4_secp, 0x03, 0x00));
}
