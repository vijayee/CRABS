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
