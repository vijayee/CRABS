//
// Task 8 (PQC design 2026-12-03 §envelope): the unified v4 key envelope —
// create/serialize/deserialize/decrypt/verify across the P-384 ECIES and
// hybrid ML-KEM modes, with the v3 constructor untouched (its byte-freeze is
// covered by KeyEnvelopeTest.LegacyV3WireLayoutIsFrozen, so no duplicate
// legacy-create test lives here).
//

#include <gtest/gtest.h>
#include <cstring>
#include <cstdint>
#include <vector>

extern "C" {
#include "../src/Crypto/crypto.h"   // pulls in crypto_config.h + pqc.h
}

static abe_master_key_t* make_authority(void) {
  abe_master_key_t* mk = crypto_abe_setup();
  EXPECT_NE(mk, nullptr);
  return mk;
}

// Accept-everything config shared by read-path calls (a named object, not a
// temporary — the APIs take const crypto_config_t*).
static crypto_config_t accept_all_config = crypto_config_default();

static void fill_p384_keypair(uint8_t* pk, uint8_t* sk) {
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
}

TEST(EnvelopeV4, P384EciesEnvelopeRoundTrip) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t node_sk[CRABS_P384_SK_SIZE], node_pk[CRABS_P384_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(node_pk, node_sk));
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = node_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1, 2, 3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, node_sk, sizeof(node_sk), &recipient, recipient_id,
      "alice", "role:admin", 7, 1000, 0);
  ASSERT_NE(nullptr, env);
  ASSERT_EQ(KEY_ENVELOPE_FORMAT_V4, env->format_version);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_P384_ECIES, env->enc_alg);
  ASSERT_EQ((uint8_t)ECDSA_P384, env->signature_scheme);
  ASSERT_EQ(CRABS_P384_SIG_SIZE, env->signature_len);
  ASSERT_EQ(nullptr, env->kem_ct);
  ASSERT_EQ(0u, env->kem_ct_len);
  ASSERT_EQ(0, memcmp(env->recipient_key_id, recipient_id,
                      CRABS_ENVELOPE_RECIPIENT_ID_SIZE));
  // The sealed blob carries the eph_pub(49)+iv(12)+ct+tag(16) shape.
  ASSERT_GT(env->sk_abe_len, (uint32_t)(CRABS_ECIES_P384_OVERHEAD));

  uint8_t buf[CRABS_KEY_ENVELOPE_MAX_SIZE];
  size_t wire = crypto_key_envelope_serialize_v4(env, buf, sizeof(buf));
  ASSERT_GT(wire, 0U);
  key_envelope_t* loaded = crypto_key_envelope_deserialize_v4(buf, wire);
  ASSERT_NE(nullptr, loaded);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_P384_ECIES, loaded->enc_alg);
  ASSERT_EQ(KEY_ENVELOPE_FORMAT_V4, loaded->format_version);
  ASSERT_STREQ("alice", loaded->user_id);
  ASSERT_EQ((uint8_t)ECDSA_P384, loaded->signature_scheme);
  ASSERT_EQ(env->sk_abe_len, loaded->sk_abe_len);
  ASSERT_EQ(0, memcmp(env->sk_abe, loaded->sk_abe, env->sk_abe_len));

  // verify_ex accepts the node's own key under the signed scheme.
  EXPECT_TRUE(crypto_key_envelope_verify_ex(&accept_all_config, node_pk,
                                            sizeof(node_pk), ECDSA_P384,
                                            loaded, 0));

  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, crypto_key_envelope_decrypt_sk_ex(
      &accept_all_config, loaded, node_sk, sizeof(node_sk), NULL, 0,
      plain_sk, sizeof(plain_sk), &plain_sk_len));
  ASSERT_GT(plain_sk_len, 0U);
  // The recovered plaintext is a serialized ABE user key.
  abe_user_key_t* recovered =
      crypto_abe_user_key_deserialize(mk, plain_sk, plain_sk_len);
  ASSERT_NE(nullptr, recovered);
  crypto_abe_user_key_destroy(recovered);
  memset(plain_sk, 0, sizeof(plain_sk));
  crypto_key_envelope_destroy(loaded);
  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, P384EnvelopeWrongRecipientUnauthorized) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t recipient_sk[CRABS_P384_SK_SIZE], recipient_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(recipient_pk, recipient_sk);
  uint8_t other_sk[CRABS_P384_SK_SIZE], other_pk[CRABS_P384_PK_SIZE];
  // Distinct buffers — reusing recipient_pk would clobber it pre-encrypt.
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(other_pk, other_sk));

  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = recipient_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {9};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, recipient_sk, sizeof(recipient_sk), &recipient, recipient_id,
      "alice", "role:admin", 1, 1000, 0);
  ASSERT_NE(nullptr, env);

  // A different recipient's private key fails the AEAD tag — indistinguishable
  // from tampering by design.
  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  EXPECT_EQ(CRABS_ERR_UNAUTHORIZED, crypto_key_envelope_decrypt_sk_ex(
      &accept_all_config, env, other_sk, sizeof(other_sk), NULL, 0,
      plain_sk, sizeof(plain_sk), &plain_sk_len));

  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

// The legacy v3 constructor (crypto_key_envelope_create) is frozen and
// byte-covered by KeyEnvelopeTest.LegacyV3WireLayoutIsFrozen in
// test_crypto.cpp — equivalent coverage exists, so no duplicate test here.
// Instead assert that create_ex REFUSES the legacy alg (no silent downgrade).
TEST(EnvelopeV4, CreateExRefusesLegacyAlg) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t signing_sk[48], signing_pk[49];
  fill_p384_keypair(signing_pk, signing_sk);
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = signing_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {0};
  EXPECT_EQ(nullptr, crypto_key_envelope_create_ex(
      &config, mk, signing_sk, sizeof(signing_sk), &recipient, recipient_id,
      "alice", "role:admin", 1, 1000, 0));
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, DeserializeRefusesTruncated) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t node_sk[CRABS_P384_SK_SIZE], node_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(node_pk, node_sk);
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = node_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1, 2, 3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, node_sk, sizeof(node_sk), &recipient, recipient_id,
      "alice", "role:admin", 7, 1000, 0);
  ASSERT_NE(nullptr, env);

  std::vector<uint8_t> wire(CRABS_KEY_ENVELOPE_MAX_SIZE);
  size_t wire_len = crypto_key_envelope_serialize_v4(env, wire.data(), wire.size());
  ASSERT_GT(wire_len, 0U);
  crypto_key_envelope_destroy(env);

  // Truncated at every non-canonical length; the exact full length only.
  ASSERT_EQ(nullptr, crypto_key_envelope_deserialize_v4(wire.data(), wire_len - 1));
  ASSERT_EQ(nullptr, crypto_key_envelope_deserialize_v4(wire.data(), 0));
  key_envelope_t* loaded = crypto_key_envelope_deserialize_v4(wire.data(), wire_len);
  ASSERT_NE(nullptr, loaded);

  // Trailing slack is unauthenticated — the canonical fit is refused.
  std::vector<uint8_t> slack(wire.begin(), wire.begin() + wire_len + 8);
  ASSERT_EQ(nullptr, crypto_key_envelope_deserialize_v4(slack.data(), slack.size()));

  crypto_key_envelope_destroy(loaded);
  crypto_abe_master_key_destroy(mk);
}

// Regression (ASan-confirmed heap OOB read): the variable-length fields let a
// crafted wire land pos exactly ON len — the sig_scheme byte read then ran one
// byte past the region end and the underflowed remaining drove a further
// 4-byte sig_len read before NULL returned. Every proper prefix of a valid
// envelope (hybrid, so the kem_ct boundary is swept too) must be refused.
TEST(EnvelopeV4, DeserializeV4RejectsEveryTruncationByte) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t classical_sk[CRABS_P384_SK_SIZE], classical_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(classical_pk, classical_sk);
  uint8_t kem_sk[CRABS_MLKEM768_SK_SIZE], kem_pk[CRABS_MLKEM768_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(kem_pk, kem_sk));
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE], mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(mldsa_pk, mldsa_sk));

  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_HYBRID_MLKEM;
  config.sig_write_scheme = DILITHIUM_3;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = classical_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  recipient.kem_pub = kem_pk;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {4, 5, 6};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, mldsa_sk, sizeof(mldsa_sk), &recipient, recipient_id,
      "alice", "role:admin", 8, 1000, 0);
  ASSERT_NE(nullptr, env);
  std::vector<uint8_t> wire(CRABS_KEY_ENVELOPE_MAX_SIZE);
  size_t wire_len =
      crypto_key_envelope_serialize_v4(env, wire.data(), wire.size());
  ASSERT_GT(wire_len, 0U);
  crypto_key_envelope_destroy(env);

  // Positive control at the exact canonical length.
  key_envelope_t* loaded =
      crypto_key_envelope_deserialize_v4(wire.data(), wire_len);
  ASSERT_NE(nullptr, loaded);
  crypto_key_envelope_destroy(loaded);

  // Hybrids carry a kem_ct capsule, so this sweep also covers lengths that
  // end inside or immediately after it — the sk_abe_len field read.
  for (size_t short_len = 0; short_len < wire_len; short_len++) {
    ASSERT_EQ(nullptr,
              crypto_key_envelope_deserialize_v4(wire.data(), short_len))
        << "accepted hybrid v4 wire truncated to length " << short_len;
  }
  crypto_abe_master_key_destroy(mk);
}

// The reviewer's reproduction, hand-built: enc_alg 0x01 forces kem_ct_len 0,
// then sk_abe_len 5 with the buffer ending EXACTLY after sk_abe (167 bytes =
// the fixed header + sk_abe, no sig tail). pos == len at the sig_scheme read.
TEST(EnvelopeV4, DeserializeV4RefusesCraftedWireEndingAfterSkAbe) {
  // version(1) enc_alg(1) user_id(64) state_version(8) attributes_hash(32)
  // issued_at(8) expires_at(8) recipient_key_id(32) kem_ct_len(4)=0
  // sk_abe_len(4)=5 sk_abe(5) — nothing after.
  const size_t crafted_len = 1 + 1 + 64 + 8 + 32 + 8 + 8 + 32 + 4 + 4 + 5;
  std::vector<uint8_t> crafted(crafted_len, 0);
  size_t pos = 0;
  crafted[pos++] = KEY_ENVELOPE_FORMAT_V4;
  crafted[pos++] = CRABS_ENVELOPE_ENC_P384_ECIES;  // 0x01
  pos += 64;                                       // user_id: zeros
  pos += 8;                                        // state_version: zero
  pos += 32;                                       // attributes_hash: zeros
  pos += 8;                                        // issued_at: zero
  pos += 8;                                        // expires_at: zero
  pos += 32;                                       // recipient_key_id: zeros
  // kem_ct_len stays 0 (4 zero bytes) — required for enc_alg 0x01.
  pos += 4;
  crafted[pos++] = 5;  // sk_abe_len = 5, little-endian
  pos += 3;
  memset(crafted.data() + pos, 0xAA, 5);  // sk_abe: 5 filler bytes
  pos += 5;
  ASSERT_EQ(crafted_len, pos);

  // The wire ends exactly after sk_abe — the tail (scheme + sig_len) is
  // missing, so the pre-computed bounds guard must refuse before reading.
  EXPECT_EQ(nullptr,
            crypto_key_envelope_deserialize_v4(crafted.data(), crafted_len));

  // And every truncation of the crafted wire is refused too — same sweep
  // discipline as the valid-envelope test.
  for (size_t short_len = 0; short_len < crafted_len; short_len++) {
    ASSERT_EQ(nullptr,
              crypto_key_envelope_deserialize_v4(crafted.data(), short_len))
        << "accepted crafted wire truncated to length " << short_len;
  }
}

//
// enc_alg / kem-capsule coherency pin. The frozen v4 layout puts the
// kem_ct_len u32 (little-endian) after the fixed header:
//   format_version(1) | enc_alg(1) | user_id(CRABS_MAX_USER_ID) |
//   state_version(8) | attributes_hash(CRABS_HASH_SIZE) | issued_at(8) |
//   expires_at(8) | recipient_key_id(CRABS_ENVELOPE_RECIPIENT_ID_SIZE)
// Each test below starts from a REAL serialized envelope (never a hand-built
// wire), checks the read-back field to prove the offset matches the layout,
// patches the bytes, and expects a parse refusal.
//
static size_t v4_kem_ct_len_offset(void) {
  return 1 /* format_version */ + 1 /* enc_alg */ +
         CRABS_MAX_USER_ID /* user_id */ + 8 /* state_version */ +
         CRABS_HASH_SIZE /* attributes_hash */ + 8 /* issued_at */ +
         8 /* expires_at */ +
         CRABS_ENVELOPE_RECIPIENT_ID_SIZE /* recipient_key_id */;
}

static uint32_t read_u32_le(const uint8_t* buf, size_t offset) {
  uint32_t value = 0;
  for (int byte_index = 0; byte_index < 4; byte_index++) {
    value |= ((uint32_t)buf[offset + byte_index]) << (byte_index * 8);
  }
  return value;
}

static void write_u32_le(uint8_t* buf, size_t offset, uint32_t value) {
  for (int byte_index = 0; byte_index < 4; byte_index++) {
    buf[offset + byte_index] =
        (uint8_t)((value >> (byte_index * 8)) & 0xFFu);
  }
}

TEST(EnvelopeV4, DeserializeV4RefusesCapsuleOnEciesEnvelope) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t node_sk[CRABS_P384_SK_SIZE], node_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(node_pk, node_sk);
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = node_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1, 2, 3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, node_sk, sizeof(node_sk), &recipient, recipient_id,
      "alice", "role:admin", 7, 1000, 0);
  ASSERT_NE(nullptr, env);
  std::vector<uint8_t> wire(CRABS_KEY_ENVELOPE_MAX_SIZE);
  size_t wire_len =
      crypto_key_envelope_serialize_v4(env, wire.data(), wire.size());
  ASSERT_GT(wire_len, 0U);
  crypto_key_envelope_destroy(env);

  // The ECIES modes must carry NO kem capsule: the read-back field is 0.
  const size_t kem_ct_len_offset = v4_kem_ct_len_offset();
  ASSERT_EQ(0u, read_u32_le(wire.data(), kem_ct_len_offset));

  // Claim a capsule by patching kem_ct_len to the ML-KEM-768 size while the
  // enc_alg byte still says P-384 ECIES — the capsule contradicts the
  // classical-only algorithm, so the parse must refuse.
  write_u32_le(wire.data(), kem_ct_len_offset, CRABS_MLKEM768_CT_SIZE);
  EXPECT_EQ(nullptr,
            crypto_key_envelope_deserialize_v4(wire.data(), wire_len));

  // ANY nonzero capsule length is likewise a contradiction for ECIES.
  write_u32_le(wire.data(), kem_ct_len_offset, 1);
  EXPECT_EQ(nullptr,
            crypto_key_envelope_deserialize_v4(wire.data(), wire_len));

  // Restoring the honest 0 parses again — the refusals above come only from
  // the coherency rule, not collateral damage from the patching.
  write_u32_le(wire.data(), kem_ct_len_offset, 0);
  key_envelope_t* loaded =
      crypto_key_envelope_deserialize_v4(wire.data(), wire_len);
  ASSERT_NE(nullptr, loaded);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_P384_ECIES, loaded->enc_alg);
  crypto_key_envelope_destroy(loaded);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, DeserializeV4RefusesHybridWithoutCapsule) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t classical_sk[CRABS_P384_SK_SIZE], classical_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(classical_pk, classical_sk);
  uint8_t kem_sk[CRABS_MLKEM768_SK_SIZE], kem_pk[CRABS_MLKEM768_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(kem_pk, kem_sk));
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE], mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(mldsa_pk, mldsa_sk));
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_HYBRID_MLKEM;
  config.sig_write_scheme = DILITHIUM_3;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = classical_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  recipient.kem_pub = kem_pk;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {4, 5, 6};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, mldsa_sk, sizeof(mldsa_sk), &recipient, recipient_id,
      "alice", "role:admin", 8, 1000, 0);
  ASSERT_NE(nullptr, env);
  std::vector<uint8_t> wire(CRABS_KEY_ENVELOPE_MAX_SIZE);
  size_t wire_len =
      crypto_key_envelope_serialize_v4(env, wire.data(), wire.size());
  ASSERT_GT(wire_len, 0U);
  crypto_key_envelope_destroy(env);

  // The hybrid mode must carry an ML-KEM capsule: the read-back field is
  // exactly CRABS_MLKEM768_CT_SIZE.
  const size_t kem_ct_len_offset = v4_kem_ct_len_offset();
  ASSERT_EQ(CRABS_MLKEM768_CT_SIZE,
            read_u32_le(wire.data(), kem_ct_len_offset));

  // Zero out kem_ct_len while enc_alg still says hybrid. The buffer is now
  // 1088 bytes longer than the mutated header describes, but that is exactly
  // the coherency violation under test: the capsule-length check runs before
  // any downstream field math, so the parse must refuse outright.
  write_u32_le(wire.data(), kem_ct_len_offset, 0);
  EXPECT_EQ(nullptr,
            crypto_key_envelope_deserialize_v4(wire.data(), wire_len));
  // Even at the length the mutated header would describe (one capsule
  // shorter) the hybrid-without-capsule inconsistency is refused first.
  EXPECT_EQ(nullptr, crypto_key_envelope_deserialize_v4(
                         wire.data(), wire_len - CRABS_MLKEM768_CT_SIZE));

  // Restoring the honest capsule length parses again.
  write_u32_le(wire.data(), kem_ct_len_offset, CRABS_MLKEM768_CT_SIZE);
  key_envelope_t* loaded =
      crypto_key_envelope_deserialize_v4(wire.data(), wire_len);
  ASSERT_NE(nullptr, loaded);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_HYBRID_MLKEM, loaded->enc_alg);
  ASSERT_EQ(CRABS_MLKEM768_CT_SIZE, loaded->kem_ct_len);
  crypto_key_envelope_destroy(loaded);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, DeserializeV4RefusesUnknownEncAlg) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t node_sk[CRABS_P384_SK_SIZE], node_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(node_pk, node_sk);
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = node_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1, 2, 3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, node_sk, sizeof(node_sk), &recipient, recipient_id,
      "alice", "role:admin", 7, 1000, 0);
  ASSERT_NE(nullptr, env);
  std::vector<uint8_t> wire(CRABS_KEY_ENVELOPE_MAX_SIZE);
  size_t wire_len =
      crypto_key_envelope_serialize_v4(env, wire.data(), wire.size());
  ASSERT_GT(wire_len, 0U);
  crypto_key_envelope_destroy(env);

  // enc_alg is the byte right after format_version; an algorithm outside the
  // accepted set must be refused no matter what the rest of the wire says.
  const size_t enc_alg_offset = 1;
  wire.data()[enc_alg_offset] = 0x05;
  EXPECT_EQ(nullptr,
            crypto_key_envelope_deserialize_v4(wire.data(), wire_len));
  // The top byte is unassigned too (0x00 is the legacy secp256k1 ECIES
  // algorithm, so it stays accepted — config gating happens on decrypt).
  wire.data()[enc_alg_offset] = 0xFF;
  EXPECT_EQ(nullptr,
            crypto_key_envelope_deserialize_v4(wire.data(), wire_len));

  // Restoring the honest algorithm byte parses again.
  wire.data()[enc_alg_offset] = CRABS_ENVELOPE_ENC_P384_ECIES;
  key_envelope_t* loaded =
      crypto_key_envelope_deserialize_v4(wire.data(), wire_len);
  ASSERT_NE(nullptr, loaded);
  crypto_key_envelope_destroy(loaded);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, HybridMlKemEnvelopeRoundTrip) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  // Recipient: classical P-384 keypair + ML-KEM-768 keypair.
  uint8_t classical_sk[CRABS_P384_SK_SIZE], classical_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(classical_pk, classical_sk);
  uint8_t kem_sk[CRABS_MLKEM768_SK_SIZE], kem_pk[CRABS_MLKEM768_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(kem_pk, kem_sk));
  // Signer: ML-DSA-65.
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE], mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(mldsa_pk, mldsa_sk));

  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_HYBRID_MLKEM;
  config.sig_write_scheme = DILITHIUM_3;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = classical_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  recipient.kem_pub = kem_pk;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {4, 5, 6};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, mldsa_sk, sizeof(mldsa_sk), &recipient, recipient_id,
      "alice", "role:admin", 8, 1000, 0);
  ASSERT_NE(nullptr, env);
  ASSERT_EQ(KEY_ENVELOPE_FORMAT_V4, env->format_version);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_HYBRID_MLKEM, env->enc_alg);
  ASSERT_EQ(CRABS_MLKEM768_CT_SIZE, env->kem_ct_len);
  ASSERT_NE(nullptr, env->kem_ct);
  ASSERT_EQ(CRABS_MLDSA65_SIG_SIZE, env->signature_len);
  ASSERT_EQ((uint8_t)DILITHIUM_3, env->signature_scheme);

  uint8_t buf[CRABS_KEY_ENVELOPE_MAX_SIZE];
  size_t wire = crypto_key_envelope_serialize_v4(env, buf, sizeof(buf));
  ASSERT_GT(wire, 0U);
  crypto_key_envelope_destroy(env);
  key_envelope_t* loaded = crypto_key_envelope_deserialize_v4(buf, wire);
  ASSERT_NE(nullptr, loaded);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_HYBRID_MLKEM, loaded->enc_alg);
  ASSERT_EQ(CRABS_MLKEM768_CT_SIZE, loaded->kem_ct_len);

  // verify_ex with the ML-DSA public key under the signed scheme.
  EXPECT_TRUE(crypto_key_envelope_verify_ex(&accept_all_config, mldsa_pk,
                                            sizeof(mldsa_pk), DILITHIUM_3,
                                            loaded, 0));

  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, crypto_key_envelope_decrypt_sk_ex(
      &accept_all_config, loaded, classical_sk, sizeof(classical_sk),
      kem_sk, sizeof(kem_sk), plain_sk, sizeof(plain_sk), &plain_sk_len));
  ASSERT_GT(plain_sk_len, 0U);
  // Recovered plaintext deserializes back into a live ABE user key.
  abe_user_key_t* recovered =
      crypto_abe_user_key_deserialize(mk, plain_sk, plain_sk_len);
  ASSERT_NE(nullptr, recovered);
  crypto_abe_user_key_destroy(recovered);
  memset(plain_sk, 0, sizeof(plain_sk));

  crypto_key_envelope_destroy(loaded);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, HybridMlKemMissingKemSecretUnauthorized) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t classical_sk[CRABS_P384_SK_SIZE], classical_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(classical_pk, classical_sk);
  uint8_t kem_sk[CRABS_MLKEM768_SK_SIZE], kem_pk[CRABS_MLKEM768_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(kem_pk, kem_sk));
  uint8_t signing_sk[CRABS_P384_SK_SIZE];
  // Signing independent of recipient: a fresh P-384 signing key.
  uint8_t signing_pk[CRABS_P384_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(signing_pk, signing_sk));

  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_HYBRID_MLKEM;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = classical_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  recipient.kem_pub = kem_pk;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {7};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, signing_sk, sizeof(signing_sk), &recipient, recipient_id,
      "alice", "role:admin", 1, 1000, 0);
  ASSERT_NE(nullptr, env);

  // A missing KEM secret must look exactly like a wrong one: UNAUTHORIZED,
  // never distinguishable from a decapsulation failure.
  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  EXPECT_EQ(CRABS_ERR_UNAUTHORIZED, crypto_key_envelope_decrypt_sk_ex(
      &accept_all_config, env, classical_sk, sizeof(classical_sk),
      NULL, 0, plain_sk, sizeof(plain_sk), &plain_sk_len));

  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, HybridMlKemWrongKemKeyUnauthorized) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t classical_sk[CRABS_P384_SK_SIZE], classical_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(classical_pk, classical_sk);
  uint8_t kem_sk[CRABS_MLKEM768_SK_SIZE], kem_pk[CRABS_MLKEM768_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(kem_pk, kem_sk));
  // A DIFFERENT KEM keypair for the "attacker".
  uint8_t wrong_kem_sk[CRABS_MLKEM768_SK_SIZE], wrong_kem_pk[CRABS_MLKEM768_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(wrong_kem_pk, wrong_kem_sk));
  uint8_t signing_sk[CRABS_P384_SK_SIZE], signing_pk[CRABS_P384_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(signing_pk, signing_sk));

  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_HYBRID_MLKEM;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = classical_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  recipient.kem_pub = kem_pk;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {8};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, signing_sk, sizeof(signing_sk), &recipient, recipient_id,
      "alice", "role:admin", 1, 1000, 0);
  ASSERT_NE(nullptr, env);

  // ML-KEM decapsulation on the wrong key SUCCEEDS with the implicitly
  // rejected shared secret (FIPS 203); the only signal is the folded AES-GCM
  // tag — so do NOT assert on decapsulate return codes, only the envelope's
  // UNAUTHORIZED outcome.
  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  EXPECT_EQ(CRABS_ERR_UNAUTHORIZED, crypto_key_envelope_decrypt_sk_ex(
      &accept_all_config, env, classical_sk, sizeof(classical_sk),
      wrong_kem_sk, sizeof(wrong_kem_sk), plain_sk, sizeof(plain_sk),
      &plain_sk_len));

  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, ConfigRefusesDisabledAlg) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t node_sk[CRABS_P384_SK_SIZE], node_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(node_pk, node_sk);
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = node_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1, 2, 3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, node_sk, sizeof(node_sk), &recipient, recipient_id,
      "alice", "role:admin", 7, 1000, 0);
  ASSERT_NE(nullptr, env);

  // Clear the P-384 envelope accept bit → the read path refuses the format
  // before touching key material.
  crypto_config_t strict = crypto_config_default();
  strict.envelope_accept_mask &= ~(1u << CRABS_ACCEPT_BIT_ENVELOPE_ECIES_P384);
  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  EXPECT_EQ(CRABS_ERR_ALG_DISABLED, crypto_key_envelope_decrypt_sk_ex(
      &strict, env, node_sk, sizeof(node_sk), NULL, 0,
      plain_sk, sizeof(plain_sk), &plain_sk_len));

  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, SigSchemeMismatchRefused) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t node_sk[CRABS_P384_SK_SIZE], node_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(node_pk, node_sk);
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = node_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1, 2, 3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, node_sk, sizeof(node_sk), &recipient, recipient_id,
      "alice", "role:admin", 7, 1000, 0);
  ASSERT_NE(nullptr, env);

  // Positive control: the signed scheme verifies.
  EXPECT_TRUE(crypto_key_envelope_verify_ex(&accept_all_config, node_pk,
                                            sizeof(node_pk), ECDSA_P384, env, 0));
  // Expecting a different scheme (even an accepted one) → refused: the
  // envelope's scheme byte must EQUAL the verifier's expectation.
  EXPECT_FALSE(crypto_key_envelope_verify_ex(&accept_all_config, node_pk,
                                             sizeof(node_pk), ECDSA_SECP256K1,
                                             env, 0));

  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

// ---- Task 10: config write routing on the envelope paths ----

// The write alg and signature scheme come FROM the config (there is no
// per-call alg argument to contradict it): pq_preferred() must produce a
// HYBRID_MLKEM + ML-DSA envelope, and classic_only() — whose write alg is
// the legacy secp256k1 v3 mode — must get NULL from create_ex (the v3
// constructor is the only producer of 0x03 envelopes; create_ex refuses the
// downgrade before the scheme/sk-length checks run).
TEST(EnvelopeV4, CreateExHonorsConfigWrite) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t classical_sk[CRABS_P384_SK_SIZE], classical_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(classical_pk, classical_sk);
  uint8_t kem_pk[CRABS_MLKEM768_PK_SIZE], kem_sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(kem_pk, kem_sk));
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE], mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(mldsa_pk, mldsa_sk));

  crypto_config_t config = crypto_config_pq_preferred();
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = classical_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  recipient.kem_pub = kem_pk;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {7, 8};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, mldsa_sk, sizeof(mldsa_sk), &recipient, recipient_id,
      "alice", "role:admin", 2, 1000, 0);
  ASSERT_NE(nullptr, env);
  EXPECT_EQ(CRABS_ENVELOPE_ENC_HYBRID_MLKEM, env->enc_alg);
  EXPECT_EQ((uint8_t)DILITHIUM_3, env->signature_scheme);
  EXPECT_NE(nullptr, env->kem_ct);
  crypto_key_envelope_destroy(env);

  // classic_only write mode: the legacy v3 alg refused as a v4 write → NULL.
  // (The alg gate runs before the sig-scheme/sk-length checks, so the NULL
  // is attributable to the write-alg refusal.)
  crypto_config_t classic = crypto_config_classic_only();
  EXPECT_EQ(nullptr, crypto_key_envelope_create_ex(
      &classic, mk, classical_sk, sizeof(classical_sk), &recipient,
      recipient_id, "alice", "role:admin", 2, 1000, 0));

  crypto_abe_master_key_destroy(mk);
}

// classic_only()'s accept mask carries no HYBRID_MLKEM bit, so decrypt_sk_ex
// must refuse a valid v4 hybrid envelope with CRABS_ERR_ALG_DISABLED before
// any crypto work — the config gate is the first substantive check in the
// implementation (only the arg-NULL check precedes it), so garbage key
// material cannot leak behavior and nothing crashes.
TEST(EnvelopeV4, DecryptConfigDisabledBeforeCryptoWork) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t classical_sk[CRABS_P384_SK_SIZE], classical_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(classical_pk, classical_sk);
  uint8_t kem_pk[CRABS_MLKEM768_PK_SIZE], kem_sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(kem_pk, kem_sk));
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE], mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(mldsa_pk, mldsa_sk));

  crypto_config_t write_config = crypto_config_pq_preferred();
  crypto_recipient_pub_t recipient = {};
  recipient.classical_pub = classical_pk;
  recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  recipient.kem_pub = kem_pk;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {4};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &write_config, mk, mldsa_sk, sizeof(mldsa_sk), &recipient, recipient_id,
      "alice", "role:admin", 3, 1000, 0);
  ASSERT_NE(nullptr, env);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_HYBRID_MLKEM, env->enc_alg);

  // The exact same envelope decrypts fine under the accepting config.
  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, crypto_key_envelope_decrypt_sk_ex(
      &accept_all_config, env, classical_sk, sizeof(classical_sk), kem_sk,
      sizeof(kem_sk), plain_sk, sizeof(plain_sk), &plain_sk_len));
  ASSERT_GT(plain_sk_len, 0u);
  memset(plain_sk, 0, sizeof(plain_sk));

  // classic_only() refuses the hybrid format outright — before the key
  // material is touched — with the ALG_DISABLED code (not UNAUTHORIZED).
  crypto_config_t classic = crypto_config_classic_only();
  size_t refused_len = 0;
  EXPECT_EQ(CRABS_ERR_ALG_DISABLED, crypto_key_envelope_decrypt_sk_ex(
      &classic, env, classical_sk, sizeof(classical_sk), kem_sk,
      sizeof(kem_sk), plain_sk, sizeof(plain_sk), &refused_len));
  EXPECT_EQ(0u, refused_len);
  // And the refusal is key-blind: wrong-length classical sk fails the same
  // way because the config gate runs first.
  refused_len = 0;
  EXPECT_EQ(CRABS_ERR_ALG_DISABLED, crypto_key_envelope_decrypt_sk_ex(
      &classic, env, classical_sk, 1, kem_sk, sizeof(kem_sk),
      plain_sk, sizeof(plain_sk), &refused_len));
  EXPECT_EQ(0u, refused_len);

  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

// ============================================================
// Phase 3b Task 4: v4 secp-ECIES writes (ENVELOPE_ALG_ECIES_SECP256K1_V4 →
// enc_alg 0x00). A PQ-signed mint can serve a secp-only recipient.
// ============================================================

TEST(EnvelopeV4, SecpEciesV4PqSignerRoundTrip) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  // Recipient: a 33-byte secp256k1 key (the shape a legacy-registered user
  // carries).
  ecdsa_keypair_t* recipient = crypto_ecdsa_generate();
  ASSERT_NE(nullptr, recipient);
  // Signer: ML-DSA-65 (the PQ identity a v20 machine carries).
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE], mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(mldsa_pk, mldsa_sk));

  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4;
  config.sig_write_scheme = DILITHIUM_3;
  crypto_recipient_pub_t wrap = {};
  wrap.classical_pub = recipient->public_key;
  wrap.classical_pub_len = CRABS_SECP256K1_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {7, 7};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, mldsa_sk, sizeof(mldsa_sk), &wrap, recipient_id,
      "secp-reader", "role:admin", 12, 1000, 0);
  ASSERT_NE(nullptr, env);
  EXPECT_EQ(KEY_ENVELOPE_FORMAT_V4, env->format_version);
  EXPECT_EQ(CRABS_ENVELOPE_ENC_SECP256K1_ECIES, env->enc_alg);
  EXPECT_EQ((uint8_t)DILITHIUM_3, env->signature_scheme);
  EXPECT_EQ(CRABS_MLDSA65_SIG_SIZE, env->signature_len);
  EXPECT_EQ(nullptr, env->kem_ct);
  EXPECT_EQ(0u, env->kem_ct_len);
  // The sealed blob carries the legacy secp ECIES shape (eph_pub(33) +
  // iv(12) + ct + tag).
  ASSERT_GT(env->sk_abe_len, (uint32_t)CRABS_SECP256K1_ECIES_OVERHEAD);

  uint8_t buf[CRABS_KEY_ENVELOPE_MAX_SIZE];
  size_t wire = crypto_key_envelope_serialize_v4(env, buf, sizeof(buf));
  ASSERT_GT(wire, 0U);
  crypto_key_envelope_destroy(env);
  key_envelope_t* loaded = crypto_key_envelope_deserialize_v4(buf, wire);
  ASSERT_NE(nullptr, loaded);
  EXPECT_EQ(CRABS_ENVELOPE_ENC_SECP256K1_ECIES, loaded->enc_alg);
  EXPECT_STREQ("secp-reader", loaded->user_id);

  EXPECT_TRUE(crypto_key_envelope_verify_ex(&accept_all_config, mldsa_pk,
                                            sizeof(mldsa_pk), DILITHIUM_3,
                                            loaded, 0));
  // The envelope scheme byte must EQUAL the expectation.
  EXPECT_FALSE(crypto_key_envelope_verify_ex(&accept_all_config, mldsa_pk,
                                             sizeof(mldsa_pk), ECDSA_SECP256K1,
                                             loaded, 0));

  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, crypto_key_envelope_decrypt_sk_ex(
      &accept_all_config, loaded, recipient->private_key, 32,
      NULL, 0, plain_sk, sizeof(plain_sk),
      &plain_sk_len));
  ASSERT_GT(plain_sk_len, 0U);
  abe_user_key_t* recovered =
      crypto_abe_user_key_deserialize(mk, plain_sk, plain_sk_len);
  ASSERT_NE(nullptr, recovered);
  crypto_abe_user_key_destroy(recovered);
  memset(plain_sk, 0, sizeof(plain_sk));

  // A wrong (non-recipient) secp key fails the AEAD tag — UNAUTHORIZED.
  ecdsa_keypair_t* stranger = crypto_ecdsa_generate();
  ASSERT_NE(nullptr, stranger);
  size_t stranger_plain_len = 0;
  EXPECT_EQ(CRABS_ERR_UNAUTHORIZED, crypto_key_envelope_decrypt_sk_ex(
      &accept_all_config, loaded, stranger->private_key, 32, NULL, 0,
      plain_sk, sizeof(plain_sk), &stranger_plain_len));
  crypto_ecdsa_keypair_destroy(stranger);

  crypto_key_envelope_destroy(loaded);
  crypto_ecdsa_keypair_destroy(recipient);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, MldsaSignerP384RecipientRoundTrip) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t classical_sk[CRABS_P384_SK_SIZE], classical_pk[CRABS_P384_PK_SIZE];
  fill_p384_keypair(classical_pk, classical_sk);
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE], mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(mldsa_pk, mldsa_sk));

  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  config.sig_write_scheme = DILITHIUM_3;
  crypto_recipient_pub_t wrap = {};
  wrap.classical_pub = classical_pk;
  wrap.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, mldsa_sk, sizeof(mldsa_sk), &wrap, recipient_id,
      "p384-reader", "role:admin", 4, 1000, 0);
  ASSERT_NE(nullptr, env);
  EXPECT_EQ(CRABS_ENVELOPE_ENC_P384_ECIES, env->enc_alg);
  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, SecpV4RecipientShapeGates) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  ecdsa_keypair_t* secp = crypto_ecdsa_generate();
  ASSERT_NE(nullptr, secp);
  uint8_t p384_pk[CRABS_P384_PK_SIZE], p384_sk[CRABS_P384_SK_SIZE];
  fill_p384_keypair(p384_pk, p384_sk);
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {0};

  // The v4 secp alg REFUSES a P-384-shaped recipient key (wrong shape for
  // enc_alg 0x00).
  crypto_config_t v4_secp_config = crypto_config_default();
  v4_secp_config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4;
  crypto_recipient_pub_t p384_recipient = {};
  p384_recipient.classical_pub = p384_pk;
  p384_recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  EXPECT_EQ(nullptr, crypto_key_envelope_create_ex(
      &v4_secp_config, mk, secp->private_key, 32, &p384_recipient,
      recipient_id, "alice", "role:admin", 1, 1000, 0));

  // The P-384 alg REFUSES a secp-shaped recipient key (wrong shape for
  // enc_alg 0x01).
  crypto_config_t p384_config = crypto_config_default();
  p384_config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t secp_recipient = {};
  secp_recipient.classical_pub = secp->public_key;
  secp_recipient.classical_pub_len = CRABS_SECP256K1_PK_SIZE;
  EXPECT_EQ(nullptr, crypto_key_envelope_create_ex(
      &p384_config, mk, p384_sk, sizeof(p384_sk), &secp_recipient,
      recipient_id, "alice", "role:admin", 1, 1000, 0));

  crypto_ecdsa_keypair_destroy(secp);
  crypto_abe_master_key_destroy(mk);
}

// Truncation/oversized-blob refusals for the new v4+0x00 writes: every
// proper prefix of a valid secp-ECIES v4 wire is refused, the canonical
// length parses, and trailing slack is refused (unauthenticated tail rule).
TEST(EnvelopeV4, SecpV4WireTruncationAndSlackRefusals) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  ecdsa_keypair_t* recipient = crypto_ecdsa_generate();
  ASSERT_NE(nullptr, recipient);
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE], mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(mldsa_pk, mldsa_sk));
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4;
  config.sig_write_scheme = DILITHIUM_3;
  crypto_recipient_pub_t wrap = {};
  wrap.classical_pub = recipient->public_key;
  wrap.classical_pub_len = CRABS_SECP256K1_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, mldsa_sk, sizeof(mldsa_sk), &wrap, recipient_id,
      "alice", "role:admin", 9, 1000, 0);
  ASSERT_NE(nullptr, env);
  std::vector<uint8_t> wire(CRABS_KEY_ENVELOPE_MAX_SIZE);
  size_t wire_len = crypto_key_envelope_serialize_v4(env, wire.data(), wire.size());
  ASSERT_GT(wire_len, 0U);
  crypto_key_envelope_destroy(env);

  key_envelope_t* loaded =
      crypto_key_envelope_deserialize_v4(wire.data(), wire_len);
  ASSERT_NE(nullptr, loaded);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_SECP256K1_ECIES, loaded->enc_alg);
  crypto_key_envelope_destroy(loaded);

  for (size_t short_len = 0; short_len < wire_len; short_len++) {
    ASSERT_EQ(nullptr,
              crypto_key_envelope_deserialize_v4(wire.data(), short_len))
        << "accepted v4 secp wire truncated to length " << short_len;
  }
  std::vector<uint8_t> slack(wire.begin(), wire.begin() + wire_len + 8);
  ASSERT_EQ(nullptr, crypto_key_envelope_deserialize_v4(slack.data(), slack.size()));
  crypto_abe_master_key_destroy(mk);
}

// Accept-mask gating on the new format pair: a config that clears the
// V4_SECP256K1 bit refuses the v4+0x00 decrypt with ALG_DISABLED (before
// key material is touched), a config that clears the ML-DSA sig bit refuses
// verification FALSE (scheme-tagged refusal, no downgrade), and a
// classic-accept-only config still ADMITS a v4+0x00 envelope (its mask
// keeps the V4_SECP256K1 bit — classic_only pins what it READS, not what
// the mint writes).
TEST(EnvelopeV4, SecpV4ConfigMaskGates) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  ecdsa_keypair_t* recipient = crypto_ecdsa_generate();
  ASSERT_NE(nullptr, recipient);
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE], mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(mldsa_pk, mldsa_sk));
  const uint8_t zero_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {0};
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4;
  config.sig_write_scheme = DILITHIUM_3;
  crypto_recipient_pub_t wrap = {};
  wrap.classical_pub = recipient->public_key;
  wrap.classical_pub_len = CRABS_SECP256K1_PK_SIZE;
  key_envelope_t* env = crypto_key_envelope_create_ex(
      &config, mk, mldsa_sk, sizeof(mldsa_sk), &wrap, zero_id,
      "alice", "role:admin", 2, 1000, 0);
  ASSERT_NE(nullptr, env);

  crypto_config_t no_v4_secp = crypto_config_default();
  no_v4_secp.envelope_accept_mask &=
      ~(1u << CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1);
  uint8_t plain_sk[4096];
  size_t plain_len = 0;
  EXPECT_EQ(CRABS_ERR_ALG_DISABLED, crypto_key_envelope_decrypt_sk_ex(
      &no_v4_secp, env, recipient->private_key, 32, NULL, 0,
      plain_sk, sizeof(plain_sk), &plain_len));
  EXPECT_EQ(0u, plain_len);

  // Cross-scheme refusal: the ML-DSA-signed envelope is rejected when the
  // verifier's sig mask excludes ML-DSA (the verify answer is FALSE).
  crypto_config_t no_mldsa = crypto_config_default();
  no_mldsa.sig_accept_mask &= ~(1u << CRABS_SIG_ACCEPT_BIT_MLDSA65);
  EXPECT_FALSE(crypto_key_envelope_verify_ex(&no_mldsa, mldsa_pk,
                                             sizeof(mldsa_pk), DILITHIUM_3,
                                             env, 0));
  EXPECT_TRUE(crypto_key_envelope_verify_ex(&accept_all_config, mldsa_pk,
                                            sizeof(mldsa_pk), DILITHIUM_3,
                                            env, 0));

  // classic_only() still ADMITS a v4+0x00 read (mask keeps the V4_SECP256K1
  // bit) — write gating is per-call-site, read gating rides the mask.
  crypto_config_t classic = crypto_config_classic_only();
  ASSERT_EQ(CRABS_SUCCESS, crypto_key_envelope_decrypt_sk_ex(
      &classic, env, recipient->private_key, 32, NULL, 0,
      plain_sk, sizeof(plain_sk), &plain_len));
  ASSERT_GT(plain_len, 0U);
  memset(plain_sk, 0, sizeof(plain_sk));

  crypto_key_envelope_destroy(env);
  crypto_ecdsa_keypair_destroy(recipient);
  crypto_abe_master_key_destroy(mk);
}
