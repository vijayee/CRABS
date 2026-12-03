//
// Task 9 (PQC design 2026-12-03 §content): the dual-split content container
// — seal/open round trip through BOTH trust anchors (ABE policy half +
// ML-KEM-768 backstop half), with every partial-authorization and
// malformed-container path failing closed.
//

#include <gtest/gtest.h>
#include <cstring>
#include <cstdint>

extern "C" {
#include "../src/Crypto/crypto.h"   // pulls in pqc.h (ML-KEM sizes)
#include "../src/Crypto/content_container.h"
#include "../src/Util/allocator.h"
}

// The ABE fixture pattern from test_key_envelope_v4.cpp / test_crypto.cpp.
static abe_master_key_t* make_authority(void) {
  abe_master_key_t* mk = crypto_abe_setup();
  EXPECT_NE(mk, nullptr);
  return mk;
}

// OpenABE policy grammar (matches test/crypto.cpp): lowercase "and"/"or",
// comma-separated attribute lists at keygen. Two attributes so the AND
// policy really exercises per-attribute satisfaction.
static const char* kContentPolicy = "role_admin and editor";
static const char* kQualifyingAttrs = "role_admin,editor";
static const char* kNonQualifyingAttrs = "viewer,auditor";

// Fill used to prove `out` is never partially written on failure paths.
static const uint8_t kProbeByte = 0xA5;

static void fill_probe(uint8_t* buf, size_t len) {
  memset(buf, kProbeByte, len);
}
static bool probe_intact(const uint8_t* buf, size_t len) {
  for (size_t probe_index = 0; probe_index < len; probe_index++) {
    if (buf[probe_index] != kProbeByte) return false;
  }
  return true;
}

// Shared setup: authority + seal keypair + qualifying reader + a config
// whose write mode permits dual-split seal and whose accept mask permits
// dual-split open (pq_preferred: content_write = DUAL_SPLIT_SEALED, both
// content accept bits set).
struct ContainerFixture {
  abe_master_key_t* mk;
  uint8_t seal_pk[CRABS_MLKEM768_PK_SIZE];
  uint8_t seal_sk[CRABS_MLKEM768_SK_SIZE];
  crypto_config_t config;

  ContainerFixture()
      : mk(make_authority()), config(crypto_config_pq_preferred()) {
    EXPECT_EQ(CRABS_SUCCESS,
              crypto_mlkem768_keypair(seal_pk, seal_sk));
  }
  ~ContainerFixture() {
    crypto_abe_master_key_destroy(mk);
  }
};

TEST(ContentContainer, SealOpenRoundTrip) {
  ContainerFixture fix;

  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  const uint8_t plaintext[] = "dual-split CEK protects this payload";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                plaintext, plaintext_len,
                                container, &container_len));
  // The container is at least the fixed header (magic + version +
  // policy_len + abe_part_len + kem_ct + half_len + sealed_half +
  // payload_len) plus the policy, abe part and payload.
  const size_t fixed_header_len =
      4 + 1 + 2 + 4 + CRABS_MLKEM768_CT_SIZE + 4 + CRABS_CONTENT_HALF_SEALED_SIZE + 4;
  ASSERT_GT(container_len,
            fixed_header_len + CRABS_CONTENT_HALF_SEALED_SIZE);
  EXPECT_EQ('C', container[0]);
  EXPECT_EQ('C', container[1]);
  EXPECT_EQ('S', container[2]);
  EXPECT_EQ('1', container[3]);
  EXPECT_EQ(CRABS_CONTENT_FORMAT_VERSION, container[4]);

  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  EXPECT_EQ(CRABS_SUCCESS,
            crypto_content_open(&fix.config, reader, fix.seal_sk,
                                container, container_len,
                                opened, sizeof(opened), &opened_len));
  EXPECT_EQ(plaintext_len, opened_len);
  EXPECT_EQ(0, memcmp(opened, plaintext, plaintext_len));

  crypto_abe_user_key_destroy(reader);
}

TEST(ContentContainer, NonQualifyingKeyFails) {
  ContainerFixture fix;

  abe_user_key_t* outsider = crypto_abe_keygen(fix.mk, kNonQualifyingAttrs);
  ASSERT_NE(nullptr, outsider);

  const uint8_t plaintext[] = "role-gated payload";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                plaintext, plaintext_len,
                                container, &container_len));

  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  EXPECT_NE(CRABS_SUCCESS,
            crypto_content_open(&fix.config, outsider, fix.seal_sk,
                                container, container_len,
                                opened, sizeof(opened), &opened_len));
  // No partially-produced plaintext may escape the failed open.
  EXPECT_TRUE(probe_intact(opened, sizeof(opened)));

  crypto_abe_user_key_destroy(outsider);
}

TEST(ContentContainer, MissingKemSecretFails) {
  ContainerFixture fix;

  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  const uint8_t plaintext[] = "requires both halves";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                plaintext, plaintext_len,
                                container, &container_len));

  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  // seal_sk NULL => fail closed, before anything touches `out`.
  EXPECT_NE(CRABS_SUCCESS,
            crypto_content_open(&fix.config, reader, NULL,
                                container, container_len,
                                opened, sizeof(opened), &opened_len));
  EXPECT_TRUE(probe_intact(opened, sizeof(opened)));

  crypto_abe_user_key_destroy(reader);
}

TEST(ContentContainer, TamperedContainerFails) {
  ContainerFixture fix;

  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  const uint8_t plaintext[] = "tamper-evident payload";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                plaintext, plaintext_len,
                                container, &container_len));

  // Flip a byte inside the sealed payload ciphertext (the last 28 bytes are
  // iv+ct+tag; aim at the ciphertext body, not the tag).
  size_t payload_iv_off = container_len - (plaintext_len + 28);
  container[payload_iv_off + 12] ^= 0xFF;

  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  EXPECT_EQ(CRABS_ERR_UNAUTHORIZED,
            crypto_content_open(&fix.config, reader, fix.seal_sk,
                                container, container_len,
                                opened, sizeof(opened), &opened_len));
  EXPECT_TRUE(probe_intact(opened, sizeof(opened)));

  crypto_abe_user_key_destroy(reader);
}

TEST(ContentContainer, TruncatedContainerRejected) {
  ContainerFixture fix;

  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  const uint8_t plaintext[] = "truncation-sweep payload";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                plaintext, plaintext_len,
                                container, &container_len));

  // EVERY truncation length must be refused with no memory error and no
  // partial plaintext. For any t below the full length the strict parse
  // (policy gate, abe part gate, fixed kem_ct, half_len, exact-fit payload)
  // fails BEFORE any decryption, so the sweep stays cheap — but `out` is
  // still probed for every length to prove the no-write guarantee. A real
  // reader key + seal key is passed so the PARSER runs, not the NULL-param
  // short circuit.
  for (size_t truncated_len = 0; truncated_len < container_len; truncated_len++) {
    uint8_t opened[8192];
    fill_probe(opened, sizeof(opened));
    size_t opened_len = 0;
    EXPECT_NE(CRABS_SUCCESS,
              crypto_content_open(&fix.config, reader, fix.seal_sk,
                                  container, truncated_len,
                                  opened, sizeof(opened), &opened_len))
        << "truncation length " << truncated_len << " was accepted";
    EXPECT_TRUE(probe_intact(opened, sizeof(opened)))
        << "truncation length " << truncated_len << " wrote to out";
  }

  crypto_abe_user_key_destroy(reader);
}

TEST(ContentContainer, WrongSealKeyFailsUnauthorized) {
  ContainerFixture fix;

  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  uint8_t other_sk[CRABS_MLKEM768_SK_SIZE], other_pk[CRABS_MLKEM768_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(other_pk, other_sk));

  const uint8_t plaintext[] = "sealed to one reader";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                plaintext, plaintext_len,
                                container, &container_len));

  // FIPS 203 decapsulation is silent: the wrong seal key yields the
  // implicitly-rejected shared secret, and only the PQ half's GCM tag
  // reveals the mismatch — UNAUTHORIZED.
  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  EXPECT_EQ(CRABS_ERR_UNAUTHORIZED,
            crypto_content_open(&fix.config, reader, other_sk,
                                container, container_len,
                                opened, sizeof(opened), &opened_len));
  EXPECT_TRUE(probe_intact(opened, sizeof(opened)));

  crypto_abe_user_key_destroy(reader);
}

TEST(ContentContainer, CapacityTooSmallRefusedBeforeWrite) {
  ContainerFixture fix;

  const uint8_t plaintext[] = "capacity-checked payload";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  // First learn the true size, then probe a representative set of smaller
  // capacities (0, just-below-boundary, well-short) — each seal attempt runs
  // a full CP-ABE encryption, so an exhaustive sweep would be needlessly
  // expensive; the boundary case is the one that matters.
  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                plaintext, plaintext_len,
                                container, &container_len));
  ASSERT_GT(container_len, 0u);

  const size_t refusal_caps[] = {0, 1, container_len / 2, container_len - 1};
  for (size_t refusal_index = 0;
       refusal_index < sizeof(refusal_caps) / sizeof(refusal_caps[0]);
       refusal_index++) {
    size_t cap = refusal_caps[refusal_index];
    uint8_t probe_buf[8192];
    fill_probe(probe_buf, sizeof(probe_buf));
    size_t out_len = cap;
    EXPECT_NE(CRABS_SUCCESS,
              crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                  plaintext, plaintext_len,
                                  probe_buf, &out_len))
        << "cap " << cap << " was accepted";
    EXPECT_EQ(0u, out_len);
    EXPECT_TRUE(probe_intact(probe_buf, sizeof(probe_buf)))
        << "cap " << cap << " wrote to out";
  }
}

// Trailing slack is unauthenticated and unexamined by the parser, so the
// canonical exact fit is the only accepted shape — one extra byte must
// refuse.
TEST(ContentContainer, TrailingSlackContainerRejected) {
  ContainerFixture fix;

  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  const uint8_t plaintext[] = "slack-refusing payload";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                plaintext, plaintext_len,
                                container, &container_len));
  ASSERT_LT(container_len, sizeof(container));

  uint8_t padded[8192];
  memcpy(padded, container, container_len);
  padded[container_len] = 0x00;
  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  EXPECT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_content_open(&fix.config, reader, fix.seal_sk,
                                padded, container_len + 1,
                                opened, sizeof(opened), &opened_len));
  EXPECT_TRUE(probe_intact(opened, sizeof(opened)));

  crypto_abe_user_key_destroy(reader);
}

// Signature allows plaintext_len == 0 (only `!plaintext && plaintext_len
// != 0` is refused), and GCM with an empty plaintext produces just
// iv(12) + tag(16) — still above the 12+16 payload floor. Pin that the
// empty round trip really works rather than silently relying on it.
TEST(ContentContainer, EmptyPlaintextRoundTrip) {
  ContainerFixture fix;

  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                NULL, 0,
                                container, &container_len));

  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  EXPECT_EQ(CRABS_SUCCESS,
            crypto_content_open(&fix.config, reader, fix.seal_sk,
                                container, container_len,
                                opened, sizeof(opened), &opened_len));
  EXPECT_EQ(0u, opened_len);

  crypto_abe_user_key_destroy(reader);
}

// Regression harness for parse over-reads: a stack-buffer sweep leaves
// live bytes past the declared length, so a parse that runs past the end
// reads them silently. Every truncation length is re-sealed into its own
// HEAP allocation of EXACTLY that many bytes — one byte past the region
// end then trips ASan's allocator redzone (including the boundary where
// the policy ends exactly at container_len and the abe_part_len field
// read would run 4 bytes past).
TEST(ContentContainer, TruncationSweepOnExactHeapBuffer) {
  ContainerFixture fix;

  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  const uint8_t plaintext[] = "heap-sweep payload";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy, fix.seal_pk,
                                plaintext, plaintext_len,
                                container, &container_len));

  uint8_t* heap_container = (uint8_t*)malloc(container_len);
  ASSERT_NE(nullptr, heap_container);
  memcpy(heap_container, container, container_len);

  // Positive control: the exact-length heap copy must open cleanly.
  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  EXPECT_EQ(CRABS_SUCCESS,
            crypto_content_open(&fix.config, reader, fix.seal_sk,
                                heap_container, container_len,
                                opened, sizeof(opened), &opened_len));
  EXPECT_EQ(plaintext_len, opened_len);
  EXPECT_EQ(0, memcmp(opened, plaintext, plaintext_len));

  // Each truncation gets its OWN allocation of exactly truncated_len bytes:
  // declaring a short length against a larger live buffer would leave the
  // "out of bounds" bytes inside the allocation and mask the over-read.
  uint8_t opened_sweep[8192];
  for (size_t truncated_len = 0; truncated_len < container_len; truncated_len++) {
    uint8_t* exact = (uint8_t*)malloc(truncated_len);
    ASSERT_NE(nullptr, exact);
    memcpy(exact, container, truncated_len);

    fill_probe(opened_sweep, sizeof(opened_sweep));
    opened_len = 0;
    EXPECT_NE(CRABS_SUCCESS,
              crypto_content_open(&fix.config, reader, fix.seal_sk,
                                  exact, truncated_len,
                                  opened_sweep, sizeof(opened_sweep), &opened_len))
        << "heap truncation length " << truncated_len << " was accepted";
    EXPECT_TRUE(probe_intact(opened_sweep, sizeof(opened_sweep)))
        << "heap truncation length " << truncated_len << " wrote to out";
    free(exact);
  }

  free(heap_container);
  crypto_abe_user_key_destroy(reader);
}

// ---- Task 10: config routing on the content paths ----

// Config write mode: dual-split seal is only permitted when the config's
// content_write is DUAL_SPLIT_SEALED. classic_only pins ABE_ONLY writes (the
// classic crypto_abe_encrypt path is the caller's alternative), so BOTH the
// seal and the open refuse CRABS_ERR_ALG_DISABLED — the open gate fires
// before the container bytes are even examined, so garbage bytes still get
// the ALG_DISABLED refusal, not a parse error.
TEST(ContentContainer, ConfigRefusesDualSplitWhenClassicPinned) {
  ContainerFixture fix;
  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  const uint8_t plaintext[] = "classic-pinned refuse payload";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  // Write side: seal refuses an ABE_ONLY write config before any work
  // (the gate is the very first check, so no bytes are written and no
  // out_len reset has happened yet).
  crypto_config_t classic_config = crypto_config_classic_only();
  uint8_t container[8192];
  fill_probe(container, sizeof(container));
  size_t container_len = sizeof(container);
  EXPECT_EQ(CRABS_ERR_ALG_DISABLED,
            crypto_content_seal(&classic_config, fix.mk, kContentPolicy,
                                fix.seal_pk, plaintext, plaintext_len,
                                container, &container_len));
  EXPECT_GT(container_len, 0u);
  EXPECT_TRUE(probe_intact(container, sizeof(container)));

  // Read side: even a VALID dual-split container is refused before parsing.
  crypto_config_t write_config = crypto_config_pq_preferred();
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&write_config, fix.mk, kContentPolicy,
                                fix.seal_pk, plaintext, plaintext_len,
                                container, &container_len));
  ASSERT_GT(container_len, 0u);

  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  EXPECT_EQ(CRABS_ERR_ALG_DISABLED,
            crypto_content_open(&classic_config, reader, fix.seal_sk,
                                container, container_len,
                                opened, sizeof(opened), &opened_len));
  EXPECT_EQ(0u, opened_len);
  EXPECT_TRUE(probe_intact(opened, sizeof(opened)));

  // Same refusal against unparsed garbage bytes — the accept gate precedes
  // the parser entirely.
  uint8_t garbage[256];
  memset(garbage, 0, sizeof(garbage));
  fill_probe(opened, sizeof(opened));
  opened_len = 0;
  EXPECT_EQ(CRABS_ERR_ALG_DISABLED,
            crypto_content_open(&classic_config, reader, fix.seal_sk,
                                garbage, sizeof(garbage),
                                opened, sizeof(opened), &opened_len));
  EXPECT_EQ(0u, opened_len);
  EXPECT_TRUE(probe_intact(opened, sizeof(opened)));

  crypto_abe_user_key_destroy(reader);
}

// Accept-mask-only gating on open: a config that REFUSES dual-split opens
// fails the same container that an accepting config opens successfully.
// Note the asymmetry is deliberate — crypto_config_default()'s write side
// is ABE_ONLY (it would refuse seal), yet its ACCEPT mask carries the
// dual-split bit, so open succeeds. Only the mask (not content_write)
// influences open.
TEST(ContentContainer, ConfigRefusedOpenStillValidWithDefault) {
  ContainerFixture fix;
  abe_user_key_t* reader = crypto_abe_keygen(fix.mk, kQualifyingAttrs);
  ASSERT_NE(nullptr, reader);

  const uint8_t plaintext[] = "accept-mask gating payload";
  const size_t plaintext_len = sizeof(plaintext) - 1;

  uint8_t container[8192];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_content_seal(&fix.config, fix.mk, kContentPolicy,
                                fix.seal_pk, plaintext, plaintext_len,
                                container, &container_len));

  // classic_only already refuses this container (pinned above); here the
  // SAME container bytes open under the default config's accept mask.
  crypto_config_t default_config = crypto_config_default();
  uint8_t opened[8192];
  fill_probe(opened, sizeof(opened));
  size_t opened_len = 0;
  EXPECT_EQ(CRABS_SUCCESS,
            crypto_content_open(&default_config, reader, fix.seal_sk,
                                container, container_len,
                                opened, sizeof(opened), &opened_len));
  EXPECT_EQ(plaintext_len, opened_len);
  EXPECT_EQ(0, memcmp(opened, plaintext, plaintext_len));

  crypto_abe_user_key_destroy(reader);
}
