//
// Lineage data model tests: machine blueprints, blueprint validation,
// child manifest entries, and the state_t lineage fields (parent binding).
//

#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <openssl/sha.h>
#include <openssl/crypto.h>

extern "C" {
#include "../src/Lineage/lineage.h"
#include "../src/CRABS/data_model.h"
#include "../src/CRABS/crabs.h"
#include "../src/Attribute/attribute_machine.h"
#include "../src/Crypto/crypto.h"
#include "../src/Crypto/pqc.h"
#include "../src/Crypto/crypto_dispatch.h"
#include "../src/CRDT/one_shot.h"
#include "../src/CRDT/crdt_merge.h"
#include "../src/StateMachine/state_machine.h"
#include "../src/Serialization/serialization.h"
#include "test_helpers.h"
// Test-only shim (test_lineage_body_writer.c): direct access to the static
// canonical key-transition body writer for its cap-refusal unit test.
size_t crabs_test_lineage_key_transition_write_body(
    uint64_t new_key_version, const uint8_t new_pk[33],
    const uint8_t old_pk[33], const char* parent_id, uint64_t created_at,
    uint8_t* out, size_t cap);
// Attestation v3 task: the same static-writer access for the v0x02 legacy
// fixture-surgery test.
size_t crabs_test_attestation_write_canonical_body(
    const attestation_t* attestation, uint8_t* out, size_t cap);
}

// ============================================================
// Helpers
// ============================================================

// A blueprint that satisfies every validation rule: shared-root trust,
// one item, one policy, one op type definition.
static machine_blueprint_t* make_valid_blueprint() {
  machine_blueprint_t* blueprint = machine_blueprint_create();
  EXPECT_NE(blueprint, nullptr);
  strncpy(blueprint->child_id, "child-red", sizeof(blueprint->child_id) - 1);
  blueprint->trust_mode = LINEAGE_SHARED_ROOT;
  strncpy(blueprint->bootstrap_admin, "parent-admin",
          sizeof(blueprint->bootstrap_admin) - 1);
  blueprint->attestation_ttl_ms = 60000;

  EXPECT_EQ(blueprint_add_item(blueprint, "counter", DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_SUCCESS);
  EXPECT_EQ(blueprint_add_policy(blueprint, "increment",
                                 "custody:child-red"), CRABS_SUCCESS);

  dedup_spec_t dedup;
  memset(&dedup, 0, sizeof(dedup));
  dedup.type = DEDUP_NONE;
  EXPECT_EQ(blueprint_add_op_type_def(blueprint, "increment", &dedup),
            CRABS_SUCCESS);

  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);
  return blueprint;
}

// ============================================================
// Blueprint lifecycle + validation
// ============================================================

TEST(TestLineage, ValidBlueprintPassesValidation) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  EXPECT_EQ(blueprint->item_count, 1u);
  EXPECT_EQ(blueprint->policy_count, 1u);
  EXPECT_EQ(blueprint->op_type_def_count, 1u);
  machine_blueprint_destroy(blueprint);
}

TEST(TestLineage, NullBlueprintIsRejected) {
  EXPECT_EQ(lineage_blueprint_validate(nullptr), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(nullptr);  // no-crash
}

TEST(TestLineage, RejectsEmptyChildId) {
  machine_blueprint_t* blueprint = machine_blueprint_create();
  ASSERT_NE(blueprint, nullptr);
  blueprint->child_id[0] = '\0';
  blueprint->trust_mode = LINEAGE_SHARED_ROOT;
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(blueprint);
}

TEST(TestLineage, RejectsUnsafeChildIds) {
  // "AND" is a condition-language keyword; "a<b" is outside the safe charset;
  // an id filling the whole CRABS_MAX_USER_ID field has no room for its NUL
  // (register_user truncates to 63, so such ids would collide after
  // truncation) and is rejected by the unterminated-field guard.
  const char* unsafe_charset_ids[] = {"AND", "a<b"};
  for (const char* unsafe_id : unsafe_charset_ids) {
    machine_blueprint_t* blueprint = machine_blueprint_create();
    ASSERT_NE(blueprint, nullptr);
    strncpy(blueprint->child_id, unsafe_id, sizeof(blueprint->child_id) - 1);
    blueprint->trust_mode = LINEAGE_SHARED_ROOT;
    EXPECT_EQ(lineage_blueprint_validate(blueprint),
              CRABS_ERR_INVALID_PARAM) << unsafe_id;
    machine_blueprint_destroy(blueprint);
  }

  machine_blueprint_t* overlong = machine_blueprint_create();
  ASSERT_NE(overlong, nullptr);
  memset(overlong->child_id, 'a', sizeof(overlong->child_id));
  overlong->trust_mode = LINEAGE_SHARED_ROOT;
  EXPECT_EQ(lineage_blueprint_validate(overlong), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(overlong);
}

TEST(TestLineage, RejectsUnknownTrustMode) {
  machine_blueprint_t* blueprint = machine_blueprint_create();
  ASSERT_NE(blueprint, nullptr);
  strncpy(blueprint->child_id, "child-red", sizeof(blueprint->child_id) - 1);
  blueprint->trust_mode = (lineage_trust_mode_e)0x7F;
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(blueprint);
}

TEST(TestLineage, RejectsMalformedPolicy) {
  // The ABE policy grammar demands UPPERCASE operators; a lowercase "or"
  // cannot act as a boolean separator once the expression reaches the ABE
  // evaluator. A dangling operator and a quoted operand are malformed too.
  // blueprint_add_policy guards at insertion time, so each expression is
  // written into the array in place to target the validator itself.
  const char* malformed[] = {
    "custody:child-red or custody:child-blue",  // lowercase operator
    "custody:child-red AND",                     // dangling operator
    "custody:child-red AND (custody:child-blue", // unbalanced parens
    "custody:\"child-red\""                      // quoted operand
  };
  for (const char* expression : malformed) {
    machine_blueprint_t* blueprint = make_valid_blueprint();
    ASSERT_NE(blueprint, nullptr);
    memset(blueprint->policies[0].expression, 0,
           sizeof(blueprint->policies[0].expression));
    strncpy(blueprint->policies[0].expression, expression,
            sizeof(blueprint->policies[0].expression) - 1);
    EXPECT_EQ(lineage_blueprint_validate(blueprint),
              CRABS_ERR_UNAUTHORIZED) << expression;
    machine_blueprint_destroy(blueprint);
  }
}

TEST(TestLineage, EndorsementPolicyExpressionsValidate) {
  // v1.7 §attestation bridge: blueprint policies may carry @parent/<attr>
  // endorsement tokens (spawned children resolve them against their parent
  // binding). The validator mirrors preprocess_policy's grammar: the token
  // must be well-formed and sit at parenthesis depth 0.
  machine_blueprint_t* valid = make_valid_blueprint();
  ASSERT_NE(valid, nullptr);
  memset(valid->policies[0].expression, 0,
         sizeof(valid->policies[0].expression));
  strncpy(valid->policies[0].expression, "@parent/role:writer",
          sizeof(valid->policies[0].expression) - 1);
  EXPECT_EQ(lineage_blueprint_validate(valid), CRABS_SUCCESS);

  strncpy(valid->policies[0].expression, "@parent/role:writer AND custody:child-red",
          sizeof(valid->policies[0].expression) - 1);
  EXPECT_EQ(lineage_blueprint_validate(valid), CRABS_SUCCESS);
  machine_blueprint_destroy(valid);

  machine_blueprint_t* malformed = make_valid_blueprint();
  ASSERT_NE(malformed, nullptr);
  memset(malformed->policies[0].expression, 0,
         sizeof(malformed->policies[0].expression));
  const char* bad_expressions[] = {
    "@parent/",                              // empty attribute
    "@parent/ro@le:writer",                  // nested '@'
    "@parent/a:1 AND @parent/",              // empty attribute mid-policy
    "(role:admin OR @parent/a:1)"            // endorsement inside parens —
                                             // composition out of scope in v1
  };
  for (const char* expression : bad_expressions) {
    strncpy(malformed->policies[0].expression, expression,
            sizeof(malformed->policies[0].expression) - 1);
    EXPECT_EQ(lineage_blueprint_validate(malformed),
              CRABS_ERR_UNAUTHORIZED) << expression;
  }
  machine_blueprint_destroy(malformed);
}

TEST(TestLineage, DuplicateItemNamesAreRejected) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  // Add path: item names must be unique.
  EXPECT_NE(blueprint_add_item(blueprint, "counter", DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_SUCCESS);

  // Validation path: force a duplicate into the array directly to prove the
  // validator (not just the add helper) catches it.
  strncpy(blueprint->items[0].name, "counter",
          sizeof(blueprint->items[0].name) - 1);
  ASSERT_EQ(blueprint_add_item(blueprint, "gauge", DATA_TYPE_PN_COUNTER,
                               CRDT_PN_COUNTER), CRABS_SUCCESS);
  strncpy(blueprint->items[1].name, "counter",
          sizeof(blueprint->items[1].name) - 1);
  EXPECT_EQ(lineage_blueprint_validate(blueprint),
            CRABS_ERR_DUPLICATE_OPERATION);

  // Restore and confirm only the duplicate was wrong.
  strncpy(blueprint->items[1].name, "gauge",
          sizeof(blueprint->items[1].name) - 1);
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);
  machine_blueprint_destroy(blueprint);
}

TEST(TestLineage, BlueprintCountsRespectConfigCaps) {
  // Items and policies are capped at 64 (CRABS_MAX_BLUEPRINT_ITEMS /
  // CRABS_MAX_BLUEPRINT_POLICIES); op type definitions are capped at 32 —
  // the state registry's CRABS_MAX_OP_TYPE_DEFS is the tighter bound, and a
  // blueprint exceeding it could never be applied.
  std::string long_op_suffix(40, 'x');

  machine_blueprint_t* blueprint = machine_blueprint_create();
  ASSERT_NE(blueprint, nullptr);
  strncpy(blueprint->child_id, "child-red", sizeof(blueprint->child_id) - 1);
  blueprint->trust_mode = LINEAGE_SHARED_ROOT;
  for (int item_index = 0; item_index < CRABS_MAX_BLUEPRINT_ITEMS;
       item_index++) {
    std::string name = "item_" + std::to_string(item_index) + long_op_suffix;
    EXPECT_EQ(blueprint_add_item(blueprint, name.c_str(), DATA_TYPE_COUNTER,
                                 CRDT_G_COUNTER), CRABS_SUCCESS);
  }
  EXPECT_EQ(blueprint->item_count, (uint32_t)CRABS_MAX_BLUEPRINT_ITEMS);
  EXPECT_EQ(blueprint_add_item(blueprint, "one_too_many", DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_ERR_INVALID_PARAM);

  for (int policy_index = 0; policy_index < CRABS_MAX_BLUEPRINT_POLICIES;
       policy_index++) {
    std::string operation =
        "op_" + std::to_string(policy_index) + long_op_suffix;
    EXPECT_EQ(blueprint_add_policy(blueprint, operation.c_str(),
                                   "custody:child-red"), CRABS_SUCCESS);
  }
  EXPECT_EQ(blueprint->policy_count, (uint32_t)CRABS_MAX_BLUEPRINT_POLICIES);
  EXPECT_EQ(blueprint_add_policy(blueprint, "one_too_many", "custody:red"),
            CRABS_ERR_INVALID_PARAM);

  dedup_spec_t dedup;
  memset(&dedup, 0, sizeof(dedup));
  dedup.type = DEDUP_NONE;
  for (int def_index = 0; def_index < CRABS_MAX_BLUEPRINT_OP_TYPE_DEFS;
       def_index++) {
    std::string operation =
        "op_" + std::to_string(def_index) + long_op_suffix;
    EXPECT_EQ(blueprint_add_op_type_def(blueprint, operation.c_str(), &dedup),
              CRABS_SUCCESS);
  }
  EXPECT_EQ(blueprint->op_type_def_count,
            (uint32_t)CRABS_MAX_BLUEPRINT_OP_TYPE_DEFS);
  EXPECT_EQ(blueprint_add_op_type_def(blueprint, "one_too_many", &dedup),
            CRABS_ERR_INVALID_PARAM);

  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);
  machine_blueprint_destroy(blueprint);
}

TEST(TestLineage, AddHelpersRejectBadArguments) {
  machine_blueprint_t* blueprint = machine_blueprint_create();
  ASSERT_NE(blueprint, nullptr);

  EXPECT_EQ(blueprint_add_item(nullptr, "counter", DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_item(blueprint, NULL, DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_item(blueprint, "a<b", DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_item(blueprint, "AND", DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_ERR_INVALID_PARAM);

  EXPECT_EQ(blueprint_add_policy(nullptr, "grant_write", "custody:red"),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_policy(blueprint, NULL, "custody:red"),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_policy(blueprint, "", "custody:red"),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_policy(blueprint, "grant_write",
                                 "custody:red or custody:blue"),
            CRABS_ERR_UNAUTHORIZED);

  dedup_spec_t dedup;
  memset(&dedup, 0, sizeof(dedup));
  dedup.type = DEDUP_NONE;
  EXPECT_EQ(blueprint_add_op_type_def(nullptr, "grant_write", &dedup),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_op_type_def(blueprint, "grant_write", NULL),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_op_type_def(blueprint, "", &dedup),
            CRABS_ERR_INVALID_PARAM);

  machine_blueprint_destroy(blueprint);
}

TEST(TestLineage, DelegatedAndSovereignRequireBootstrapAdmin) {
  const lineage_trust_mode_e modes[] = {LINEAGE_DELEGATED_COPY,
                                        LINEAGE_SOVEREIGN};
  for (lineage_trust_mode_e mode : modes) {
    // Empty bootstrap admin: a fresh authority has nobody to mint roles.
    machine_blueprint_t* empty_admin = machine_blueprint_create();
    ASSERT_NE(empty_admin, nullptr);
    strncpy(empty_admin->child_id, "child-red",
            sizeof(empty_admin->child_id) - 1);
    empty_admin->trust_mode = mode;
    empty_admin->bootstrap_admin[0] = '\0';
    EXPECT_EQ(lineage_blueprint_validate(empty_admin),
              CRABS_ERR_INVALID_PARAM) << (int)mode;

    // Unsafe bootstrap admin.
    machine_blueprint_t* bad_admin = machine_blueprint_create();
    ASSERT_NE(bad_admin, nullptr);
    strncpy(bad_admin->child_id, "child-red", sizeof(bad_admin->child_id) - 1);
    bad_admin->trust_mode = mode;
    strncpy(bad_admin->bootstrap_admin, "a<b",
            sizeof(bad_admin->bootstrap_admin) - 1);
    EXPECT_EQ(lineage_blueprint_validate(bad_admin),
              CRABS_ERR_INVALID_PARAM) << (int)mode;
    machine_blueprint_destroy(empty_admin);
    machine_blueprint_destroy(bad_admin);
  }

  // Shared-root children borrow the parent authority — an empty bootstrap
  // admin is acceptable there.
  machine_blueprint_t* shared_root = machine_blueprint_create();
  ASSERT_NE(shared_root, nullptr);
  strncpy(shared_root->child_id, "child-red",
          sizeof(shared_root->child_id) - 1);
  shared_root->trust_mode = LINEAGE_SHARED_ROOT;
  shared_root->bootstrap_admin[0] = '\0';
  EXPECT_EQ(lineage_blueprint_validate(shared_root), CRABS_SUCCESS);
  machine_blueprint_destroy(shared_root);
}

// ============================================================
// Safe user id predicate exposure
// ============================================================

TEST(TestLineage, SafeUserIdPredicateIsPublic) {
  EXPECT_TRUE(attribute_machine_is_safe_user_id("alice"));
  EXPECT_TRUE(attribute_machine_is_safe_user_id("a-B_1"));
  EXPECT_FALSE(attribute_machine_is_safe_user_id(NULL));
  EXPECT_FALSE(attribute_machine_is_safe_user_id(""));
  EXPECT_FALSE(attribute_machine_is_safe_user_id("AND"));
  EXPECT_FALSE(attribute_machine_is_safe_user_id("a<b"));
  EXPECT_FALSE(
      attribute_machine_is_safe_user_id(std::string(64, 'a').c_str()));
}

// ============================================================
// state_t lineage fields
// ============================================================

TEST(TestLineage, StateLineageFieldsStartEmpty) {
  state_t* state = state_create();
  ASSERT_NE(state, nullptr);
  EXPECT_EQ(state->children, nullptr);
  EXPECT_EQ(state->child_count, 0u);
  EXPECT_FALSE(state->lineage_parent_bound);
  EXPECT_EQ(state->lineage_parent_id[0], '\0');
  for (int byte_index = 0; byte_index < 33; byte_index++) {
    EXPECT_EQ(state->lineage_parent_public_key[byte_index], 0);
  }
  state_destroy(state);
  state_destroy(NULL);  // no-crash
}

TEST(TestLineage, StateDestroyReleasesChildrenArray) {
  state_t* state = state_create();
  ASSERT_NE(state, nullptr);
  state->children = (child_manifest_entry_t*)malloc(
      sizeof(child_manifest_entry_t) * 2);
  ASSERT_NE(state->children, nullptr);
  memset(state->children, 0, sizeof(child_manifest_entry_t) * 2);
  state->child_count = 2;
  // Snapshot v21: one entry carries a heap genesis signature block — state
  // destroy must cleanse + release it wholesale (the ASan/valgrind suites
  // catch a leak or a wrong-pointer free here).
  uint8_t signature[CRABS_SIG_SIZE];
  memset(signature, 0xAB, sizeof(signature));
  ASSERT_EQ(child_manifest_entry_genesis_signature_set(
                &state->children[1], ECDSA_SECP256K1, signature,
                CRABS_SIG_SIZE), CRABS_SUCCESS);
  state_destroy(state);
}

// ============================================================
// Attestations
// ============================================================

// A parent state with a valid ECDSA node key — the signer for attestations.
static state_t* make_parent_state(ecdsa_keypair_t** parent_key_out) {
  state_t* parent = state_create();
  EXPECT_NE(parent, nullptr);
  ecdsa_keypair_t* parent_key = crypto_ecdsa_generate();
  EXPECT_NE(parent_key, nullptr);
  if (parent != nullptr && parent_key != nullptr) {
    EXPECT_EQ(state_set_node_key(parent, parent_key->private_key,
                                 parent_key->public_key), CRABS_SUCCESS);
  }
  *parent_key_out = parent_key;
  return parent;
}

TEST(TestLineage, AttestationSignVerifyRoundTrip) {
  ecdsa_keypair_t* parent_key = nullptr;
  state_t* parent = make_parent_state(&parent_key);
  ASSERT_NE(parent, nullptr);
  ASSERT_NE(parent_key, nullptr);

  const uint64_t now = 1700000000000ULL;  // fixed test epoch, ms
  attestation_t attestation = {0};
  ASSERT_EQ(attestation_create(parent, &attestation,
      "parent-root", "child-red", "alice",
      "role:writer,dept:red", now, now + 60000), CRABS_SUCCESS);
  EXPECT_EQ(attestation.format_version, CRABS_ATTESTATION_FORMAT_VERSION);

  // Positive: correct parent key, correct child, inside window.
  EXPECT_TRUE(attestation_verify(parent_key->public_key, "child-red",
                                 &attestation, now));
  // Negative: wrong child id.
  EXPECT_FALSE(attestation_verify(parent_key->public_key, "child-blue",
                                  &attestation, now));
  // Negative: expired.
  EXPECT_FALSE(attestation_verify(parent_key->public_key, "child-red",
                                  &attestation, now + 120000));
  // Negative: tampered attributes (flip the first attribute character).
  attestation.attributes[0] ^= 0x01;
  EXPECT_FALSE(attestation_verify(parent_key->public_key, "child-red",
                                  &attestation, now));
  attestation.attributes[0] ^= 0x01;
  EXPECT_TRUE(attestation_verify(parent_key->public_key, "child-red",
                                 &attestation, now));

  // Byte transport round trip re-verifies.
  uint8_t wire[2048];
  size_t wire_len = attestation_serialize(&attestation, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  attestation_t* restored = attestation_deserialize(wire, wire_len);
  ASSERT_NE(restored, nullptr);
  EXPECT_TRUE(attestation_verify(parent_key->public_key, "child-red",
                                 restored, now));
  attestation_destroy(restored);

  attestation_clear(&attestation);
  crypto_ecdsa_keypair_destroy(parent_key);
  state_destroy(parent);
}

TEST(TestLineage, AttestationCreateRejectsBadInputs) {
  ecdsa_keypair_t* parent_key = nullptr;
  state_t* parent = make_parent_state(&parent_key);
  ASSERT_NE(parent, nullptr);
  ASSERT_NE(parent_key, nullptr);

  const uint64_t now = 1700000000000ULL;
  attestation_t attestation = {0};
  EXPECT_EQ(attestation_create(nullptr, &attestation, "parent-root",
              "child-red", "alice", "role:writer", now, now + 60000),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attestation_create(parent, nullptr, "parent-root",
              "child-red", "alice", "role:writer", now, now + 60000),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attestation_create(parent, &attestation, "",
              "child-red", "alice", "role:writer", now, now + 60000),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attestation_create(parent, &attestation, "parent-root",
              "a<b", "alice", "role:writer", now, now + 60000),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attestation_create(parent, &attestation, "parent-root",
              "child-red", "alice", "role:writer", now, now - 1),
            CRABS_ERR_INVALID_PARAM);

  // A state with no node key cannot sign.
  state_t* keyless = state_create();
  ASSERT_NE(keyless, nullptr);
  EXPECT_EQ(attestation_create(keyless, &attestation, "parent-root",
              "child-red", "alice", "role:writer", now, now + 60000),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  state_destroy(keyless);

  crypto_ecdsa_keypair_destroy(parent_key);
  state_destroy(parent);
}

TEST(TestLineage, AttestationDeserializeRejectsGarbage) {
  EXPECT_EQ(attestation_deserialize(nullptr, 100), nullptr);
  EXPECT_EQ(attestation_deserialize(nullptr, 0), nullptr);

  // Four junk bytes cannot form a length prefix + body + signature.
  const uint8_t junk[4] = {0xDE, 0xAD, 0xBE, 0xEF};
  EXPECT_EQ(attestation_deserialize(junk, sizeof(junk)), nullptr);

  // A valid wire image truncated by one byte must be rejected, not silently
  // recovered from the length prefix.
  ecdsa_keypair_t* parent_key = nullptr;
  state_t* parent = make_parent_state(&parent_key);
  ASSERT_NE(parent, nullptr);
  ASSERT_NE(parent_key, nullptr);
  const uint64_t now = 1700000000000ULL;
  attestation_t attestation = {0};
  ASSERT_EQ(attestation_create(parent, &attestation, "parent-root",
              "child-red", "alice", "role:writer", now, now + 60000),
            CRABS_SUCCESS);
  uint8_t wire[2048];
  size_t wire_len = attestation_serialize(&attestation, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  EXPECT_EQ(attestation_deserialize(wire, wire_len - 1), nullptr);

  // A length prefix claiming MORE bytes than the buffer holds is rejected.
  uint8_t lying[128];
  memset(lying, 0, sizeof(lying));
  lying[0] = 0xFF;  // u32le total length 0x000000FF > 124 usable bytes
  EXPECT_EQ(attestation_deserialize(lying, sizeof(lying)), nullptr);

  attestation_clear(&attestation);
  crypto_ecdsa_keypair_destroy(parent_key);
  state_destroy(parent);
}

// ============================================================
// Attestation wire v3: scheme-tagged signatures (phase-3b wire break)
// ============================================================
// Defined below (the @parent/ endorsement harness keeps its own single-owner
// attach helper).
static void attach_attestation(operation_t* op, attestation_t* att);

// A child state (NOT spawned) hand-bound to a scheme-tagged parent chain
// tip — the child-side shape a P-384/ML-DSA parent's spawn pin produces
// (v20 identity wiring stamps the scheme onto chain entries).
static void bind_child_to_tagged_tip(state_t* child_state,
                                     signature_scheme_e parent_scheme,
                                     const uint8_t* parent_public_key,
                                     uint32_t parent_public_key_len,
                                     const char* parent_id,
                                     const char* child_id) {
  child_state->lineage_parent_key_scheme = parent_scheme;
  child_state->lineage_parent_public_key_len = parent_public_key_len;
  memcpy(child_state->lineage_parent_public_key, parent_public_key,
         parent_public_key_len);
  strncpy(child_state->lineage_parent_id, parent_id,
          sizeof(child_state->lineage_parent_id) - 1);
  strncpy(child_state->lineage_self_id, child_id,
          sizeof(child_state->lineage_self_id) - 1);
  child_state->lineage_parent_bound = true;
  child_state->lineage_key_chain = (lineage_key_chain_entry_t*)calloc(
      1, sizeof(lineage_key_chain_entry_t));
  ASSERT_NE(child_state->lineage_key_chain, nullptr);
  child_state->lineage_key_chain[0].key_version =
      CRABS_LINEAGE_KEY_VERSION_START;
  child_state->lineage_key_chain[0].sig_scheme = parent_scheme;
  child_state->lineage_key_chain[0].public_key_len = parent_public_key_len;
  memcpy(child_state->lineage_key_chain[0].public_key, parent_public_key,
         parent_public_key_len);
  child_state->lineage_key_chain_count = 1;
}

// Full v3 lifecycle for one scheme: a machine with that node identity mints
// an attestation, the tagged signature verifies (directly, through a wire
// reload, and against the hand-bound chain tip), tampering and cross-scheme
// verifications refuse, and the wire truncates fail-closed across the whole
// tagged signature region.
static void run_tagged_attestation_wire_e2e(signature_scheme_e scheme,
                                            const char* scheme_label) {
  // Mint with the scheme's node identity.
  state_t* parent = state_create();
  ASSERT_NE(parent, nullptr);
  uint8_t private_key[CRABS_MAX_SECRET_KEY];
  uint8_t public_key[CRABS_MAX_PUBLIC_KEY];
  uint32_t private_key_len = 0;
  uint32_t public_key_len = 0;
  ASSERT_EQ(crypto_dispatch_keygen(scheme, public_key, sizeof(public_key),
                                   &public_key_len, private_key,
                                   sizeof(private_key), &private_key_len),
            CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(parent, scheme, private_key, private_key_len,
                                  public_key, public_key_len),
            CRABS_SUCCESS);
  strncpy(parent->config.bootstrap_admin, "parent-tagged",
          sizeof(parent->config.bootstrap_admin) - 1);

  const uint64_t now = 1700000000000ULL;
  attestation_t attestation = {0};
  ASSERT_EQ(attestation_create(parent, &attestation, "parent-tagged",
                               "child-red", "alice", "role:writer",
                               now, now + 60000),
            CRABS_SUCCESS) << scheme_label;
  // Tagged stamps: v3 format, the identity's scheme, registry-exact size.
  EXPECT_EQ(attestation.format_version, CRABS_ATTESTATION_FORMAT_VERSION);
  EXPECT_EQ(attestation.sig_scheme, (uint8_t)scheme) << scheme_label;
  EXPECT_EQ(attestation.signature_len, crypto_dispatch_signature_size(scheme))
      << scheme_label;

  // Direct verify under the minting identity.
  EXPECT_TRUE(attestation_verify_ex(public_key, public_key_len, scheme,
                                    "child-red", &attestation, now))
      << scheme_label;
  // Cross-scheme verify refuses: the same bytes verified as secp256k1 — or
  // against a wrong-size key of a registered scheme — fail closed.
  EXPECT_FALSE(attestation_verify_ex(public_key, 33, ECDSA_SECP256K1,
                                     "child-red", &attestation, now))
      << scheme_label;

  // Tamper + restore on the heap signature block.
  attestation.signature[0] ^= 0x01;
  EXPECT_FALSE(attestation_verify_ex(public_key, public_key_len, scheme,
                                     "child-red", &attestation, now))
      << scheme_label;
  attestation.signature[0] ^= 0x01;
  EXPECT_TRUE(attestation_verify_ex(public_key, public_key_len, scheme,
                                    "child-red", &attestation, now))
      << scheme_label;

  // Chain-tip verification with the scheme-tagged tip.
  state_t* child_state = state_create();
  ASSERT_NE(child_state, nullptr);
  bind_child_to_tagged_tip(child_state, scheme, public_key, public_key_len,
                           "parent-tagged", "child-red");
  EXPECT_TRUE(attestation_verify_by_lineage_key(child_state, &attestation,
                                                now))
      << scheme_label;
  // Scheme mismatch at the tip: a secp chain refuses this attestation.
  state_t* secp_child = state_create();
  ASSERT_NE(secp_child, nullptr);
  ecdsa_keypair_t* secp_key = crypto_ecdsa_generate();
  ASSERT_NE(secp_key, nullptr);
  bind_child_to_tagged_tip(secp_child, ECDSA_SECP256K1,
                           secp_key->public_key, 33, "parent-tagged",
                           "child-red");
  EXPECT_FALSE(attestation_verify_by_lineage_key(secp_child, &attestation,
                                                 now))
      << scheme_label;

  // Wire round trip: serialize → deserialize reloads every tagged field and
  // re-verifies (structurally and against the chain tip).
  uint8_t wire[CRABS_ATTESTATION_WIRE_MAX];
  size_t wire_len = attestation_serialize(&attestation, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u) << scheme_label;
  attestation_t* restored = attestation_deserialize(wire, wire_len);
  ASSERT_NE(restored, nullptr) << scheme_label;
  EXPECT_EQ(restored->format_version, CRABS_ATTESTATION_FORMAT_VERSION);
  EXPECT_EQ(restored->sig_scheme, (uint8_t)scheme) << scheme_label;
  EXPECT_EQ(restored->signature_len,
            crypto_dispatch_signature_size(scheme)) << scheme_label;
  EXPECT_STREQ(restored->parent_id, "parent-tagged");
  EXPECT_EQ(restored->parent_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);
  EXPECT_EQ(memcmp(restored->signature, attestation.signature,
                   attestation.signature_len), 0);
  EXPECT_TRUE(attestation_verify_ex(public_key, public_key_len, scheme,
                                    "child-red", restored, now))
      << scheme_label;
  EXPECT_TRUE(attestation_verify_by_lineage_key(child_state, restored, now))
      << scheme_label;
  // Truncation sweep: every byte removed from the tagged signature region
  // fails closed (heap-exact buffers on both parse paths).
  for (size_t chop = 1; chop <= attestation.signature_len; chop++) {
    EXPECT_EQ(attestation_deserialize(wire, wire_len - chop), nullptr)
        << scheme_label << " chop=" << chop;
  }
  attestation_destroy(restored);

  attestation_clear(&attestation);
  crypto_ecdsa_keypair_destroy(secp_key);
  state_destroy(child_state);
  state_destroy(secp_child);
  state_destroy(parent);
}

TEST(TestLineage, P384IdentityAttestsSchemeTagged) {
  run_tagged_attestation_wire_e2e(ECDSA_P384, "P384");
}

TEST(TestLineage, Mldsa65IdentityAttestsSchemeTagged) {
  run_tagged_attestation_wire_e2e(DILITHIUM_3, "MLDSA65");
}

// v0x02 byte-exact legacy read: the fixed 64-byte secp256k1 slot parses and
// maps sig_scheme = ECDSA_SECP256K1. The fixture is SURGERY-crafted: an
// honest v0x02 struct (format byte 0x02, signature over the legacy body)
// serialized through the kept legacy emission path — exactly the bytes a
// pre-v3 writer produced. The loaded legacy struct verifies byte-identically
// to the pre-v3 behavior and re-serializes to the identical image.
TEST(TestLineage, AttestationV2FixtureLoadsByteExactAsSecp) {
  ecdsa_keypair_t* parent_key = nullptr;
  state_t* parent = make_parent_state(&parent_key);
  ASSERT_NE(parent, nullptr);
  ASSERT_NE(parent_key, nullptr);
  const uint64_t now = 1700000000000ULL;

  // An honest v0x02 struct: every body field copied from a fresh v3 issue,
  // but the version byte and signature follow the legacy discipline (the
  // canonical body carries 0x02, signed with the fixed secp256k1 shape).
  attestation_t current = {0};
  ASSERT_EQ(attestation_create(parent, &current, "parent-root", "child-red",
                               "alice", "role:writer", now, now + 60000),
            CRABS_SUCCESS);
  attestation_t legacy = {0};
  legacy.format_version = (uint8_t)CRABS_ATTESTATION_FORMAT_VERSION_LEGACY;
  memcpy(legacy.parent_id, current.parent_id, sizeof(legacy.parent_id));
  memcpy(legacy.child_id, current.child_id, sizeof(legacy.child_id));
  memcpy(legacy.user_id, current.user_id, sizeof(legacy.user_id));
  memcpy(legacy.attributes, current.attributes, sizeof(legacy.attributes));
  legacy.not_before = current.not_before;
  legacy.expires_at = current.expires_at;
  legacy.parent_key_version = current.parent_key_version;
  {
    uint8_t legacy_signature_bytes[CRABS_SIG_SIZE];
    uint8_t canonical_body[CRABS_ATTESTATION_BODY_MAX];
    size_t body_len = crabs_test_attestation_write_canonical_body(
        &legacy, canonical_body, sizeof(canonical_body));
    ASSERT_GT(body_len, 0u);
    ASSERT_EQ(crypto_ecdsa_sign(parent_key->private_key, canonical_body,
                                body_len, legacy_signature_bytes),
              CRABS_SUCCESS);
    ASSERT_EQ(attestation_signature_set(&legacy, ECDSA_SECP256K1,
                                        legacy_signature_bytes,
                                        CRABS_SIG_SIZE),
              CRABS_SUCCESS);
  }

  // Byte-exact v2 wire image.
  uint8_t v2_wire[CRABS_ATTESTATION_WIRE_MAX];
  const size_t v2_len = attestation_serialize(&legacy, v2_wire,
                                              sizeof(v2_wire));
  ASSERT_GT(v2_len, 0u);
  ASSERT_EQ(v2_wire[4], (uint8_t)CRABS_ATTESTATION_FORMAT_VERSION_LEGACY);

  // The reader maps the fixed slot to the secp tag and the legacy verify
  // passes unchanged.
  attestation_t* loaded = attestation_deserialize(v2_wire, v2_len);
  ASSERT_NE(loaded, nullptr);
  EXPECT_EQ(loaded->format_version,
            (uint8_t)CRABS_ATTESTATION_FORMAT_VERSION_LEGACY);
  EXPECT_EQ(loaded->sig_scheme, (uint8_t)ECDSA_SECP256K1);
  EXPECT_EQ(loaded->signature_len, (uint32_t)CRABS_SIG_SIZE);
  EXPECT_EQ(memcmp(loaded->signature, legacy.signature, CRABS_SIG_SIZE), 0);
  EXPECT_TRUE(attestation_verify(parent_key->public_key, "child-red", loaded,
                                 now));

  // Truncation sweep across the fixed slot: every chopped byte fails closed.
  for (size_t chop = 1; chop <= CRABS_SIG_SIZE; chop++) {
    EXPECT_EQ(attestation_deserialize(v2_wire, v2_len - chop), nullptr)
        << " chop=" << chop;
  }

  // Re-serializing the loaded v2 struct reproduces the byte-exact image
  // (legacy emission, not a silent v3 upgrade), and the CURRENT v3 struct
  // still verifies through the unchanged secp-only entry point.
  uint8_t v2_again[CRABS_ATTESTATION_WIRE_MAX];
  const size_t v2_again_len = attestation_serialize(loaded, v2_again,
                                                    sizeof(v2_again));
  ASSERT_GT(v2_again_len, 0u);
  EXPECT_EQ(v2_again_len, v2_len);
  EXPECT_EQ(memcmp(v2_again, v2_wire, v2_len), 0);
  EXPECT_TRUE(attestation_verify(parent_key->public_key, "child-red",
                                 &current, now));

  attestation_destroy(loaded);
  attestation_clear(&legacy);
  attestation_clear(&current);
  crypto_ecdsa_keypair_destroy(parent_key);
  state_destroy(parent);
}

// Op-carried attestation wire (serialization.c v5 section): an op carrying a
// v0x03 attestation round-trips the machine boundary and the reloaded
// struct still verifies against the chain tip.
TEST(TestLineage, OpCarriedV3AttestationSurvivesWireReload) {
  ecdsa_keypair_t* parent_key = nullptr;
  state_t* parent = make_parent_state(&parent_key);
  ASSERT_NE(parent, nullptr);
  ASSERT_NE(parent_key, nullptr);
  const uint64_t now = 1700000000000ULL;
  attestation_t attestation = {0};
  ASSERT_EQ(attestation_create(parent, &attestation, "parent-root",
                               "child-red", "alice", "role:writer",
                               now, now + 60000),
            CRABS_SUCCESS);
  state_t* child_state = state_create();
  ASSERT_NE(child_state, nullptr);
  bind_child_to_tagged_tip(child_state, ECDSA_SECP256K1,
                           parent_key->public_key, 33, "parent-root",
                           "child-red");

  operation_t* op = operation_create(CRABS_OP_CHECK_DEDUP);
  ASSERT_NE(op, nullptr);
  memset(op->uuid, 0x55, CRABS_UUID_SIZE);
  strncpy(op->policy, "@parent/role:writer", CRABS_MAX_POLICY_EXPR - 1);
  strncpy(op->signer_id, "alice", CRABS_MAX_USER_ID - 1);
  op->lamport_time = 42;
  strncpy(op->node_id, "node1", CRABS_MAX_USER_ID - 1);
  uint8_t op_signature[CRABS_SIG_SIZE];
  memset(op_signature, 0xDD, sizeof(op_signature));
  ASSERT_EQ(operation_signature_set(op, op_signature, CRABS_SIG_SIZE),
            CRABS_SUCCESS);
  attach_attestation(op, &attestation);

  serialized_buffer_t* wire = crabs_serialize_operation(op);
  ASSERT_NE(wire, nullptr);
  operation_t* reloaded = crabs_deserialize_operation(wire->data, wire->len);
  ASSERT_NE(reloaded, nullptr);
  ASSERT_EQ(reloaded->attestation_count, 1u);
  EXPECT_EQ(reloaded->attestations[0].format_version,
            CRABS_ATTESTATION_FORMAT_VERSION);
  EXPECT_EQ(reloaded->attestations[0].sig_scheme,
            (uint8_t)ECDSA_SECP256K1);
  EXPECT_EQ(reloaded->attestations[0].signature_len, (uint32_t)CRABS_SIG_SIZE);
  EXPECT_TRUE(attestation_verify_by_lineage_key(
      child_state, &reloaded->attestations[0], now));

  serialized_buffer_destroy(wire);
  operation_destroy(op);
  operation_destroy(reloaded);
  attestation_clear(&attestation);
  crypto_ecdsa_keypair_destroy(parent_key);
  state_destroy(child_state);
  state_destroy(parent);
}

TEST(TestLineage, ManifestEntryTypeLayout) {
  child_manifest_entry_t entry;
  memset(&entry, 0, sizeof(entry));
  strncpy(entry.child_id, "child-red", sizeof(entry.child_id) - 1);
  entry.mode = LINEAGE_DELEGATED_COPY;
  entry.status = LINEAGE_ACTIVE;
  entry.attestation_ttl_ms = 60000;
  entry.spawned_at = 42;
  EXPECT_STREQ(entry.child_id, "child-red");
  EXPECT_EQ(entry.mode, LINEAGE_DELEGATED_COPY);
  EXPECT_EQ(entry.status, LINEAGE_ACTIVE);
}
// ============================================================
// Authorization pipeline: @parent/ endorsement enforcement
// ============================================================

#include <ctime>

// A child machine (NOT spawned — spawn lands later) with:
//   - an attribute machine whose user "alice" has a legacy ECDSA key;
//   - the policy "@parent/role:writer" on __check_dedup__ (auth-only op:
//     state_machine_validate exercises the full authorization pipeline).
// The correct parent key and an impostor key are pre-generated so each test
// can bind/fabricate attestations independently.
typedef struct {
  state_t*            child_state;
  attribute_machine_t* am;
  ecdsa_keypair_t*    alice_key;
  ecdsa_keypair_t*    parent_key;
  ecdsa_keypair_t*    impostor_key;
} endorsement_harness_t;

static void endorsement_harness_setup(endorsement_harness_t* harness) {
  memset(harness, 0, sizeof(*harness));
  harness->child_state = state_create();
  ASSERT_NE(harness->child_state, nullptr);
  harness->alice_key = crypto_ecdsa_generate();
  ASSERT_NE(harness->alice_key, nullptr);
  uint8_t admin_pk[33];
  memset(admin_pk, 0xAA, 33);
  admin_pk[0] = 0x02;
  harness->am = attribute_machine_create("admin", admin_pk);
  ASSERT_NE(harness->am, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(
      harness->am, "alice", harness->alice_key->public_key, "role", "admin"),
      CRABS_SUCCESS);
  harness->child_state->attr_machine = harness->am;
  ASSERT_EQ(state_add_policy(harness->child_state, CRABS_OP_CHECK_DEDUP,
                             "@parent/role:writer"), CRABS_SUCCESS);
  harness->parent_key = crypto_ecdsa_generate();
  ASSERT_NE(harness->parent_key, nullptr);
  harness->impostor_key = crypto_ecdsa_generate();
  ASSERT_NE(harness->impostor_key, nullptr);
}

static void endorsement_harness_destroy(endorsement_harness_t* harness) {
  harness->child_state->attr_machine = NULL;
  state_destroy(harness->child_state);
  attribute_machine_destroy(harness->am);
  crypto_ecdsa_keypair_destroy(harness->alice_key);
  crypto_ecdsa_keypair_destroy(harness->parent_key);
  crypto_ecdsa_keypair_destroy(harness->impostor_key);
}

// Bind the child state to a parent: public key + self id + bound flag +
// chain[0] = the spawn pin (the in-memory shape spawn produces — spawn stamps
// the chain at binding time so chain-aware verification works from genesis).
static void bind_child_to_parent(state_t* child_state,
                                 const ecdsa_keypair_t* parent_key,
                                 const char* parent_id,
                                 const char* child_id) {
  memcpy(child_state->lineage_parent_public_key, parent_key->public_key, 33);
  // Snapshot v20: chain entries are scheme-tagged — a hand-built pin stamps
  // the ECDSA_SECP256K1 identity the fixed 33-byte pair represents.
  child_state->lineage_parent_key_scheme = ECDSA_SECP256K1;
  child_state->lineage_parent_public_key_len = 33;
  strncpy(child_state->lineage_parent_id, parent_id,
          sizeof(child_state->lineage_parent_id) - 1);
  strncpy(child_state->lineage_self_id, child_id,
          sizeof(child_state->lineage_self_id) - 1);
  child_state->lineage_parent_bound = true;
  child_state->lineage_key_chain = (lineage_key_chain_entry_t*)calloc(
      1, sizeof(lineage_key_chain_entry_t));
  ASSERT_NE(child_state->lineage_key_chain, nullptr);
  child_state->lineage_key_chain[0].key_version =
      CRABS_LINEAGE_KEY_VERSION_START;
  child_state->lineage_key_chain[0].sig_scheme = ECDSA_SECP256K1;
  child_state->lineage_key_chain[0].public_key_len = 33;
  memcpy(child_state->lineage_key_chain[0].public_key,
         parent_key->public_key, 33);
  child_state->lineage_key_chain_count = 1;
}

// Attestation signed by whatever key the harness state carries.
static void issue_attestation(ecdsa_keypair_t* signing_key,
                              const char* child_id, const char* user_id,
                              const char* attributes,
                              attestation_t* attestation_out) {
  state_t* signing_state = state_create();
  ASSERT_NE(signing_state, nullptr);
  ASSERT_EQ(state_set_node_key(signing_state, signing_key->private_key,
                               signing_key->public_key), CRABS_SUCCESS);
  // The pipeline reads the machine's own authenticated clock; with no time
  // source configured it falls back to the system clock — use a wide,
  // system-anchored window so the test does not depend on clock granularity.
  uint64_t now_ms = (uint64_t)time(NULL) * 1000ULL;
  ASSERT_EQ(attestation_create(signing_state, attestation_out, "parent-root",
                               child_id, user_id, attributes,
                               now_ms - 60000, now_ms + 3600000),
            CRABS_SUCCESS);
  state_destroy(signing_state);
}

static operation_t* make_signed_dedup_check_op(endorsement_harness_t* harness) {
  operation_t* op = operation_create(CRABS_OP_CHECK_DEDUP);
  memset(op->uuid, 0x42, CRABS_UUID_SIZE);
  strncpy(op->signer_id, "alice", CRABS_MAX_USER_ID - 1);
  user_t* signer = attribute_machine_find_user(harness->am, "alice");
  if (signer != NULL) op->signer_key_version = signer->key_version;
  op->lamport_time = 1;
  serialized_buffer_t* ser = crabs_serialize_for_signing(op);
  EXPECT_NE(ser, nullptr);
  if (ser == NULL) {
    operation_destroy(op);
    return NULL;
  }
  crabs_test_op_sign_bytes(harness->alice_key->private_key,
                           ser->data, ser->len, op);
  serialized_buffer_destroy(ser);
  return op;
}

// Install the attestation into the op's slot. attestation v3 structs own a
// heap signature block, and value copies of attestation_t borrow the
// pointer (single-owner convention) — so the block MOVES into the op slot
// (operation_destroy releases it) and the source struct is zeroed to keep
// the convention mechanical.
static void attach_attestation(operation_t* op, attestation_t* att) {
  op->attestations = (attestation_t*)malloc(sizeof(attestation_t));
  ASSERT_NE(op->attestations, nullptr);
  op->attestations[0] = *att;
  att->signature = nullptr;
  att->signature_len = 0;
  op->attestation_count = 1;
}

TEST(TestLineage, UnboundMachineFailsClosedOnEndorsementPolicy) {
  // A machine that was never spawned has no parent binding — an endorsement
  // policy can neither fail open nor be satisfied by any attestation.
  endorsement_harness_t harness;
  endorsement_harness_setup(&harness);
  operation_t* op = make_signed_dedup_check_op(&harness);
  attestation_t attestation = {0};
  issue_attestation(harness.parent_key, "child-red", "alice",
                    "role:writer", &attestation);
  attach_attestation(op, &attestation);

  EXPECT_EQ(state_machine_validate(harness.child_state, op),
            CRABS_ERR_UNAUTHORIZED);

  operation_destroy(op);
  endorsement_harness_destroy(&harness);
}

TEST(TestLineage, AttestationSignedByWrongParentFailsClosed) {
  endorsement_harness_t harness;
  endorsement_harness_setup(&harness);
  bind_child_to_parent(harness.child_state, harness.parent_key,
                       "parent-root", "child-red");
  operation_t* op = make_signed_dedup_check_op(&harness);

  // Fabricated: signed by a key that is NOT the machine's parent.
  attestation_t forged = {0};
  issue_attestation(harness.impostor_key, "child-red", "alice",
                    "role:writer", &forged);
  attach_attestation(op, &forged);
  EXPECT_EQ(state_machine_validate(harness.child_state, op),
            CRABS_ERR_UNAUTHORIZED);

  // Right parent key but naming a DIFFERENT child.
  operation_t* wrong_child_op = make_signed_dedup_check_op(&harness);
  attestation_t wrong_child = {0};
  issue_attestation(harness.parent_key, "child-blue", "alice",
                    "role:writer", &wrong_child);
  attach_attestation(wrong_child_op, &wrong_child);
  EXPECT_EQ(state_machine_validate(harness.child_state, wrong_child_op),
            CRABS_ERR_UNAUTHORIZED);

  operation_destroy(op);
  operation_destroy(wrong_child_op);
  endorsement_harness_destroy(&harness);
}

TEST(TestLineage, AttestationForWrongUserOrAttributesFailsClosed) {
  endorsement_harness_t harness;
  endorsement_harness_setup(&harness);
  bind_child_to_parent(harness.child_state, harness.parent_key,
                       "parent-root", "child-red");

  // Attestation names a different user than the op's signer.
  operation_t* wrong_user_op = make_signed_dedup_check_op(&harness);
  attestation_t wrong_user = {0};
  issue_attestation(harness.parent_key, "child-red", "bob", "role:writer",
                    &wrong_user);
  attach_attestation(wrong_user_op, &wrong_user);
  EXPECT_EQ(state_machine_validate(harness.child_state, wrong_user_op),
            CRABS_ERR_UNAUTHORIZED);
  operation_destroy(wrong_user_op);

  // Attestation for the right user but an attribute list that does not
  // cover the endorsement.
  operation_t* unrelated_attrs_op = make_signed_dedup_check_op(&harness);
  attestation_t unrelated_attrs = {0};
  issue_attestation(harness.parent_key, "child-red", "alice", "role:reader",
                    &unrelated_attrs);
  attach_attestation(unrelated_attrs_op, &unrelated_attrs);
  EXPECT_EQ(state_machine_validate(harness.child_state, unrelated_attrs_op),
            CRABS_ERR_UNAUTHORIZED);
  operation_destroy(unrelated_attrs_op);

  // No attestation at all.
  operation_t* no_attestation_op = make_signed_dedup_check_op(&harness);
  EXPECT_EQ(state_machine_validate(harness.child_state, no_attestation_op),
            CRABS_ERR_UNAUTHORIZED);
  operation_destroy(no_attestation_op);

  endorsement_harness_destroy(&harness);
}

TEST(TestLineage, MatchingAttestationAuthorizesEndorsementPolicy) {
  endorsement_harness_t harness;
  endorsement_harness_setup(&harness);
  bind_child_to_parent(harness.child_state, harness.parent_key,
                       "parent-root", "child-red");
  operation_t* op = make_signed_dedup_check_op(&harness);

  attestation_t attestation = {0};
  issue_attestation(harness.parent_key, "child-red", "alice", "role:writer",
                    &attestation);
  attach_attestation(op, &attestation);
  EXPECT_EQ(state_machine_validate(harness.child_state, op), CRABS_SUCCESS);

  // A comma-separated attribute list covers the endorsement when it
  // CONTAINS the exact attribute among several.
  operation_t* covered_among_many = make_signed_dedup_check_op(&harness);
  attestation_t multi = {0};
  issue_attestation(harness.parent_key, "child-red", "alice",
                    "dept:red,role:writer,custody:video", &multi);
  attach_attestation(covered_among_many, &multi);
  EXPECT_EQ(state_machine_validate(harness.child_state, covered_among_many),
            CRABS_SUCCESS);

  operation_destroy(op);
  operation_destroy(covered_among_many);
  endorsement_harness_destroy(&harness);
}

TEST(TestLineage, UnsignedModeBOpRejectedOnEndorsementPolicy) {
  // Mode B (anonymous op, empty signer_id) cannot resolve an attested user:
  // trial verification only identifies the signers of registered users, and
  // the endorsement pipeline requires an attestation naming the resolved
  // signer. Fail closed BEFORE any signature work.
  endorsement_harness_t harness;
  endorsement_harness_setup(&harness);
  bind_child_to_parent(harness.child_state, harness.parent_key,
                       "parent-root", "child-red");

  operation_t* op = operation_create(CRABS_OP_CHECK_DEDUP);
  memset(op->uuid, 0x42, CRABS_UUID_SIZE);
  ASSERT_NE(op, nullptr);
  attestation_t attestation = {0};
  issue_attestation(harness.parent_key, "child-red", "alice", "role:writer",
                    &attestation);
  attach_attestation(op, &attestation);
  EXPECT_EQ(state_machine_validate(harness.child_state, op),
            CRABS_ERR_UNAUTHORIZED);

  operation_destroy(op);
  endorsement_harness_destroy(&harness);
}

// ============================================================
// Spawn: the three trust modes
// ============================================================

// A parent machine shaped the way the CLI wires its nodes: a heap attribute
// machine whose genesis admin holds the node key's public key, the node key
// set on the embedded state, and the state's attr_machine self-reference.
typedef struct {
  attribute_machine_t* am;
  ecdsa_keypair_t*     parent_key;
  ecdsa_keypair_t*     alice_key;
} spawn_parent_harness_t;

static void spawn_parent_setup(spawn_parent_harness_t* harness) {
  memset(harness, 0, sizeof(*harness));
  harness->parent_key = crypto_ecdsa_generate();
  ASSERT_NE(harness->parent_key, nullptr);
  harness->am = attribute_machine_create("parent-root",
                                         harness->parent_key->public_key);
  ASSERT_NE(harness->am, nullptr);
  ASSERT_EQ(state_set_node_key(&harness->am->base_state,
                               harness->parent_key->private_key,
                               harness->parent_key->public_key),
            CRABS_SUCCESS);
  harness->am->base_state.attr_machine = harness->am;
  harness->alice_key = crypto_ecdsa_generate();
  ASSERT_NE(harness->alice_key, nullptr);
  // Registered with NO attributes: the deny-then-grant shared-root test needs
  // a signer that initially lacks the custody attribute the child policy
  // demands.
  ASSERT_EQ(attribute_machine_register_user(harness->am, "alice",
                                            harness->alice_key->public_key, ""),
            CRABS_SUCCESS);
}

static void spawn_parent_destroy(spawn_parent_harness_t* harness) {
  if (harness->am != NULL) attribute_machine_destroy(harness->am);
  crypto_ecdsa_keypair_destroy(harness->parent_key);
  crypto_ecdsa_keypair_destroy(harness->alice_key);
}

// A delegated/sovereign blueprint: fresh authority, bootstrap admin
// "child-admin", op "increment" under "role:admin" — the child's own genesis
// admin must be able to authorize it.
static machine_blueprint_t* make_fresh_authority_blueprint(
    const char* child_id, lineage_trust_mode_e mode) {
  machine_blueprint_t* blueprint = machine_blueprint_create();
  EXPECT_NE(blueprint, nullptr);
  strncpy(blueprint->child_id, child_id, sizeof(blueprint->child_id) - 1);
  blueprint->trust_mode = mode;
  strncpy(blueprint->bootstrap_admin, "child-admin",
          sizeof(blueprint->bootstrap_admin) - 1);
  blueprint->attestation_ttl_ms = 60000;
  EXPECT_EQ(blueprint_add_item(blueprint, "counter", DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_SUCCESS);
  EXPECT_EQ(blueprint_add_policy(blueprint, "increment", "role:admin"),
            CRABS_SUCCESS);
  dedup_spec_t dedup;
  memset(&dedup, 0, sizeof(dedup));
  dedup.type = DEDUP_NONE;
  EXPECT_EQ(blueprint_add_op_type_def(blueprint, "increment", &dedup),
            CRABS_SUCCESS);
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);
  return blueprint;
}

static operation_t* make_signed_increment_op(attribute_machine_t* registry,
                                             ecdsa_keypair_t* signer_key,
                                             const char* signer_id) {
  operation_t* op = operation_create("increment");
  EXPECT_NE(op, nullptr);
  if (op == NULL) return NULL;
  strncpy(op->signer_id, signer_id, CRABS_MAX_USER_ID - 1);
  crabs_test_sign_op_with(registry, signer_key, op);
  return op;
}

// Engine change: a zero-resource custom op whose policy authorizes it but
// that has no registered handler fails CRABS_ERR_RESOURCE_NOT_FOUND instead
// of silently succeeding. The child fixtures' zero-resource ops ("increment",
// "render") exist only to exercise the authorization and endorsement gates,
// so each spawned child that executes them gets this real (trivial) op body.
// The gates the tests assert on all run in the execute pipeline BEFORE the
// handler is reached, so denial paths are unaffected.
static crabs_error_e increment_no_op_handler(state_t* state, operation_t* op) {
  (void)state;
  (void)op;
  return CRABS_SUCCESS;
}

static crabs_error_e render_no_op_handler(state_t* state, operation_t* op) {
  (void)state;
  (void)op;
  return CRABS_SUCCESS;
}

static void register_child_increment_handler(attribute_machine_t* child) {
  ASSERT_EQ(state_machine_register_handler(&child->base_state, "increment",
            increment_no_op_handler), CRABS_SUCCESS);
}

static void register_child_render_handler(attribute_machine_t* child) {
  ASSERT_EQ(state_machine_register_handler(&child->base_state, "render",
            render_no_op_handler), CRABS_SUCCESS);
}

TEST(TestLineage, SpawnSharedRootSharesParentAuthority) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  // Capture the spawn change event.
  static crabs_change_event_t captured_events[4];
  static uint32_t captured_event_count;
  captured_event_count = 0;
  state_set_change_hook(parent, [](state_t*, const crabs_change_event_t* event,
                                   void*) {
    if (captured_event_count < 4) captured_events[captured_event_count++] = *event;
  }, nullptr);

  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);
  register_child_increment_handler(child);

  // Same authority: attribute machine pointer AND the live MSK.
  EXPECT_EQ(child->base_state.attr_machine, harness.am);
  EXPECT_EQ(child->base_state.abe_mk, harness.am->base_state.abe_mk);
  EXPECT_TRUE(child->base_state.abe_mk_borrowed);
  // Nothing was re-enrolled: the child owns no registry of its own.
  EXPECT_EQ(child->user_count, 0u);

  // Blueprint applied to the child state.
  EXPECT_NE(state_find_item(&child->base_state, "counter"), nullptr);
  EXPECT_STREQ(state_find_policy(&child->base_state, "increment"),
               "custody:child-red");
  EXPECT_NE(state_find_op_type_def(&child->base_state, "increment"), nullptr);
  EXPECT_STRNE(child->base_state.config.bootstrap_admin, "");

  // Parent binding + identity.
  EXPECT_TRUE(child->base_state.lineage_parent_bound);
  EXPECT_STREQ(child->base_state.lineage_parent_id, "parent-root");
  EXPECT_STREQ(child->base_state.lineage_self_id, "child-red");
  EXPECT_EQ(memcmp(child->base_state.lineage_parent_public_key,
                   harness.parent_key->public_key, 33), 0);

  // Manifest entry appended: child_id, mode, ACTIVE, ttl, spawned_at.
  ASSERT_EQ(parent->child_count, 1u);
  const child_manifest_entry_t* manifest_entry = &parent->children[0];
  EXPECT_STREQ(manifest_entry->child_id, "child-red");
  EXPECT_EQ(manifest_entry->mode, LINEAGE_SHARED_ROOT);
  EXPECT_EQ(manifest_entry->status, LINEAGE_ACTIVE);
  EXPECT_EQ(manifest_entry->attestation_ttl_ms, 60000u);
  EXPECT_GT(manifest_entry->spawned_at, 0u);

  // Genesis snapshot: the manifest hash is the SHA-256 of the child's
  // unkeyed serialization (recomputed here), signed by the parent's node key.
  serialized_buffer_t* genesis = crabs_serialize_state(&child->base_state);
  ASSERT_NE(genesis, nullptr);
  uint8_t recomputed_hash[CRABS_HASH_SIZE];
  ASSERT_EQ(crypto_sha256(genesis->data, genesis->len, recomputed_hash),
            CRABS_SUCCESS);
  EXPECT_EQ(memcmp(recomputed_hash, manifest_entry->genesis_snapshot_hash,
                   CRABS_HASH_SIZE), 0);
  EXPECT_TRUE(crypto_ecdsa_verify(harness.parent_key->public_key,
                                  genesis->data, genesis->len,
                                  manifest_entry->genesis_attestation_signature));
  serialized_buffer_destroy(genesis);

  // Change event: kind SPAWN, type __spawn_machine__, no uuid/signer, but
  // attributed to the parent's node identity (per-node devtools drains and
  // node.on('change') dispatch both filter on the node field).
  ASSERT_EQ(captured_event_count, 1u);
  EXPECT_EQ(captured_events[0].kind, CRABS_CHANGE_SPAWN);
  EXPECT_STREQ(captured_events[0].type, "__spawn_machine__");
  EXPECT_EQ(captured_events[0].uuid, nullptr);
  EXPECT_EQ(captured_events[0].signer_id, nullptr);
  EXPECT_NE(captured_events[0].node_id, nullptr);
  // The harness's parent state has no HLC initializer, so the node identity
  // falls back to the bootstrap admin.
  EXPECT_STREQ(captured_events[0].node_id, "parent-root");
  EXPECT_STREQ(captured_events[0].target, "child-red");
  EXPECT_EQ(captured_events[0].result, CRABS_SUCCESS);

  // Deny-then-grant: alice (parent registry, shared authority) has no
  // custody attribute — the child op is denied.
  operation_t* denied = make_signed_increment_op(harness.am,
                                                 harness.alice_key, "alice");
  ASSERT_NE(denied, nullptr);
  EXPECT_EQ(state_machine_execute(&child->base_state, denied),
            CRABS_ERR_UNAUTHORIZED);
  operation_destroy(denied);

  // The parent grants custody:child-red ON THE SHARED registry — the op
  // now authorizes through the child's policy.
  EXPECT_EQ(attribute_machine_grant_role(harness.am, "alice", "custody",
                                         "child-red", "parent-root"),
            CRABS_SUCCESS);
  operation_t* granted = make_signed_increment_op(harness.am,
                                                  harness.alice_key, "alice");
  ASSERT_NE(granted, nullptr);
  EXPECT_EQ(state_machine_execute(&child->base_state, granted), CRABS_SUCCESS);
  operation_destroy(granted);

  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, SpawnDelegatedCopyMintsFreshAuthority) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  machine_blueprint_t* blueprint =
      make_fresh_authority_blueprint("child-delegated", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(blueprint, nullptr);

  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);
  register_child_increment_handler(child);

  // Fresh authority: own attribute machine AND own MSK.
  EXPECT_NE(child->base_state.attr_machine, harness.am);
  EXPECT_EQ(child->base_state.attr_machine, child);
  ASSERT_NE(child->base_state.abe_mk, nullptr);
  EXPECT_NE(child->base_state.abe_mk, harness.am->base_state.abe_mk);
  EXPECT_FALSE(child->base_state.abe_mk_borrowed);

  // The child's genesis admin exists IN THE CHILD's registry with role:admin.
  EXPECT_EQ(child->user_count, 1u);
  user_t* child_admin =
      attribute_machine_find_user(child, "child-admin");
  ASSERT_NE(child_admin, nullptr);
  EXPECT_TRUE(attribute_machine_user_has_role(child_admin, "role"));
  EXPECT_STREQ(child->base_state.config.bootstrap_admin, "child-admin");

  // Manifest entry present, mode recorded.
  ASSERT_EQ(parent->child_count, 1u);
  EXPECT_EQ(parent->children[0].mode, LINEAGE_DELEGATED_COPY);
  EXPECT_EQ(parent->children[0].status, LINEAGE_ACTIVE);
  EXPECT_TRUE(child->base_state.lineage_parent_bound);

  // The fresh domain works: the child's OWN genesis admin authorizes a child
  // op (policy "role:admin"). The genesis admin's registered key is the
  // parent's node public key — the machine that minted the child vouches for
  // its bootstrap admin.
  operation_t* op = make_signed_increment_op(child, harness.parent_key,
                                             "child-admin");
  ASSERT_NE(op, nullptr);
  EXPECT_EQ(state_machine_execute(&child->base_state, op), CRABS_SUCCESS);
  operation_destroy(op);

  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, SpawnSovereignGeneratesOwnMsk) {
  // Sovereign children are constructed exactly like delegated copies — the
  // difference lives in the manifest mode, which Task 8's dissolve op will
  // reject (parent may only WITHDRAW a sovereign child, never dissolve it).
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  machine_blueprint_t* blueprint =
      make_fresh_authority_blueprint("child-sov", LINEAGE_SOVEREIGN);
  ASSERT_NE(blueprint, nullptr);

  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);
  register_child_increment_handler(child);

  EXPECT_NE(child->base_state.attr_machine, harness.am);
  ASSERT_NE(child->base_state.abe_mk, nullptr);
  EXPECT_NE(child->base_state.abe_mk, harness.am->base_state.abe_mk);
  user_t* child_admin = attribute_machine_find_user(child, "child-admin");
  ASSERT_NE(child_admin, nullptr);
  EXPECT_TRUE(attribute_machine_user_has_role(child_admin, "role"));

  ASSERT_EQ(parent->child_count, 1u);
  EXPECT_EQ(parent->children[0].mode, LINEAGE_SOVEREIGN);
  EXPECT_EQ(parent->children[0].status, LINEAGE_ACTIVE);

  operation_t* op = make_signed_increment_op(child, harness.parent_key,
                                             "child-admin");
  ASSERT_NE(op, nullptr);
  EXPECT_EQ(state_machine_execute(&child->base_state, op), CRABS_SUCCESS);
  operation_destroy(op);

  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// Genesis set/flag items a blueprint carries materialize their EMPTY struct
// on the spawned child — the same invariant the state-wire load path
// enforces (it reconstructs these types even from a zero-length value slot,
// audit M-5). A valueless shell would break every reader that assumes the
// struct: a carried DEDUP_PER_USER spec's tracker lookup, setContains,
// and the one-shot merge arms all dereference item->value.
TEST(TestLineage, SpawnMaterializesGenesisSetValues) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  machine_blueprint_t* blueprint = machine_blueprint_create();
  ASSERT_NE(blueprint, nullptr);
  strncpy(blueprint->child_id, "child-shell", sizeof(blueprint->child_id) - 1);
  blueprint->trust_mode = LINEAGE_SHARED_ROOT;
  strncpy(blueprint->bootstrap_admin, "parent-admin",
          sizeof(blueprint->bootstrap_admin) - 1);
  blueprint->attestation_ttl_ms = 60000;

  ASSERT_EQ(blueprint_add_item(blueprint, "ballot", DATA_TYPE_ONE_SHOT_SET,
                               CRDT_ONE_SHOT_SET), CRABS_SUCCESS);
  ASSERT_EQ(blueprint_add_item(blueprint, "roster", DATA_TYPE_SET,
                               CRDT_OR_SET), CRABS_SUCCESS);
  ASSERT_EQ(blueprint_add_policy(blueprint, "noop", "role:admin"),
            CRABS_SUCCESS);
  // A carried DEDUP_PER_USER spec whose tracker is the genesis item — the
  // recipe-2 shape a child inherits straight from the blueprint.
  dedup_spec_t vote_spec;
  memset(&vote_spec, 0, sizeof(vote_spec));
  vote_spec.type = DEDUP_PER_USER;
  strncpy(vote_spec.tracker_path, "ballot", sizeof(vote_spec.tracker_path) - 1);
  strncpy(vote_spec.rejection_message, "one vote per signer",
          sizeof(vote_spec.rejection_message) - 1);
  ASSERT_EQ(blueprint_add_op_type_def(blueprint, "vote", &vote_spec),
            CRABS_SUCCESS);
  ASSERT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);

  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);

  data_item_t* ballot =
      state_find_item(&child->base_state, "ballot");
  ASSERT_NE(ballot, nullptr);
  EXPECT_EQ(ballot->type, DATA_TYPE_ONE_SHOT_SET);
  ASSERT_NE(ballot->value, nullptr);
  EXPECT_EQ(ballot->value_repr, DATA_VALUE_REPR_CRDT_STRUCT);
  EXPECT_EQ(((one_shot_set_t*)ballot->value)->element_count, 0u);

  data_item_t* roster =
      state_find_item(&child->base_state, "roster");
  ASSERT_NE(roster, nullptr);
  ASSERT_NE(roster->value, nullptr);
  EXPECT_EQ(((or_set_t*)roster->value)->element_count, 0u);

  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, SpawnRejectsOverLimitChildren) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  for (uint32_t child_index = 0; child_index < CRABS_MAX_CHILD_MACHINES;
       child_index++) {
    char child_name[CRABS_MAX_USER_ID];
    snprintf(child_name, sizeof(child_name), "child-%02u", child_index);
    machine_blueprint_t* blueprint = make_valid_blueprint();
    ASSERT_NE(blueprint, nullptr) << child_name;
    strncpy(blueprint->child_id, child_name, sizeof(blueprint->child_id) - 1);
    attribute_machine_t* child = nullptr;
    ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child),
              CRABS_SUCCESS) << child_name;
    attribute_machine_destroy(child);
    machine_blueprint_destroy(blueprint);
  }
  ASSERT_EQ(parent->child_count, (uint32_t)CRABS_MAX_CHILD_MACHINES);

  // One more than the ceiling: rejected, no partial manifest residue.
  machine_blueprint_t* overflow = make_valid_blueprint();
  ASSERT_NE(overflow, nullptr);
  strncpy(overflow->child_id, "child-overflow", sizeof(overflow->child_id) - 1);
  attribute_machine_t* rejected_child = nullptr;
  EXPECT_EQ(lineage_spawn_machine(parent, overflow, &rejected_child),
            CRABS_ERR_OOM);
  EXPECT_EQ(rejected_child, nullptr);
  EXPECT_EQ(parent->child_count, (uint32_t)CRABS_MAX_CHILD_MACHINES);
  machine_blueprint_destroy(overflow);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, SpawnRejectsDuplicateChildId) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);
  ASSERT_EQ(parent->child_count, 1u);

  // The same child_id again is rejected — even with identical content.
  attribute_machine_t* duplicate = nullptr;
  EXPECT_EQ(lineage_spawn_machine(parent, blueprint, &duplicate),
            CRABS_ERR_DUPLICATE_OPERATION);
  EXPECT_EQ(duplicate, nullptr);
  EXPECT_EQ(parent->child_count, 1u);

  // A ROOT parent's own machine id is its config.bootstrap_admin — a child
  // may not take the parent's identity name either.
  machine_blueprint_t* parent_aliased = make_valid_blueprint();
  ASSERT_NE(parent_aliased, nullptr);
  strncpy(parent_aliased->child_id, "parent-root",
          sizeof(parent_aliased->child_id) - 1);
  attribute_machine_t* aliased = nullptr;
  EXPECT_EQ(lineage_spawn_machine(parent, parent_aliased, &aliased),
            CRABS_ERR_DUPLICATE_OPERATION);
  EXPECT_EQ(aliased, nullptr);
  EXPECT_EQ(parent->child_count, 1u);
  machine_blueprint_destroy(parent_aliased);

  // The spawned child may itself mint — its own lineage_self_id occupies the
  // same machine-name space, so a grandchild must not reuse it.
  ecdsa_keypair_t* child_key = crypto_ecdsa_generate();
  ASSERT_NE(child_key, nullptr);
  ASSERT_EQ(state_set_node_key(&child->base_state, child_key->private_key,
                               child_key->public_key), CRABS_SUCCESS);
  machine_blueprint_t* grandchild = make_valid_blueprint();
  ASSERT_NE(grandchild, nullptr);
  strncpy(grandchild->child_id, "child-red",
          sizeof(grandchild->child_id) - 1);
  attribute_machine_t* rejected = nullptr;
  EXPECT_EQ(lineage_spawn_machine(&child->base_state, grandchild, &rejected),
            CRABS_ERR_DUPLICATE_OPERATION);
  EXPECT_EQ(rejected, nullptr);
  EXPECT_EQ(child->base_state.child_count, 0u);

  crypto_ecdsa_keypair_destroy(child_key);
  machine_blueprint_destroy(grandchild);
  machine_blueprint_destroy(blueprint);
  attribute_machine_destroy(child);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Blueprint wire format
// ============================================================

TEST(TestLineage, BlueprintSerializeDeserializeRoundTrip) {
  machine_blueprint_t* blueprint = machine_blueprint_create();
  ASSERT_NE(blueprint, nullptr);
  strncpy(blueprint->child_id, "child-blue", sizeof(blueprint->child_id) - 1);
  blueprint->trust_mode = LINEAGE_DELEGATED_COPY;
  strncpy(blueprint->bootstrap_admin, "child-admin",
          sizeof(blueprint->bootstrap_admin) - 1);
  blueprint->attestation_ttl_ms = 120000;

  EXPECT_EQ(blueprint_add_item(blueprint, "counter", DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_SUCCESS);
  EXPECT_EQ(blueprint_add_item(blueprint, "doc", DATA_TYPE_REGISTER,
                               CRDT_LWW_REG), CRABS_SUCCESS);
  EXPECT_EQ(blueprint_add_policy(blueprint, "render",
                                 "@parent/role:writer"), CRABS_SUCCESS);
  EXPECT_EQ(blueprint_add_policy(blueprint, "increment",
                                 "custody:child-blue"), CRABS_SUCCESS);

  dedup_spec_t dedup;
  memset(&dedup, 0, sizeof(dedup));
  dedup.type = DEDUP_NONE;
  EXPECT_EQ(blueprint_add_op_type_def(blueprint, "increment", &dedup),
            CRABS_SUCCESS);
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);

  // The stamp is a public entry point but serialize calls it internally,
  // so the hash on the wire image always matches the serialized body.
  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  for (int byte_index = 0; byte_index < CRABS_HASH_SIZE; byte_index++) {
    EXPECT_NE(blueprint->blueprint_hash[byte_index], 0);
  }

  machine_blueprint_t* restored = blueprint_deserialize(wire, wire_len);
  ASSERT_NE(restored, nullptr);
  EXPECT_STREQ(restored->child_id, "child-blue");
  EXPECT_EQ(restored->trust_mode, LINEAGE_DELEGATED_COPY);
  EXPECT_STREQ(restored->bootstrap_admin, "child-admin");
  EXPECT_EQ(restored->attestation_ttl_ms, 120000u);
  ASSERT_EQ(restored->item_count, 2u);
  EXPECT_STREQ(restored->items[0].name, "counter");
  EXPECT_EQ(restored->items[0].type, DATA_TYPE_COUNTER);
  EXPECT_EQ(restored->items[0].crdt_type, CRDT_G_COUNTER);
  EXPECT_STREQ(restored->items[1].name, "doc");
  EXPECT_EQ(restored->items[1].type, DATA_TYPE_REGISTER);
  EXPECT_EQ(restored->items[1].crdt_type, CRDT_LWW_REG);
  ASSERT_EQ(restored->policy_count, 2u);
  EXPECT_STREQ(restored->policies[0].operation, "render");
  EXPECT_STREQ(restored->policies[0].expression, "@parent/role:writer");
  EXPECT_STREQ(restored->policies[1].operation, "increment");
  EXPECT_STREQ(restored->policies[1].expression, "custody:child-blue");
  ASSERT_EQ(restored->op_type_def_count, 1u);
  EXPECT_STREQ(restored->op_type_defs[0].op_type, "increment");
  EXPECT_EQ(restored->op_type_defs[0].dedup.type, DEDUP_NONE);
  // The restored blueprint validates and re-serializes BYTE-IDENTICALLY —
  // the canonical body writer is the single source of layout truth.
  EXPECT_EQ(lineage_blueprint_validate(restored), CRABS_SUCCESS);
  uint8_t wire_again[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_again_len = blueprint_serialize(restored, wire_again,
                                              sizeof(wire_again));
  ASSERT_EQ(wire_again_len, wire_len);
  EXPECT_EQ(memcmp(wire_again, wire, wire_len), 0);

  machine_blueprint_destroy(restored);
  machine_blueprint_destroy(blueprint);
}

TEST(TestLineage, BlueprintDeserializeRejectsHashMismatch) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);

  // Flip a byte INSIDE the body (child_id field, offset 4 prefix + 1 format
  // version + 1 mode + 2 string16 length) without touching the stored hash —
  // deserialize must reject, not silently accept a tampered body.
  wire[8] ^= 0x01;
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  // A wire image truncated by one byte is malformed too.
  wire[8] ^= 0x01;
  EXPECT_EQ(blueprint_deserialize(wire, wire_len - 1), nullptr);

  // NULL/zero-size arguments never parse.
  EXPECT_EQ(blueprint_deserialize(nullptr, wire_len), nullptr);
  EXPECT_EQ(blueprint_deserialize(wire, 0), nullptr);

  machine_blueprint_destroy(blueprint);
}

// Locate the offset JUST PAST the last occurrence of a string16-carried
// ASCII blob in a serialized blueprint wire image (the u16le length prefix
// immediately precedes the text). Returns SIZE_MAX when not found.
static size_t blueprint_wire_find_string_end(uint8_t* wire, size_t wire_len,
                                             const char* text) {
  size_t text_len = strlen(text);
  size_t found = SIZE_MAX;
  for (size_t search = 0; search + 2 + text_len <= wire_len; search++) {
    if (wire[search] == (uint8_t)(text_len & 0xFF) &&
        wire[search + 1] == (uint8_t)(text_len >> 8) &&
        memcmp(wire + search + 2, text, text_len) == 0) {
      found = search + 2 + text_len;
    }
  }
  return found;
}

// Recompute the blueprint body-hash trailer after patching wire bytes, so the
// ONLY thing a deserializer can reject is the patched field itself (the hash
// is an integrity stamp, not an authenticity check — it is re-stampable).
static void blueprint_wire_restamp_hash(uint8_t* wire, size_t wire_len) {
  size_t body_len = wire_len - 4 - CRABS_HASH_SIZE;
  ASSERT_EQ(crypto_sha256(wire + 4, body_len, wire + 4 + body_len),
            CRABS_SUCCESS);
}

// A blueprint wire image whose item type byte is outside data_type_e must be
// rejected at load (A10-L2), hash re-stamped so only the enum byte differs.
TEST(TestLineage, BlueprintDeserializeRejectsOutOfRangeItemType) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);

  size_t item_end = blueprint_wire_find_string_end(wire, wire_len, "counter");
  ASSERT_NE(item_end, SIZE_MAX);
  ASSERT_LT(item_end + 1, wire_len);
  // 0x0A sits in the gap between the classic types (0x01-0x09) and the OT
  // family (0x10-0x14); the original bytes are 0x01 (COUNTER) / 0x01 (G_COUNT).
  ASSERT_EQ(wire[item_end], (uint8_t)DATA_TYPE_COUNTER);
  ASSERT_EQ(wire[item_end + 1], (uint8_t)CRDT_G_COUNTER);

  wire[item_end] = 0x0A;
  blueprint_wire_restamp_hash(wire, wire_len);
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  wire[item_end] = (uint8_t)DATA_TYPE_COUNTER;
  wire[item_end + 1] = 0x07;  // no such crdt_type_e (0x01-0x06, 0x08, 0x09, 0xFF)
  blueprint_wire_restamp_hash(wire, wire_len);
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  machine_blueprint_destroy(blueprint);
}

// Same for the dedup spec bytes inside an op type definition: dedup_type and
// mutation_type are whitelisted at load too.
TEST(TestLineage, BlueprintDeserializeRejectsOutOfRangeDedupType) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);

  // The LAST "increment" string16 is the op type definition's name (the
  // policy operation earlier in the image shares the same text); the dedup
  // spec begins immediately after it with the dedup_type byte.
  size_t spec_start = blueprint_wire_find_string_end(wire, wire_len,
                                                     "increment");
  ASSERT_NE(spec_start, SIZE_MAX);
  // Layout: u8 dedup_type | 3 X string16 (empty => 2 bytes each) | u8 mutation.
  size_t dedup_type_offset = spec_start;
  size_t mutation_type_offset = spec_start + 1 + 3 * 2;
  ASSERT_LT(mutation_type_offset, wire_len);
  ASSERT_EQ(wire[dedup_type_offset], (uint8_t)DEDUP_NONE);
  ASSERT_EQ(wire[mutation_type_offset], 0x00);

  wire[dedup_type_offset] = 0x7F;
  blueprint_wire_restamp_hash(wire, wire_len);
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  // update.type is whitelisted under DEDUP_CUSTOM (its only consumer);
  // mutation_type_e runs 0x01-0x04, 0xFF — 0x05 is out of range.
  wire[dedup_type_offset] = (uint8_t)DEDUP_CUSTOM;
  wire[mutation_type_offset] = 0x05;
  blueprint_wire_restamp_hash(wire, wire_len);
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  machine_blueprint_destroy(blueprint);
}

// Defense in depth: struct-level validation rejects out-of-range enums too,
// so a hand-built blueprint cannot reach spawn with them (A10-L2).
TEST(TestLineage, BlueprintValidateRejectsOutOfRangeCrdtType) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  machine_blueprint_t* bad_crdt = make_valid_blueprint();
  ASSERT_NE(bad_crdt, nullptr);
  bad_crdt->items[0].crdt_type = (crdt_type_e)0x07;
  EXPECT_EQ(lineage_blueprint_validate(bad_crdt), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(bad_crdt);

  machine_blueprint_t* bad_item = make_valid_blueprint();
  ASSERT_NE(bad_item, nullptr);
  bad_item->items[0].type = (data_type_e)0x0A;
  EXPECT_EQ(lineage_blueprint_validate(bad_item), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(bad_item);

  machine_blueprint_t* bad_dedup = make_valid_blueprint();
  ASSERT_NE(bad_dedup, nullptr);
  bad_dedup->op_type_defs[0].dedup.type = (dedup_type_e)0x7F;
  EXPECT_EQ(lineage_blueprint_validate(bad_dedup), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(bad_dedup);

  machine_blueprint_t* bad_mutation = make_valid_blueprint();
  ASSERT_NE(bad_mutation, nullptr);
  // update.type is checked only under DEDUP_CUSTOM (its sole consumer).
  bad_mutation->op_type_defs[0].dedup.type = DEDUP_CUSTOM;
  bad_mutation->op_type_defs[0].dedup.update.type = (mutation_type_e)0x05;
  EXPECT_EQ(lineage_blueprint_validate(bad_mutation), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(bad_mutation);

  // Sanity: the untouched fixture still validates.
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);
  machine_blueprint_destroy(blueprint);
}

// Write-domains follow-up: canonical (type, crdt_type) pairing is enforced at
// BOTH the struct-level validator (hand-built blueprints) and the wire
// deserializer (A10-L2 pattern) — an enum-range-valid but cross-paired item
// (COUNTER + CRDT_LWW_REG) must never reach spawn.
TEST(TestLineage, BlueprintRejectsNonCanonicalPair) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  blueprint->items[0].crdt_type = CRDT_LWW_REG;  // in range, wrong pair
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_ERR_TYPE_MISMATCH);
  machine_blueprint_destroy(blueprint);

  // Wire path: the same flip inside a serialized image, hash re-stamped so
  // only the pairing differs — the load must fail closed.
  machine_blueprint_t* wire_source = make_valid_blueprint();
  ASSERT_NE(wire_source, nullptr);
  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(wire_source, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  size_t item_end = blueprint_wire_find_string_end(wire, wire_len, "counter");
  ASSERT_NE(item_end, SIZE_MAX);
  ASSERT_LT(item_end + 1, wire_len);
  ASSERT_EQ(wire[item_end], (uint8_t)DATA_TYPE_COUNTER);
  ASSERT_EQ(wire[item_end + 1], (uint8_t)CRDT_G_COUNTER);
  wire[item_end + 1] = (uint8_t)CRDT_LWW_REG;  // in range, non-canonical
  blueprint_wire_restamp_hash(wire, wire_len);
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  machine_blueprint_destroy(wire_source);
}

// ============================================================
// Blueprint-declared write domains (write-domains v1, format v2)
// ============================================================

// Round-trip: domain fields survive serialize/deserialize and the restored
// blueprint re-serializes byte-identically (the hash covers them because it
// covers the whole body).
TEST(TestLineage, BlueprintWriteDomainRoundTrip) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  // The fixture's "counter" item is FREE_MERGE (blueprint_add_item defaults).
  EXPECT_EQ(blueprint_add_item_with_domain(blueprint, "meter", DATA_TYPE_COUNTER,
                                           CRDT_G_COUNTER,
                                           CRABS_DOMAIN_SOVEREIGN, "alice", 0),
            CRABS_SUCCESS);
  EXPECT_EQ(blueprint_add_item_with_domain(blueprint, "votes", DATA_TYPE_REGISTER,
                                           CRDT_LWW_REG,
                                           CRABS_DOMAIN_GROUP_ORDERED, nullptr,
                                           0),
            CRABS_SUCCESS);
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);

  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  // v2 bodies begin with the format version byte (offset 4 = the u32le length
  // prefix, then the body).
  EXPECT_EQ(wire[4], (uint8_t)CRABS_BLUEPRINT_FORMAT_VERSION);

  machine_blueprint_t* restored = blueprint_deserialize(wire, wire_len);
  ASSERT_NE(restored, nullptr);
  ASSERT_EQ(restored->item_count, 3u);
  // Free item: zero domain, no writer, no module.
  EXPECT_EQ(restored->items[0].write_domain, CRABS_DOMAIN_FREE_MERGE);
  EXPECT_STREQ(restored->items[0].writer, "");
  EXPECT_EQ(restored->items[0].ordering_module, 0);
  // Sovereign item: writer survives the wire.
  EXPECT_EQ(restored->items[1].write_domain, CRABS_DOMAIN_SOVEREIGN);
  EXPECT_STREQ(restored->items[1].writer, "alice");
  // Group-ordered seam: module round-trips (v1: only 0 is legal).
  EXPECT_EQ(restored->items[2].write_domain, CRABS_DOMAIN_GROUP_ORDERED);
  EXPECT_EQ(restored->items[2].ordering_module, 0);
  EXPECT_STREQ(restored->items[2].writer, "");

  EXPECT_EQ(lineage_blueprint_validate(restored), CRABS_SUCCESS);
  uint8_t wire_again[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_again_len = blueprint_serialize(restored, wire_again,
                                              sizeof(wire_again));
  ASSERT_EQ(wire_again_len, wire_len);
  EXPECT_EQ(memcmp(wire_again, wire, wire_len), 0);

  machine_blueprint_destroy(restored);
  machine_blueprint_destroy(blueprint);
}

// The write_domain byte is whitelisted before the cast (A10-L2 pattern) —
// hash re-stamped so ONLY the domain byte differs.
TEST(TestLineage, BlueprintDeserializeRejectsUnknownWriteDomain) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);

  // Item layout past the name string16: u8 type | u8 crdt_type | u8
  // write_domain.
  size_t item_end = blueprint_wire_find_string_end(wire, wire_len, "counter");
  ASSERT_NE(item_end, SIZE_MAX);
  size_t domain_offset = item_end + 2;
  ASSERT_LT(domain_offset, wire_len);
  ASSERT_EQ(wire[domain_offset], (uint8_t)CRABS_DOMAIN_FREE_MERGE);

  wire[domain_offset] = 0xEE;  // no such crabs_write_domain_e (0x00-0x02)
  blueprint_wire_restamp_hash(wire, wire_len);
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  // Domain 0x01 (SOVEREIGN) with no writer bytes following: the reader
  // consumes the next bytes as the writer's string16 and the image no longer
  // parses to its exact length — fail closed either way.
  wire[domain_offset] = (uint8_t)CRABS_DOMAIN_SOVEREIGN;
  blueprint_wire_restamp_hash(wire, wire_len);
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  machine_blueprint_destroy(blueprint);
}

// A SOVEREIGN blueprint item without a writer is un-spawnable (creation
// requires one); the deserializer fails closed at parse, not later.
TEST(TestLineage, BlueprintDeserializeRejectsSovereignWithoutWriter) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  // Bypass the append helper (which refuses this shape): set the fields on
  // the fixture's item directly, as a hand-built struct would.
  blueprint->items[0].write_domain = CRABS_DOMAIN_SOVEREIGN;

  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);  // writer field serializes as an EMPTY string16
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  machine_blueprint_destroy(blueprint);
}

// The body's leading format version byte is gated EXACTLY: pre-v2
// (unversioned) images and any unknown future version fail closed.
TEST(TestLineage, BlueprintDeserializeRejectsUnknownFormatVersion) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  ASSERT_EQ(wire[4], (uint8_t)CRABS_BLUEPRINT_FORMAT_VERSION);

  wire[4] = 0x01;  // the pre-write-domains unversioned body
  blueprint_wire_restamp_hash(wire, wire_len);
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  wire[4] = 0x03;  // unknown future version
  blueprint_wire_restamp_hash(wire, wire_len);
  EXPECT_EQ(blueprint_deserialize(wire, wire_len), nullptr);

  machine_blueprint_destroy(blueprint);
}

// Struct-level validation re-checks every domain rule — a hand-built
// blueprint never touches the deserializer (A10-L2 defense in depth).
TEST(TestLineage, BlueprintValidateRejectsBadWriteDomain) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  // Out-of-range domain.
  machine_blueprint_t* bad_domain = make_valid_blueprint();
  ASSERT_NE(bad_domain, nullptr);
  bad_domain->items[0].write_domain = (crabs_write_domain_e)0x07;
  EXPECT_EQ(lineage_blueprint_validate(bad_domain), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(bad_domain);

  // SOVEREIGN without a writer.
  machine_blueprint_t* no_writer = make_valid_blueprint();
  ASSERT_NE(no_writer, nullptr);
  no_writer->items[0].write_domain = CRABS_DOMAIN_SOVEREIGN;
  EXPECT_EQ(lineage_blueprint_validate(no_writer), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(no_writer);

  // SOVEREIGN with an unsafe writer id (space is outside the safe charset).
  machine_blueprint_t* unsafe_writer = make_valid_blueprint();
  ASSERT_NE(unsafe_writer, nullptr);
  unsafe_writer->items[0].write_domain = CRABS_DOMAIN_SOVEREIGN;
  strncpy(unsafe_writer->items[0].writer, "al ice",
          sizeof(unsafe_writer->items[0].writer) - 1);
  EXPECT_EQ(lineage_blueprint_validate(unsafe_writer), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(unsafe_writer);

  // SOVEREIGN on a SET: only COUNTER/REGISTER have the well-defined
  // serialized post-state the sovereign hash-chain digest needs (v1).
  machine_blueprint_t* bad_type = make_valid_blueprint();
  ASSERT_NE(bad_type, nullptr);
  bad_type->items[0].write_domain = CRABS_DOMAIN_SOVEREIGN;
  strncpy(bad_type->items[0].writer, "alice",
          sizeof(bad_type->items[0].writer) - 1);
  bad_type->items[0].type = DATA_TYPE_SET;
  bad_type->items[0].crdt_type = CRDT_OR_SET;
  EXPECT_EQ(lineage_blueprint_validate(bad_type), CRABS_ERR_TYPE_MISMATCH);
  machine_blueprint_destroy(bad_type);

  // Writer on FREE_MERGE: the field is meaningful only for SOVEREIGN.
  machine_blueprint_t* free_with_writer = make_valid_blueprint();
  ASSERT_NE(free_with_writer, nullptr);
  strncpy(free_with_writer->items[0].writer, "alice",
          sizeof(free_with_writer->items[0].writer) - 1);
  EXPECT_EQ(lineage_blueprint_validate(free_with_writer),
            CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(free_with_writer);

  // GROUP_ORDERED with a non-zero module in v1: no ordering modules exist
  // yet, so none can resolve — fail closed (the seam Task 5 hangs
  // CRABS_ERR_ORDERING_PATH on for module 0).
  machine_blueprint_t* bad_module = make_valid_blueprint();
  ASSERT_NE(bad_module, nullptr);
  bad_module->items[0].write_domain = CRABS_DOMAIN_GROUP_ORDERED;
  bad_module->items[0].ordering_module = 7;
  EXPECT_EQ(lineage_blueprint_validate(bad_module), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(bad_module);

  // Sanity: the untouched fixture still validates.
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);
  machine_blueprint_destroy(blueprint);
}

// The authoring helper enforces the same rules up front (and
// blueprint_add_item stays a FREE_MERGE shorthand).
TEST(TestLineage, BlueprintAddItemWithDomainValidates) {
  machine_blueprint_t* blueprint = machine_blueprint_create();
  ASSERT_NE(blueprint, nullptr);
  strncpy(blueprint->child_id, "child-red", sizeof(blueprint->child_id) - 1);
  blueprint->trust_mode = LINEAGE_SHARED_ROOT;
  strncpy(blueprint->bootstrap_admin, "parent-admin",
          sizeof(blueprint->bootstrap_admin) - 1);

  EXPECT_EQ(blueprint_add_item_with_domain(blueprint, "x", DATA_TYPE_COUNTER,
                                           CRDT_G_COUNTER,
                                           (crabs_write_domain_e)0x07, nullptr,
                                           0),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_item_with_domain(blueprint, "x", DATA_TYPE_COUNTER,
                                           CRDT_G_COUNTER,
                                           CRABS_DOMAIN_SOVEREIGN, nullptr, 0),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_item_with_domain(blueprint, "x", DATA_TYPE_COUNTER,
                                           CRDT_G_COUNTER,
                                           CRABS_DOMAIN_SOVEREIGN, "", 0),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_item_with_domain(blueprint, "x", DATA_TYPE_SET,
                                           CRDT_OR_SET, CRABS_DOMAIN_SOVEREIGN,
                                           "alice", 0),
            CRABS_ERR_TYPE_MISMATCH);
  EXPECT_EQ(blueprint_add_item_with_domain(blueprint, "x", DATA_TYPE_COUNTER,
                                           CRDT_G_COUNTER,
                                           CRABS_DOMAIN_FREE_MERGE, "alice",
                                           0),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(blueprint_add_item_with_domain(blueprint, "x", DATA_TYPE_COUNTER,
                                           CRDT_G_COUNTER,
                                           CRABS_DOMAIN_GROUP_ORDERED, nullptr,
                                           7),
            CRABS_ERR_INVALID_PARAM);
  // Nothing landed from the rejected calls.
  EXPECT_EQ(blueprint->item_count, 0u);

  EXPECT_EQ(blueprint_add_item(blueprint, "plain", DATA_TYPE_COUNTER,
                               CRDT_G_COUNTER), CRABS_SUCCESS);
  EXPECT_EQ(blueprint->items[0].write_domain, CRABS_DOMAIN_FREE_MERGE);
  EXPECT_EQ(blueprint_add_item_with_domain(blueprint, "meter",
                                           DATA_TYPE_COUNTER, CRDT_G_COUNTER,
                                           CRABS_DOMAIN_SOVEREIGN, "alice", 0),
            CRABS_SUCCESS);
  EXPECT_STREQ(blueprint->items[1].writer, "alice");
  EXPECT_EQ(blueprint->item_count, 2u);
  machine_blueprint_destroy(blueprint);
}

// Spawn: blueprint-declared domains land on the child's data items — and the
// validate gate rejects a bad domain struct BEFORE any child allocation.
TEST(TestLineage, SpawnAppliesBlueprintWriteDomains) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  // A domain-corrupted blueprint never reaches the child: the validate gate
  // ahead of any child allocation fails — no manifest residue, no registry
  // entry.
  machine_blueprint_t* bad = make_valid_blueprint();
  ASSERT_NE(bad, nullptr);
  bad->items[0].write_domain = CRABS_DOMAIN_SOVEREIGN;  // no writer
  attribute_machine_t* child = nullptr;
  EXPECT_EQ(lineage_spawn_machine(parent, bad, &child),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(child, nullptr);
  EXPECT_EQ(parent->child_count, 0u);
  EXPECT_EQ(parent->resident_child_count, 0u);
  machine_blueprint_destroy(bad);

  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  ASSERT_EQ(blueprint_add_item_with_domain(blueprint, "meter",
                                           DATA_TYPE_COUNTER, CRDT_G_COUNTER,
                                           CRABS_DOMAIN_SOVEREIGN, "alice", 0),
            CRABS_SUCCESS);
  ASSERT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);

  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);

  data_item_t* meter = state_find_item(&child->base_state, "meter");
  ASSERT_NE(meter, nullptr);
  EXPECT_EQ(state_item_domain(meter), CRABS_DOMAIN_SOVEREIGN);
  EXPECT_STREQ(meter->writer, "alice");
  // Pre-first-op: no sequence, zeroed digest chain head.
  EXPECT_EQ(meter->item_seq, 0u);

  data_item_t* counter = state_find_item(&child->base_state, "counter");
  ASSERT_NE(counter, nullptr);
  EXPECT_EQ(state_item_domain(counter), CRABS_DOMAIN_FREE_MERGE);
  EXPECT_STREQ(counter->writer, "");

  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// A hand-built struct with count>0 but a NULL section array must be rejected
// by lineage_blueprint_validate, not dereferenced (de-wonk follow-up: the
// deserializer can never produce this shape, only a direct caller can).
TEST(TestLineage, BlueprintValidateRejectsCountWithoutArray) {
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  blueprint->items = nullptr;  // count stays 1 from the fixture
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(blueprint);

  machine_blueprint_t* blueprint2 = make_valid_blueprint();
  ASSERT_NE(blueprint2, nullptr);
  blueprint2->policies = nullptr;
  blueprint2->op_type_defs = nullptr;
  EXPECT_EQ(lineage_blueprint_validate(blueprint2), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(blueprint2);
}

TEST(TestLineage, BlueprintStampHashRejectsInvalidStruct) {
  EXPECT_EQ(machine_blueprint_stamp_hash(nullptr), CRABS_ERR_INVALID_PARAM);

  // A hand-built struct with a capacity-full (unterminated) child_id field
  // has no reproducible canonical body — the stamp fails closed.
  machine_blueprint_t* unterminated = machine_blueprint_create();
  ASSERT_NE(unterminated, nullptr);
  memset(unterminated->child_id, 'a', sizeof(unterminated->child_id));
  EXPECT_EQ(machine_blueprint_stamp_hash(unterminated),
            CRABS_ERR_INVALID_PARAM);

  // Garbage counts / count-without-array on a hand-built struct fail closed
  // instead of dereferencing (the writer never trusts the counts).
  machine_blueprint_t* garbage = machine_blueprint_create();
  ASSERT_NE(garbage, nullptr);
  garbage->item_count = 0xFFFFFFFF;
  EXPECT_EQ(machine_blueprint_stamp_hash(garbage), CRABS_ERR_INVALID_PARAM);
  garbage->item_count = 0;
  garbage->policy_count = 3;
  EXPECT_EQ(machine_blueprint_stamp_hash(garbage), CRABS_ERR_INVALID_PARAM);
  machine_blueprint_destroy(garbage);
  machine_blueprint_destroy(unterminated);
}

TEST(TestLineage, SpawnRejectsInvalidBlueprint) {
  // Rejects: nullptr arguments, an invalid blueprint, a keyless parent — and
  // every rejection leaves NO manifest residue and no child allocation.
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  attribute_machine_t* child = nullptr;
  EXPECT_EQ(lineage_spawn_machine(nullptr, blueprint, &child),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_spawn_machine(parent, nullptr, &child),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_spawn_machine(parent, blueprint, nullptr),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(parent->child_count, 0u);

  blueprint->trust_mode = (lineage_trust_mode_e)0x7F;
  EXPECT_EQ(lineage_spawn_machine(parent, blueprint, &child),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(child, nullptr);
  EXPECT_EQ(parent->child_count, 0u);
  blueprint->trust_mode = LINEAGE_SHARED_ROOT;

  // A parent machine that cannot sign genesis provenance cannot mint.
  uint8_t phantom_pk[33];
  memset(phantom_pk, 0xAB, sizeof(phantom_pk));
  phantom_pk[0] = 0x02;
  attribute_machine_t* keyless = attribute_machine_create("keyless-root",
                                                          phantom_pk);
  ASSERT_NE(keyless, nullptr);
  keyless->base_state.attr_machine = keyless;
  EXPECT_FALSE(keyless->base_state.node_key_valid);
  EXPECT_EQ(lineage_spawn_machine(&keyless->base_state, blueprint, &child),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  EXPECT_EQ(child, nullptr);
  EXPECT_EQ(keyless->base_state.child_count, 0u);
  attribute_machine_destroy(keyless);

  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Lineage status wire: enum extension needs no format bump (the manifest
// entry layout is unchanged from v11 through v12)
// ============================================================

// Direct-field fixture (same shape as test_serialization.cpp's
// append_manifest_entry): the children array is owned by the state.
static void append_manifest_entry_fixture(state_t* state, const char* child_id,
                                          lineage_trust_mode_e mode,
                                          lineage_status_e status) {
  child_manifest_entry_t* grown = (child_manifest_entry_t*)realloc(
      state->children,
      (state->child_count + 1) * sizeof(child_manifest_entry_t));
  ASSERT_NE(grown, nullptr);
  state->children = grown;
  child_manifest_entry_t* entry = &state->children[state->child_count];
  memset(entry, 0, sizeof(*entry));
  strncpy(entry->child_id, child_id, CRABS_MAX_USER_ID - 1);
  entry->mode = mode;
  entry->status = status;
  entry->attestation_ttl_ms = 60000;
  entry->spawned_at = 1700000000000;
  state->child_count++;
  // Snapshot v21: the writer validates the genesis scheme/length pair against
  // the registry (fail loud), so every fixture entry stages a deterministic
  // secp256k1-shaped 64-byte signature through the single-store gate.
  uint8_t signature[CRABS_SIG_SIZE];
  memset(signature, (int)(0x40 + state->child_count), sizeof(signature));
  ASSERT_EQ(child_manifest_entry_genesis_signature_set(
                entry, ECDSA_SECP256K1, signature, CRABS_SIG_SIZE),
            CRABS_SUCCESS);
}

TEST(TestLineage, ManifestStatusExtensionRoundTrips) {
  // ATTESTATION_REVOKED was added to the u8 status wire WITHOUT a layout
  // bump — every status round trips (readers gate the manifest section on
  // version >= 11, and v12 changed only the parent-binding tail).
  state_t* state = state_create();
  ASSERT_NE(state, nullptr);
  append_manifest_entry_fixture(state, "child-a", LINEAGE_SHARED_ROOT,
                                LINEAGE_ACTIVE);
  append_manifest_entry_fixture(state, "child-b", LINEAGE_DELEGATED_COPY,
                                LINEAGE_DISSOLVED);
  append_manifest_entry_fixture(state, "child-c", LINEAGE_DELEGATED_COPY,
                                LINEAGE_ATTESTATION_REVOKED);
  append_manifest_entry_fixture(state, "child-d", LINEAGE_SOVEREIGN,
                                LINEAGE_WITHDRAWN);

  serialized_buffer_t* buf = crabs_serialize_state(state);
  ASSERT_NE(buf, nullptr);
  state_t* restored = crabs_deserialize_state(buf->data, buf->len);
  ASSERT_NE(restored, nullptr);
  ASSERT_EQ(restored->child_count, 4u);
  EXPECT_EQ(restored->children[0].status, LINEAGE_ACTIVE);
  EXPECT_EQ(restored->children[1].status, LINEAGE_DISSOLVED);
  EXPECT_EQ(restored->children[2].status, LINEAGE_ATTESTATION_REVOKED);
  EXPECT_EQ(restored->children[3].status, LINEAGE_WITHDRAWN);
  EXPECT_FALSE(restored->lineage_parent_dissolved);
  EXPECT_EQ(restored->resident_children, nullptr);

  serialized_buffer_destroy(buf);
  state_destroy(state);
  state_destroy(restored);
}

TEST(TestLineage, ManifestStatusOutOfRangeRejected) {
  state_t* state = state_create();
  ASSERT_NE(state, nullptr);
  append_manifest_entry_fixture(state, "child-red", LINEAGE_SHARED_ROOT,
                                LINEAGE_ACTIVE);
  serialized_buffer_t* buf = crabs_serialize_state(state);
  ASSERT_NE(buf, nullptr);
  state_destroy(state);

  // Status sits at needle + 129 in the manifest entry image (11-byte id
  // needle: mode at +11, 32B hash, scheme(1)+len(4le)+64B sig (v21 tag adds
  // 5), ttl u64, spawned_at u64, status at +129; v19 appends
  // key_version_at_spawn AFTER it.
  const uint8_t needle[11] = {0x09, 0x00, 'c', 'h', 'i', 'l', 'd', '-', 'r', 'e', 'd'};
  bool found = false;
  for (size_t index = 0; index + 11 <= buf->len - CRABS_HASH_SIZE; index++) {
    if (memcmp(buf->data + index, needle, 11) == 0) {
      buf->data[index + 129] = 0x7F;
      found = true;
      break;
    }
  }
  ASSERT_TRUE(found);
  uint8_t recomputed_hash[CRABS_HASH_SIZE];
  SHA256(buf->data, buf->len - CRABS_HASH_SIZE, recomputed_hash);
  memcpy(buf->data + buf->len - CRABS_HASH_SIZE, recomputed_hash,
         CRABS_HASH_SIZE);
  EXPECT_EQ(crabs_deserialize_state(buf->data, buf->len), nullptr);

  serialized_buffer_destroy(buf);
}

// ============================================================
// Lineage ops: spawn / revoke / dissolve / withdraw via the pipeline
// ============================================================

// Sign a lineage op carrying a raw payload (blueprint wire image or child_id
// string). The payload is owned by the op (operation_destroy frees it).
static operation_t* make_signed_lineage_op(attribute_machine_t* registry,
                                           ecdsa_keypair_t* signer_key,
                                           const char* signer_id,
                                           const char* op_type,
                                           const void* payload,
                                           size_t payload_size) {
  operation_t* op = operation_create(op_type);
  EXPECT_NE(op, nullptr);
  if (op == NULL) return NULL;
  op->payload = (uint8_t*)malloc(payload_size);
  EXPECT_NE(op->payload, nullptr);
  if (op->payload == NULL) {
    operation_destroy(op);
    return NULL;
  }
  memcpy(op->payload, payload, payload_size);
  op->payload_size = (uint32_t)payload_size;
  strncpy(op->signer_id, signer_id, CRABS_MAX_USER_ID - 1);
  crabs_test_sign_op_with(registry, signer_key, op);
  return op;
}

TEST(TestLineage, SpawnViaOp) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "role", "admin",
                                         "parent-root"), CRABS_SUCCESS);

  // Idempotent installer: a second call registers nothing new (six lineage
  // ops since __parent_key_update__ joined).
  lineage_install(parent);
  EXPECT_EQ(parent->op_handler_count, 6u);
  lineage_install(parent);
  EXPECT_EQ(parent->op_handler_count, 6u);
  EXPECT_EQ(parent->op_type_def_count, 6u);
  EXPECT_NE(state_find_policy(parent, CRABS_LINEAGE_OP_SPAWN), nullptr);

  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);

  operation_t* op = make_signed_lineage_op(harness.am, harness.alice_key,
                                           "alice", CRABS_LINEAGE_OP_SPAWN,
                                           wire, wire_len);
  ASSERT_NE(op, nullptr);
  EXPECT_EQ(state_machine_execute(parent, op), CRABS_SUCCESS);

  // The child exists: manifest entry + runtime resident registry.
  ASSERT_EQ(parent->child_count, 1u);
  EXPECT_STREQ(parent->children[0].child_id, "child-red");
  EXPECT_EQ(parent->children[0].status, LINEAGE_ACTIVE);
  ASSERT_EQ(parent->resident_child_count, 1u);
  EXPECT_NE(parent->resident_children[0], nullptr);
  EXPECT_STREQ(parent->resident_children[0]->base_state.lineage_self_id,
               "child-red");

  operation_destroy(op);

  // Without role:admin the same blueprint is denied at authorization.
  spawn_parent_harness_t outsider;
  memset(&outsider, 0, sizeof(outsider));
  outsider.parent_key = crypto_ecdsa_generate();
  ASSERT_NE(outsider.parent_key, nullptr);
  outsider.am = attribute_machine_create("parent-root-2",
                                         outsider.parent_key->public_key);
  ASSERT_NE(outsider.am, nullptr);
  outsider.am->base_state.attr_machine = outsider.am;
  ASSERT_EQ(state_set_node_key(&outsider.am->base_state,
                               outsider.parent_key->private_key,
                               outsider.parent_key->public_key),
            CRABS_SUCCESS);
  outsider.alice_key = crypto_ecdsa_generate();
  ASSERT_NE(outsider.alice_key, nullptr);
  ASSERT_EQ(attribute_machine_register_user(outsider.am, "alice",
                                            outsider.alice_key->public_key, ""),
            CRABS_SUCCESS);
  lineage_install(&outsider.am->base_state);
  machine_blueprint_t* blueprint2 = make_valid_blueprint();
  ASSERT_NE(blueprint2, nullptr);
  uint8_t wire2[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire2_len = blueprint_serialize(blueprint2, wire2, sizeof(wire2));
  ASSERT_GT(wire2_len, 0u);
  operation_t* denied = make_signed_lineage_op(
      outsider.am, outsider.alice_key, "alice", CRABS_LINEAGE_OP_SPAWN,
      wire2, wire2_len);
  ASSERT_NE(denied, nullptr);
  EXPECT_EQ(state_machine_execute(&outsider.am->base_state, denied),
            CRABS_ERR_UNAUTHORIZED);
  EXPECT_EQ(outsider.am->base_state.child_count, 0u);

  operation_destroy(denied);
  machine_blueprint_destroy(blueprint2);
  crypto_ecdsa_keypair_destroy(outsider.parent_key);
  crypto_ecdsa_keypair_destroy(outsider.alice_key);
  attribute_machine_destroy(outsider.am);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, QueryResidentChildAccessor) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "role", "admin",
                                         "parent-root"), CRABS_SUCCESS);
  lineage_install(parent);

  // Direct spawn path: the accessor agrees EXACTLY with the pointer the
  // caller already owns.
  machine_blueprint_t* direct = make_valid_blueprint();
  ASSERT_NE(direct, nullptr);
  attribute_machine_t* child_direct = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, direct, &child_direct),
            CRABS_SUCCESS);
  ASSERT_NE(child_direct, nullptr);
  EXPECT_EQ(lineage_query_resident_child(parent, "child-red"), child_direct);

  // Op-spawned second child: the op pipeline never returns the pointer, so
  // the accessor is the only way back to the resident child.
  machine_blueprint_t* op_blueprint = make_valid_blueprint();
  ASSERT_NE(op_blueprint, nullptr);
  strncpy(op_blueprint->child_id, "child-blue",
          sizeof(op_blueprint->child_id) - 1);
  uint8_t wire[CRABS_BLUEPRINT_WIRE_MAX];
  size_t wire_len = blueprint_serialize(op_blueprint, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  operation_t* op = make_signed_lineage_op(harness.am, harness.alice_key,
                                           "alice", CRABS_LINEAGE_OP_SPAWN,
                                           wire, wire_len);
  ASSERT_NE(op, nullptr);
  EXPECT_EQ(state_machine_execute(parent, op), CRABS_SUCCESS);
  operation_destroy(op);

  ASSERT_EQ(parent->resident_child_count, 2u);
  attribute_machine_t* child_op = lineage_query_resident_child(parent,
                                                               "child-blue");
  ASSERT_NE(child_op, nullptr);
  EXPECT_EQ(child_op, parent->resident_children[1]);
  EXPECT_STREQ(child_op->base_state.lineage_self_id, "child-blue");

  // Unknown id answers NULL.
  EXPECT_EQ(lineage_query_resident_child(parent, "child-ghost"), nullptr);

  // Dissolve clears the registry slot: a subsequent query answers NULL.
  operation_t* dissolve = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-blue", strlen("child-blue"));
  ASSERT_NE(dissolve, nullptr);
  EXPECT_EQ(state_machine_execute(parent, dissolve), CRABS_SUCCESS);
  operation_destroy(dissolve);
  EXPECT_EQ(lineage_query_resident_child(parent, "child-blue"), nullptr);
  // The direct-path child was never dissolved: still resolvable.
  EXPECT_EQ(lineage_query_resident_child(parent, "child-red"), child_direct);

  attribute_machine_destroy(child_direct);
  attribute_machine_destroy(child_op);
  machine_blueprint_destroy(direct);
  machine_blueprint_destroy(op_blueprint);
  spawn_parent_destroy(&harness);
}

// ============================================================
// A10-5: the resident registry is NOT index-aligned with the manifest
// after a restart (the manifest is persisted; the registry starts empty)
// ============================================================

// Simulate a restart: the manifest is persisted (left untouched) while the
// runtime resident-children registry starts EMPTY on reload. This helper
// only frees the registry pointer array; the callers destroy the pre-restart
// machines themselves FIRST (each attribute_machine_destroy runs the A10-6
// hook, which drops then-NULL's the machine's slot — what remains is exactly
// the hole array a state load leaves behind).
static void simulate_restart_clears_registry(state_t* parent) {
  free(parent->resident_children);
  parent->resident_children = NULL;
  parent->resident_child_count = 0;
}

TEST(TestLineage, RegistrySurvivesRestartReindexing) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "role", "admin",
                                         "parent-root"), CRABS_SUCCESS);
  lineage_install(parent);

  // Pre-restart children A and B occupy manifest entries 0/1 AND registry
  // slots 0/1 — the alignment holds only until the process exits.
  machine_blueprint_t* blueprint_a = make_valid_blueprint();
  ASSERT_NE(blueprint_a, nullptr);
  strncpy(blueprint_a->child_id, "child-aaa",
          sizeof(blueprint_a->child_id) - 1);
  attribute_machine_t* child_a = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint_a, &child_a),
            CRABS_SUCCESS);
  machine_blueprint_t* blueprint_b = make_valid_blueprint();
  ASSERT_NE(blueprint_b, nullptr);
  strncpy(blueprint_b->child_id, "child-bbb",
          sizeof(blueprint_b->child_id) - 1);
  attribute_machine_t* child_b = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint_b, &child_b),
            CRABS_SUCCESS);
  ASSERT_EQ(parent->child_count, 2u);
  ASSERT_EQ(parent->resident_child_count, 2u);

  // Restart: A and B are destroyed with the old process; the manifest
  // (persisted) still lists them, the registry is empty.
  attribute_machine_destroy(child_a);
  attribute_machine_destroy(child_b);
  simulate_restart_clears_registry(parent);

  // Post-restart spawn: C lands in registry slot 0 — the slot a positional
  // lookup would (wrongly) resolve for manifest entry 0 ("child-aaa").
  machine_blueprint_t* blueprint_c = make_valid_blueprint();
  ASSERT_NE(blueprint_c, nullptr);
  strncpy(blueprint_c->child_id, "child-ccc",
          sizeof(blueprint_c->child_id) - 1);
  attribute_machine_t* child_c = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint_c, &child_c),
            CRABS_SUCCESS);
  ASSERT_EQ(parent->child_count, 3u);
  ASSERT_EQ(parent->resident_child_count, 1u);
  EXPECT_EQ(parent->resident_children[0], child_c);

  // Dissolving pre-restart A succeeds on the manifest and must NOT reach C:
  // C stays resident and un-severed (no wrong-machine severance).
  operation_t* dissolve_a = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-aaa", strlen("child-aaa"));
  ASSERT_NE(dissolve_a, nullptr);
  EXPECT_EQ(state_machine_execute(parent, dissolve_a), CRABS_SUCCESS);
  operation_destroy(dissolve_a);
  EXPECT_EQ(parent->children[0].status, LINEAGE_DISSOLVED);
  EXPECT_FALSE(child_c->base_state.lineage_parent_dissolved);
  EXPECT_EQ(lineage_query_resident_child(parent, "child-ccc"), child_c);

  // Dissolve B likewise: manifest-only, no fallout on the resident C.
  operation_t* dissolve_b = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-bbb", strlen("child-bbb"));
  ASSERT_NE(dissolve_b, nullptr);
  EXPECT_EQ(state_machine_execute(parent, dissolve_b), CRABS_SUCCESS);
  operation_destroy(dissolve_b);
  EXPECT_EQ(parent->children[1].status, LINEAGE_DISSOLVED);
  EXPECT_FALSE(child_c->base_state.lineage_parent_dissolved);
  EXPECT_EQ(lineage_query_resident_child(parent, "child-ccc"), child_c);

  // Dissolving C itself severs C in-process and drops it from the registry —
  // the positional lookup would miss it entirely (manifest index 2 is out of
  // bounds for a one-slot registry).
  operation_t* dissolve_c = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-ccc", strlen("child-ccc"));
  ASSERT_NE(dissolve_c, nullptr);
  EXPECT_EQ(state_machine_execute(parent, dissolve_c), CRABS_SUCCESS);
  operation_destroy(dissolve_c);
  EXPECT_EQ(parent->children[2].status, LINEAGE_DISSOLVED);
  EXPECT_TRUE(child_c->base_state.lineage_parent_dissolved);
  EXPECT_EQ(lineage_query_resident_child(parent, "child-ccc"), nullptr);

  attribute_machine_destroy(child_c);
  machine_blueprint_destroy(blueprint_a);
  machine_blueprint_destroy(blueprint_b);
  machine_blueprint_destroy(blueprint_c);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, QueryKeyedByIdNotIndex) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  // Same restart shape: A and B persist only in the manifest.
  machine_blueprint_t* blueprint_a = make_valid_blueprint();
  ASSERT_NE(blueprint_a, nullptr);
  strncpy(blueprint_a->child_id, "child-aaa",
          sizeof(blueprint_a->child_id) - 1);
  attribute_machine_t* child_a = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint_a, &child_a),
            CRABS_SUCCESS);
  machine_blueprint_t* blueprint_b = make_valid_blueprint();
  ASSERT_NE(blueprint_b, nullptr);
  strncpy(blueprint_b->child_id, "child-bbb",
          sizeof(blueprint_b->child_id) - 1);
  attribute_machine_t* child_b = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint_b, &child_b),
            CRABS_SUCCESS);
  attribute_machine_destroy(child_a);
  attribute_machine_destroy(child_b);
  simulate_restart_clears_registry(parent);

  machine_blueprint_t* blueprint_c = make_valid_blueprint();
  ASSERT_NE(blueprint_c, nullptr);
  strncpy(blueprint_c->child_id, "child-ccc",
          sizeof(blueprint_c->child_id) - 1);
  attribute_machine_t* child_c = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint_c, &child_c),
            CRABS_SUCCESS);

  // Pre-restart ids resolve to NULL (their slots are gone — the manifest
  // entry existing does NOT make the machine resident); C resolves to its
  // machine regardless of sitting in slot 0 under manifest index 2.
  EXPECT_EQ(lineage_query_resident_child(parent, "child-aaa"), nullptr);
  EXPECT_EQ(lineage_query_resident_child(parent, "child-bbb"), nullptr);
  EXPECT_EQ(lineage_query_resident_child(parent, "child-ccc"), child_c);
  EXPECT_EQ(lineage_query_resident_child(parent, "child-ghost"), nullptr);

  attribute_machine_destroy(child_c);
  machine_blueprint_destroy(blueprint_a);
  machine_blueprint_destroy(blueprint_b);
  machine_blueprint_destroy(blueprint_c);
  spawn_parent_destroy(&harness);
}

// ============================================================
// A10-6: out-of-band destroy of a resident child must not leave a dangling
// registry slot for __dissolve_machine__ (or any find-by-id) to touch.
// ============================================================

TEST(TestLineage, OutOfBandChildDestroyIsSafeForDissolve) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "role", "admin",
                                         "parent-root"), CRABS_SUCCESS);
  lineage_install(parent);

  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);

  // Sanity: pre-destroy the child IS resident and resolves.
  EXPECT_EQ(lineage_query_resident_child(parent, "child-red"), child);

  // Out-of-band destroy — the exact pattern the spawn caller is entitled to
  // (lineage.h: the spawn caller owns the child and destroys it via
  // attribute_machine_destroy; the node bindings' destructor does precisely
  // this for spawned_machines_).
  attribute_machine_destroy(child);

  // A10-6: the destroy hook must have dropped the registry slot — a query
  // answers NULL instead of strcmp'ing through a dangling pointer.
  EXPECT_EQ(lineage_query_resident_child(parent, "child-red"), nullptr);

  // Dissolve for the destroyed child still flips the manifest and must not
  // reach through freed memory (pre-fix this WRITES
  // resident->base_state.lineage_parent_dissolved on the freed child).
  operation_t* dissolve = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-red", strlen("child-red"));
  ASSERT_NE(dissolve, nullptr);
  EXPECT_EQ(state_machine_execute(parent, dissolve), CRABS_SUCCESS);
  EXPECT_EQ(parent->children[0].status, LINEAGE_DISSOLVED);
  operation_destroy(dissolve);

  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// The reverse death order: the registry OWNER dies while a spawned child is
// still alive. This is exactly the node bindings' destructor order
// (~CrabsNode destroys am_ first, then spawned_machines_). state_destroy /
// attribute_machine_destroy must NULL the surviving children's weak
// lineage_owner_state back-pointers, or the child's later destroy would walk
// a dangling owner pointer (write-after-free on the dead parent).
TEST(TestLineage, ParentDestroyDetachesResidentChildren) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);
  EXPECT_EQ(child->lineage_owner_state, parent);

  // Parent machine dies with the child still resident (registry ownership
  // lives in the parent's base_state; the child must be detached BEFORE its
  // back-pointer becomes dangling).
  attribute_machine_destroy(harness.am);
  harness.am = nullptr;  // spawn_parent_destroy guards on NULL
  EXPECT_EQ(child->lineage_owner_state, nullptr);

  // Must be a no-op: no walk into the freed parent's registry.
  attribute_machine_destroy(child);

  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, RevokeAttestationViaOp) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "role", "admin",
                                         "parent-root"), CRABS_SUCCESS);
  lineage_install(parent);

  // Capture the lineage op's change event. The OP event that wraps every
  // executed op is ignored here — only LINEAGE-kind events are captured.
  // Event strings are borrowed only for the hook call, so the target is
  // copied (the op handler's child_id is a stack buffer).
  static crabs_change_event_t captured_events[4];
  static char captured_targets[4][CRABS_MAX_USER_ID];
  static uint32_t captured_event_count;
  captured_event_count = 0;
  state_set_change_hook(parent, [](state_t*, const crabs_change_event_t* event,
                                   void*) {
    if (event->kind != CRABS_CHANGE_LINEAGE) return;
    if (captured_event_count >= 4) return;
    captured_events[captured_event_count] = *event;
    strncpy(captured_targets[captured_event_count],
            event->target ? event->target : "", CRABS_MAX_USER_ID - 1);
    captured_events[captured_event_count].target =
        captured_targets[captured_event_count];
    captured_event_count += 1;
  }, nullptr);

  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  attribute_machine_destroy(child);

  // Revoke the child's attestation authority via the op.
  operation_t* revoke = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice",
      CRABS_LINEAGE_OP_REVOKE_ATTESTATION, "child-red", strlen("child-red"));
  ASSERT_NE(revoke, nullptr);
  EXPECT_EQ(state_machine_execute(parent, revoke), CRABS_SUCCESS);
  EXPECT_EQ(parent->children[0].status, LINEAGE_ATTESTATION_REVOKED);
  // Change event: kind LINEAGE, the revoke op type, target = child, and
  // attributed to the executing op (signer/node/uuid) — per-node devtools
  // drains and node.on('change') dispatch both filter on the node field.
  ASSERT_EQ(captured_event_count, 1u);
  EXPECT_EQ(captured_events[0].kind, CRABS_CHANGE_LINEAGE);
  EXPECT_STREQ(captured_events[0].type, "__revoke_attestation__");
  EXPECT_NE(captured_events[0].uuid, nullptr);
  EXPECT_STREQ(captured_events[0].target, "child-red");
  EXPECT_STREQ(captured_events[0].preview, "attestation issuing revoked");
  EXPECT_EQ(captured_events[0].result, CRABS_SUCCESS);
  operation_destroy(revoke);

  // Revoking twice is idempotent-rejected, not a re-write.
  operation_t* again = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice",
      CRABS_LINEAGE_OP_REVOKE_ATTESTATION, "child-red", strlen("child-red"));
  ASSERT_NE(again, nullptr);
  EXPECT_EQ(state_machine_execute(parent, again),
            CRABS_ERR_ALREADY_PERFORMED);
  operation_destroy(again);

  // Unknown child.
  operation_t* unknown = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice",
      CRABS_LINEAGE_OP_REVOKE_ATTESTATION, "child-ghost",
      strlen("child-ghost"));
  ASSERT_NE(unknown, nullptr);
  EXPECT_EQ(state_machine_execute(parent, unknown),
            CRABS_ERR_RESOURCE_NOT_FOUND);
  operation_destroy(unknown);

  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, DissolveViaOpSeversResidentChildImmediately) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "role", "admin",
                                         "parent-root"), CRABS_SUCCESS);
  lineage_install(parent);

  // Capture the lineage op's change event. The OP event that wraps every
  // executed op is ignored here — only LINEAGE-kind events are captured.
  // Event strings are borrowed only for the hook call, so the target is
  // copied (the op handler's child_id is a stack buffer).
  static crabs_change_event_t captured_events[4];
  static char captured_targets[4][CRABS_MAX_USER_ID];
  static uint32_t captured_event_count;
  captured_event_count = 0;
  state_set_change_hook(parent, [](state_t*, const crabs_change_event_t* event,
                                   void*) {
    if (event->kind != CRABS_CHANGE_LINEAGE) return;
    if (captured_event_count >= 4) return;
    captured_events[captured_event_count] = *event;
    strncpy(captured_targets[captured_event_count],
            event->target ? event->target : "", CRABS_MAX_USER_ID - 1);
    captured_events[captured_event_count].target =
        captured_targets[captured_event_count];
    captured_event_count += 1;
  }, nullptr);

  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);
  EXPECT_FALSE(child->base_state.lineage_parent_dissolved);

  operation_t* dissolve = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-red", strlen("child-red"));
  ASSERT_NE(dissolve, nullptr);
  EXPECT_EQ(state_machine_execute(parent, dissolve), CRABS_SUCCESS);
  // Change event: kind LINEAGE, the dissolve op type, target = child, and
  // attributed to the executing op (signer/node/uuid) — per-node devtools
  // drains and node.on('change') dispatch both filter on the node field.
  ASSERT_EQ(captured_event_count, 1u);
  EXPECT_EQ(captured_events[0].kind, CRABS_CHANGE_LINEAGE);
  EXPECT_STREQ(captured_events[0].type, "__dissolve_machine__");
  EXPECT_NE(captured_events[0].uuid, nullptr);
  EXPECT_STREQ(captured_events[0].target, "child-red");
  EXPECT_STREQ(captured_events[0].preview, "dissolved");
  EXPECT_EQ(captured_events[0].result, CRABS_SUCCESS);
  operation_destroy(dissolve);

  // Manifest DISSOLVED; the resident child is severed INSTANTLY (its
  // endorsement gate fails closed) and dropped from the registry (the
  // pointer array keeps its size — the slot is NULL, the child object
  // outlives the dissolve under its owner's control).
  ASSERT_EQ(parent->child_count, 1u);
  EXPECT_EQ(parent->children[0].status, LINEAGE_DISSOLVED);
  EXPECT_TRUE(child->base_state.lineage_parent_dissolved);
  ASSERT_EQ(parent->resident_child_count, 1u);
  EXPECT_EQ(parent->resident_children[0], nullptr);

  // Already dissolved.
  operation_t* again = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-red", strlen("child-red"));
  ASSERT_NE(again, nullptr);
  EXPECT_EQ(state_machine_execute(parent, again),
            CRABS_ERR_ALREADY_PERFORMED);
  operation_destroy(again);

  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, DissolveAfterRevokeIsLegal) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "role", "admin",
                                         "parent-root"), CRABS_SUCCESS);
  lineage_install(parent);

  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);

  // De-vouch first: the parent stops ISSUING attestations for the child —
  // without dissolving it (src/Lineage/lineage.h:514-520: "dissolution
  // stays available"). A revoked entry is therefore not past its lifecycle.
  operation_t* revoke = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice",
      CRABS_LINEAGE_OP_REVOKE_ATTESTATION, "child-red", strlen("child-red"));
  ASSERT_NE(revoke, nullptr);
  EXPECT_EQ(state_machine_execute(parent, revoke), CRABS_SUCCESS);
  operation_destroy(revoke);
  EXPECT_EQ(parent->children[0].status, LINEAGE_ATTESTATION_REVOKED);

  // Dissolve the revoked child — the header contract honored: the gate only
  // refuses an already-DISSOLVED (or sovereign/withdrawn) entry.
  operation_t* dissolve = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-red", strlen("child-red"));
  ASSERT_NE(dissolve, nullptr);
  EXPECT_EQ(state_machine_execute(parent, dissolve), CRABS_SUCCESS);
  operation_destroy(dissolve);
  EXPECT_EQ(parent->children[0].status, LINEAGE_DISSOLVED);
  EXPECT_TRUE(child->base_state.lineage_parent_dissolved);

  // With the manifest entry now DISSOLVED, the tombstone honesty gate
  // accepts the mint (a revoked child's tombstone used to be unreachable).
  // The secp harness parent signs through its node identity — the
  // scheme-tagged out surface names the scheme and registry-exact length.
  uint8_t tombstone[CRABS_MAX_SIG_SIZE];
  signature_scheme_e tombstone_scheme = SCHEME_UNSPECIFIED;
  uint32_t tombstone_len = 0;
  EXPECT_EQ(lineage_sign_dissolution(parent, "child-red", &tombstone_scheme,
                                     tombstone, sizeof(tombstone),
                                     &tombstone_len),
            CRABS_SUCCESS);
  EXPECT_EQ(tombstone_scheme, ECDSA_SECP256K1);
  EXPECT_EQ(tombstone_len, (uint32_t)CRABS_SIG_SIZE);

  // Idempotency gate preserved: an already-DISSOLVED entry still refuses.
  operation_t* again = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-red", strlen("child-red"));
  ASSERT_NE(again, nullptr);
  EXPECT_EQ(state_machine_execute(parent, again),
            CRABS_ERR_ALREADY_PERFORMED);
  operation_destroy(again);

  // The dissolve dropped the child from the registry, so its owner must
  // destroy it — the post-dissolution destroy path
  // (OutOfBandChildDestroyIsSafeForDissolve) must stay safe here too.
  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, SovereignDissolveRefusedWithdrawSovereignOnly) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "role", "admin",
                                         "parent-root"), CRABS_SUCCESS);
  lineage_install(parent);

  // Capture the lineage op's change event. The OP event that wraps every
  // executed op is ignored here — only LINEAGE-kind events are captured
  // (a refused dissolve emits none; only the successful withdraw fires).
  // Event strings are borrowed only for the hook call, so the target is
  // copied (the op handler's child_id is a stack buffer).
  static crabs_change_event_t captured_events[4];
  static char captured_targets[4][CRABS_MAX_USER_ID];
  static uint32_t captured_event_count;
  captured_event_count = 0;
  state_set_change_hook(parent, [](state_t*, const crabs_change_event_t* event,
                                   void*) {
    if (event->kind != CRABS_CHANGE_LINEAGE) return;
    if (captured_event_count >= 4) return;
    captured_events[captured_event_count] = *event;
    strncpy(captured_targets[captured_event_count],
            event->target ? event->target : "", CRABS_MAX_USER_ID - 1);
    captured_events[captured_event_count].target =
        captured_targets[captured_event_count];
    captured_event_count += 1;
  }, nullptr);

  // Sovereign child.
  machine_blueprint_t* sovereign = make_fresh_authority_blueprint(
      "child-sov", LINEAGE_SOVEREIGN);
  ASSERT_NE(sovereign, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, sovereign, &child), CRABS_SUCCESS);

  // Dissolve is refused for sovereigns; the status stays ACTIVE.
  operation_t* dissolve = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-sov", strlen("child-sov"));
  ASSERT_NE(dissolve, nullptr);
  EXPECT_EQ(state_machine_execute(parent, dissolve),
            CRABS_ERR_UNAUTHORIZED);
  operation_destroy(dissolve);
  EXPECT_EQ(parent->children[0].status, LINEAGE_ACTIVE);

  // Withdraw belongs to sovereigns: it succeeds here.
  operation_t* withdraw = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice",
      CRABS_LINEAGE_OP_WITHDRAW_GENESIS, "child-sov", strlen("child-sov"));
  ASSERT_NE(withdraw, nullptr);
  EXPECT_EQ(state_machine_execute(parent, withdraw), CRABS_SUCCESS);
  // Change event: kind LINEAGE, the withdraw op type, target = child, and
  // attributed to the executing op (signer/node/uuid) — per-node devtools
  // drains and node.on('change') dispatch both filter on the node field.
  ASSERT_EQ(captured_event_count, 1u);
  EXPECT_EQ(captured_events[0].kind, CRABS_CHANGE_LINEAGE);
  EXPECT_STREQ(captured_events[0].type, "__withdraw_genesis__");
  EXPECT_NE(captured_events[0].uuid, nullptr);
  EXPECT_STREQ(captured_events[0].target, "child-sov");
  EXPECT_STREQ(captured_events[0].preview, "genesis attested chain withdrawn");
  EXPECT_EQ(captured_events[0].result, CRABS_SUCCESS);
  operation_destroy(withdraw);
  EXPECT_EQ(parent->children[0].status, LINEAGE_WITHDRAWN);

  // ...but a second withdraw is already-performed.
  operation_t* again = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice",
      CRABS_LINEAGE_OP_WITHDRAW_GENESIS, "child-sov", strlen("child-sov"));
  ASSERT_NE(again, nullptr);
  EXPECT_EQ(state_machine_execute(parent, again),
            CRABS_ERR_ALREADY_PERFORMED);
  operation_destroy(again);

  // A non-sovereign child cannot be withdrawn — dissolve is a different op.
  machine_blueprint_t* shared = make_valid_blueprint();
  ASSERT_NE(shared, nullptr);
  strncpy(shared->child_id, "child-shared", sizeof(shared->child_id) - 1);
  attribute_machine_t* shared_child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, shared, &shared_child),
            CRABS_SUCCESS);
  operation_t* withdraw_shared = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice",
      CRABS_LINEAGE_OP_WITHDRAW_GENESIS, "child-shared",
      strlen("child-shared"));
  ASSERT_NE(withdraw_shared, nullptr);
  EXPECT_EQ(state_machine_execute(parent, withdraw_shared),
            CRABS_ERR_UNAUTHORIZED);
  operation_destroy(withdraw_shared);
  EXPECT_EQ(parent->children[1].status, LINEAGE_ACTIVE);

  machine_blueprint_destroy(sovereign);
  machine_blueprint_destroy(shared);
  attribute_machine_destroy(child);
  attribute_machine_destroy(shared_child);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, DissolutionTombstoneSignsOnlyAfterDissolve) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);

  // A child that is not dissolved cannot be signed away — the tombstone
  // would be a lie.
  uint8_t tombstone[CRABS_MAX_SIG_SIZE];
  signature_scheme_e tombstone_scheme = SCHEME_UNSPECIFIED;
  uint32_t tombstone_len = 0;
  EXPECT_EQ(lineage_sign_dissolution(parent, "child-red", &tombstone_scheme,
                                     tombstone, sizeof(tombstone),
                                     &tombstone_len),
            CRABS_ERR_UNAUTHORIZED);
  EXPECT_EQ(lineage_sign_dissolution(parent, "child-ghost", &tombstone_scheme,
                                     tombstone, sizeof(tombstone),
                                     &tombstone_len),
            CRABS_ERR_RESOURCE_NOT_FOUND);
  EXPECT_EQ(lineage_sign_dissolution(parent, "a<b", &tombstone_scheme,
                                     tombstone, sizeof(tombstone),
                                     &tombstone_len),
            CRABS_ERR_INVALID_PARAM);

  // Dissolve directly through the handler (it runs post-authorization, so
  // an unsigned op shell is enough for a direct call), then the tombstone
  // signs and verifies against the parent's node public key over the
  // canonical tagged tombstone bytes `u8 body_version + u8 tag + string16
  // child_id + u64le parent_key_version`.
  operation_t* dissolve_op = operation_create(CRABS_LINEAGE_OP_DISSOLVE);
  ASSERT_NE(dissolve_op, nullptr);
  EXPECT_EQ(lineage_op_dissolve(parent, dissolve_op),
            CRABS_ERR_INVALID_PARAM);  // no payload
  dissolve_op->payload = (uint8_t*)"child-red";
  dissolve_op->payload_size = (uint32_t)strlen("child-red");
  EXPECT_EQ(lineage_op_dissolve(parent, dissolve_op), CRABS_SUCCESS);
  EXPECT_EQ(parent->children[0].status, LINEAGE_DISSOLVED);
  EXPECT_TRUE(child->base_state.lineage_parent_dissolved);
  dissolve_op->payload = NULL;
  operation_destroy(dissolve_op);

  EXPECT_EQ(lineage_sign_dissolution(parent, "child-red", &tombstone_scheme,
                                     tombstone, sizeof(tombstone),
                                     &tombstone_len),
            CRABS_SUCCESS);
  EXPECT_EQ(tombstone_scheme, ECDSA_SECP256K1);
  EXPECT_EQ(tombstone_len, (uint32_t)CRABS_SIG_SIZE);
  uint8_t canonical_tombstone[1 + 1 + 2 + 9 + 8];
  canonical_tombstone[0] = (uint8_t)CRABS_DISSOLUTION_FORMAT_VERSION;
  canonical_tombstone[1] = (uint8_t)LINEAGE_DISSOLVED;
  canonical_tombstone[2] = 9;
  canonical_tombstone[3] = 0;
  memcpy(canonical_tombstone + 4, "child-red", 9);
  // Stamp = the minting parent's normalized key version (fresh parent → the
  // spawn generation), written u64le.
  canonical_tombstone[13] = (uint8_t)CRABS_LINEAGE_KEY_VERSION_START;
  memset(canonical_tombstone + 14, 0, 7);
  EXPECT_TRUE(crypto_ecdsa_verify(harness.parent_key->public_key,
                                  canonical_tombstone,
                                  sizeof(canonical_tombstone), tombstone));

  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Dissolution tombstone delivery: __receive_dissolution__ on the child
// ============================================================

// Attach a stack tombstone wire to an op shell for DIRECT handler calls.
// Handlers run post-authorization, so an unsigned shell is enough (same
// idiom as DissolutionTombstoneSignsOnlyAfterDissolve); the payload pointer
// is cleared before destroy so operation_destroy never frees test-owned
// memory.
static operation_t* make_handler_shell_op(const char* op_type,
                                          const uint8_t* payload,
                                          size_t payload_size) {
  operation_t* op = operation_create(op_type);
  EXPECT_NE(op, nullptr);
  if (op == NULL) return NULL;
  op->payload = (uint8_t*)payload;
  op->payload_size = (uint32_t)payload_size;
  return op;
}

static void release_handler_shell_op(operation_t* op) {
  if (op == NULL) return;
  op->payload = NULL;
  op->payload_size = 0;
  operation_destroy(op);
}

TEST(TestLineage, TombstoneDeliveryOpSetsAndPersistsDissolveState) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  // Delegated child: its genesis admin ("child-admin", registered with the
  // parent's node public key) is the child-side operator who will carry the
  // tombstone in through the op pipeline.
  machine_blueprint_t* blueprint =
      make_fresh_authority_blueprint("child-delegated", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);

  // Parent side: the dissolve op runs under the installer's role:admin gated
  // __dissolve_machine__.
  lineage_install(parent);

  // The child machine holds its own node key; the seal key seals the state's
  // ABE master key across the persistence round trip.
  ecdsa_keypair_t* child_key = crypto_ecdsa_generate();
  ASSERT_NE(child_key, nullptr);
  ASSERT_EQ(state_set_node_key(&child->base_state, child_key->private_key,
                               child_key->public_key), CRABS_SUCCESS);
  uint8_t seal_key[32];
  ASSERT_EQ(crypto_random_bytes(seal_key, sizeof(seal_key)), CRABS_SUCCESS);

  // The installer on the CHILD registers the delivery op: six lineage ops,
  // the delivery op gated "role:admin" like its five siblings. The blueprint
  // already contributed one op type definition ("increment").
  lineage_install(&child->base_state);
  EXPECT_EQ(child->base_state.op_handler_count, 6u);
  EXPECT_EQ(child->base_state.op_type_def_count, 7u);
  EXPECT_NE(state_find_policy(&child->base_state,
                              CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION), nullptr);
  EXPECT_NE(state_find_op_type_def(&child->base_state,
                                   CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION),
            nullptr);
  EXPECT_FALSE(child->base_state.lineage_parent_dissolved);

  // Dissolve the child parent-side through the pipeline (alice is admin).
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "role", "admin",
                                         "parent-root"), CRABS_SUCCESS);
  operation_t* dissolve = make_signed_lineage_op(
      harness.am, harness.alice_key, "alice", CRABS_LINEAGE_OP_DISSOLVE,
      "child-delegated", strlen("child-delegated"));
  ASSERT_NE(dissolve, nullptr);
  EXPECT_EQ(state_machine_execute(parent, dissolve), CRABS_SUCCESS);
  operation_destroy(dissolve);
  EXPECT_EQ(parent->children[0].status, LINEAGE_DISSOLVED);
  // In-process severance already flipped the resident child's flag.
  EXPECT_TRUE(child->base_state.lineage_parent_dissolved);

  // Simulate the child OPERATOR'S node, which never saw the parent's
  // in-process severance (cross-process by design): the tombstone op is the
  // ONLY channel that carries the parent's decision there.
  child->base_state.lineage_parent_dissolved = false;

  // Tombstone wire: the shared writer produces the exact bytes
  // `lineage_sign_dissolution` signs over — canonical tagged body +
  // scheme-tagged signature region.
  uint8_t tombstone[CRABS_DISSOLUTION_WIRE_MAX];
  size_t tombstone_len = 0;
  ASSERT_EQ(lineage_dissolution_serialize(parent, "child-delegated", tombstone,
                                          sizeof(tombstone), &tombstone_len),
            CRABS_SUCCESS);
  const size_t tombstone_id_len = strlen("child-delegated");
  ASSERT_EQ(tombstone_len,
            (size_t)(4 + tombstone_id_len + 8 + CRABS_DISSOLUTION_SIG_TAG_BYTES +
                     CRABS_SIG_SIZE));
  // Wire layout: u8 body_version (0x10) + u8 tag + u16le string length +
  // child_id + u64le parent_key_version + sig_scheme(1) + sig_len(4le) +
  // 64B signature.
  EXPECT_EQ(tombstone[0], (uint8_t)CRABS_DISSOLUTION_FORMAT_VERSION);
  EXPECT_EQ(tombstone[1], (uint8_t)LINEAGE_DISSOLVED);
  EXPECT_EQ(tombstone[2], (uint8_t)tombstone_id_len);
  EXPECT_EQ(tombstone[3], 0x00);
  EXPECT_EQ(memcmp(tombstone + 4, "child-delegated", tombstone_id_len), 0);
  // The stamp (u64le at 4 + strlen(child_id)) is the fresh parent's
  // normalized version — the spawn generation.
  uint64_t stamped_version = 0;
  for (int byte_index = 0; byte_index < 8; byte_index++) {
    stamped_version |= ((uint64_t)tombstone[4 + tombstone_id_len +
                                            byte_index])
                       << (byte_index * 8);
  }
  EXPECT_EQ(stamped_version, (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);
  // The scheme tag names the secp256k1 identity with the registry-exact
  // 64-byte signature length, and the signature verifies over the whole
  // tagged body prefix.
  const size_t tombstone_body_len = 4 + tombstone_id_len + 8;
  EXPECT_EQ(tombstone[tombstone_body_len], (uint8_t)ECDSA_SECP256K1);
  uint32_t tombstone_sig_len = 0;
  for (int byte_index = 0; byte_index < 4; byte_index++) {
    tombstone_sig_len |= ((uint32_t)tombstone[tombstone_body_len + 1 +
                                              byte_index])
                         << (byte_index * 8);
  }
  EXPECT_EQ(tombstone_sig_len, (uint32_t)CRABS_SIG_SIZE);
  EXPECT_TRUE(crypto_ecdsa_verify(harness.parent_key->public_key, tombstone,
                                  tombstone_body_len,
                                  tombstone + tombstone_body_len +
                                      CRABS_DISSOLUTION_SIG_TAG_BYTES));

  // Capture the delivered change event.
  static crabs_change_event_t captured_events[4];
  static char captured_targets[4][CRABS_MAX_USER_ID];
  static uint32_t captured_event_count;
  captured_event_count = 0;
  state_set_change_hook(&child->base_state,
                        [](state_t*, const crabs_change_event_t* event, void*) {
    if (event->kind != CRABS_CHANGE_LINEAGE) return;
    if (captured_event_count >= 4) return;
    captured_events[captured_event_count] = *event;
    strncpy(captured_targets[captured_event_count],
            event->target ? event->target : "", CRABS_MAX_USER_ID - 1);
    captured_events[captured_event_count].target =
        captured_targets[captured_event_count];
    captured_event_count += 1;
  }, nullptr);

  // Deliver as the CHILD ADMIN through the full pipeline.
  operation_t* delivery = make_signed_lineage_op(
      child, harness.parent_key, "child-admin",
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, tombstone, tombstone_len);
  ASSERT_NE(delivery, nullptr);
  EXPECT_EQ(state_machine_execute(&child->base_state, delivery),
            CRABS_SUCCESS);
  operation_destroy(delivery);
  EXPECT_TRUE(child->base_state.lineage_parent_dissolved);

  // Change event: kind LINEAGE, delivery op type, target = this machine,
  // attributed to the executing op.
  ASSERT_EQ(captured_event_count, 1u);
  EXPECT_EQ(captured_events[0].kind, CRABS_CHANGE_LINEAGE);
  EXPECT_STREQ(captured_events[0].type, "__receive_dissolution__");
  EXPECT_STREQ(captured_events[0].target, "child-delegated");
  EXPECT_STREQ(captured_events[0].preview, "dissolution received");
  EXPECT_EQ(captured_events[0].result, CRABS_SUCCESS);

  // Re-delivery is already-performed, not a re-severance.
  operation_t* redelivery = make_signed_lineage_op(
      child, harness.parent_key, "child-admin",
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, tombstone, tombstone_len);
  ASSERT_NE(redelivery, nullptr);
  EXPECT_EQ(state_machine_execute(&child->base_state, redelivery),
            CRABS_ERR_ALREADY_PERFORMED);
  operation_destroy(redelivery);

  // Persistence: the delivered dissolution survives the sealed round trip
  // (Task 1's v12 binding-tail byte consumed through the real save/load).
  serialized_buffer_t* snapshot =
      crabs_serialize_state_sealed(&child->base_state, seal_key);
  ASSERT_NE(snapshot, nullptr);
  bool authority_restored = false;
  bool msk_section_present = false;
  state_t* restored = crabs_deserialize_state_keys_reported(
      snapshot->data, snapshot->len, seal_key, &authority_restored,
      &msk_section_present);
  ASSERT_NE(restored, nullptr);
  EXPECT_TRUE(authority_restored);
  EXPECT_TRUE(msk_section_present);
  EXPECT_TRUE(restored->lineage_parent_dissolved);
  EXPECT_TRUE(restored->lineage_parent_bound);
  EXPECT_STREQ(restored->lineage_self_id, "child-delegated");

  serialized_buffer_destroy(snapshot);
  state_destroy(restored);
  crypto_ecdsa_keypair_destroy(child_key);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, TombstoneDeliveryRefusesForgedMisaddressedAndUnbound) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  // The receiver child stays LIVE through this test: a tombstone for a
  // non-dissolved child can never exist, so its refusals must come from
  // structural/authenticity failures, not the already-dissolved guard. A
  // second child provides a genuinely dissolved, honestly-signed tombstone
  // that is misaddressed to the receiver.
  machine_blueprint_t* receiver_blueprint =
      make_fresh_authority_blueprint("child-delegated", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(receiver_blueprint, nullptr);
  attribute_machine_t* receiver = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, receiver_blueprint, &receiver),
            CRABS_SUCCESS);
  ASSERT_NE(receiver, nullptr);
  machine_blueprint_t* other_blueprint =
      make_fresh_authority_blueprint("child-other", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(other_blueprint, nullptr);
  attribute_machine_t* other = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, other_blueprint, &other),
            CRABS_SUCCESS);
  ASSERT_NE(other, nullptr);
  EXPECT_EQ(parent->child_count, 2u);

  // Dissolve both through the direct handler (post-auth idiom).
  operation_t* dissolve_receiver = make_handler_shell_op(
      CRABS_LINEAGE_OP_DISSOLVE,
      (const uint8_t*)"child-delegated", strlen("child-delegated"));
  ASSERT_NE(dissolve_receiver, nullptr);
  EXPECT_EQ(lineage_op_dissolve(parent, dissolve_receiver), CRABS_SUCCESS);
  release_handler_shell_op(dissolve_receiver);
  operation_t* dissolve_other = make_handler_shell_op(
      CRABS_LINEAGE_OP_DISSOLVE, (const uint8_t*)"child-other",
      strlen("child-other"));
  ASSERT_NE(dissolve_other, nullptr);
  EXPECT_EQ(lineage_op_dissolve(parent, dissolve_other), CRABS_SUCCESS);
  release_handler_shell_op(dissolve_other);

  // Honestly-signed tombstones for both children.
  uint8_t self_tombstone[CRABS_DISSOLUTION_WIRE_MAX];
  size_t self_tombstone_len = 0;
  ASSERT_EQ(lineage_dissolution_serialize(parent, "child-delegated",
                                          self_tombstone,
                                          sizeof(self_tombstone),
                                          &self_tombstone_len), CRABS_SUCCESS);
  uint8_t other_tombstone[CRABS_DISSOLUTION_WIRE_MAX];
  size_t other_tombstone_len = 0;
  ASSERT_EQ(lineage_dissolution_serialize(parent, "child-other",
                                          other_tombstone,
                                          sizeof(other_tombstone),
                                          &other_tombstone_len), CRABS_SUCCESS);

  // Simulate the child operator's node again: the in-process severance is
  // not observable there, so the receiver accepts delivery candidates.
  receiver->base_state.lineage_parent_dissolved = false;

  // (1) Tampered signature: one flipped signature bit and the parent's
  // proof is gone — refused, flag stays false.
  uint8_t tampered[CRABS_DISSOLUTION_WIRE_MAX];
  memcpy(tampered, self_tombstone, self_tombstone_len);
  tampered[self_tombstone_len - 1] ^= 0x01;
  operation_t* forged = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, tampered, self_tombstone_len);
  ASSERT_NE(forged, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(&receiver->base_state, forged),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  release_handler_shell_op(forged);
  EXPECT_FALSE(receiver->base_state.lineage_parent_dissolved);

  // (2) Misaddressed tombstone: honestly signed by the parent, but it names
  // a different machine — refused before any state changes.
  operation_t* misaddressed = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, other_tombstone,
      other_tombstone_len);
  ASSERT_NE(misaddressed, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(&receiver->base_state,
                                           misaddressed),
            CRABS_ERR_INVALID_PARAM);
  release_handler_shell_op(misaddressed);
  EXPECT_FALSE(receiver->base_state.lineage_parent_dissolved);

  // (3) Unbound machine: never spawned, so it carries no parent public key
  // — nothing can be verified against, delivery refused outright.
  ecdsa_keypair_t* stray_key = crypto_ecdsa_generate();
  ASSERT_NE(stray_key, nullptr);
  attribute_machine_t* stray =
      attribute_machine_create("stray-root", stray_key->public_key);
  ASSERT_NE(stray, nullptr);
  stray->base_state.attr_machine = stray;
  lineage_install(&stray->base_state);
  operation_t* to_stray = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, self_tombstone,
      self_tombstone_len);
  ASSERT_NE(to_stray, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(&stray->base_state, to_stray),
            CRABS_ERR_UNAUTHORIZED);
  release_handler_shell_op(to_stray);
  EXPECT_FALSE(stray->base_state.lineage_parent_dissolved);

  // (4) Re-delivery pinned order: on an ALREADY-dissolved machine a
  // wrong-machine tombstone stops at the dissolved guard — the refusal is
  // the re-delivery (CRABS_ERR_ALREADY_PERFORMED), not the misaddressing
  // (CRABS_ERR_INVALID_PARAM). The documented refusal ladder checks
  // idempotency BEFORE the tombstone's child_id, so a re-delivery never
  // spends parse work on tombstones it will refuse anyway.
  receiver->base_state.lineage_parent_dissolved = true;
  operation_t* redelivered_wrong = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, other_tombstone,
      other_tombstone_len);
  ASSERT_NE(redelivered_wrong, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(&receiver->base_state,
                                           redelivered_wrong),
            CRABS_ERR_ALREADY_PERFORMED);
  release_handler_shell_op(redelivered_wrong);
  EXPECT_TRUE(receiver->base_state.lineage_parent_dissolved);

  crypto_ecdsa_keypair_destroy(stray_key);
  attribute_machine_destroy(stray);
  attribute_machine_destroy(receiver);
  attribute_machine_destroy(other);
  machine_blueprint_destroy(receiver_blueprint);
  machine_blueprint_destroy(other_blueprint);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Tombstone body version 0x10: scheme-tagged tombstones (phase-3b wire break)
// ============================================================

// Fixture: the dissolved manifest entry the tombstone honesty gate resolves
// is appended by hand — mode DISSOLVED cannot come from a spawn (only the
// dissolve op sets it), and the gate reads nothing else.
static void add_dissolved_manifest_entry(state_t* parent,
                                         const char* child_id) {
  child_manifest_entry_t* grown = (child_manifest_entry_t*)realloc(
      parent->children,
      ((size_t)parent->child_count + 1) * sizeof(child_manifest_entry_t));
  ASSERT_NE(grown, nullptr);
  parent->children = grown;
  child_manifest_entry_t* entry = &parent->children[parent->child_count];
  memset(entry, 0, sizeof(*entry));
  strncpy(entry->child_id, child_id, CRABS_MAX_USER_ID - 1);
  entry->mode = LINEAGE_DELEGATED_COPY;
  entry->status = LINEAGE_DISSOLVED;
  parent->child_count += 1;
}

// Read a u32le little-endian field at `offset` (test-side byte walk).
static uint32_t tombstone_u32le_read(const uint8_t* buf, size_t offset) {
  uint32_t value = 0;
  for (int byte_index = 0; byte_index < 4; byte_index++) {
    value |= ((uint32_t)buf[offset + (size_t)byte_index]) << (byte_index * 8);
  }
  return value;
}

// Full tagged-tombstone lifecycle for one scheme: a machine with that node
// identity mints a tombstone over a dissolved manifest entry, the tagged
// wire layout pins byte-for-byte, a hand-bound chain-tip child accepts the
// delivery (tamper refuses, every chopped sig byte refuses, cross-scheme
// tips refuse, unregistered scheme tags refuse), and the wire image
// round-trips unchanged through a second receiver.
static void run_tagged_tombstone_wire_e2e(signature_scheme_e scheme,
                                          const char* scheme_label) {
  // PQ parent with a hand-sealed dissolved manifest entry. P-384/ML-DSA-65
  // signatures exceed the old secp slot, so the wire buffer is the tagged
  // cap.
  state_t* parent = state_create();
  ASSERT_NE(parent, nullptr);
  uint8_t private_key[CRABS_MAX_SECRET_KEY];
  uint8_t public_key[CRABS_MAX_PUBLIC_KEY];
  uint32_t private_key_len = 0;
  uint32_t public_key_len = 0;
  ASSERT_EQ(crypto_dispatch_keygen(scheme, public_key, sizeof(public_key),
                                   &public_key_len, private_key,
                                   sizeof(private_key), &private_key_len),
            CRABS_SUCCESS) << scheme_label;
  ASSERT_EQ(state_set_node_key_ex(parent, scheme, private_key, private_key_len,
                                  public_key, public_key_len),
            CRABS_SUCCESS) << scheme_label;
  add_dissolved_manifest_entry(parent, "child-pq");

  // Mint + serialize through the node identity.
  uint8_t tombstone_signature[CRABS_MAX_SIG_SIZE];
  signature_scheme_e tombstone_scheme = SCHEME_UNSPECIFIED;
  uint32_t tombstone_signature_len = 0;
  ASSERT_EQ(lineage_sign_dissolution(parent, "child-pq", &tombstone_scheme,
                                     tombstone_signature,
                                     sizeof(tombstone_signature),
                                     &tombstone_signature_len),
            CRABS_SUCCESS) << scheme_label;
  EXPECT_EQ(tombstone_scheme, scheme) << scheme_label;
  EXPECT_EQ(tombstone_signature_len,
            (uint32_t)crypto_dispatch_signature_size(scheme)) << scheme_label;

  uint8_t wire[CRABS_DISSOLUTION_WIRE_MAX];
  size_t wire_len = 0;
  ASSERT_EQ(lineage_dissolution_serialize(parent, "child-pq", wire,
                                          sizeof(wire), &wire_len),
            CRABS_SUCCESS) << scheme_label;
  const char* child_id = "child-pq";
  const size_t child_id_len = strlen(child_id);
  const size_t body_len = 4 + child_id_len + 8;
  // Tagged layout pins: version byte, status tag, string16 (len EXCLUDES
  // the NUL), stamp, scheme tag, registry-exact sig length, total length.
  EXPECT_EQ(wire[0], (uint8_t)CRABS_DISSOLUTION_FORMAT_VERSION) << scheme_label;
  EXPECT_EQ(wire[1], (uint8_t)LINEAGE_DISSOLVED) << scheme_label;
  EXPECT_EQ(wire[2], (uint8_t)child_id_len) << scheme_label;
  EXPECT_EQ(wire[3], 0x00) << scheme_label;
  EXPECT_EQ(memcmp(wire + 4, child_id, child_id_len), 0) << scheme_label;
  uint64_t stamped_version = 0;
  for (int byte_index = 0; byte_index < 8; byte_index++) {
    stamped_version |= ((uint64_t)wire[4 + child_id_len + (size_t)byte_index])
                       << (byte_index * 8);
  }
  EXPECT_EQ(stamped_version, (uint64_t)CRABS_LINEAGE_KEY_VERSION_START)
      << scheme_label;
  EXPECT_EQ(wire[body_len], (uint8_t)scheme) << scheme_label;
  uint32_t wire_sig_len = tombstone_u32le_read(wire, body_len + 1);
  EXPECT_EQ(wire_sig_len, (uint32_t)crypto_dispatch_signature_size(scheme))
      << scheme_label;
  EXPECT_EQ(wire_len, body_len + CRABS_DISSOLUTION_SIG_TAG_BYTES + wire_sig_len)
      << scheme_label;
  // The minted signature and the serialized signature are independent signs
  // of the same body — both must verify under the identity.
  EXPECT_EQ(crypto_dispatch_verify(scheme, public_key, public_key_len, wire,
                                   body_len, wire + body_len + 5,
                                   wire_sig_len),
            CRABS_SUCCESS) << scheme_label;
  EXPECT_EQ(crypto_dispatch_verify(scheme, public_key, public_key_len, wire,
                                   body_len, tombstone_signature,
                                   tombstone_signature_len),
            CRABS_SUCCESS) << scheme_label;

  // Chain-tip child receiver: the hand-bound tip mirrors the tagged pin the
  // PQ parent's spawn would produce and accepts the delivery; per chop/refusal
  // runs a dedicated receiver keeps the accept path independent.
  state_t* receiver = state_create();
  ASSERT_NE(receiver, nullptr);
  bind_child_to_tagged_tip(receiver, scheme, public_key, public_key_len,
                           "parent-pq", "child-pq");

  // Tamper refuses (flip one sig byte), restore delivers.
  wire[wire_len - 1] ^= 0x01;
  operation_t* tampered = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, wire, wire_len);
  ASSERT_NE(tampered, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(receiver, tampered),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR) << scheme_label;
  release_handler_shell_op(tampered);
  EXPECT_FALSE(receiver->lineage_parent_dissolved);
  wire[wire_len - 1] ^= 0x01;

  operation_t* delivery =
      make_handler_shell_op(CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, wire,
                            wire_len);
  ASSERT_NE(delivery, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(receiver, delivery), CRABS_SUCCESS)
      << scheme_label;
  release_handler_shell_op(delivery);
  EXPECT_TRUE(receiver->lineage_parent_dissolved) << scheme_label;
  // Idempotency preserved on the tagged family too.
  operation_t* redelivery =
      make_handler_shell_op(CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, wire,
                            wire_len);
  ASSERT_NE(redelivery, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(receiver, redelivery),
            CRABS_ERR_ALREADY_PERFORMED) << scheme_label;
  release_handler_shell_op(redelivery);

  // Round trip: a fresh receiver accepting the SAME transport bytes re-proves
  // the wire (create → serialize → receive round trip on untouched bytes).
  state_t* second_receiver = state_create();
  ASSERT_NE(second_receiver, nullptr);
  bind_child_to_tagged_tip(second_receiver, scheme, public_key, public_key_len,
                           "parent-pq", "child-pq");
  operation_t* round_trip =
      make_handler_shell_op(CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, wire,
                            wire_len);
  ASSERT_NE(round_trip, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(second_receiver, round_trip),
            CRABS_SUCCESS) << scheme_label;
  release_handler_shell_op(round_trip);
  EXPECT_TRUE(second_receiver->lineage_parent_dissolved);

  // Misaddressed tombstone: honestly signed, names a different machine.
  state_t* other_child = state_create();
  ASSERT_NE(other_child, nullptr);
  bind_child_to_tagged_tip(other_child, scheme, public_key, public_key_len,
                           "parent-pq", "child-other");
  operation_t* misaddressed =
      make_handler_shell_op(CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, wire,
                            wire_len);
  ASSERT_NE(misaddressed, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(other_child, misaddressed),
            CRABS_ERR_INVALID_PARAM) << scheme_label;
  release_handler_shell_op(misaddressed);

  // Truncation sweep: every chopped byte from the tagged signature region
  // (scheme tag + length + sig bytes downward) fails closed.
  state_t* chop_receiver = state_create();
  ASSERT_NE(chop_receiver, nullptr);
  bind_child_to_tagged_tip(chop_receiver, scheme, public_key, public_key_len,
                           "parent-pq", "child-pq");
  for (size_t chop = 1; chop <= wire_sig_len + CRABS_DISSOLUTION_SIG_TAG_BYTES;
       chop++) {
    operation_t* chopped =
        make_handler_shell_op(CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, wire,
                              wire_len - chop);
    ASSERT_NE(chopped, nullptr);
    EXPECT_EQ(lineage_op_receive_dissolution(chop_receiver, chopped),
              CRABS_ERR_INVALID_PARAM)
        << scheme_label << " chop=" << chop;
    release_handler_shell_op(chopped);
  }
  EXPECT_FALSE(chop_receiver->lineage_parent_dissolved);

  // Cross-scheme tip refuses: the same tagged tombstone against a secp256k1
  // chain tip fails closed (scheme match is EXPLICIT).
  state_t* secp_receiver = state_create();
  ASSERT_NE(secp_receiver, nullptr);
  ecdsa_keypair_t* secp_key = crypto_ecdsa_generate();
  ASSERT_NE(secp_key, nullptr);
  bind_child_to_tagged_tip(secp_receiver, ECDSA_SECP256K1,
                           secp_key->public_key, 33, "parent-pq", "child-pq");
  operation_t* cross_scheme =
      make_handler_shell_op(CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, wire,
                            wire_len);
  ASSERT_NE(cross_scheme, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(secp_receiver, cross_scheme),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR) << scheme_label;
  release_handler_shell_op(cross_scheme);

  // Unregistered scheme tag refuses structurally.
  uint8_t bad_scheme[CRABS_DISSOLUTION_WIRE_MAX];
  memcpy(bad_scheme, wire, wire_len);
  bad_scheme[body_len] = 0xAB;
  state_t* bad_scheme_receiver = state_create();
  ASSERT_NE(bad_scheme_receiver, nullptr);
  bind_child_to_tagged_tip(bad_scheme_receiver, scheme, public_key,
                           public_key_len, "parent-pq", "child-pq");
  operation_t* bad_scheme_op = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, bad_scheme, wire_len);
  ASSERT_NE(bad_scheme_op, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(bad_scheme_receiver, bad_scheme_op),
            CRABS_ERR_INVALID_PARAM) << scheme_label;
  release_handler_shell_op(bad_scheme_op);

  state_destroy(bad_scheme_receiver);
  state_destroy(secp_receiver);
  crypto_ecdsa_keypair_destroy(secp_key);
  state_destroy(chop_receiver);
  state_destroy(other_child);
  state_destroy(second_receiver);
  state_destroy(receiver);
  state_destroy(parent);
}

TEST(TestLineage, P384ParentSignsSchemeTaggedTombstone) {
  run_tagged_tombstone_wire_e2e(ECDSA_P384, "P384");
}

TEST(TestLineage, Mldsa65ParentSignsSchemeTaggedTombstone) {
  run_tagged_tombstone_wire_e2e(DILITHIUM_3, "MLDSA65");
}

// Legacy v1 byte-exact read: the pre-versioning fixed-slot form (u8 tag +
// string16 + u64le stamp + 64-byte secp256k1 slot appended) still delivers
// exactly as it always did — a surgery-crafted honest legacy image is
// accepted by the tag-routed legacy parse, and its tamper/chop refusals are
// byte-exact with the pre-0x10 receiver.
TEST(TestLineage, TombstoneLegacyV1FixtureReadsByteExact) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  machine_blueprint_t* blueprint =
      make_fresh_authority_blueprint("child-red", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  operation_t* dissolve_op = make_handler_shell_op(
      CRABS_LINEAGE_OP_DISSOLVE, (const uint8_t*)"child-red",
      strlen("child-red"));
  ASSERT_NE(dissolve_op, nullptr);
  EXPECT_EQ(lineage_op_dissolve(parent, dissolve_op), CRABS_SUCCESS);
  release_handler_shell_op(dissolve_op);

  // Hand-craft the legacy v1 image (NO version byte — 0x01 IS the tag):
  // u8 tag + string16 child_id + u64le stamp + the 64-byte secp slot over
  // the body prefix. Byte-exact with the pre-0x10 writer's output.
  const char* child_id = "child-red";
  const size_t child_id_len = strlen(child_id);
  const size_t legacy_body_len = 1 + 2 + child_id_len + 8;
  const size_t legacy_wire_len = legacy_body_len + CRABS_SIG_SIZE;
  uint8_t legacy_wire[3 + (CRABS_MAX_USER_ID - 1) + 8 + CRABS_SIG_SIZE];
  legacy_wire[0] = (uint8_t)LINEAGE_DISSOLVED;
  legacy_wire[1] = (uint8_t)child_id_len;
  legacy_wire[2] = 0x00;
  memcpy(legacy_wire + 3, child_id, child_id_len);
  legacy_wire[3 + child_id_len] = (uint8_t)CRABS_LINEAGE_KEY_VERSION_START;
  memset(legacy_wire + 4 + child_id_len, 0, 7);
  uint8_t legacy_signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_ecdsa_sign(harness.parent_key->private_key, legacy_wire,
                              legacy_body_len, legacy_signature),
            CRABS_SUCCESS);
  memcpy(legacy_wire + legacy_body_len, legacy_signature, CRABS_SIG_SIZE);

  // A hand-bound secp tip receiver accepts the legacy image.
  state_t* receiver = state_create();
  ASSERT_NE(receiver, nullptr);
  bind_child_to_tagged_tip(receiver, ECDSA_SECP256K1,
                           harness.parent_key->public_key, 33, "parent-root",
                           "child-red");
  operation_t* delivery = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, legacy_wire, legacy_wire_len);
  ASSERT_NE(delivery, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(receiver, delivery), CRABS_SUCCESS);
  release_handler_shell_op(delivery);
  EXPECT_TRUE(receiver->lineage_parent_dissolved);

  // Tamper/chop refusals on the fixed slot stay byte-exact.
  state_t* refuser = state_create();
  ASSERT_NE(refuser, nullptr);
  bind_child_to_tagged_tip(refuser, ECDSA_SECP256K1,
                           harness.parent_key->public_key, 33, "parent-root",
                           "child-red");
  uint8_t tampered[3 + (CRABS_MAX_USER_ID - 1) + 8 + CRABS_SIG_SIZE];
  memcpy(tampered, legacy_wire, legacy_wire_len);
  tampered[legacy_wire_len - 1] ^= 0x01;
  operation_t* tampered_op = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, tampered, legacy_wire_len);
  ASSERT_NE(tampered_op, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(refuser, tampered_op),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  release_handler_shell_op(tampered_op);
  for (size_t chop = 1; chop <= CRABS_SIG_SIZE; chop++) {
    operation_t* chopped = make_handler_shell_op(
        CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, legacy_wire,
        legacy_wire_len - chop);
    ASSERT_NE(chopped, nullptr);
    EXPECT_EQ(lineage_op_receive_dissolution(refuser, chopped),
              CRABS_ERR_INVALID_PARAM)
        << " chop=" << chop;
    release_handler_shell_op(chopped);
  }
  EXPECT_FALSE(refuser->lineage_parent_dissolved);

  state_destroy(refuser);
  state_destroy(receiver);
  machine_blueprint_destroy(blueprint);
  attribute_machine_destroy(child);
  spawn_parent_destroy(&harness);
}

// Leading-byte disambiguation pin (CRABS_DISSOLUTION_FORMAT_VERSION): the
// first byte routes the parse family and nothing else can cross it. The two
// honest fixtures are hand-signed secp images — one legacy (tag-first, fixed
// slot), one tagged (0x10-led, scheme-tagged region) — and every cross-family
// perturbation refuses without ever being ACCEPTED by the other family's
// parser.
TEST(TestLineage, TombstoneLeadingByteDisambiguationPinned) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);

  const char* child_id = "child-red";
  const size_t child_id_len = strlen(child_id);

  // Honest LEGACY image: u8 tag (0x01 — no version byte) + string16 +
  // u64le stamp + the fixed 64-byte secp slot over the body prefix.
  const size_t legacy_body_len = 1 + 2 + child_id_len + 8;
  const size_t legacy_wire_len = legacy_body_len + CRABS_SIG_SIZE;
  uint8_t legacy_wire[3 + (CRABS_MAX_USER_ID - 1) + 8 + CRABS_SIG_SIZE];
  legacy_wire[0] = (uint8_t)LINEAGE_DISSOLVED;
  legacy_wire[1] = (uint8_t)child_id_len;
  legacy_wire[2] = 0x00;
  memcpy(legacy_wire + 3, child_id, child_id_len);
  legacy_wire[3 + child_id_len] = (uint8_t)CRABS_LINEAGE_KEY_VERSION_START;
  memset(legacy_wire + 4 + child_id_len, 0, 7);
  uint8_t legacy_signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_ecdsa_sign(harness.parent_key->private_key, legacy_wire,
                              legacy_body_len, legacy_signature),
            CRABS_SUCCESS);
  memcpy(legacy_wire + legacy_body_len, legacy_signature, CRABS_SIG_SIZE);

  // Honest TAGGED image: u8 version (0x10) + u8 tag + string16 + u64le
  // stamp + sig tag (secp, 64) + the 64-byte signature over the tagged body.
  const size_t tagged_body_len = 4 + child_id_len + 8;
  const size_t tagged_wire_len =
      tagged_body_len + CRABS_DISSOLUTION_SIG_TAG_BYTES + CRABS_SIG_SIZE;
  uint8_t tagged_wire[CRABS_DISSOLUTION_WIRE_MAX];
  tagged_wire[0] = (uint8_t)CRABS_DISSOLUTION_FORMAT_VERSION;
  tagged_wire[1] = (uint8_t)LINEAGE_DISSOLVED;
  tagged_wire[2] = (uint8_t)child_id_len;
  tagged_wire[3] = 0x00;
  memcpy(tagged_wire + 4, child_id, child_id_len);
  tagged_wire[4 + child_id_len] = (uint8_t)CRABS_LINEAGE_KEY_VERSION_START;
  memset(tagged_wire + 5 + child_id_len, 0, 7);
  tagged_wire[tagged_body_len] = (uint8_t)ECDSA_SECP256K1;
  tagged_wire[tagged_body_len + 1] = 64;
  tagged_wire[tagged_body_len + 2] = 0;
  tagged_wire[tagged_body_len + 3] = 0;
  tagged_wire[tagged_body_len + 4] = 0;
  ASSERT_EQ(crypto_ecdsa_sign(harness.parent_key->private_key, tagged_wire,
                              tagged_body_len, legacy_signature),
            CRABS_SUCCESS);
  memcpy(tagged_wire + tagged_body_len + CRABS_DISSOLUTION_SIG_TAG_BYTES,
         legacy_signature, CRABS_SIG_SIZE);

  // A receiver that stays UNDISSOLVED through the refusal pins (only the
  // final honest tagged delivery flips it).
  state_t* receiver = state_create();
  ASSERT_NE(receiver, nullptr);
  bind_child_to_tagged_tip(receiver, ECDSA_SECP256K1,
                           harness.parent_key->public_key, 33, "parent-root",
                           "child-red");

  // (1) A leading status tag that is NOT the dissolution tag (0x02 =
  // LINEAGE_WITHDRAWN, 0x00 = LINEAGE_ACTIVE) refuses outright even when the
  // remainder mimics a well-formed body — neither family accepts it.
  uint8_t non_dissolved_lead[3 + 1 + 8 + CRABS_SIG_SIZE + 16];
  memset(non_dissolved_lead, 0x20, sizeof(non_dissolved_lead));
  non_dissolved_lead[0] = (uint8_t)LINEAGE_WITHDRAWN;
  non_dissolved_lead[1] = 1;
  non_dissolved_lead[2] = 0;
  non_dissolved_lead[3] = (uint8_t)'c';
  non_dissolved_lead[4] = (uint8_t)CRABS_LINEAGE_KEY_VERSION_START;
  for (int lead_case = 0; lead_case < 2; lead_case++) {
    non_dissolved_lead[0] =
        lead_case == 0 ? (uint8_t)LINEAGE_WITHDRAWN : (uint8_t)LINEAGE_ACTIVE;
    operation_t* lead_op = make_handler_shell_op(
        CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, non_dissolved_lead,
        sizeof(non_dissolved_lead));
    ASSERT_NE(lead_op, nullptr);
    EXPECT_EQ(lineage_op_receive_dissolution(receiver, lead_op),
              CRABS_ERR_INVALID_PARAM)
        << " lead=" << lead_case;
    release_handler_shell_op(lead_op);
  }

  // (2) A version-led body (0x10) whose TAG byte is not the dissolution tag
  // refuses in the TAGGED route — the version byte never falls through to a
  // legacy parse.
  uint8_t versioned_withdrawn_tag[3 + 1 + 8 + CRABS_SIG_SIZE + 16];
  memcpy(versioned_withdrawn_tag, non_dissolved_lead,
         sizeof(versioned_withdrawn_tag));
  versioned_withdrawn_tag[0] = (uint8_t)CRABS_DISSOLUTION_FORMAT_VERSION;
  operation_t* versioned_withdrawn_op = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, versioned_withdrawn_tag,
      sizeof(versioned_withdrawn_tag));
  ASSERT_NE(versioned_withdrawn_op, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(receiver, versioned_withdrawn_op),
            CRABS_ERR_INVALID_PARAM);
  release_handler_shell_op(versioned_withdrawn_op);

  // (3) A legacy-tombstone-looking body can't be misparsed as v2: taking the
  // honest legacy image and rewriting ONLY its leading tag byte into the
  // 0x10 discriminator sends it to the tagged route, where the byte that
  // follows (the legacy string16 length, 9) is not the dissolution tag —
  // refused, and never accepted either way.
  {
    uint8_t flipped[3 + (CRABS_MAX_USER_ID - 1) + 8 + CRABS_SIG_SIZE];
    memcpy(flipped, legacy_wire, legacy_wire_len);
    flipped[0] = (uint8_t)CRABS_DISSOLUTION_FORMAT_VERSION;
    operation_t* flipped_op = make_handler_shell_op(
        CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, flipped, legacy_wire_len);
    ASSERT_NE(flipped_op, nullptr);
    EXPECT_EQ(lineage_op_receive_dissolution(receiver, flipped_op),
              CRABS_ERR_INVALID_PARAM);
    release_handler_shell_op(flipped_op);
  }

  // (4) And the reverse: the honestly-signed tagged body can't be misparsed
  // as legacy — rewriting ONLY its version byte into the legacy tag 0x01
  // sends it to the legacy route, whose string16 reader (u16le) now sees the
  // tagged tag byte (0x01) as a length LSB and payload[2] as its MSB → an
  // over-long string refuses.
  {
    uint8_t flipped[CRABS_DISSOLUTION_WIRE_MAX];
    memcpy(flipped, tagged_wire, tagged_wire_len);
    flipped[0] = (uint8_t)LINEAGE_DISSOLVED;
    operation_t* flipped_op = make_handler_shell_op(
        CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, flipped, tagged_wire_len);
    ASSERT_NE(flipped_op, nullptr);
    EXPECT_EQ(lineage_op_receive_dissolution(receiver, flipped_op),
              CRABS_ERR_INVALID_PARAM);
    release_handler_shell_op(flipped_op);
  }
  EXPECT_FALSE(receiver->lineage_parent_dissolved);

  // (5) Both honest images deliver byte-exactly on their own families — the
  // legacy image on a fresh receiver, the tagged image on the pin receiver.
  state_t* legacy_receiver = state_create();
  ASSERT_NE(legacy_receiver, nullptr);
  bind_child_to_tagged_tip(legacy_receiver, ECDSA_SECP256K1,
                           harness.parent_key->public_key, 33, "parent-root",
                           "child-red");
  operation_t* legacy_delivery = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, legacy_wire, legacy_wire_len);
  ASSERT_NE(legacy_delivery, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(legacy_receiver, legacy_delivery),
            CRABS_SUCCESS);
  release_handler_shell_op(legacy_delivery);
  EXPECT_TRUE(legacy_receiver->lineage_parent_dissolved);

  operation_t* tagged_delivery = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, tagged_wire, tagged_wire_len);
  ASSERT_NE(tagged_delivery, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(receiver, tagged_delivery),
            CRABS_SUCCESS);
  release_handler_shell_op(tagged_delivery);
  EXPECT_TRUE(receiver->lineage_parent_dissolved);

  state_destroy(legacy_receiver);
  state_destroy(receiver);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Revocation timing: the custody payoff
// ============================================================

// Controllable machine clock (state_set_time_source + state_get_time_ms
// read through it) shared by every state in a test so issuance and expiry
// verification run on the SAME timeline.
static uint64_t g_test_clock_ms;
static crabs_physical_time_t test_clock_get_time(void* context) {
  (void)context;
  crabs_physical_time_t physical;
  physical.seconds = g_test_clock_ms / 1000;
  physical.nanos = (g_test_clock_ms % 1000) * 1000000ULL;
  physical.valid = true;
  return physical;
}
static bool test_clock_is_available(void* context) {
  (void)context;
  return true;
}
static crabs_time_source_ops_t g_test_clock_ops = {
  test_clock_get_time, test_clock_is_available, NULL
};

// A delegated blueprint whose child op "render" resolves ONLY through a
// parent endorsement: `@parent/role:writer`. The endorsement is AND-composed
// with the (empty) local remainder — this is the strongest v1 coupling.
static machine_blueprint_t* make_endorsed_delegated_blueprint(
    const char* child_id) {
  machine_blueprint_t* blueprint = machine_blueprint_create();
  EXPECT_NE(blueprint, nullptr);
  strncpy(blueprint->child_id, child_id, sizeof(blueprint->child_id) - 1);
  blueprint->trust_mode = LINEAGE_DELEGATED_COPY;
  strncpy(blueprint->bootstrap_admin, "child-admin",
          sizeof(blueprint->bootstrap_admin) - 1);
  blueprint->attestation_ttl_ms = 60000;
  EXPECT_EQ(blueprint_add_item(blueprint, "canvas", DATA_TYPE_REGISTER,
                               CRDT_LWW_REG), CRABS_SUCCESS);
  EXPECT_EQ(blueprint_add_policy(blueprint, "render",
                                 "@parent/role:writer"), CRABS_SUCCESS);
  dedup_spec_t dedup;
  memset(&dedup, 0, sizeof(dedup));
  dedup.type = DEDUP_NONE;
  EXPECT_EQ(blueprint_add_op_type_def(blueprint, "render", &dedup),
            CRABS_SUCCESS);
  EXPECT_EQ(lineage_blueprint_validate(blueprint), CRABS_SUCCESS);
  return blueprint;
}

TEST(TestLineage, DelegatedChildLosesEndorsementAfterAttestationExpiry) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  g_test_clock_ms = 1700000000000ULL;  // fixed test epoch T0
  state_set_time_source(parent, &g_test_clock_ops);

  machine_blueprint_t* blueprint =
      make_endorsed_delegated_blueprint("child-delegated");
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  state_set_time_source(&child->base_state, &g_test_clock_ops);
  register_child_render_handler(child);

  // The manifest ttl flows into the wrapper's expiry: expires = T0 + 60000.
  attestation_t attestation = {0};
  ASSERT_EQ(crabs_issue_attestation(parent, &attestation, "child-delegated",
                                    "child-admin", "role:writer",
                                    g_test_clock_ms), CRABS_SUCCESS);
  EXPECT_EQ(attestation.expires_at, g_test_clock_ms + 60000u);

  // Inside the window: the endorsement resolves and the op authorizes. The
  // child-admin's registered key is the parent's node public key, so the
  // parent keypair signs; the op carries the attestation AFTER signing (the
  // signing image excludes attestations — Task 7's established idiom).
  operation_t* op = operation_create("render");
  ASSERT_NE(op, nullptr);
  strncpy(op->signer_id, "child-admin", CRABS_MAX_USER_ID - 1);
  crabs_test_sign_op_with(child, harness.parent_key, op);
  attach_attestation(op, &attestation);
  EXPECT_EQ(state_machine_execute(&child->base_state, op), CRABS_SUCCESS);

  // Advance the machine clock one millisecond past expiry: SAME op,
  // SAME signature, SAME attestation — the endorsement no longer resolves.
  g_test_clock_ms += 60001;
  EXPECT_EQ(state_machine_execute(&child->base_state, op),
            CRABS_ERR_UNAUTHORIZED);

  // Re-issue on the advanced clock (a fresh, still-live window) — the
  // endorsement authorizes again.
  attestation_t renewed = {0};
  ASSERT_EQ(crabs_issue_attestation(parent, &renewed, "child-delegated",
                                    "child-admin", "role:writer",
                                    g_test_clock_ms), CRABS_SUCCESS);
  operation_t* op2 = operation_create("render");
  ASSERT_NE(op2, nullptr);
  strncpy(op2->signer_id, "child-admin", CRABS_MAX_USER_ID - 1);
  crabs_test_sign_op_with(child, harness.parent_key, op2);
  attach_attestation(op2, &renewed);
  EXPECT_EQ(state_machine_execute(&child->base_state, op2), CRABS_SUCCESS);

  operation_destroy(op);
  operation_destroy(op2);
  machine_blueprint_destroy(blueprint);
  attribute_machine_destroy(child);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, SharedRootChildStopsInstantlyOnParentRevoke) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;  // shared registry authority

  machine_blueprint_t* blueprint = make_valid_blueprint();  // custody:child-red
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  register_child_increment_handler(child);

  // No custodial attribute yet — denied.
  operation_t* denied = make_signed_increment_op(harness.am,
                                                 harness.alice_key, "alice");
  ASSERT_NE(denied, nullptr);
  EXPECT_EQ(state_machine_execute(&child->base_state, denied),
            CRABS_ERR_UNAUTHORIZED);

  // The parent grants (and then REVOKES) custody — no attestation is
  // involved anywhere: the shared registry is the single source of truth.
  ASSERT_EQ(attribute_machine_grant_role(harness.am, "alice", "custody",
                                         "child-red", "parent-root"),
            CRABS_SUCCESS);
  operation_t* granted = make_signed_increment_op(harness.am,
                                                  harness.alice_key, "alice");
  ASSERT_NE(granted, nullptr);
  EXPECT_EQ(state_machine_execute(&child->base_state, granted),
            CRABS_SUCCESS);

  ASSERT_EQ(attribute_machine_revoke_role(harness.am, "alice", "custody",
                                          "parent-root"), CRABS_SUCCESS);
  // SAME op, signed seconds earlier: denied IMMEDIATELY on revoke.
  EXPECT_EQ(state_machine_execute(&child->base_state, granted),
            CRABS_ERR_UNAUTHORIZED);

  operation_destroy(denied);
  operation_destroy(granted);
  machine_blueprint_destroy(blueprint);
  attribute_machine_destroy(child);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, DissolveVoidsEndorsementsImmediately) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  g_test_clock_ms = 1700000000000ULL;
  state_set_time_source(parent, &g_test_clock_ops);

  machine_blueprint_t* blueprint =
      make_endorsed_delegated_blueprint("child-delegated");
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  state_set_time_source(&child->base_state, &g_test_clock_ops);
  register_child_render_handler(child);

  attestation_t attestation = {0};
  ASSERT_EQ(crabs_issue_attestation(parent, &attestation, "child-delegated",
                                    "child-admin", "role:writer",
                                    g_test_clock_ms), CRABS_SUCCESS);
  operation_t* op = operation_create("render");
  ASSERT_NE(op, nullptr);
  strncpy(op->signer_id, "child-admin", CRABS_MAX_USER_ID - 1);
  crabs_test_sign_op_with(child, harness.parent_key, op);
  attach_attestation(op, &attestation);
  EXPECT_EQ(state_machine_execute(&child->base_state, op), CRABS_SUCCESS);

  // Dissolve THROUGH the handler: the child (resident in-process) is
  // severed, and the endorsement gate fails closed from that moment.
  operation_t* dissolve_op = operation_create(CRABS_LINEAGE_OP_DISSOLVE);
  ASSERT_NE(dissolve_op, nullptr);
  dissolve_op->payload = (uint8_t*)"child-delegated";
  dissolve_op->payload_size = (uint32_t)strlen("child-delegated");
  EXPECT_EQ(lineage_op_dissolve(parent, dissolve_op), CRABS_SUCCESS);
  EXPECT_TRUE(child->base_state.lineage_parent_dissolved);
  dissolve_op->payload = NULL;
  operation_destroy(dissolve_op);

  // A VALID, unexpired attestation (issued BEFORE the dissolve) still
  // cannot cross the severed lineage — dissolution voids endorsements
  // outright. New attestations cannot even be minted: the wrapper refuses a
  // non-ACTIVE lineage.
  attestation_t renewed = {0};
  EXPECT_EQ(crabs_issue_attestation(parent, &renewed, "child-delegated",
                                    "child-admin", "role:writer",
                                    g_test_clock_ms),
            CRABS_ERR_UNAUTHORIZED);
  operation_t* op2 = operation_create("render");
  ASSERT_NE(op2, nullptr);
  strncpy(op2->signer_id, "child-admin", CRABS_MAX_USER_ID - 1);
  crabs_test_sign_op_with(child, harness.parent_key, op2);
  attach_attestation(op2, &attestation);
  EXPECT_EQ(state_machine_execute(&child->base_state, op2),
            CRABS_ERR_UNAUTHORIZED);

  operation_destroy(op);
  operation_destroy(op2);
  machine_blueprint_destroy(blueprint);
  attribute_machine_destroy(child);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, RevokedChildCannotReceiveNewAttestations) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);

  // ACTIVE: the wrapper issues with the manifest ttl.
  g_test_clock_ms = 1700000000000ULL;
  attestation_t attestation = {0};
  ASSERT_EQ(crabs_issue_attestation(parent, &attestation, "child-red",
                                    "alice", "custody:child-red",
                                    g_test_clock_ms), CRABS_SUCCESS);
  EXPECT_STREQ(attestation.parent_id, "parent-root");
  EXPECT_EQ(attestation.expires_at, g_test_clock_ms + 60000u);

  // Unknown child.
  EXPECT_EQ(crabs_issue_attestation(parent, &attestation, "child-ghost",
                                    "alice", "custody:child-red",
                                    g_test_clock_ms),
            CRABS_ERR_RESOURCE_NOT_FOUND);

  // After the parent revokes the child's attestation authority, new
  // attestations are refused without dissolving the lineage.
  operation_t* revoke_op = operation_create(CRABS_LINEAGE_OP_REVOKE_ATTESTATION);
  ASSERT_NE(revoke_op, nullptr);
  revoke_op->payload = (uint8_t*)"child-red";
  revoke_op->payload_size = (uint32_t)strlen("child-red");
  EXPECT_EQ(lineage_op_revoke_attestation(parent, revoke_op), CRABS_SUCCESS);
  EXPECT_EQ(parent->children[0].status, LINEAGE_ATTESTATION_REVOKED);
  revoke_op->payload = NULL;
  operation_destroy(revoke_op);

  EXPECT_EQ(crabs_issue_attestation(parent, &attestation, "child-red",
                                    "alice", "custody:child-red",
                                    g_test_clock_ms),
            CRABS_ERR_UNAUTHORIZED);

  // The issued-before-revoke attestation still verifies inside its window —
  // revocation stops ISSUING, it does not forge-void what was signed.
  EXPECT_TRUE(attestation_verify(state_node_public_key(parent, nullptr),
                                 "child-red", &attestation, g_test_clock_ms));
  attestation_clear(&attestation);

  machine_blueprint_destroy(blueprint);
  attribute_machine_destroy(child);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Manifest entry accessor
// ============================================================

TEST(TestLineage, FindManifestEntryResolvesById) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);

  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);

  // Hit: the entry resolves by id and carries the mode the blueprint named.
  child_manifest_entry_t* entry =
      lineage_find_manifest_entry(parent, "child-red");
  ASSERT_NE(entry, nullptr);
  EXPECT_EQ(entry->mode, blueprint->trust_mode);
  EXPECT_STREQ(entry->child_id, "child-red");

  // Miss: an id absent from the manifest yields NULL, not garbage.
  EXPECT_EQ(lineage_find_manifest_entry(parent, "child-ghost"), nullptr);

  // Null-safe: a NULL state (and NULL id) returns NULL, no crash.
  EXPECT_EQ(lineage_find_manifest_entry(nullptr, "child-red"), nullptr);
  EXPECT_EQ(lineage_find_manifest_entry(parent, nullptr), nullptr);

  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Enum name helpers (single source for CLI / wasm / devtools)
// ============================================================

TEST(TestLineage, ModeNameCoversEveryEnumValue) {
  EXPECT_STREQ(lineage_mode_name(LINEAGE_SHARED_ROOT), "shared_root");
  EXPECT_STREQ(lineage_mode_name(LINEAGE_DELEGATED_COPY), "delegated_copy");
  EXPECT_STREQ(lineage_mode_name(LINEAGE_SOVEREIGN), "sovereign");
  EXPECT_STREQ(lineage_mode_name((lineage_trust_mode_e)0x42), "unknown");
}

TEST(TestLineage, StatusNameCoversEveryEnumValue) {
  EXPECT_STREQ(lineage_status_name(LINEAGE_ACTIVE), "active");
  EXPECT_STREQ(lineage_status_name(LINEAGE_DISSOLVED), "dissolved");
  EXPECT_STREQ(lineage_status_name(LINEAGE_WITHDRAWN), "withdrawn");
  EXPECT_STREQ(lineage_status_name(LINEAGE_ATTESTATION_REVOKED),
               "attestation_revoked");
  EXPECT_STREQ(lineage_status_name((lineage_status_e)0x2A), "unknown");
}

// ============================================================
// Parent key chain (A10-M6): rotate / accept / verify
// ============================================================
//
// The transition record's string16 names the PARENT machine (parent_id). The
// rotate API emits the rotating machine's lineage_self_id when set, else its
// v1 root identity (config.bootstrap_admin — the same string attestations
// carry and children persist as lineage_parent_id). Acceptance compares the
// field against the receiving machine's lineage_parent_id, so ONE record
// serves every child of that parent (replay across children is the feature;
// per-child idempotency comes from the version-forward-only + pk-already-
// known gates). The API-level fixtures below wire the rotating parent to
// "parent-red" and bind children to that id (spawn stamps the real chain in
// the v13 wire task).

typedef struct {
  state_t*         parent_state;   // rotating machine (signer), node key k1
  state_t*         child_state;    // bound child, chain [(1, k1.public)]
  ecdsa_keypair_t* k1;
  ecdsa_keypair_t* k2;
  ecdsa_keypair_t* foreign;
} keychain_harness_t;

// Build a bound child state with chain[0] = {CRABS_LINEAGE_KEY_VERSION_START,
// spawn_pin_public_key} by hand (spawn will stamp this at spawn time in the
// wire-format task; the API-level tests only need the chain shape). The
// child's parent_id ("parent-red") is what the rotate record names — the
// accept gate compares the record's string16 against lineage_parent_id.
static void keychain_bind_child(state_t* child_state,
                                const uint8_t spawn_pin_public_key[33]) {
  memcpy(child_state->lineage_parent_public_key, spawn_pin_public_key, 33);
  // Snapshot v20: scheme-tagged pin + chain entry [0].
  child_state->lineage_parent_key_scheme = ECDSA_SECP256K1;
  child_state->lineage_parent_public_key_len = 33;
  strncpy(child_state->lineage_parent_id, "parent-red",
          sizeof(child_state->lineage_parent_id) - 1);
  strncpy(child_state->lineage_self_id, "child-red",
          sizeof(child_state->lineage_self_id) - 1);
  child_state->lineage_parent_bound = true;
  child_state->lineage_key_chain = (lineage_key_chain_entry_t*)calloc(
      1, sizeof(lineage_key_chain_entry_t));
  ASSERT_NE(child_state->lineage_key_chain, nullptr);
  child_state->lineage_key_chain[0].key_version =
      CRABS_LINEAGE_KEY_VERSION_START;
  child_state->lineage_key_chain[0].sig_scheme = ECDSA_SECP256K1;
  child_state->lineage_key_chain[0].public_key_len = 33;
  memcpy(child_state->lineage_key_chain[0].public_key, spawn_pin_public_key,
         33);
  child_state->lineage_key_chain_count = 1;
}

static void keychain_harness_setup(keychain_harness_t* harness) {
  memset(harness, 0, sizeof(*harness));
  harness->k1 = crypto_ecdsa_generate();
  harness->k2 = crypto_ecdsa_generate();
  harness->foreign = crypto_ecdsa_generate();
  ASSERT_NE(harness->k1, nullptr);
  ASSERT_NE(harness->k2, nullptr);
  ASSERT_NE(harness->foreign, nullptr);

  harness->parent_state = state_create();
  ASSERT_NE(harness->parent_state, nullptr);
  ASSERT_EQ(state_set_node_key(harness->parent_state,
                               harness->k1->private_key,
                               harness->k1->public_key), CRABS_SUCCESS);
  // A root parent has no lineage_self_id, so the rotate record falls back to
  // its bootstrap_admin (the same id children persist as lineage_parent_id).
  strncpy(harness->parent_state->config.bootstrap_admin, "parent-red",
          sizeof(harness->parent_state->config.bootstrap_admin) - 1);

  harness->child_state = state_create();
  ASSERT_NE(harness->child_state, nullptr);
  keychain_bind_child(harness->child_state, harness->k1->public_key);
}

static void keychain_harness_destroy(keychain_harness_t* harness) {
  state_destroy(harness->parent_state);
  state_destroy(harness->child_state);
  crypto_ecdsa_keypair_destroy(harness->k1);
  crypto_ecdsa_keypair_destroy(harness->k2);
  crypto_ecdsa_keypair_destroy(harness->foreign);
}

// Hand-craft a key transition record (wire image: canonical body + a
// signature over the body made with signing_private_key). Lets the rejection
// tests produce structurally valid-but-wrong records the rotate API could
// never emit (bad version continuity, wrong parent_id, forged signer).
// created_at is written as 0 — the accept gates never read it.
static size_t keychain_make_record(uint64_t new_key_version,
                                   const uint8_t new_public_key[33],
                                   const uint8_t old_public_key[33],
                                   const char* parent_id,
                                   const uint8_t signing_private_key[32],
                                   uint8_t* out, size_t out_capacity) {
  size_t offset = 0;
  out[offset++] = 'P';
  out[offset++] = 'K';
  out[offset++] = 'T';
  for (int byte_index = 0; byte_index < 8; byte_index++) {
    out[offset + byte_index] = (uint8_t)(new_key_version >> (byte_index * 8));
  }
  offset += 8;
  memcpy(out + offset, new_public_key, 33);
  offset += 33;
  memcpy(out + offset, old_public_key, 33);
  offset += 33;
  uint16_t id_len = (uint16_t)strlen(parent_id);
  out[offset++] = (uint8_t)(id_len & 0xFF);
  out[offset++] = (uint8_t)(id_len >> 8);
  memcpy(out + offset, parent_id, id_len);
  offset += id_len;
  for (int byte_index = 0; byte_index < 8; byte_index++) {
    out[offset + byte_index] = 0;  // created_at = 0 (informational)
  }
  offset += 8;
  EXPECT_LE(offset + CRABS_SIG_SIZE, out_capacity);
  EXPECT_EQ(crypto_ecdsa_sign(signing_private_key, out, offset, out + offset),
            CRABS_SUCCESS);
  return offset + CRABS_SIG_SIZE;
}

TEST(TestLineage, KeyChainStateFieldsStartEmpty) {
  state_t* state = state_create();
  ASSERT_NE(state, nullptr);
  EXPECT_EQ(state->lineage_key_chain, nullptr);
  EXPECT_EQ(state->lineage_key_chain_count, 0u);
  EXPECT_EQ(state->lineage_key_version, 0u);
  EXPECT_EQ(state->lineage_last_key_transition, nullptr);
  EXPECT_EQ(state->lineage_last_key_transition_len, 0u);
  state_destroy(state);
}

TEST(TestLineage, KeyChainStateDestroyReleasesChainFields) {
  state_t* state = state_create();
  ASSERT_NE(state, nullptr);
  state->lineage_key_chain = (lineage_key_chain_entry_t*)calloc(
      2, sizeof(lineage_key_chain_entry_t));
  state->lineage_key_chain_count = 2;
  state->lineage_last_key_transition =
      (uint8_t*)calloc(1, LINEAGE_KEY_TRANSITION_WIRE_MAX);
  state->lineage_last_key_transition_len = 12;
  state_destroy(state);  // no leak / no crash
}

TEST(TestLineage, KeyChainRotateAppendsAndStashes) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(harness.parent_state,
                               harness.k2->private_key, harness.k2->public_key,
                               1700000000000ULL, &record, &record_len),
            CRABS_SUCCESS);
  ASSERT_NE(record, nullptr);
  ASSERT_GT(record_len, (size_t)CRABS_SIG_SIZE);
  EXPECT_LE(record_len, (size_t)LINEAGE_KEY_TRANSITION_WIRE_MAX);

  // Parent-side state: the version bumped past the (implicit) spawn
  // generation and the signed record is stashed for re-emission.
  EXPECT_EQ(harness.parent_state->lineage_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START + 1);
  ASSERT_EQ(harness.parent_state->lineage_last_key_transition_len,
            (uint32_t)record_len);
  ASSERT_NE(harness.parent_state->lineage_last_key_transition, nullptr);
  EXPECT_EQ(memcmp(harness.parent_state->lineage_last_key_transition, record,
                   record_len), 0);

  // The recorded old_pk is the pre-rotation node key, and the record's own
  // signature verifies under it over the record's body prefix.
  const size_t body_len = record_len - CRABS_SIG_SIZE;
  const uint8_t* old_pk = record + 3 + 8 + 33;
  EXPECT_EQ(memcmp(old_pk, harness.k1->public_key, 33), 0);
  EXPECT_TRUE(crypto_ecdsa_verify(old_pk, record, body_len,
                                  record + body_len));

  // Child accepts: the chain advances forward-only to versions {1, 2} and
  // entry [0] stays the spawn pin.
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(harness.child_state->lineage_key_chain_count, 2u);
  EXPECT_EQ(harness.child_state->lineage_key_chain[0].key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);
  EXPECT_EQ(memcmp(harness.child_state->lineage_key_chain[0].public_key,
                   harness.k1->public_key, 33), 0);
  EXPECT_EQ(harness.child_state->lineage_key_chain[1].key_version, 2u);
  EXPECT_EQ(memcmp(harness.child_state->lineage_key_chain[1].public_key,
                   harness.k2->public_key, 33), 0);

  free(record);
  keychain_harness_destroy(&harness);
}

// Replay-across-children: ONE record minted by the parent is honored by EVERY
// child bound to that parent_id. Per-child idempotency then refuses a second
// delivery of the SAME record (version-forward-only gate).
TEST(TestLineage, KeyChainRecordServesAllChildrenOfOneParent) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  // A second child bound to the SAME parent (same lineage_parent_id, same
  // spawn pin) — distinct lineage_self_id is irrelevant to the accept gate.
  state_t* second_child = state_create();
  ASSERT_NE(second_child, nullptr);
  keychain_bind_child(second_child, harness.k1->public_key);
  strncpy(second_child->lineage_self_id, "child-blue",
          sizeof(second_child->lineage_self_id) - 1);

  // The parent mints ONE record.
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(harness.parent_state,
                               harness.k2->private_key, harness.k2->public_key,
                               1700000000000ULL, &record, &record_len),
            CRABS_SUCCESS);

  // created_at is bound into the body (informational; never validated).
  const size_t body_len = record_len - CRABS_SIG_SIZE;
  uint64_t recorded_at = 0;
  for (int byte_index = 0; byte_index < 8; byte_index++) {
    recorded_at |= ((uint64_t)record[body_len - 8 + byte_index])
                   << (byte_index * 8);
  }
  EXPECT_EQ(recorded_at, 1700000000000ULL);

  // BOTH children accept the SAME record — this is the broadcast feature.
  ASSERT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(lineage_child_accept_key_transition(second_child, record,
                                                record_len),
            CRABS_SUCCESS);
  EXPECT_EQ(harness.child_state->lineage_key_chain_count, 2u);
  EXPECT_EQ(second_child->lineage_key_chain_count, 2u);

  // Re-acceptance on EITHER child is refused (per-child idempotency): the
  // version is no longer max+1 and the public key is already in the chain —
  // an exact replay of an accepted record is ALREADY_PERFORMED (A11-L5),
  // matching the dissolve/withdraw/tombstone re-delivery siblings.
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                record_len),
            CRABS_ERR_ALREADY_PERFORMED);
  EXPECT_EQ(lineage_child_accept_key_transition(second_child, record,
                                                record_len),
            CRABS_ERR_ALREADY_PERFORMED);
  EXPECT_EQ(harness.child_state->lineage_key_chain_count, 2u);
  EXPECT_EQ(second_child->lineage_key_chain_count, 2u);

  // A machine bound to a DIFFERENT parent refuses the record outright: its
  // lineage_parent_id fails the strcmp gate before any verification.
  state_t* foreign_child = state_create();
  ASSERT_NE(foreign_child, nullptr);
  memcpy(foreign_child->lineage_parent_public_key, harness.k1->public_key, 33);
  // Snapshot v20: scheme-tagged pin + chain entry [0].
  foreign_child->lineage_parent_key_scheme = ECDSA_SECP256K1;
  foreign_child->lineage_parent_public_key_len = 33;
  strncpy(foreign_child->lineage_parent_id, "someone-else",
          sizeof(foreign_child->lineage_parent_id) - 1);
  strncpy(foreign_child->lineage_self_id, "child-green",
          sizeof(foreign_child->lineage_self_id) - 1);
  foreign_child->lineage_parent_bound = true;
  foreign_child->lineage_key_chain = (lineage_key_chain_entry_t*)calloc(
      1, sizeof(lineage_key_chain_entry_t));
  ASSERT_NE(foreign_child->lineage_key_chain, nullptr);
  foreign_child->lineage_key_chain[0].key_version =
      CRABS_LINEAGE_KEY_VERSION_START;
  foreign_child->lineage_key_chain[0].sig_scheme = ECDSA_SECP256K1;
  foreign_child->lineage_key_chain[0].public_key_len = 33;
  memcpy(foreign_child->lineage_key_chain[0].public_key,
         harness.k1->public_key, 33);
  foreign_child->lineage_key_chain_count = 1;
  EXPECT_EQ(lineage_child_accept_key_transition(foreign_child, record,
                                                record_len),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(foreign_child->lineage_key_chain_count, 1u);

  free(record);
  state_destroy(foreign_child);
  state_destroy(second_child);
  keychain_harness_destroy(&harness);
}

// A spawned parent names its OWN lineage_self_id (NOT a child's, NOT its
// bootstrap_admin) in the transition record. Only children bound to that id
// accept; children who still carry the pre-spawn bootstrap id refuse.
TEST(TestLineage, KeyChainRotatePrefersLineageSelfIdOverBootstrap) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  // Mark the rotating machine as itself a spawned child upstream.
  strncpy(harness.parent_state->lineage_self_id, "self-red",
          sizeof(harness.parent_state->lineage_self_id) - 1);

  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(harness.parent_state,
                               harness.k2->private_key, harness.k2->public_key,
                               0, &record, &record_len),
            CRABS_SUCCESS);

  // A child bound to the SELF id accepts the record.
  state_t* bound_to_self = state_create();
  ASSERT_NE(bound_to_self, nullptr);
  memcpy(bound_to_self->lineage_parent_public_key, harness.k1->public_key, 33);
  // Snapshot v20: scheme-tagged pin + chain entry [0].
  bound_to_self->lineage_parent_key_scheme = ECDSA_SECP256K1;
  bound_to_self->lineage_parent_public_key_len = 33;
  strncpy(bound_to_self->lineage_parent_id, "self-red",
          sizeof(bound_to_self->lineage_parent_id) - 1);
  bound_to_self->lineage_parent_bound = true;
  bound_to_self->lineage_key_chain = (lineage_key_chain_entry_t*)calloc(
      1, sizeof(lineage_key_chain_entry_t));
  ASSERT_NE(bound_to_self->lineage_key_chain, nullptr);
  bound_to_self->lineage_key_chain[0].key_version =
      CRABS_LINEAGE_KEY_VERSION_START;
  bound_to_self->lineage_key_chain[0].sig_scheme = ECDSA_SECP256K1;
  bound_to_self->lineage_key_chain[0].public_key_len = 33;
  memcpy(bound_to_self->lineage_key_chain[0].public_key,
         harness.k1->public_key, 33);
  bound_to_self->lineage_key_chain_count = 1;
  EXPECT_EQ(lineage_child_accept_key_transition(bound_to_self, record,
                                                record_len),
            CRABS_SUCCESS);

  // The harness's default child (still bound to the bootstrap admin id
  // "parent-red") refuses — its lineage_parent_id no longer matches.
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                record_len),
            CRABS_ERR_INVALID_PARAM);

  free(record);
  state_destroy(bound_to_self);
  keychain_harness_destroy(&harness);
}

TEST(TestLineage, KeyChainRotateRefusesBadInputs) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  uint8_t* record = nullptr;
  size_t record_len = 0;
  EXPECT_EQ(lineage_key_rotate(nullptr, harness.k2->private_key,
                               harness.k2->public_key, 0, &record, &record_len),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_key_rotate(harness.parent_state, nullptr,
                               harness.k2->public_key, 0, &record, &record_len),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_key_rotate(harness.parent_state, harness.k2->private_key,
                               nullptr, 0, &record, &record_len),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_key_rotate(harness.parent_state, harness.k2->private_key,
                               harness.k2->public_key, 0, nullptr,
                               &record_len),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_key_rotate(harness.parent_state, harness.k2->private_key,
                               harness.k2->public_key, 0, &record, nullptr),
            CRABS_ERR_INVALID_PARAM);

  // A keyless machine cannot sign a transition.
  state_t* keyless = state_create();
  ASSERT_NE(keyless, nullptr);
  EXPECT_EQ(lineage_key_rotate(keyless, harness.k2->private_key,
                               harness.k2->public_key, 0, &record, &record_len),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  state_destroy(keyless);

  // private/public mismatch: recording a key the caller cannot wield would
  // brick later transitions, so rotate fails before any mutation.
  EXPECT_EQ(lineage_key_rotate(harness.parent_state, harness.k1->private_key,
                               harness.k2->public_key, 0, &record, &record_len),
            CRABS_ERR_INVALID_PARAM);
  // Rotating to the CURRENT key is not a rotation (forward-only).
  EXPECT_EQ(lineage_key_rotate(harness.parent_state, harness.k1->private_key,
                               harness.k1->public_key, 0, &record, &record_len),
            CRABS_ERR_INVALID_PARAM);

  // Every refusal above left the parent untouched.
  EXPECT_EQ(harness.parent_state->lineage_key_version, 0u);
  EXPECT_EQ(harness.parent_state->lineage_last_key_transition, nullptr);
  EXPECT_EQ(record, nullptr);
  keychain_harness_destroy(&harness);
}

// A11-5: rotating twice without installing the first rotation's key wedges
// every child's chain — the second record's old_pk is the still-installed
// ORIGINAL key while children who accepted the first record sit at tip=v2,
// and the tip-gate plus version-gap rejections are permanent in-band. rotate
// must REFUSE to mint a new transition while the previous rotation's key was
// never installed via state_set_node_key.
TEST(TestLineage, KeyChainRotateRefusesUninstalledPriorRotation) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  ecdsa_keypair_t* k3 = crypto_ecdsa_generate();
  ASSERT_NE(k3, nullptr);

  // Positive control B: a fresh parent's FIRST rotation is always allowed —
  // no prior transition exists yet, so no wedge is possible.
  state_t* fresh_parent = state_create();
  ASSERT_NE(fresh_parent, nullptr);
  ecdsa_keypair_t* fresh_key = crypto_ecdsa_generate();
  ASSERT_NE(fresh_key, nullptr);
  ASSERT_EQ(state_set_node_key(fresh_parent, fresh_key->private_key,
                               fresh_key->public_key),
            CRABS_SUCCESS);
  uint8_t* first_record = nullptr;
  size_t first_len = 0;
  EXPECT_EQ(lineage_key_rotate(fresh_parent, harness.k2->private_key,
                               harness.k2->public_key, 0, &first_record,
                               &first_len),
            CRABS_SUCCESS);
  free(first_record);
  crypto_ecdsa_keypair_destroy(fresh_key);
  state_destroy(fresh_parent);

  // Scenario 1: rotate K1 -> K2 succeeds, but the caller never installs K2.
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(harness.parent_state,
                               harness.k2->private_key, harness.k2->public_key,
                               1700000000000ULL, &record, &record_len),
            CRABS_SUCCESS);
  free(record);

  // A second rotation while K2 is uninstalled must be REFUSED — no version
  // bump, no stash swap, no output record.
  const uint64_t version_before = harness.parent_state->lineage_key_version;
  const uint8_t* stash_before =
      harness.parent_state->lineage_last_key_transition;
  const uint32_t stash_len_before =
      harness.parent_state->lineage_last_key_transition_len;
  record = nullptr;
  record_len = 0;
  EXPECT_EQ(lineage_key_rotate(harness.parent_state, k3->private_key,
                               k3->public_key, 1700000000001ULL, &record,
                               &record_len),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(harness.parent_state->lineage_key_version, version_before);
  EXPECT_EQ(harness.parent_state->lineage_last_key_transition, stash_before);
  EXPECT_EQ(harness.parent_state->lineage_last_key_transition_len,
            stash_len_before);
  EXPECT_EQ(record, nullptr);
  EXPECT_EQ(record_len, 0u);

  // Positive control A: installing the rotated key (the pairing the header
  // documents) un-gates the next rotation — the normal flow is unaffected.
  ASSERT_EQ(state_set_node_key(harness.parent_state, harness.k2->private_key,
                               harness.k2->public_key),
            CRABS_SUCCESS);
  EXPECT_EQ(lineage_key_rotate(harness.parent_state, k3->private_key,
                               k3->public_key, 1700000000002ULL, &record,
                               &record_len),
            CRABS_SUCCESS);
  EXPECT_EQ(harness.parent_state->lineage_key_version, version_before + 1);
  free(record);

  crypto_ecdsa_keypair_destroy(k3);
  keychain_harness_destroy(&harness);
}

TEST(TestLineage, KeyChainRollbackAndGapRejected) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  ecdsa_keypair_t* k3 = crypto_ecdsa_generate();
  ASSERT_NE(k3, nullptr);
  uint8_t record[LINEAGE_KEY_TRANSITION_WIRE_MAX];

  // Replay: the spawn pin's own generation is already the chain maximum.
  size_t replay_len = keychain_make_record(
      CRABS_LINEAGE_KEY_VERSION_START, k3->public_key,
      harness.k1->public_key, "parent-red", harness.k1->private_key,
      record, sizeof(record));
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                replay_len),
            CRABS_ERR_INVALID_PARAM);

  // Gap: version 3 when the chain maximum is 1 (versions must advance by
  // exactly one).
  size_t gap_len = keychain_make_record(3, k3->public_key,
                                        harness.k1->public_key, "parent-red",
                                        harness.k1->private_key,
                                        record, sizeof(record));
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                gap_len),
            CRABS_ERR_INVALID_PARAM);

  // Key already known: a fresh version naming an existing chain key.
  size_t known_len = keychain_make_record(2, harness.k1->public_key,
                                          harness.k1->public_key, "parent-red",
                                          harness.k1->private_key,
                                          record, sizeof(record));
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                known_len),
            CRABS_ERR_INVALID_PARAM);

  // Wrong parent: a record minted by parent P but DELIVERED to a machine
  // whose lineage_parent_id is "someone-else" — refused as targeting a
  // different parent identity.
  size_t wrong_parent_len = keychain_make_record(
      2, harness.k2->public_key, harness.k1->public_key, "someone-else",
      harness.k1->private_key, record, sizeof(record));
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                wrong_parent_len),
            CRABS_ERR_INVALID_PARAM);

  // Wrong tag.
  size_t bad_tag_len = keychain_make_record(
      2, harness.k2->public_key, harness.k1->public_key, "parent-red",
      harness.k1->private_key, record, sizeof(record));
  record[0] = 'X';
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                bad_tag_len),
            CRABS_ERR_INVALID_PARAM);
  record[0] = 'P';

  // Continuity proof: old_pk is not the chain tip (it matches no chain entry
  // at all), so it fails the tip gate before any signature work.
  size_t forged_len = keychain_make_record(
      2, harness.k2->public_key, harness.foreign->public_key, "parent-red",
      harness.foreign->private_key, record, sizeof(record));
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                forged_len),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);

  // A genuine record signed by the chain key is accepted — establishing that
  // the refusals above were about the record, not the machinery.
  size_t good_len = keychain_make_record(
      2, harness.k2->public_key, harness.k1->public_key, "parent-red",
      harness.k1->private_key, record, sizeof(record));
  ASSERT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                good_len),
            CRABS_SUCCESS);
  ASSERT_EQ(harness.child_state->lineage_key_chain_count, 2u);

  // Re-delivery of the same record is an exact replay: version 2 == max now
  // and new_pk matches the accepted entry — answered ALREADY_PERFORMED
  // (A11-L5), unlike the rollback/gap cases above whose records are distinct.
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                good_len),
            CRABS_ERR_ALREADY_PERFORMED);
  // A rollback to the same version with a DIFFERENT key is still a plain
  // invalid record, not an idempotent replay.
  ecdsa_keypair_t* k4 = crypto_ecdsa_generate();
  ASSERT_NE(k4, nullptr);
  size_t fork_len = keychain_make_record(2, k4->public_key,
                                         harness.k1->public_key, "parent-red",
                                         harness.k1->private_key,
                                         record, sizeof(record));
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                fork_len),
            CRABS_ERR_INVALID_PARAM);
  crypto_ecdsa_keypair_destroy(k4);

  crypto_ecdsa_keypair_destroy(k3);
  keychain_harness_destroy(&harness);
}

// Continuity-proof forgery path: the record's old_pk field names the chain
// TIP (k1.public — the tip gate passes), but the signature was made by a
// foreign/never-registered private key. Verification against the pinned
// k1.public fails, refusing the record with CRABS_ERR_CRYPTOGRAPHIC_ERROR
// and leaving the chain byte-identical.
// (The sibling cases — old_pk is not the tip:
// KeyChainRollbackAndGapRejected exercises a never-chained key,
// KeyChainTipOnlyTransitionAccepted exercises a RETIRED chain key; this one
// isolates the verify-under-known-tip failure.)
TEST(TestLineage, KeyChainForgedSignatureUnderKnownOldKey) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  uint8_t record[LINEAGE_KEY_TRANSITION_WIRE_MAX];
  size_t forged_len = keychain_make_record(
      2, harness.k2->public_key, harness.k1->public_key, "parent-red",
      harness.foreign->private_key, record, sizeof(record));

  // Snapshot the chain so the refusal can be proven to be mutation-free.
  const uint32_t chain_count_before =
      harness.child_state->lineage_key_chain_count;
  ASSERT_EQ(chain_count_before, 1u);
  lineage_key_chain_entry_t chain_before[CRABS_MAX_LINEAGE_KEY_CHAIN];
  memcpy(chain_before, harness.child_state->lineage_key_chain,
         chain_count_before * sizeof(lineage_key_chain_entry_t));

  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                forged_len),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);

  EXPECT_EQ(harness.child_state->lineage_key_chain_count, chain_count_before);
  EXPECT_EQ(memcmp(harness.child_state->lineage_key_chain, chain_before,
                   chain_count_before * sizeof(lineage_key_chain_entry_t)),
            0);

  keychain_harness_destroy(&harness);
}

// Tip-only admission: a transition's old_pk must be the chain TIP — a record
// signed by a RETIRED (but still chained) key must NOT advance the chain,
// even when its signature is perfectly valid. Chain [(1,k1),(2,k2)]: the
// record retiring k1 is refused; the record retiring k2 (the tip) succeeds.
TEST(TestLineage, KeyChainTipOnlyTransitionAccepted) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  // Advance the child to chain [(1,k1),(2,k2)] via a legitimate rotation.
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(harness.parent_state,
                               harness.k2->private_key, harness.k2->public_key,
                               0, &record, &record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(harness.child_state->lineage_key_chain_count, 2u);
  free(record);

  ecdsa_keypair_t* k3 = crypto_ecdsa_generate();
  ASSERT_NE(k3, nullptr);

  // Snapshot the chain so the refusal can be proven mutation-free.
  lineage_key_chain_entry_t chain_before[CRABS_MAX_LINEAGE_KEY_CHAIN];
  memcpy(chain_before, harness.child_state->lineage_key_chain,
         2 * sizeof(lineage_key_chain_entry_t));

  // A compromised RETIRED key: old_pk = k1, signed VALIDLY by k1's private
  // half, correct version continuity (3) and a fresh new_pk — still refused.
  uint8_t forged[LINEAGE_KEY_TRANSITION_WIRE_MAX];
  size_t forged_len = keychain_make_record(
      3, k3->public_key, harness.k1->public_key, "parent-red",
      harness.k1->private_key, forged, sizeof(forged));
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, forged,
                                                forged_len),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  EXPECT_EQ(harness.child_state->lineage_key_chain_count, 2u);
  EXPECT_EQ(memcmp(harness.child_state->lineage_key_chain, chain_before,
                   2 * sizeof(lineage_key_chain_entry_t)), 0);

  // The tip key (k2) may still advance the chain.
  size_t tip_len = keychain_make_record(
      3, k3->public_key, harness.k2->public_key, "parent-red",
      harness.k2->private_key, forged, sizeof(forged));
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, forged,
                                                tip_len),
            CRABS_SUCCESS);
  ASSERT_EQ(harness.child_state->lineage_key_chain_count, 3u);
  EXPECT_EQ(harness.child_state->lineage_key_chain[2].key_version, 3u);
  EXPECT_EQ(memcmp(harness.child_state->lineage_key_chain[2].public_key,
                   k3->public_key, 33), 0);

  crypto_ecdsa_keypair_destroy(k3);
  keychain_harness_destroy(&harness);
}

TEST(TestLineage, KeyChainAcceptRefusesUnboundOrDissolvedChild) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  uint8_t record[LINEAGE_KEY_TRANSITION_WIRE_MAX];
  size_t record_len = keychain_make_record(
      2, harness.k2->public_key, harness.k1->public_key, "parent-red",
      harness.k1->private_key, record, sizeof(record));

  // Unbound: no chain exists to advance.
  state_t* unbound = state_create();
  ASSERT_NE(unbound, nullptr);
  EXPECT_EQ(lineage_child_accept_key_transition(unbound, record, record_len),
            CRABS_ERR_UNAUTHORIZED);
  state_destroy(unbound);

  // Dissolved: the lineage is severed — no new parent key may rotate in.
  harness.child_state->lineage_parent_dissolved = true;
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                record_len),
            CRABS_ERR_UNAUTHORIZED);
  harness.child_state->lineage_parent_dissolved = false;

  // Malformed sizes and NULLs refuse without touching the chain.
  EXPECT_EQ(lineage_child_accept_key_transition(nullptr, record, record_len),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, nullptr,
                                                record_len),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                16),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_child_accept_key_transition(
                harness.child_state, record,
                LINEAGE_KEY_TRANSITION_WIRE_MAX + 1),
            CRABS_ERR_INVALID_PARAM);
  ASSERT_EQ(harness.child_state->lineage_key_chain_count, 1u);

  keychain_harness_destroy(&harness);
}

TEST(TestLineage, KeyChainCapacityRefusesNinthEntry) {
  state_t* parent = state_create();
  ASSERT_NE(parent, nullptr);
  state_t* child = state_create();
  ASSERT_NE(child, nullptr);

  ecdsa_keypair_t* keys[CRABS_MAX_LINEAGE_KEY_CHAIN + 1] = {nullptr};
  for (size_t key_index = 0;
       key_index <= (size_t)CRABS_MAX_LINEAGE_KEY_CHAIN; key_index++) {
    keys[key_index] = crypto_ecdsa_generate();
    ASSERT_NE(keys[key_index], nullptr);
  }

  // chain[0] = the spawn pin under k1.
  ASSERT_EQ(state_set_node_key(parent, keys[0]->private_key,
                             keys[0]->public_key), CRABS_SUCCESS);
  strncpy(parent->config.bootstrap_admin, "parent-red",
          sizeof(parent->config.bootstrap_admin) - 1);
  keychain_bind_child(child, keys[0]->public_key);

  // Rotations 1..7 fill the chain to its cap (entries: k1..k8).
  for (size_t rotation = 1; rotation < (size_t)CRABS_MAX_LINEAGE_KEY_CHAIN;
       rotation++) {
    uint8_t* record = nullptr;
    size_t record_len = 0;
    ASSERT_EQ(lineage_key_rotate(parent, keys[rotation]->private_key,
                                 keys[rotation]->public_key, 0, &record,
                                 &record_len),
              CRABS_SUCCESS) << rotation;
    ASSERT_EQ(lineage_child_accept_key_transition(child, record, record_len),
              CRABS_SUCCESS) << rotation;
    free(record);
    // Rotate never installs the new key — the caller pairs it (mirrors the
    // documented caller contract).
    ASSERT_EQ(state_set_node_key(parent, keys[rotation]->private_key,
                                 keys[rotation]->public_key), CRABS_SUCCESS);
  }
  ASSERT_EQ(child->lineage_key_chain_count,
            (uint32_t)CRABS_MAX_LINEAGE_KEY_CHAIN);
  EXPECT_EQ(parent->lineage_key_version,
            (uint64_t)CRABS_MAX_LINEAGE_KEY_CHAIN);

  // The 8th rotation (a 9th chain entry) overflows the bounded history — the
  // child refuses rather than truncating the spawn pin. keys[8] has never
  // entered the chain, so the record itself is otherwise fully valid.
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(parent,
                               keys[CRABS_MAX_LINEAGE_KEY_CHAIN]->private_key,
                               keys[CRABS_MAX_LINEAGE_KEY_CHAIN]->public_key,
                               0, &record, &record_len),
            CRABS_SUCCESS);
  EXPECT_EQ(lineage_child_accept_key_transition(child, record, record_len),
            CRABS_ERR_OOM);

  // The refusal mutated nothing: the chain still ends at k8 / version 8.
  EXPECT_EQ(child->lineage_key_chain_count,
            (uint32_t)CRABS_MAX_LINEAGE_KEY_CHAIN);
  EXPECT_EQ(child->lineage_key_chain[CRABS_MAX_LINEAGE_KEY_CHAIN - 1]
                .key_version,
            (uint64_t)CRABS_MAX_LINEAGE_KEY_CHAIN);
  EXPECT_EQ(memcmp(child->lineage_key_chain[CRABS_MAX_LINEAGE_KEY_CHAIN - 1]
                       .public_key,
                   keys[CRABS_MAX_LINEAGE_KEY_CHAIN - 1]->public_key, 33), 0);

  free(record);
  for (size_t key_index = 0;
       key_index <= (size_t)CRABS_MAX_LINEAGE_KEY_CHAIN; key_index++) {
    crypto_ecdsa_keypair_destroy(keys[key_index]);
  }
  state_destroy(child);
  state_destroy(parent);
}

// Regression for audit A11-L2: the canonical key-transition body writer's
// trailing created_at write must be cap-checked — an undersized buffer must
// yield a 0 refusal, not an out-of-bounds write. The writer is static; the
// test shim (test_lineage_body_writer.c) recompiles lineage.c into the test
// binary so this test can construct the call directly. A one-character
// parent_id with cap == BODY_MIN: the string16 fits (offset 77 -> 80) but the
// 8-byte created_at would land one byte past the buffer — the old code wrote
// it anyway and returned 88 (> cap); the fixed code refuses with 0. (An empty
// parent_id at cap == BODY_MIN lands EXACTLY on the boundary, so it does not
// exercise the gap.)
TEST(TestLineage, KeyTransitionBodyWriterRefusesUndersizedCap) {
  uint8_t new_pk[33] = {0};
  uint8_t old_pk[33] = {0};
  uint8_t out[LINEAGE_KEY_TRANSITION_BODY_MIN] = {0};
  size_t written = crabs_test_lineage_key_transition_write_body(
      CRABS_LINEAGE_KEY_VERSION_START + 1, new_pk, old_pk, "x", 0, out,
      sizeof(out));
  EXPECT_EQ(written, 0u);
}

// Regression for audit A11-L3: the body writer bounds its parent_id length
// read at CRABS_MAX_USER_ID and fails closed when the field has no NUL inside
// that window (deserialized states are always terminated; a hand-built state
// could violate it, and the old strlen would read past the fixed field).
TEST(TestLineage, KeyTransitionBodyWriterRefusesUnterminatedParentId) {
  uint8_t new_pk[33] = {0};
  uint8_t old_pk[33] = {0};
  uint8_t out[LINEAGE_KEY_TRANSITION_BODY_MAX] = {0};
  char unterminated[CRABS_MAX_USER_ID];
  memset(unterminated, 'a', sizeof(unterminated));
  size_t written = crabs_test_lineage_key_transition_write_body(
      CRABS_LINEAGE_KEY_VERSION_START + 1, new_pk, old_pk, unterminated, 0,
      out, sizeof(out));
  EXPECT_EQ(written, 0u);
}

// NOTE: the any-chain-key verifier `lineage_verify_by_parent_key` was
// REMOVED with the A11-4 key-stamp change — verification of attestations
// and tombstones is TIP-ONLY (the stamped parent_key_version must equal the
// chain tip's key_version). The replacement semantics are tested by
// AttestationKeyStampBindsVerificationToTip /
// AttestationRetiredKeyVerifiesNothing / TombstoneKeyStampTipOnly below.


// ============================================================
// __parent_key_update__: the op pipeline path into the key chain (A10-M6)
// ============================================================

// Deliver a key transition record to a child machine through its own auth
// pipeline: the signer is the child's genesis admin "child-admin" — registered
// at spawn with the parent's PRE-rotation node public key, so the ORIGINAL
// parent keypair carries the op — under the installer's "role:admin" policy.
// Carriage (the op signature) and content (the parent-signed record inside)
// are the same two independent proofs as __receive_dissolution__.
static crabs_error_e deliver_key_update(attribute_machine_t* child,
                                        ecdsa_keypair_t* carrier_key,
                                        const uint8_t* record,
                                        size_t record_len) {
  operation_t* op = make_signed_lineage_op(child, carrier_key, "child-admin",
                                           CRABS_LINEAGE_OP_PARENT_KEY_UPDATE,
                                           record, record_len);
  EXPECT_NE(op, nullptr);
  if (op == NULL) return CRABS_ERR_INVALID_PARAM;
  crabs_error_e status = state_machine_execute(&child->base_state, op);
  operation_destroy(op);
  return status;
}

TEST(TestLineage, ParentKeyUpdateEndToEnd) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  // Two resident delegated children: spawn stamps each chain at
  // [(CRABS_LINEAGE_KEY_VERSION_START, parent node key)] alongside the
  // lineage_parent_public_key pin.
  machine_blueprint_t* red_blueprint =
      make_fresh_authority_blueprint("child-red", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(red_blueprint, nullptr);
  attribute_machine_t* child_red = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, red_blueprint, &child_red),
            CRABS_SUCCESS);
  machine_blueprint_t* blue_blueprint =
      make_fresh_authority_blueprint("child-blue", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(blue_blueprint, nullptr);
  attribute_machine_t* child_blue = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blue_blueprint, &child_blue),
            CRABS_SUCCESS);
  attribute_machine_t* children[2] = {child_red, child_blue};
  for (int child_index = 0; child_index < 2; child_index++) {
    state_t* child_state = &children[child_index]->base_state;
    lineage_install(child_state);
    ASSERT_EQ(child_state->lineage_key_chain_count, 1u);
    EXPECT_EQ(child_state->lineage_key_chain[0].key_version,
              (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);
    EXPECT_EQ(memcmp(child_state->lineage_key_chain[0].public_key,
                     harness.parent_key->public_key, 33), 0);
  }

  // Parent rotates k1 -> k2: the record is signed by k1 and stashed for
  // re-emission; k2 becomes the parent's live node key.
  ecdsa_keypair_t* k2 = crypto_ecdsa_generate();
  ASSERT_NE(k2, nullptr);
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(parent, k2->private_key, k2->public_key,
                               1700000000000ULL, &record, &record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key(parent, k2->private_key, k2->public_key),
            CRABS_SUCCESS);
  EXPECT_EQ(parent->lineage_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START + 1);

  // Capture the first child's change event for the update op.
  static crabs_change_event_t captured_events[4];
  static uint32_t captured_event_count;
  captured_event_count = 0;
  state_set_change_hook(&child_red->base_state,
                        [](state_t*, const crabs_change_event_t* event,
                           void*) {
    if (event->kind != CRABS_CHANGE_LINEAGE) return;
    if (captured_event_count < 4) {
      captured_events[captured_event_count++] = *event;
    }
  }, nullptr);

  // ONE record (bound to the parent_id, not a child) serves BOTH children —
  // delivered through each child's own op pipeline.
  for (int child_index = 0; child_index < 2; child_index++) {
    EXPECT_EQ(deliver_key_update(children[child_index], harness.parent_key,
                                 record, record_len),
              CRABS_SUCCESS);
    state_t* child_state = &children[child_index]->base_state;
    ASSERT_EQ(child_state->lineage_key_chain_count, 2u);
    EXPECT_EQ(child_state->lineage_key_chain[0].key_version,
              (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);
    EXPECT_EQ(memcmp(child_state->lineage_key_chain[0].public_key,
                     harness.parent_key->public_key, 33), 0);
    EXPECT_EQ(child_state->lineage_key_chain[1].key_version,
              (uint64_t)CRABS_LINEAGE_KEY_VERSION_START + 1);
    EXPECT_EQ(memcmp(child_state->lineage_key_chain[1].public_key,
                     k2->public_key, 33), 0);
  }

  // Change event: lineage kind, the update op type, attributed to the op,
  // targeting THIS machine (the __receive_dissolution__ precedent for
  // child-side ops names the mutated machine) — the preview carries that the
  // PARENT's key was accepted.
  ASSERT_EQ(captured_event_count, 1u);
  EXPECT_EQ(captured_events[0].kind, CRABS_CHANGE_LINEAGE);
  EXPECT_STREQ(captured_events[0].type, "__parent_key_update__");
  EXPECT_STREQ(captured_events[0].target, "child-red");
  EXPECT_STREQ(captured_events[0].preview, "parent key accepted");
  EXPECT_EQ(captured_events[0].result, CRABS_SUCCESS);

  free(record);
  crypto_ecdsa_keypair_destroy(k2);
  attribute_machine_destroy(child_red);
  attribute_machine_destroy(child_blue);
  machine_blueprint_destroy(red_blueprint);
  machine_blueprint_destroy(blue_blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, ParentKeyUpdateNewKeyEndorsementSatisfies) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  g_test_clock_ms = 1700000000000ULL;  // fixed test epoch T0
  state_set_time_source(parent, &g_test_clock_ops);

  machine_blueprint_t* blueprint =
      make_endorsed_delegated_blueprint("child-delegated");
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  state_set_time_source(&child->base_state, &g_test_clock_ops);
  register_child_render_handler(child);
  lineage_install(&child->base_state);

  // Rotate k1 -> k2 BEFORE the child learns of it: the parent's issuances
  // are now k2-signed while the child still holds only the spawn pin.
  ecdsa_keypair_t* k2 = crypto_ecdsa_generate();
  ASSERT_NE(k2, nullptr);
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(parent, k2->private_key, k2->public_key,
                               g_test_clock_ms, &record, &record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key(parent, k2->private_key, k2->public_key),
            CRABS_SUCCESS);

  // Endorsement attestation signed with k2 (the parent's CURRENT node key).
  attestation_t attestation = {0};
  ASSERT_EQ(crabs_issue_attestation(parent, &attestation, "child-delegated",
                                    "child-admin", "role:writer",
                                    g_test_clock_ms), CRABS_SUCCESS);

  // The child-admin carries the endorsed op; its registry key is the
  // pre-rotation parent public key, so the ORIGINAL parent keypair signs
  // (the attestation attaches AFTER signing — the signing image excludes
  // attestations, per the established idiom).
  operation_t* op = operation_create("render");
  ASSERT_NE(op, nullptr);
  strncpy(op->signer_id, "child-admin", CRABS_MAX_USER_ID - 1);
  crabs_test_sign_op_with(child, harness.parent_key, op);
  attach_attestation(op, &attestation);

  // Before the update: k2 is not an accepted parent key — the endorsement
  // fails closed even though the attestation is honestly signed.
  EXPECT_EQ(state_machine_execute(&child->base_state, op),
            CRABS_ERR_UNAUTHORIZED);
  operation_destroy(op);

  // Deliver the transition through the pipeline.
  ASSERT_EQ(deliver_key_update(child, harness.parent_key, record, record_len),
            CRABS_SUCCESS);

  // The SAME signer, SAME k2-signed attestation now authorizes via the
  // chain. (A fresh op shell — lamport monotonicity refuses a literal
  // re-execution, unrelated to the endorsement gate.) The first op's destroy
  // released the moved signature block, so the identical attestation is
  // re-issued for the second carrying op.
  ASSERT_EQ(crabs_issue_attestation(parent, &attestation, "child-delegated",
                                    "child-admin", "role:writer",
                                    g_test_clock_ms), CRABS_SUCCESS);
  operation_t* op2 = operation_create("render");
  ASSERT_NE(op2, nullptr);
  strncpy(op2->signer_id, "child-admin", CRABS_MAX_USER_ID - 1);
  crabs_test_sign_op_with(child, harness.parent_key, op2);
  attach_attestation(op2, &attestation);
  EXPECT_EQ(state_machine_execute(&child->base_state, op2), CRABS_SUCCESS);

  operation_destroy(op2);
  free(record);
  crypto_ecdsa_keypair_destroy(k2);
  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(TestLineage, ParentKeyUpdateRejectsTamperedRecord) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  machine_blueprint_t* blueprint =
      make_fresh_authority_blueprint("child-red", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  lineage_install(&child->base_state);

  ecdsa_keypair_t* k2 = crypto_ecdsa_generate();
  ASSERT_NE(k2, nullptr);
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(parent, k2->private_key, k2->public_key,
                               1700000000000ULL, &record, &record_len),
            CRABS_SUCCESS);

  // Tamper INSIDE the signed body (created_at — informational, so every
  // structural gate still parses and the failure is pure signature
  // verification): the handler surfaces the accept gate's cryptographic
  // refusal and the chain is untouched.
  const size_t body_len = record_len - CRABS_SIG_SIZE;
  uint8_t tampered[LINEAGE_KEY_TRANSITION_WIRE_MAX];
  memcpy(tampered, record, record_len);
  tampered[body_len - 1] ^= 0xFF;
  EXPECT_EQ(deliver_key_update(child, harness.parent_key, tampered,
                               record_len),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  EXPECT_EQ(child->base_state.lineage_key_chain_count, 1u);
  EXPECT_EQ(memcmp(child->base_state.lineage_key_chain[0].public_key,
                   harness.parent_key->public_key, 33), 0);

  // Tampering the trailing signature fails closed the same way.
  memcpy(tampered, record, record_len);
  tampered[record_len - 1] ^= 0x01;
  EXPECT_EQ(deliver_key_update(child, harness.parent_key, tampered,
                               record_len),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  EXPECT_EQ(child->base_state.lineage_key_chain_count, 1u);

  free(record);
  crypto_ecdsa_keypair_destroy(k2);
  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Genesis provenance verification (A10-L1)
// ============================================================
//
// lineage_spawn_machine signs the child's canonical unkeyed genesis
// serialization with the parent's node key and persists the blob's SHA-256
// (genesis_snapshot_hash) plus the signature (genesis_attestation_signature)
// in the manifest, but NOT the blob itself. Because crypto_ecdsa_sign signs
// SHA-256(body) directly as the 32-byte ECDSA digest, the stored hash IS the
// digest, so lineage_verify_child_provenance can fully check the manifest:
// the signature must verify under the parent's current node public key over
// digest genesis_snapshot_hash.

TEST(GenesisProvenance, VerifiesFreshSpawnSuccess) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  // Shared-root spawn.
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);
  EXPECT_EQ(lineage_verify_child_provenance(parent, "child-red"),
            CRABS_SUCCESS);

  // Delegated spawn: provenance is digest-bound, so the fresh random
  // authority minted here changes nothing about verifiability.
  machine_blueprint_t* delegated_blueprint =
      make_fresh_authority_blueprint("child-del", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(delegated_blueprint, nullptr);
  attribute_machine_t* delegated_child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, delegated_blueprint,
                                  &delegated_child),
            CRABS_SUCCESS);
  ASSERT_NE(delegated_child, nullptr);
  EXPECT_EQ(lineage_verify_child_provenance(parent, "child-del"),
            CRABS_SUCCESS);

  attribute_machine_destroy(delegated_child);
  attribute_machine_destroy(child);
  machine_blueprint_destroy(delegated_blueprint);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(GenesisProvenance, FailsOnTamperedManifest) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);

  child_manifest_entry_t* manifest_entry =
      lineage_find_manifest_entry(parent, "child-red");
  ASSERT_NE(manifest_entry, nullptr);
  const uint8_t original_hash_byte = manifest_entry->genesis_snapshot_hash[0];
  const uint8_t original_sig_byte =
      manifest_entry->genesis_attestation_signature[CRABS_SIG_SIZE - 1];

  // A corrupted stored hash no longer matches the digest the signature
  // covers → cryptographic failure.
  manifest_entry->genesis_snapshot_hash[0] ^= 0xFF;
  EXPECT_EQ(lineage_verify_child_provenance(parent, "child-red"),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  manifest_entry->genesis_snapshot_hash[0] = original_hash_byte;
  EXPECT_EQ(lineage_verify_child_provenance(parent, "child-red"),
            CRABS_SUCCESS);

  // A corrupted attestation signature fails the same way.
  manifest_entry->genesis_attestation_signature[CRABS_SIG_SIZE - 1] ^= 0xFF;
  EXPECT_EQ(lineage_verify_child_provenance(parent, "child-red"),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  manifest_entry->genesis_attestation_signature[CRABS_SIG_SIZE - 1] =
      original_sig_byte;
  EXPECT_EQ(lineage_verify_child_provenance(parent, "child-red"),
            CRABS_SUCCESS);

  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

TEST(GenesisProvenance, UnknownChildNotFound) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  ASSERT_NE(child, nullptr);

  // An id no manifest entry carries is a lookup miss, not a proof failure.
  EXPECT_EQ(lineage_verify_child_provenance(parent, "no-such-child"),
            CRABS_ERR_RESOURCE_NOT_FOUND);

  // Bad inputs fail at the gate.
  EXPECT_EQ(lineage_verify_child_provenance(NULL, "child-red"),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(lineage_verify_child_provenance(parent, NULL),
            CRABS_ERR_INVALID_PARAM);

  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Snapshot v21: PQ genesis signatures (spawn gate lift)
// ============================================================
//
// Snapshot v21 lifts the secp-only spawn gate: a P-384 / ML-DSA-65 parent
// signs the child's genesis with its OWN identity — crypto_dispatch_sign
// over the 32-byte genesis hash value for the non-secp schemes (the secp
// legacy digest contract stays byte-identical), so provenance verifies with
// only the manifest entry in hand. The tagged slot round-trips through the
// v21 state wire and re-verifies after a reload.

// Full PQ spawn lifecycle for one scheme: shared-root AND delegated spawns
// succeed, the manifest entry carries the scheme-tagged genesis signature,
// provenance verifies pre- and post-reload, tamper refuses, and a foreign
// key of the same scheme (or any key of a different scheme) never verifies.
static void run_pq_spawn_genesis_e2e(signature_scheme_e scheme,
                                     const char* scheme_label) {
  // PQ parent machine, wired the way real machines build: create_ex
  // registers the genesis admin against the scheme-tagged identity, the
  // node identity is installed on the embedded state.
  uint8_t private_key[CRABS_MAX_SECRET_KEY];
  uint8_t public_key[CRABS_MAX_PUBLIC_KEY];
  uint32_t private_key_len = 0;
  uint32_t public_key_len = 0;
  ASSERT_EQ(crypto_dispatch_keygen(scheme, public_key, sizeof(public_key),
                                   &public_key_len, private_key,
                                   sizeof(private_key), &private_key_len),
            CRABS_SUCCESS) << scheme_label;
  attribute_machine_t* am = attribute_machine_create_ex(
      "parent-pq", scheme, public_key, public_key_len);
  ASSERT_NE(am, nullptr) << scheme_label;
  state_t* parent = &am->base_state;
  ASSERT_EQ(state_set_node_key_ex(parent, scheme, private_key, private_key_len,
                                  public_key, public_key_len),
            CRABS_SUCCESS) << scheme_label;
  parent->attr_machine = am;

  // Shared-root spawn: the manifest entry carries the tagged genesis slot.
  machine_blueprint_t* blueprint = make_valid_blueprint();
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS)
      << scheme_label;
  ASSERT_NE(child, nullptr);

  const child_manifest_entry_t* manifest_entry =
      lineage_find_manifest_entry(parent, "child-red");
  ASSERT_NE(manifest_entry, nullptr) << scheme_label;
  EXPECT_EQ(manifest_entry->genesis_attestation_sig_scheme, (uint8_t)scheme)
      << scheme_label;
  EXPECT_EQ(manifest_entry->genesis_attestation_signature_len,
            crypto_dispatch_signature_size(scheme)) << scheme_label;
  EXPECT_EQ(lineage_verify_child_provenance(parent, "child-red"),
            CRABS_SUCCESS) << scheme_label;

  // Delegated spawn: the genesis admin is the PQ parent key through the
  // scheme-generic constructor, and the genesis blob (fresh authority) is
  // still verifiable from the manifest.
  machine_blueprint_t* delegated_blueprint =
      make_fresh_authority_blueprint("child-pq-del", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(delegated_blueprint, nullptr);
  attribute_machine_t* delegated_child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, delegated_blueprint,
                                  &delegated_child), CRABS_SUCCESS)
      << scheme_label;
  ASSERT_NE(delegated_child, nullptr);
  const child_manifest_entry_t* delegated_entry =
      lineage_find_manifest_entry(parent, "child-pq-del");
  ASSERT_NE(delegated_entry, nullptr) << scheme_label;
  EXPECT_EQ(delegated_entry->genesis_attestation_sig_scheme, (uint8_t)scheme)
      << scheme_label;
  EXPECT_EQ(lineage_verify_child_provenance(parent, "child-pq-del"),
            CRABS_SUCCESS) << scheme_label;
  // The delegated spawn grew the manifest array — re-resolve the shared-root
  // entry's borrowed pointer before the reload comparisons below (A10-5
  // discipline: never hold a manifest entry pointer across an append).
  manifest_entry = lineage_find_manifest_entry(parent, "child-red");
  ASSERT_NE(manifest_entry, nullptr) << scheme_label;

  // Wire reload: serialize the parent's snapshot, restore it, and verify
  // both entries from the reloaded manifest.
  serialized_buffer_t* buf = crabs_serialize_state(parent);
  ASSERT_NE(buf, nullptr) << scheme_label;
  state_t* reloaded = crabs_deserialize_state(buf->data, buf->len);
  ASSERT_NE(reloaded, nullptr) << scheme_label;
  // Node identities do not serialize (M-1 custody is out-of-band): reinstall
  // the parent's key on the reloaded machine the way every reload path does,
  // then verify from the restored manifest.
  ASSERT_EQ(state_set_node_key_ex(reloaded, scheme, private_key,
                                  private_key_len, public_key, public_key_len),
            CRABS_SUCCESS) << scheme_label;
  ASSERT_EQ(reloaded->child_count, 2u) << scheme_label;
  EXPECT_EQ(reloaded->children[0].genesis_attestation_sig_scheme,
            (uint8_t)scheme) << scheme_label;
  EXPECT_EQ(reloaded->children[0].genesis_attestation_signature_len,
            crypto_dispatch_signature_size(scheme)) << scheme_label;
  EXPECT_EQ(memcmp(reloaded->children[0].genesis_attestation_signature,
                   manifest_entry->genesis_attestation_signature,
                   manifest_entry->genesis_attestation_signature_len), 0)
      << scheme_label;
  EXPECT_EQ(lineage_verify_child_provenance(reloaded, "child-red"),
            CRABS_SUCCESS) << scheme_label;
  EXPECT_EQ(lineage_verify_child_provenance(reloaded, "child-pq-del"),
            CRABS_SUCCESS) << scheme_label;

  // Tamper refuses; restore succeeds.
  reloaded->children[0].genesis_attestation_signature[0] ^= 0x01;
  EXPECT_EQ(lineage_verify_child_provenance(reloaded, "child-red"),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR) << scheme_label;
  reloaded->children[0].genesis_attestation_signature[0] ^= 0x01;
  EXPECT_EQ(lineage_verify_child_provenance(reloaded, "child-red"),
            CRABS_SUCCESS) << scheme_label;

  // Foreign key of the SAME scheme refuses: the impostor carries the entry's
  // (hash, sig) pair but its own node identity resolved as the provenance
  // key dispatches a wrong-key verify fail-closed (stamp 1 == fresh parent's
  // current version, so the CURRENT-key resolution arm runs).
  state_t* impostor = state_create();
  ASSERT_NE(impostor, nullptr);
  uint8_t impostor_private_key[CRABS_MAX_SECRET_KEY];
  uint8_t impostor_public_key[CRABS_MAX_PUBLIC_KEY];
  uint32_t impostor_private_key_len = 0;
  uint32_t impostor_public_key_len = 0;
  ASSERT_EQ(crypto_dispatch_keygen(scheme, impostor_public_key,
                                   sizeof(impostor_public_key),
                                   &impostor_public_key_len,
                                   impostor_private_key,
                                   sizeof(impostor_private_key),
                                   &impostor_private_key_len),
            CRABS_SUCCESS) << scheme_label;
  ASSERT_EQ(state_set_node_key_ex(impostor, scheme, impostor_private_key,
                                  impostor_private_key_len, impostor_public_key,
                                  impostor_public_key_len), CRABS_SUCCESS)
      << scheme_label;
  child_manifest_entry_t* stolen_entry =
      (child_manifest_entry_t*)calloc(1, sizeof(child_manifest_entry_t));
  ASSERT_NE(stolen_entry, nullptr);
  strncpy(stolen_entry->child_id, "child-red", CRABS_MAX_USER_ID - 1);
  stolen_entry->genesis_attestation_sig_scheme =
      reloaded->children[0].genesis_attestation_sig_scheme;
  uint8_t* stolen_signature = (uint8_t*)malloc(
      reloaded->children[0].genesis_attestation_signature_len);
  ASSERT_NE(stolen_signature, nullptr);
  memcpy(stolen_signature, reloaded->children[0].genesis_attestation_signature,
         reloaded->children[0].genesis_attestation_signature_len);
  impostor->children = stolen_entry;
  impostor->child_count = 1;
  EXPECT_EQ(child_manifest_entry_genesis_signature_set(
                impostor->children, (signature_scheme_e)
                    stolen_entry->genesis_attestation_sig_scheme,
                stolen_signature,
                reloaded->children[0].genesis_attestation_signature_len),
            CRABS_SUCCESS) << scheme_label;
  memcpy(impostor->children[0].genesis_snapshot_hash,
         reloaded->children[0].genesis_snapshot_hash, CRABS_HASH_SIZE);
  free(stolen_signature);
  EXPECT_EQ(lineage_verify_child_provenance(impostor, "child-red"),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR) << scheme_label;
  // Scheme mismatch refuses even before any primitive: a secp provenance key
  // can never verify a PQ-tagged genesis slot.
  ecdsa_keypair_t* secp_key = crypto_ecdsa_generate();
  ASSERT_NE(secp_key, nullptr) << scheme_label;
  ecdsa_keypair_t secp_snapshot = *secp_key;
  ASSERT_EQ(state_set_node_key(impostor, secp_key->private_key,
                               secp_key->public_key), CRABS_SUCCESS)
      << scheme_label;
  EXPECT_EQ(lineage_verify_child_provenance(impostor, "child-red"),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR) << scheme_label;
  state_destroy(impostor);
  crypto_ecdsa_keypair_destroy(secp_key);

  serialized_buffer_destroy(buf);
  state_destroy(reloaded);
  attribute_machine_destroy(delegated_child);
  attribute_machine_destroy(child);
  attribute_machine_destroy(am);
  machine_blueprint_destroy(delegated_blueprint);
  machine_blueprint_destroy(blueprint);
}

TEST(TestLineage, P384ParentSpawnsSchemeTaggedGenesis) {
  run_pq_spawn_genesis_e2e(ECDSA_P384, "P384");
}

TEST(TestLineage, MLDSAParentSpawnsSchemeTaggedGenesis) {
  run_pq_spawn_genesis_e2e(DILITHIUM_3, "MLDSA65");
}

// ============================================================
// Attestation/tombstone key-stamp (A11-4 residual closure): every minted
// attestation and tombstone body carries u64le parent_key_version, and
// verification is TIP-ONLY — the stamp must equal the chain tip's key_version
// AND the signature must verify under the tip's key. Retired chain keys
// verify nothing.
// ============================================================

TEST(TestLineage, AttestationKeyStampBindsVerificationToTip) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  // Fresh parent (lineage_key_version 0 counts as the spawn generation
  // CRABS_LINEAGE_KEY_VERSION_START): the stamp lands at 1, matching the
  // child chain's sole entry [(1, k1.public)].
  const uint64_t now = 1700000000000ULL;
  attestation_t attestation = {0};
  ASSERT_EQ(attestation_create(harness.parent_state, &attestation,
                               "parent-red", "child-red", "alice",
                               "role:writer", now, now + 60000),
            CRABS_SUCCESS);
  EXPECT_EQ(attestation.parent_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);

  // Tip-stamped attestation verifies via the tip lookup.
  EXPECT_TRUE(attestation_verify_by_lineage_key(harness.child_state,
                                                &attestation, now));

  // The stamp is INSIDE the signed body, so tampering it breaks the
  // signature outright — but even with the signature intact (impossible for
  // an attacker), a stamp != tip version refused on the version gate.
  const uint64_t stamped_version = attestation.parent_key_version;
  attestation.parent_key_version = stamped_version + 8;
  EXPECT_FALSE(attestation_verify_by_lineage_key(harness.child_state,
                                                 &attestation, now));
  attestation.parent_key_version = stamped_version;

  // Wire round trip preserves the stamp and still verifies.
  uint8_t wire[2048];
  size_t wire_len = attestation_serialize(&attestation, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  attestation_t* restored = attestation_deserialize(wire, wire_len);
  ASSERT_NE(restored, nullptr);
  EXPECT_EQ(restored->parent_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);
  EXPECT_TRUE(attestation_verify_by_lineage_key(harness.child_state,
                                                restored, now));
  attestation_destroy(restored);

  attestation_clear(&attestation);
  keychain_harness_destroy(&harness);
}

TEST(TestLineage, AttestationRetiredKeyVerifiesNothing) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  const uint64_t now = 1700000000000ULL;

  // An honest attestation minted while k1 was the tip (stamp 1, sig by k1).
  attestation_t retired_attestation = {0};
  ASSERT_EQ(attestation_create(harness.parent_state, &retired_attestation,
                               "parent-red", "child-red", "alice",
                               "role:writer", now, now + 60000),
            CRABS_SUCCESS);
  ASSERT_EQ(retired_attestation.parent_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);
  ASSERT_TRUE(attestation_verify_by_lineage_key(harness.child_state,
                                                &retired_attestation, now));

  // Rotate k1 -> k2 per the A11-5 ordering (rotate, then install), and the
  // child accepts the record: tip becomes (2, k2.public).
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(harness.parent_state,
                               harness.k2->private_key, harness.k2->public_key,
                               now, &record, &record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key(harness.parent_state, harness.k2->private_key,
                               harness.k2->public_key),
            CRABS_SUCCESS);
  ASSERT_EQ(lineage_child_accept_key_transition(harness.child_state, record,
                                                record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(harness.child_state->lineage_key_chain_count, 2u);

  // The honest pre-rotation attestation (stamp 1) no longer verifies: only
  // the tip entry counts. Children re-attest after every rotation.
  EXPECT_FALSE(attestation_verify_by_lineage_key(harness.child_state,
                                                 &retired_attestation, now));

  // THE A11-4 FORGING SCENARIO: the retired k1 holder mints a FRESH-window
  // attestation. Any stamp it writes is refused — stamp=1 mismatches the
  // tip version, stamp=2 cannot carry a valid k2 signature.
  state_t* retired_forger = state_create();
  ASSERT_NE(retired_forger, nullptr);
  ASSERT_EQ(state_set_node_key(retired_forger, harness.k1->private_key,
                               harness.k1->public_key),
            CRABS_SUCCESS);
  attestation_t forged = {0};
  ASSERT_EQ(attestation_create(retired_forger, &forged,
                               "parent-red", "child-red", "alice",
                               "role:admin", now, now + 3600000),
            CRABS_SUCCESS);
  EXPECT_EQ(forged.parent_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);  // stamps its own 0->1
  EXPECT_FALSE(attestation_verify_by_lineage_key(harness.child_state,
                                                 &forged, now));
  // Retired key masquerading as the tip: hand-stamp 2 over the k1 signature.
  forged.parent_key_version = 2;
  EXPECT_FALSE(attestation_verify_by_lineage_key(harness.child_state,
                                                 &forged, now));
  state_destroy(retired_forger);

  // Fresh attestation issued under the live tip key (stamp 2, sig by k2)
  // verifies.
  attestation_t renewed = {0};
  ASSERT_EQ(attestation_create(harness.parent_state, &renewed,
                               "parent-red", "child-red", "alice",
                               "role:writer", now, now + 60000),
            CRABS_SUCCESS);
  EXPECT_EQ(renewed.parent_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START + 1);
  EXPECT_TRUE(attestation_verify_by_lineage_key(harness.child_state,
                                                &renewed, now));

  free(record);
  attestation_clear(&retired_attestation);
  attestation_clear(&forged);
  attestation_clear(&renewed);
  keychain_harness_destroy(&harness);
}

TEST(TestLineage, AttestationV1BodyRejected) {
  keychain_harness_t harness;
  keychain_harness_setup(&harness);

  const uint64_t now = 1700000000000ULL;
  attestation_t attestation = {0};
  ASSERT_EQ(attestation_create(harness.parent_state, &attestation,
                               "parent-red", "child-red", "alice",
                               "role:writer", now, now + 60000),
            CRABS_SUCCESS);
  ASSERT_EQ(attestation.format_version, CRABS_ATTESTATION_FORMAT_VERSION);

  // A v1-labeled struct fails closed at the version gate — both the bare
  // verifier and the chain-aware endorsement verifier.
  attestation.format_version = 0x01;
  EXPECT_FALSE(attestation_verify(harness.k1->public_key, "child-red",
                                  &attestation, now));
  EXPECT_FALSE(attestation_verify_by_lineage_key(harness.child_state,
                                                 &attestation, now));

  // Wire level: flip the format byte of an honest v2 image to 0x01 — the
  // deserializer refuses it outright (no grandfathering).
  attestation.format_version = CRABS_ATTESTATION_FORMAT_VERSION;
  uint8_t wire[2048];
  size_t wire_len = attestation_serialize(&attestation, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  wire[4] = 0x01;  // u32le length prefix, then the u8 format version
  EXPECT_EQ(attestation_deserialize(wire, wire_len), nullptr);

  attestation_clear(&attestation);
  keychain_harness_destroy(&harness);
}

TEST(TestLineage, TombstoneKeyStampTipOnly) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  // Delegated child, dissolved parent-side.
  machine_blueprint_t* blueprint =
      make_fresh_authority_blueprint("child-keyed", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  state_t* child_state = &child->base_state;
  operation_t* dissolve = make_handler_shell_op(
      CRABS_LINEAGE_OP_DISSOLVE, (const uint8_t*)"child-keyed",
      strlen("child-keyed"));
  ASSERT_NE(dissolve, nullptr);
  ASSERT_EQ(lineage_op_dissolve(parent, dissolve), CRABS_SUCCESS);
  release_handler_shell_op(dissolve);
  // Simulate the child operator's node: the in-process severance is not
  // observable across processes.
  child_state->lineage_parent_dissolved = false;

  // Tombstone minted while k1 was the tip: stamp 1, sig over the stamped
  // tagged body with k1.
  uint8_t retired_tombstone[CRABS_DISSOLUTION_WIRE_MAX];
  size_t retired_tombstone_len = 0;
  ASSERT_EQ(lineage_dissolution_serialize(parent, "child-keyed",
                                          retired_tombstone,
                                          sizeof(retired_tombstone),
                                          &retired_tombstone_len),
            CRABS_SUCCESS);
  ASSERT_EQ(retired_tombstone_len,
            (size_t)(4 + strlen("child-keyed") + 8 + CRABS_DISSOLUTION_SIG_TAG_BYTES +
                     CRABS_SIG_SIZE));
  // The trailing stamp is the minting parent's normalized key version (1).
  size_t stamp_offset = 4 + strlen("child-keyed");
  uint64_t stamp = 0;
  for (int byte_index = 0; byte_index < 8; byte_index++) {
    stamp |= ((uint64_t)retired_tombstone[stamp_offset + byte_index])
             << (byte_index * 8);
  }
  EXPECT_EQ(stamp, (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);

  // Delivered NOW (chain tip == (1, k1)) the stamped tombstone verifies.
  operation_t* delivery = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, retired_tombstone,
      retired_tombstone_len);
  ASSERT_NE(delivery, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(child_state, delivery),
            CRABS_SUCCESS);
  release_handler_shell_op(delivery);
  child_state->lineage_parent_dissolved = false;  // rewind for the scenario

  // Rotate k1 -> k2, the child accepts the record: tip becomes (2, k2).
  ecdsa_keypair_t* k2 = crypto_ecdsa_generate();
  ASSERT_NE(k2, nullptr);
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(parent, k2->private_key, k2->public_key,
                               1700000000000ULL, &record, &record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key(parent, k2->private_key, k2->public_key),
            CRABS_SUCCESS);
  ASSERT_EQ(lineage_child_accept_key_transition(child_state, record,
                                                record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(child_state->lineage_key_chain_count, 2u);

  // The retired-key tombstone (stamp 1) is REFUSED against the new tip —
  // re-emission after a rotation requires re-issue under the current key.
  operation_t* stale = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, retired_tombstone,
      retired_tombstone_len);
  ASSERT_NE(stale, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(child_state, stale),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
  release_handler_shell_op(stale);
  EXPECT_FALSE(child_state->lineage_parent_dissolved);

  // Re-issued under the current tip (stamp 2, sig by k2): accepted.
  uint8_t renewed_tombstone[CRABS_DISSOLUTION_WIRE_MAX];
  size_t renewed_tombstone_len = 0;
  ASSERT_EQ(lineage_dissolution_serialize(parent, "child-keyed",
                                          renewed_tombstone,
                                          sizeof(renewed_tombstone),
                                          &renewed_tombstone_len),
            CRABS_SUCCESS);
  stamp = 0;
  for (int byte_index = 0; byte_index < 8; byte_index++) {
    stamp |= ((uint64_t)renewed_tombstone[stamp_offset + byte_index])
             << (byte_index * 8);
  }
  EXPECT_EQ(stamp, (uint64_t)CRABS_LINEAGE_KEY_VERSION_START + 1);
  operation_t* renewed_delivery = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, renewed_tombstone,
      renewed_tombstone_len);
  ASSERT_NE(renewed_delivery, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(child_state, renewed_delivery),
            CRABS_SUCCESS);
  release_handler_shell_op(renewed_delivery);
  EXPECT_TRUE(child_state->lineage_parent_dissolved);

  // Replay gates unchanged: a re-delivery is already-performed.
  operation_t* replay = make_handler_shell_op(
      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, renewed_tombstone,
      renewed_tombstone_len);
  ASSERT_NE(replay, nullptr);
  EXPECT_EQ(lineage_op_receive_dissolution(child_state, replay),
            CRABS_ERR_ALREADY_PERFORMED);
  release_handler_shell_op(replay);

  free(record);
  crypto_ecdsa_keypair_destroy(k2);
  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// Genesis version reconciliation: a PRE-ROTATED parent's spawn pins the
// child's chain at the parent's version AT SPAWN (not the constant 1), so the
// first attestations' stamps equal chain[0].key_version and tip-only
// verification works from genesis.
TEST(TestLineage, GenesisChainPinCarriesParentsSpawnVersion) {
  spawn_parent_harness_t harness;
  spawn_parent_setup(&harness);
  state_t* parent = &harness.am->base_state;

  // Rotate k1 -> k2 BEFORE the spawn: the parent's version is 2 at spawn.
  ecdsa_keypair_t* k2 = crypto_ecdsa_generate();
  ASSERT_NE(k2, nullptr);
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate(parent, k2->private_key, k2->public_key,
                               1700000000000ULL, &record, &record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key(parent, k2->private_key, k2->public_key),
            CRABS_SUCCESS);
  ASSERT_EQ(parent->lineage_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START + 1);

  machine_blueprint_t* blueprint =
      make_fresh_authority_blueprint("child-red", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(blueprint, nullptr);
  attribute_machine_t* child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(parent, blueprint, &child), CRABS_SUCCESS);
  state_t* child_state = &child->base_state;

  // The spawn pin carries the parent's version at spawn, and the pin's key
  // is the CURRENT parent key (which the genesis signature was made with).
  ASSERT_EQ(child_state->lineage_key_chain_count, 1u);
  EXPECT_EQ(child_state->lineage_key_chain[0].key_version,
            parent->lineage_key_version);
  EXPECT_EQ(memcmp(child_state->lineage_key_chain[0].public_key,
                   k2->public_key, 33), 0);

  // Genesis provenance still verifies under the parent's CURRENT node key
  // (the provenance verifier never consults the child-side chain).
  EXPECT_EQ(lineage_verify_child_provenance(parent, "child-red"),
            CRABS_SUCCESS);

  // The first attestation stamps version 2 == chain[0].key_version == the
  // tip, so endorsement verification works from genesis under tip-only.
  const uint64_t now = 1700000001000ULL;
  attestation_t attestation = {0};
  ASSERT_EQ(crabs_issue_attestation(parent, &attestation, "child-red",
                                    "child-admin", "role:writer", now),
            CRABS_SUCCESS);
  EXPECT_EQ(attestation.parent_key_version,
            child_state->lineage_key_chain[0].key_version);
  EXPECT_TRUE(attestation_verify_by_lineage_key(child_state, &attestation,
                                                now));

  // And a FRESH (never-rotated) parent still pins the spawn generation: the
  // reconciliation normalizes lineage_key_version 0 to START, exactly like
  // lineage_key_rotate.
  machine_blueprint_t* blueprint2 =
      make_fresh_authority_blueprint("child-blue", LINEAGE_DELEGATED_COPY);
  ASSERT_NE(blueprint2, nullptr);
  spawn_parent_harness_t fresh_harness;
  spawn_parent_setup(&fresh_harness);
  attribute_machine_t* fresh_child = nullptr;
  ASSERT_EQ(lineage_spawn_machine(&fresh_harness.am->base_state, blueprint2,
                                  &fresh_child), CRABS_SUCCESS);
  ASSERT_EQ(fresh_child->base_state.lineage_key_chain_count, 1u);
  EXPECT_EQ(fresh_child->base_state.lineage_key_chain[0].key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);

  attribute_machine_destroy(fresh_child);
  machine_blueprint_destroy(blueprint2);
  spawn_parent_destroy(&fresh_harness);
  free(record);
  attestation_clear(&attestation);
  crypto_ecdsa_keypair_destroy(k2);
  attribute_machine_destroy(child);
  machine_blueprint_destroy(blueprint);
  spawn_parent_destroy(&harness);
}

// ============================================================
// Snapshot v20: scheme-generic rotation (lineage_key_rotate_ex)
// ============================================================
// P-384 rotate consistency: rotating a P-384-keyed parent onto another P-384
// key mints the scheme-tagged 'PKS' record, appends the P-384 retained entry
// to the parent's retired tail, and the child chain advances with the tagged
// entry. The A11-5 reinstall gate and the sk/pk pairing gate both refuse
// mismatches.
TEST(TestLineage, KeyChainRotateP384SchemeTaggedConsistency) {
  uint8_t old_private_key[CRABS_P384_SK_SIZE];
  uint8_t old_public_key[CRABS_P384_PK_SIZE];
  uint8_t new_private_key[CRABS_P384_SK_SIZE];
  uint8_t new_public_key[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(old_public_key, old_private_key),
            CRABS_SUCCESS);
  ASSERT_EQ(crypto_p384_keypair(new_public_key, new_private_key),
            CRABS_SUCCESS);

  // A P-384-keyed parent root.
  state_t* parent_state = state_create();
  ASSERT_NE(parent_state, nullptr);
  ASSERT_EQ(state_set_node_key_ex(parent_state, ECDSA_P384,
                                  old_private_key, CRABS_P384_SK_SIZE,
                                  old_public_key, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  strncpy(parent_state->config.bootstrap_admin, "parent-pq",
          sizeof(parent_state->config.bootstrap_admin) - 1);

  // Rotate onto the new P-384 pair.
  uint8_t* record = nullptr;
  size_t record_len = 0;
  ASSERT_EQ(lineage_key_rotate_ex(parent_state, ECDSA_P384,
                                  new_private_key, CRABS_P384_SK_SIZE,
                                  new_public_key, CRABS_P384_PK_SIZE,
                                  1700000000000ULL, &record, &record_len),
            CRABS_SUCCESS);
  ASSERT_NE(record, nullptr);
  ASSERT_GT(record_len, (size_t)(8 + 5 + 49 + 5 + 49 + 5 + 96));

  // The record is the scheme-tagged 'PKS' form with registry-exact tags.
  EXPECT_EQ(record[0], 'P');
  EXPECT_EQ(record[1], 'K');
  EXPECT_EQ(record[2], 'S');
  const size_t new_pk_tag_offset = 3 + 8;  // scheme(1) + len(4le) follow
  EXPECT_EQ(record[new_pk_tag_offset], (uint8_t)ECDSA_P384);
  EXPECT_EQ(memcmp(record + new_pk_tag_offset + 5, new_public_key, 49), 0);
  const size_t old_pk_tag_offset =
      new_pk_tag_offset + 5 + CRABS_P384_PK_SIZE;
  EXPECT_EQ(record[old_pk_tag_offset], (uint8_t)ECDSA_P384);
  EXPECT_EQ(memcmp(record + old_pk_tag_offset + 5, old_public_key, 49), 0);

  // Parent side: version bumped (P-384 generation starts at START too), the
  // tagged record is stashed, and the RETIRED tail carries the OLD P-384
  // key under its scheme.
  EXPECT_EQ(parent_state->lineage_key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START + 1);
  ASSERT_NE(parent_state->lineage_last_key_transition, nullptr);
  EXPECT_EQ(parent_state->lineage_last_key_transition_len, record_len);
  EXPECT_EQ(memcmp(parent_state->lineage_last_key_transition, record,
                   record_len), 0);
  ASSERT_EQ(parent_state->lineage_retired_keys_count, 1u);
  EXPECT_EQ(parent_state->lineage_retired_keys[0].key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START);
  EXPECT_EQ(parent_state->lineage_retired_keys[0].sig_scheme,
            (uint8_t)ECDSA_P384);
  EXPECT_EQ(parent_state->lineage_retired_keys[0].public_key_len,
            CRABS_P384_PK_SIZE);
  EXPECT_EQ(memcmp(parent_state->lineage_retired_keys[0].public_key,
                   old_public_key, CRABS_P384_PK_SIZE), 0);

  // A11-5: a second rotation without INSTALLING the new key refuses — the
  // stashed record's tagged new_pk no longer equals the installed key.
  uint8_t* unused_record = nullptr;
  size_t unused_len = 0;
  EXPECT_EQ(lineage_key_rotate_ex(parent_state, ECDSA_P384,
                                  new_private_key, CRABS_P384_SK_SIZE,
                                  new_public_key, CRABS_P384_PK_SIZE,
                                  1700000000000ULL,
                                  &unused_record, &unused_len),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(unused_record, nullptr);

  // sk/pk pairing: a rotation advertising a mismatching pair refuses before
  // anything mutates.
  uint8_t unrelated_private_key[CRABS_P384_SK_SIZE];
  uint8_t unrelated_public_key[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(unrelated_public_key, unrelated_private_key),
            CRABS_SUCCESS);
  EXPECT_EQ(lineage_key_rotate_ex(parent_state, ECDSA_P384,
                                  new_private_key, CRABS_P384_SK_SIZE,
                                  unrelated_public_key, CRABS_P384_PK_SIZE,
                                  1700000000000ULL,
                                  &unused_record, &unused_len),
            CRABS_ERR_INVALID_PARAM);

  // Child side: accept the tagged record — the chain advances with the
  // scheme-tagged P-384 entry.
  state_t* child_state = state_create();
  ASSERT_NE(child_state, nullptr);
  memcpy(child_state->lineage_parent_public_key, old_public_key,
         CRABS_P384_PK_SIZE);
  child_state->lineage_parent_key_scheme = ECDSA_P384;
  child_state->lineage_parent_public_key_len = CRABS_P384_PK_SIZE;
  strncpy(child_state->lineage_parent_id, "parent-pq",
          sizeof(child_state->lineage_parent_id) - 1);
  strncpy(child_state->lineage_self_id, "child-pq",
          sizeof(child_state->lineage_self_id) - 1);
  child_state->lineage_parent_bound = true;
  child_state->lineage_key_chain = (lineage_key_chain_entry_t*)calloc(
      1, sizeof(lineage_key_chain_entry_t));
  ASSERT_NE(child_state->lineage_key_chain, nullptr);
  child_state->lineage_key_chain[0].key_version =
      CRABS_LINEAGE_KEY_VERSION_START;
  child_state->lineage_key_chain[0].sig_scheme = ECDSA_P384;
  child_state->lineage_key_chain[0].public_key_len = CRABS_P384_PK_SIZE;
  memcpy(child_state->lineage_key_chain[0].public_key, old_public_key,
         CRABS_P384_PK_SIZE);
  child_state->lineage_key_chain_count = 1;

  ASSERT_EQ(lineage_child_accept_key_transition(child_state, record,
                                                record_len),
            CRABS_SUCCESS);
  ASSERT_EQ(child_state->lineage_key_chain_count, 2u);
  EXPECT_EQ(child_state->lineage_key_chain[1].key_version,
            (uint64_t)CRABS_LINEAGE_KEY_VERSION_START + 1);
  EXPECT_EQ(child_state->lineage_key_chain[1].sig_scheme, (uint8_t)ECDSA_P384);
  EXPECT_EQ(child_state->lineage_key_chain[1].public_key_len,
            CRABS_P384_PK_SIZE);
  EXPECT_EQ(memcmp(child_state->lineage_key_chain[1].public_key,
                   new_public_key, CRABS_P384_PK_SIZE), 0);

  free(record);
  state_destroy(parent_state);
  state_destroy(child_state);
  OPENSSL_cleanse(old_private_key, sizeof(old_private_key));
  OPENSSL_cleanse(new_private_key, sizeof(new_private_key));
  OPENSSL_cleanse(unrelated_private_key, sizeof(unrelated_private_key));
}
