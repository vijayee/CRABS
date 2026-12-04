//
// P2 Task 5: config-driven identity signing end-to-end (exit-criterion tests)
//
// Covers:
//   - state_t.crypto_config seeding + accessors (process-local, never
//     serialized — pinned by the "reload reads defaults" assertion).
//   - Node-key install syncs crypto_config.sig_write_scheme to the identity
//     scheme (the SAME key signs snapshot trailers and ops, so the write
//     side cannot demand a scheme the identity cannot wield).
//   - A P-384 / ML-DSA-65 node identity signs ops through the state machine,
//     the machine verifies them (keyring resolution), and the machine
//     snapshot round-trips (save -> reload -> keep verifying) with a
//     scheme-tagged trailer the P-384/PQ public key authenticates.
//   - The attestation wire family (v3) mints for non-secp256k1 identities:
//     the scheme tag rides on the wire, so a P-384 machine attests with its
//     own node identity (phase-3b wire break; the former secp-only gate is
//     lifted).
//   - crypto_dispatch_sign(ECDSA_SECP256K1) resolves to the same primitive
//     and 64-byte wire shape as legacy crypto_ecdsa_sign (ECDSA nonces are
//     randomized, so bit-equality across separate signing calls is not a
//     property; cross-verifiability is) — justifies routing CLI/wasm signing
//     uniformly through the dispatcher.
//

#include <gtest/gtest.h>
#include <cstring>
#include <cstdint>
#include <openssl/crypto.h>  // OPENSSL_cleanse

extern "C" {
#include "../src/CRABS/data_model.h"
#include "../src/CRABS/crabs.h"
#include "../src/Attribute/attribute_machine.h"
#include "../src/StateMachine/state_machine.h"
#include "../src/Crypto/crypto.h"
#include "../src/Crypto/crypto_config.h"
#include "../src/Crypto/crypto_dispatch.h"
#include "../src/Lineage/lineage.h"
#include "../src/Serialization/serialization.h"
#include "../src/Util/allocator.h"
}

// ============================================================
// Fixture helpers: a machine whose node identity uses a chosen scheme
// ============================================================

typedef struct {
  attribute_machine_t* machine;   // owns the state / registry / ABE authority
  uint8_t*             sk;        // heap raw secret key (cleansed on teardown)
  uint32_t             sk_len;
  uint8_t*             pk;
  uint32_t             pk_len;
} identity_machine_env_t;

// Mint a fresh identity via the dispatch layer, build the machine with the
// scheme-aware bootstrap admin construction, and install the identity as the
// state's node key (which syncs crypto_config.sig_write_scheme).
static bool _identity_machine_create(signature_scheme_e node_scheme,
                                     const char* admin_id,
                                     identity_machine_env_t* env) {
  memset(env, 0, sizeof(*env));
  env->sk_len = crypto_dispatch_secret_key_size(node_scheme);
  env->pk_len = crypto_dispatch_public_key_size(node_scheme);
  if (env->sk_len == 0 || env->pk_len == 0) return false;
  env->sk = (uint8_t*)get_memory(env->sk_len);
  env->pk = (uint8_t*)get_memory(env->pk_len);
  if (env->sk == NULL || env->pk == NULL) return false;
  if (crypto_dispatch_keygen(
          node_scheme,
          env->pk, env->pk_len, &env->pk_len,
          env->sk, env->sk_len, &env->sk_len) != CRABS_SUCCESS) {
    return false;
  }
  env->machine = attribute_machine_create_ex(admin_id, node_scheme,
                                             env->pk, env->pk_len);
  if (env->machine == NULL) return false;
  env->machine->base_state.attr_machine = env->machine;
  return state_set_node_key_ex(&env->machine->base_state, node_scheme,
                               env->sk, env->sk_len,
                               env->pk, env->pk_len) == CRABS_SUCCESS;
}

static void _identity_machine_destroy(identity_machine_env_t* env) {
  if (env->machine != NULL) {
    attribute_machine_destroy(env->machine);
    env->machine = NULL;
  }
  if (env->sk != NULL) {
    OPENSSL_cleanse(env->sk, env->sk_len);
    free(env->sk);
    env->sk = NULL;
  }
  if (env->pk != NULL) {
    free(env->pk);
    env->pk = NULL;
  }
}

// Build an unsigned __add_policy__ op attributed to the machine's bootstrap
// admin (whose signing key IS the node identity through the keyring).
static operation_t* _add_policy_op(state_t* state, const char* operation_name) {
  operation_t* op = operation_create(CRABS_OP_ADD_POLICY);
  if (op == NULL) return NULL;
  if (crypto_random_bytes(op->uuid, CRABS_UUID_SIZE) != CRABS_SUCCESS) {
    operation_destroy(op);
    return NULL;
  }
  const char* expression = "role:admin";
  size_t payload_len = strlen("operation=") + strlen(operation_name) +
                       strlen(";expression=") + strlen(expression);
  op->payload = (uint8_t*)get_clear_memory(payload_len + 1);
  snprintf((char*)op->payload, payload_len + 1, "operation=%s;expression=%s",
           operation_name, expression);
  op->payload_size = (uint32_t)payload_len;
  snprintf(op->signer_id, CRABS_MAX_USER_ID, "admin");
  // Op ordering: the signer's next Lamport stamp = max logged lamport + 1
  // (mirrors the CLI's _op_next_lamport_time discipline — a reused stamp is
  // refused as a replay).
  uint64_t next_lamport = 1;
  for (uint64_t entry_index = 0; entry_index < state->log_count; entry_index++) {
    if (strcmp(state->log[entry_index].signer_id, op->signer_id) == 0 &&
        state->log[entry_index].lamport_time >= next_lamport) {
      next_lamport = state->log[entry_index].lamport_time + 1;
    }
  }
  op->lamport_time = next_lamport;
  return op;
}

// Sign `op` with the machine's node identity through the dispatch layer,
// stamp the op's scheme tag, and store the signature in the op's heap
// signature block (op-wire v7).
static crabs_error_e _identity_sign_and_set(attribute_machine_t* machine,
                                            operation_t* op) {
  const signature_scheme_e node_scheme =
      (signature_scheme_e)state_node_sig_scheme(&machine->base_state);
  const uint8_t* sk = state_node_private_key(&machine->base_state, NULL);
  if (sk == NULL || node_scheme == SCHEME_UNSPECIFIED) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  user_t* signer = attribute_machine_find_user(machine, op->signer_id);
  if (signer == NULL) return CRABS_ERR_USER_NOT_FOUND;
  op->signer_key_version = signer->key_version;
  op->sig_scheme = node_scheme;

  serialized_buffer_t* signing_bytes = crabs_serialize_for_signing(op);
  if (signing_bytes == NULL) return CRABS_ERR_SERIALIZATION_ERROR;
  uint8_t signature[CRABS_MAX_SIG_SIZE];
  uint32_t signature_len = 0;
  crabs_error_e rc = crypto_dispatch_sign(
      node_scheme,
      sk, crypto_dispatch_secret_key_size(node_scheme),
      signing_bytes->data, signing_bytes->len,
      signature, sizeof(signature), &signature_len);
  if (rc == CRABS_SUCCESS) {
    rc = operation_signature_set(op, signature, signature_len);
  }
  OPENSSL_cleanse(signature, sizeof(signature));
  serialized_buffer_destroy(signing_bytes);
  return rc;
}

// ============================================================
// Tests
// ============================================================

class TestIdentityE2E : public ::testing::Test {
 protected:
  // Tests that skip _identity_machine_create (pure state_t tests) must still
  // tear down safely — the fixture member is POD, so pin it zeroed.
  TestIdentityE2E() {
    memset(&machine_env, 0, sizeof(machine_env));
  }
  void TearDown() override {
    _identity_machine_destroy(&machine_env);
  }
  identity_machine_env_t machine_env;
};

// P2 Task 5: installing a node key forces the state's write-side signature
// scheme to the identity's scheme — the same key signs ops and snapshot
// trailers, so the config cannot stay pinned to a scheme the key cannot use.
TEST_F(TestIdentityE2E, NodeKeySchemeSyncsConfig) {
  // Fresh state: default config (P-384 write) until an identity exists.
  state_t* fresh = state_create();
  ASSERT_NE(fresh, nullptr);
  EXPECT_EQ(crypto_config_default().sig_write_scheme, ECDSA_P384);
  EXPECT_EQ(state_get_crypto_config(fresh)->sig_write_scheme, ECDSA_P384);
  state_destroy(fresh);

  // secp256k1 identity -> sync to ECDSA_SECP256K1 (the behavior-preserving
  // CLI default).
  ASSERT_TRUE(_identity_machine_create(ECDSA_SECP256K1, "admin", &machine_env));
  const crypto_config_t* secp_config =
      state_get_crypto_config(&machine_env.machine->base_state);
  EXPECT_EQ(secp_config->sig_write_scheme, ECDSA_SECP256K1);
  // Non-sig config fields keep their defaults; only the sig write side is
  // identity-derived.
  EXPECT_EQ(secp_config->envelope_write,
            crypto_config_default().envelope_write);
  _identity_machine_destroy(&machine_env);

  // P-384 identity -> sync to ECDSA_P384.
  ASSERT_TRUE(_identity_machine_create(ECDSA_P384, "admin", &machine_env));
  EXPECT_EQ(state_get_crypto_config(&machine_env.machine->base_state)
                ->sig_write_scheme,
            ECDSA_P384);
  _identity_machine_destroy(&machine_env);

  // ML-DSA-65 identity -> sync to DILITHIUM_3.
  ASSERT_TRUE(_identity_machine_create(DILITHIUM_3, "admin", &machine_env));
  EXPECT_EQ(state_get_crypto_config(&machine_env.machine->base_state)
                ->sig_write_scheme,
            DILITHIUM_3);
}

// state_set_crypto_config replaces the process-local config wholesale, and
// an explicitly pinned sig_write_scheme is overridden the moment an identity
// is installed (documented: node key = machine op-signing authority).
TEST_F(TestIdentityE2E, CryptoConfigSetterReplacesConfig) {
  state_t* state = state_create();
  ASSERT_NE(state, nullptr);
  crypto_config_t pinned = crypto_config_classic_only();
  state_set_crypto_config(state, &pinned);
  const crypto_config_t* installed = state_get_crypto_config(state);
  ASSERT_NE(installed, nullptr);
  EXPECT_EQ(installed->sig_write_scheme, ECDSA_SECP256K1);
  EXPECT_EQ(installed->envelope_write, CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3);
  EXPECT_EQ(installed->content_write, CRABS_CONTENT_ALG_ABE_ONLY);

  // P-384-write config stays in place without an identity...
  crypto_config_t p384_write = crypto_config_default();
  state_set_crypto_config(state, &p384_write);
  EXPECT_EQ(state_get_crypto_config(state)->sig_write_scheme, ECDSA_P384);
  // ...but installing a secp256k1 identity overrides the sig write side.
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);
  EXPECT_EQ(state_set_node_key(state, keypair->private_key, keypair->public_key),
            CRABS_SUCCESS);
  EXPECT_EQ(state_get_crypto_config(state)->sig_write_scheme,
            ECDSA_SECP256K1);
  crypto_ecdsa_keypair_destroy(keypair);
  state_destroy(state);
}

// EXIT CRITERION: the default write scheme (ECDSA_P384) actually signs and
// verifies ops through the state machine and persists across snapshot
// save/reload with a P-384-authenticated trailer.
TEST_F(TestIdentityE2E, P384NodeKeyE2EOpsSignVerifyPersist) {
  ASSERT_TRUE(_identity_machine_create(ECDSA_P384, "admin", &machine_env));
  state_t* state = &machine_env.machine->base_state;
  state_machine_seed_admin_builtin_policies(state);

  // Op 1: signed with the P-384 node identity, verified by the machine.
  operation_t* first = _add_policy_op(state, "e2e_policy_one");
  ASSERT_NE(first, nullptr);
  ASSERT_EQ(_identity_sign_and_set(machine_env.machine, first), CRABS_SUCCESS);
  EXPECT_EQ(state_machine_execute(state, first), CRABS_SUCCESS);
  EXPECT_NE(state_find_policy(state, "e2e_policy_one"), nullptr);
  operation_destroy(first);

  // Snapshot save: the v20 trailer is scheme-tagged ECDSA_P384.
  serialized_buffer_t* blob = crabs_serialize_state_signed(state);
  ASSERT_NE(blob, nullptr);
  crabs_state_signature_view_t trailer;
  ASSERT_TRUE(crabs_state_signed_trailer_view(blob->data, blob->len, &trailer));
  EXPECT_EQ(trailer.sig_scheme, (uint8_t)ECDSA_P384);

  // Reload: the signed parse verifies the trailer with the P-384 public key
  // BEFORE parsing; the restored state carries the (non-serialized) default
  // crypto config again.
  state_t* reloaded_state = crabs_deserialize_state_signed_ex(
      blob->data, blob->len, ECDSA_P384,
      machine_env.pk, machine_env.pk_len);
  ASSERT_NE(reloaded_state, nullptr);
  const crypto_config_t* restored_config =
      state_get_crypto_config(reloaded_state);
  ASSERT_NE(restored_config, nullptr);
  crypto_config_t expected_config = crypto_config_default();
  EXPECT_EQ(memcmp(restored_config, &expected_config, sizeof(crypto_config_t)),
            0);
  // Snapshot v20 rule (pinned by the Task 3 tests): the node identity SECRET
  // never serializes — the reloaded state has NO identity until the host
  // re-injects its custodied key material.
  EXPECT_FALSE(reloaded_state->node_key_valid);
  ASSERT_EQ(state_set_node_key_ex(reloaded_state, ECDSA_P384,
                                  machine_env.sk, machine_env.sk_len,
                                  machine_env.pk, machine_env.pk_len),
            CRABS_SUCCESS);
  ASSERT_TRUE(state_node_key_is_scheme(reloaded_state, ECDSA_P384));

  // Reloaded machine verifies NEW ops signed by the SAME P-384 key: the
  // scheme-tagged keyring identity persisted and the replay watermark re-arms
  // from the trailer-authenticated log.
  operation_t* second = _add_policy_op(reloaded_state, "e2e_policy_two");
  ASSERT_NE(second, nullptr);
  ASSERT_EQ(_identity_sign_and_set((attribute_machine_t*)reloaded_state,
                                   second),
            CRABS_SUCCESS);
  EXPECT_EQ(state_machine_execute(reloaded_state, second), CRABS_SUCCESS);
  EXPECT_NE(state_find_policy(reloaded_state, "e2e_policy_two"), nullptr);
  operation_destroy(second);

  serialized_buffer_destroy(blob);
  // The signed parse returns a fresh heap allocation owned by the caller.
  state_destroy(reloaded_state);
}

// Same E2E shape with an ML-DSA-65 node identity (ML-DSA is exercisable as
// the PQ opt-in).
TEST_F(TestIdentityE2E, MlDsaNodeKeyE2EOpsSignVerifyPersist) {
  ASSERT_TRUE(_identity_machine_create(DILITHIUM_3, "admin", &machine_env));
  state_t* state = &machine_env.machine->base_state;
  state_machine_seed_admin_builtin_policies(state);

  operation_t* first = _add_policy_op(state, "pq_policy_one");
  ASSERT_NE(first, nullptr);
  ASSERT_EQ(_identity_sign_and_set(machine_env.machine, first), CRABS_SUCCESS);
  EXPECT_EQ(state_machine_execute(state, first), CRABS_SUCCESS);
  EXPECT_NE(state_find_policy(state, "pq_policy_one"), nullptr);
  operation_destroy(first);

  serialized_buffer_t* blob = crabs_serialize_state_signed(state);
  ASSERT_NE(blob, nullptr);
  crabs_state_signature_view_t trailer;
  ASSERT_TRUE(crabs_state_signed_trailer_view(blob->data, blob->len, &trailer));
  EXPECT_EQ(trailer.sig_scheme, (uint8_t)DILITHIUM_3);

  state_t* reloaded_state = crabs_deserialize_state_signed_ex(
      blob->data, blob->len, DILITHIUM_3,
      machine_env.pk, machine_env.pk_len);
  ASSERT_NE(reloaded_state, nullptr);
  // v20: identity secret is never serialized — re-inject the host custody
  // before signing again.
  EXPECT_FALSE(reloaded_state->node_key_valid);
  ASSERT_EQ(state_set_node_key_ex(reloaded_state, DILITHIUM_3,
                                  machine_env.sk, machine_env.sk_len,
                                  machine_env.pk, machine_env.pk_len),
            CRABS_SUCCESS);
  ASSERT_TRUE(state_node_key_is_scheme(reloaded_state, DILITHIUM_3));

  operation_t* second = _add_policy_op(reloaded_state, "pq_policy_two");
  ASSERT_NE(second, nullptr);
  ASSERT_EQ(_identity_sign_and_set((attribute_machine_t*)reloaded_state,
                                   second),
            CRABS_SUCCESS);
  EXPECT_EQ(state_machine_execute(reloaded_state, second), CRABS_SUCCESS);
  EXPECT_NE(state_find_policy(reloaded_state, "pq_policy_two"), nullptr);
  operation_destroy(second);

  serialized_buffer_destroy(blob);
  state_destroy(reloaded_state);
}

// Wire v3: the attestation family carries its own scheme tag, so a machine
// with a P-384 node identity MINTS attestations under that identity (the
// former secp-only gate is lifted) and the tagged signature verifies back —
// including through a wire round trip. The same call succeeds for a
// secp256k1 identity, whose tagged image maps sig_scheme = ECDSA_SECP256K1.
TEST_F(TestIdentityE2E, AttestationMintsForTaggedSchemes) {
  ASSERT_TRUE(_identity_machine_create(ECDSA_P384, "admin", &machine_env));
  state_t* p384_state = &machine_env.machine->base_state;
  attestation_t attestation = {0};
  const uint64_t now_ms = 1000;
  ASSERT_EQ(attestation_create(p384_state, &attestation, "parent_id",
                               "child_id", "admin", "attr:value",
                               now_ms, now_ms + 60000),
            CRABS_SUCCESS);
  EXPECT_EQ(attestation.sig_scheme, (uint8_t)ECDSA_P384);
  EXPECT_EQ(attestation.signature_len, (uint32_t)CRABS_P384_SIG_SIZE);
  EXPECT_EQ(attestation.format_version, CRABS_ATTESTATION_FORMAT_VERSION);
  EXPECT_TRUE(attestation_verify_ex(machine_env.pk, machine_env.pk_len,
                                    ECDSA_P384, "child_id", &attestation,
                                    now_ms));

  // Tagged wire round trip.
  uint8_t wire[CRABS_ATTESTATION_WIRE_MAX];
  size_t wire_len = attestation_serialize(&attestation, wire, sizeof(wire));
  ASSERT_GT(wire_len, 0u);
  attestation_t* restored = attestation_deserialize(wire, wire_len);
  ASSERT_NE(restored, nullptr);
  EXPECT_EQ(restored->sig_scheme, (uint8_t)ECDSA_P384);
  EXPECT_EQ(restored->signature_len, (uint32_t)CRABS_P384_SIG_SIZE);
  EXPECT_TRUE(attestation_verify_ex(machine_env.pk, machine_env.pk_len,
                                    ECDSA_P384, "child_id", restored,
                                    now_ms));
  attestation_destroy(restored);

  // Cross-scheme refusal: the P-384 attestation does not verify as secp —
  // nor against a wrong-size key of a registered scheme.
  EXPECT_FALSE(attestation_verify_ex(machine_env.pk, machine_env.pk_len,
                                     ECDSA_SECP256K1, "child_id",
                                     &attestation, now_ms));
  attestation_clear(&attestation);
  _identity_machine_destroy(&machine_env);

  ASSERT_TRUE(_identity_machine_create(ECDSA_SECP256K1, "admin", &machine_env));
  state_t* secp_state = &machine_env.machine->base_state;
  EXPECT_EQ(attestation_create(secp_state, &attestation, "parent_id",
                               "child_id", "admin", "attr:value",
                               now_ms, now_ms + 60000),
            CRABS_SUCCESS);
  EXPECT_EQ(attestation.sig_scheme, (uint8_t)ECDSA_SECP256K1);
  EXPECT_EQ(attestation.signature_len, (uint32_t)CRABS_SIG_SIZE);
  attestation_clear(&attestation);
}

// Routing through the dispatch layer is wire-identical for ECDSA_SECP256K1:
// the dispatcher resolves to crypto_ecdsa_sign itself (same primitive, same
// 64-byte raw r||s secp256k1 shape). NOTE the recorded execution-note
// finding: OpenSSL's ECDSA nonces are randomized, so two SIGNING CALLS
// produce different (both valid) signatures — bit-equality between two calls
// is not a property any signer can satisfy, including crypto_ecdsa_sign with
// itself. The justification for uniform dispatcher routing is therefore: same
// primitive, same wire shape, cross-verifiability. (Pinned here.)
TEST(TestIdentityDispatch, DispatchEcdsaMatchesLegacyEcdsaSign) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);
  const uint8_t message[] = {0xC0, 0xFF, 0xEE, 0x00, 0x01, 0x02, 0x03, 0x04};

  uint8_t legacy_signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_ecdsa_sign(keypair->private_key, message, sizeof(message),
                              legacy_signature),
            CRABS_SUCCESS);

  uint8_t dispatched_signature[CRABS_SIG_SIZE];
  uint32_t dispatched_len = 0;
  ASSERT_EQ(crypto_dispatch_sign(
                ECDSA_SECP256K1,
                keypair->private_key,
                crypto_dispatch_secret_key_size(ECDSA_SECP256K1),
                message, sizeof(message),
                dispatched_signature, sizeof(dispatched_signature),
                &dispatched_len),
            CRABS_SUCCESS);
  // Same 64-byte raw r||s wire shape in either path...
  EXPECT_EQ(dispatched_len, (uint32_t)CRABS_SIG_SIZE);

  // ...and each signature produced by EITHER path verifies under the same
  // public key with the legacy verifier (cross-verifiability).
  EXPECT_TRUE(crypto_ecdsa_verify(keypair->public_key, message,
                                  sizeof(message), legacy_signature));
  EXPECT_TRUE(crypto_ecdsa_verify(keypair->public_key, message,
                                  sizeof(message), dispatched_signature));

  // The dispatcher refuses an unknown scheme instead of falling back to a
  // default (fail-closed routing).
  uint8_t scratch_signature[CRABS_SIG_SIZE];
  uint32_t scratch_len = 0;
  EXPECT_EQ(crypto_dispatch_sign(SCHEME_UNSPECIFIED,
                                 keypair->private_key,
                                 crypto_dispatch_secret_key_size(ECDSA_SECP256K1),
                                 message, sizeof(message),
                                 scratch_signature, sizeof(scratch_signature),
                                 &scratch_len),
            CRABS_ERR_INVALID_PARAM);

  crypto_ecdsa_keypair_destroy(keypair);
}

// Final review (P2 Task 7): op verification must honor
// crypto_config.sig_accept_mask the same way the key-envelope verify seam
// does — the mask's READ contract ("accept masks pick what READS are
// permitted to process") covers op authorization. With the shipped DEFAULT
// mask every implemented scheme is admitted, so this seam is
// behavior-preserving; a narrowed (classic-only) mask must stop a
// ML-DSA-signed op from being processed even though the signing identity
// itself is healthy. The refusal lands in the same UNAUTHORIZED family a
// bad signature produces (the op-auth path collapses every authorization
// refusal into one code — mask refusal gains no scheme-enumeration oracle).
TEST_F(TestIdentityE2E, OpVerifyRefusedByClassicOnlyMask) {
  ASSERT_TRUE(_identity_machine_create(DILITHIUM_3, "admin", &machine_env));
  state_t* state = &machine_env.machine->base_state;
  state_machine_seed_admin_builtin_policies(state);

  // Baseline: under the default mask (admits every implemented scheme) the
  // ML-DSA-signed op authorizes and executes.
  operation_t* accepted = _add_policy_op(state, "mask_accept_policy");
  ASSERT_NE(accepted, nullptr);
  ASSERT_EQ(_identity_sign_and_set(machine_env.machine, accepted),
            CRABS_SUCCESS);
  EXPECT_EQ(state_machine_execute(state, accepted), CRABS_SUCCESS);
  EXPECT_NE(state_find_policy(state, "mask_accept_policy"), nullptr);
  operation_destroy(accepted);

  // Narrow the read policy to classic-only. The identity can still SIGN
  // (write-side sig_write_scheme is the identity's scheme); the machine must
  // refuse to PROCESS the read.
  crypto_config_t classic_only = crypto_config_classic_only();
  state_set_crypto_config(state, &classic_only);
  EXPECT_EQ(state_get_crypto_config(state)->sig_accept_mask,
            crypto_config_classic_only().sig_accept_mask);

  operation_t* refused = _add_policy_op(state, "mask_refuse_policy");
  ASSERT_NE(refused, nullptr);
  ASSERT_EQ(_identity_sign_and_set(machine_env.machine, refused),
            CRABS_SUCCESS);
  EXPECT_EQ(state_machine_execute(state, refused), CRABS_ERR_UNAUTHORIZED);
  EXPECT_EQ(state_find_policy(state, "mask_refuse_policy"), nullptr);
  operation_destroy(refused);

  // Restoring the default mask re-admits the same scheme.
  crypto_config_t restored = crypto_config_default();
  state_set_crypto_config(state, &restored);
  operation_t* admitted_again = _add_policy_op(state, "mask_restore_policy");
  ASSERT_NE(admitted_again, nullptr);
  ASSERT_EQ(_identity_sign_and_set(machine_env.machine, admitted_again),
            CRABS_SUCCESS);
  EXPECT_EQ(state_machine_execute(state, admitted_again), CRABS_SUCCESS);
  EXPECT_NE(state_find_policy(state, "mask_restore_policy"), nullptr);
  operation_destroy(admitted_again);
}


// ============================================================
// Phase 3b Task 5b: attribute_machine_admin_track_node_identity — the
// identity-install completion both bindings' setNodeKey seams call. The
// bootstrap admin's registered capability IS the node identity by design
// (the register_user H-1 exception), so a re-key re-keys the registration:
//   * keyring-less secp admin: the fixed 33-byte slot rewrites; NO keyring
//     is created (legacy unstamped ops keep working — the pre-3b shape);
//   * anything else: the identity installs as/into the admin's 'bootstrap'
//     keyring key, the legacy slot is zeroed for non-secp (the
//     register_user_ex convention), and — the R7-04 consequence — the
//     admin can no longer authorize UNSTAMPED legacy ops.
// ============================================================

// Legacy-mint env: attribute_machine_create + state_set_node_key (the shape
// every pre-scheme-aware machine and both wrappers mint with).
static bool _legacy_machine_create(const char* admin_id,
                                   ecdsa_keypair_t* keypair,
                                   identity_machine_env_t* env) {
  memset(env, 0, sizeof(*env));
  env->machine = attribute_machine_create(admin_id, keypair->public_key);
  if (env->machine == NULL) return false;
  env->machine->base_state.attr_machine = env->machine;
  return state_set_node_key(&env->machine->base_state, keypair->private_key,
                            keypair->public_key) == CRABS_SUCCESS;
}

TEST_F(TestIdentityE2E, AdminTrackKeyringlessSecpRekeyRewritesSlot) {
  ecdsa_keypair_t* mint = crypto_ecdsa_generate();
  ASSERT_NE(mint, nullptr);
  ASSERT_TRUE(_legacy_machine_create("admin", mint, &machine_env));
  user_t* admin = attribute_machine_find_user(machine_env.machine, "admin");
  ASSERT_NE(admin, nullptr);
  EXPECT_EQ(admin->keys, nullptr);

  // A "re-key" to a DIFFERENT secp pair (both wrappers' setNodeKey shape):
  // install via state_set_node_key_ex, then complete the registration.
  ecdsa_keypair_t* replacement = crypto_ecdsa_generate();
  ASSERT_NE(replacement, nullptr);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_SECP256K1, replacement->private_key,
                                  32, replacement->public_key, 33),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);
  // The fixed slot IS the registration: rewritten to the installed half.
  EXPECT_EQ(memcmp(admin->public_key, replacement->public_key, 33), 0);
  // NO keyring created: legacy unstamped ops keep verifying (the pre-3b
  // behavior).
  EXPECT_EQ(admin->keys, nullptr);
  EXPECT_STREQ(admin->default_key_id, "");

  // Idempotent: a second tracking with the same identity is a no-op (the
  // state version does not churn).
  const uint64_t version_before = machine_env.machine->base_state.version;
  EXPECT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);
  EXPECT_EQ(machine_env.machine->base_state.version, version_before);
  EXPECT_EQ(memcmp(admin->public_key, replacement->public_key, 33), 0);

  // The re-keyed machine's unstamped admin op STILL executes (legacy
  // continuity on the keyring-less path).
  state_machine_seed_admin_builtin_policies(&machine_env.machine->base_state);
  operation_t* legacy_op = _add_policy_op(&machine_env.machine->base_state,
                                          "rekey_slot_policy");
  ASSERT_NE(legacy_op, nullptr);
  {
    user_t* signer = attribute_machine_find_user(machine_env.machine,
                                                 legacy_op->signer_id);
    ASSERT_NE(signer, nullptr);
    // The key_version stamp rides INSIDE the signing canonical form.
    legacy_op->signer_key_version = signer->key_version;
  }
  serialized_buffer_t* signing_bytes =
      crabs_serialize_for_signing(legacy_op);
  ASSERT_NE(signing_bytes, nullptr);
  uint8_t signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_ecdsa_sign(replacement->private_key, signing_bytes->data,
                              signing_bytes->len, signature),
            CRABS_SUCCESS);
  ASSERT_EQ(operation_signature_set(legacy_op, signature, CRABS_SIG_SIZE),
            CRABS_SUCCESS);
  OPENSSL_cleanse(signature, sizeof(signature));
  serialized_buffer_destroy(signing_bytes);
  EXPECT_EQ(state_machine_execute(&machine_env.machine->base_state,
                                  legacy_op),
            CRABS_SUCCESS);
  operation_destroy(legacy_op);

  crypto_ecdsa_keypair_destroy(replacement);
  crypto_ecdsa_keypair_destroy(mint);
}

TEST_F(TestIdentityE2E, AdminTrackPqRekeyInstallsKeyringKeyAndLiftsLegacyRefusals) {
  ecdsa_keypair_t* mint = crypto_ecdsa_generate();
  ASSERT_NE(mint, nullptr);
  ASSERT_TRUE(_legacy_machine_create("admin", mint, &machine_env));
  state_machine_seed_admin_builtin_policies(&machine_env.machine->base_state);

  // PRE-rekey: the legacy unstamped op path works (this is the shape every
  // pre-Phase-3b machine relied on).
  operation_t* legacy_op = _add_policy_op(&machine_env.machine->base_state,
                                          "pre_rekey_policy");
  ASSERT_NE(legacy_op, nullptr);
  user_t* admin = attribute_machine_find_user(machine_env.machine, "admin");
  ASSERT_NE(admin, nullptr);
  legacy_op->signer_key_version = admin->key_version;
  {
    serialized_buffer_t* signing_bytes = crabs_serialize_for_signing(legacy_op);
    ASSERT_NE(signing_bytes, nullptr);
    uint8_t signature[CRABS_SIG_SIZE];
    ASSERT_EQ(crypto_ecdsa_sign(mint->private_key, signing_bytes->data,
                                signing_bytes->len, signature),
              CRABS_SUCCESS);
    ASSERT_EQ(operation_signature_set(legacy_op, signature, CRABS_SIG_SIZE),
              CRABS_SUCCESS);
    OPENSSL_cleanse(signature, sizeof(signature));
    serialized_buffer_destroy(signing_bytes);
  }
  EXPECT_EQ(state_machine_execute(&machine_env.machine->base_state,
                                  legacy_op),
            CRABS_SUCCESS);
  operation_destroy(legacy_op);

  // Re-key the machine to ML-DSA-65 and complete the registration.
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE];
  uint8_t mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  ASSERT_EQ(crypto_mldsa65_keypair(mldsa_pk, mldsa_sk), CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  DILITHIUM_3, mldsa_sk,
                                  CRABS_MLDSA65_SK_SIZE, mldsa_pk,
                                  CRABS_MLDSA65_PK_SIZE),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);

  // The identity installed as the admin's 'bootstrap' keyring key...
  ASSERT_NE(admin->keys, nullptr);
  user_key_t* bootstrap = user_key_find(admin, "bootstrap");
  ASSERT_NE(bootstrap, nullptr);
  EXPECT_EQ(bootstrap->scheme, DILITHIUM_3);
  EXPECT_EQ(bootstrap->public_key_len, (uint32_t)CRABS_MLDSA65_PK_SIZE);
  EXPECT_EQ(memcmp(bootstrap->public_key, mldsa_pk, CRABS_MLDSA65_PK_SIZE), 0);
  EXPECT_STREQ(admin->default_key_id, "bootstrap");
  EXPECT_EQ(admin->key_count, 1u);
  // ...and the legacy slot zeroed (the register_user_ex convention — the
  // v20 identity readback resolves through the keyring, not stale mint
  // bytes).
  {
    const uint8_t zero33[33] = {0};
    EXPECT_EQ(memcmp(admin->public_key, zero33, 33), 0);
  }

  // R7-04 consequence: the SAME unstamped legacy shape (a fresh op, signed
  // with the stale mint key) is now REFUSED — the admin holds a keyring, so
  // the fixed-slot path can never authorize again.
  operation_t* refused_op = _add_policy_op(&machine_env.machine->base_state,
                                           "post_rekey_policy");
  ASSERT_NE(refused_op, nullptr);
  refused_op->signer_key_version = admin->key_version;
  {
    serialized_buffer_t* signing_bytes = crabs_serialize_for_signing(refused_op);
    ASSERT_NE(signing_bytes, nullptr);
    uint8_t signature[CRABS_SIG_SIZE];
    ASSERT_EQ(crypto_ecdsa_sign(mint->private_key, signing_bytes->data,
                                signing_bytes->len, signature),
              CRABS_SUCCESS);
    ASSERT_EQ(operation_signature_set(refused_op, signature, CRABS_SIG_SIZE),
              CRABS_SUCCESS);
    OPENSSL_cleanse(signature, sizeof(signature));
    serialized_buffer_destroy(signing_bytes);
  }
  EXPECT_EQ(state_machine_execute(&machine_env.machine->base_state,
                                  refused_op),
            CRABS_ERR_UNAUTHORIZED);
  operation_destroy(refused_op);

  // The stamped ML-DSA op from the installed identity DOES execute.
  operation_t* mldsa_op = _add_policy_op(&machine_env.machine->base_state,
                                         "post_rekey_pq_policy");
  ASSERT_NE(mldsa_op, nullptr);
  ASSERT_EQ(_identity_sign_and_set(machine_env.machine, mldsa_op),
            CRABS_SUCCESS);
  EXPECT_EQ(state_machine_execute(&machine_env.machine->base_state, mldsa_op),
            CRABS_SUCCESS);
  EXPECT_NE(state_find_policy(&machine_env.machine->base_state,
                              "post_rekey_pq_policy"), nullptr);
  operation_destroy(mldsa_op);

  OPENSSL_cleanse(mldsa_sk, sizeof(mldsa_sk));
  crypto_ecdsa_keypair_destroy(mint);
}

TEST_F(TestIdentityE2E, AdminTrackRekeyUpdatesKeyringInPlace) {
  ecdsa_keypair_t* mint = crypto_ecdsa_generate();
  ASSERT_NE(mint, nullptr);
  ASSERT_TRUE(_legacy_machine_create("admin", mint, &machine_env));
  user_t* admin = attribute_machine_find_user(machine_env.machine, "admin");
  ASSERT_NE(admin, nullptr);

  // First PQ install creates the keyring entry.
  uint8_t p384_sk_a[CRABS_P384_SK_SIZE];
  uint8_t p384_pk_a[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk_a, p384_sk_a), CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_P384, p384_sk_a, CRABS_P384_SK_SIZE,
                                  p384_pk_a, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);
  EXPECT_EQ(admin->key_count, 1u);
  user_key_t* bootstrap = user_key_find(admin, "bootstrap");
  ASSERT_NE(bootstrap, nullptr);
  ASSERT_EQ(bootstrap->scheme, ECDSA_P384);

  // A SECOND PQ re-key updates the SAME entry in place (a duplicate-id
  // register would refuse; the in-place update also keeps key_count stable
  // against the CRABS_MAX_KEYS_PER_USER cap across repeated re-keys).
  uint8_t p384_sk_b[CRABS_P384_SK_SIZE];
  uint8_t p384_pk_b[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk_b, p384_sk_b), CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_P384, p384_sk_b, CRABS_P384_SK_SIZE,
                                  p384_pk_b, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);
  EXPECT_EQ(admin->key_count, 1u);
  EXPECT_EQ(bootstrap->public_key_len, (uint32_t)CRABS_P384_PK_SIZE);
  EXPECT_EQ(memcmp(bootstrap->public_key, p384_pk_b, CRABS_P384_PK_SIZE), 0);
  // Stays the default.
  EXPECT_STREQ(admin->default_key_id, "bootstrap");

  OPENSSL_cleanse(p384_sk_a, sizeof(p384_sk_a));
  OPENSSL_cleanse(p384_sk_b, sizeof(p384_sk_b));
  crypto_ecdsa_keypair_destroy(mint);
}

// Re-key custody gate: a REVOKED bootstrap key is terminal. A setNodeKey
// re-key onto a machine whose registered bootstrap capability was revoked
// must REFUSE (CRABS_ERR_KEY_REVOKED) instead of silently reviving the
// terminated custody the old blanket force-activation allowed — rotation is
// the remediation path. The refusal also leaves the registry untouched.
TEST_F(TestIdentityE2E, AdminTrackRekeyRefusesRevokedBootstrapCustody) {
  ecdsa_keypair_t* mint = crypto_ecdsa_generate();
  ASSERT_NE(mint, nullptr);
  ASSERT_TRUE(_legacy_machine_create("admin", mint, &machine_env));
  user_t* admin = attribute_machine_find_user(machine_env.machine, "admin");
  ASSERT_NE(admin, nullptr);

  // First P-384 install creates the keyring-bearing 'bootstrap' custody.
  uint8_t p384_sk_a[CRABS_P384_SK_SIZE];
  uint8_t p384_pk_a[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk_a, p384_sk_a), CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_P384, p384_sk_a, CRABS_P384_SK_SIZE,
                                  p384_pk_a, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);
  user_key_t* bootstrap = user_key_find(admin, "bootstrap");
  ASSERT_NE(bootstrap, nullptr);
  ASSERT_EQ(bootstrap->status, KEY_ACTIVE);

  // Terminate the custody (keyring-only default: the revoke clears the
  // default pointer since no active replacement remains).
  ASSERT_EQ(user_key_revoke(admin, "bootstrap"), CRABS_SUCCESS);
  ASSERT_EQ(bootstrap->status, KEY_REVOKED);

  // A re-key to a DIFFERENT P-384 identity refuses with CRABS_ERR_KEY_REVOKED.
  uint8_t p384_sk_b[CRABS_P384_SK_SIZE];
  uint8_t p384_pk_b[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk_b, p384_sk_b), CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_P384, p384_sk_b, CRABS_P384_SK_SIZE,
                                  p384_pk_b, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  const uint64_t version_before = machine_env.machine->base_state.version;
  EXPECT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_ERR_KEY_REVOKED);

  // The refusal is mutation-free: status stays REVOKED, the registered pk
  // bytes (keyring entry AND legacy slot) unchanged, key_count stable, and
  // the state version does not churn.
  EXPECT_EQ(bootstrap->status, KEY_REVOKED);
  EXPECT_EQ(bootstrap->public_key_len, (uint32_t)CRABS_P384_PK_SIZE);
  EXPECT_EQ(memcmp(bootstrap->public_key, p384_pk_a, CRABS_P384_PK_SIZE), 0);
  {
    const uint8_t zero33[33] = {0};
    EXPECT_EQ(memcmp(admin->public_key, zero33, 33), 0);
  }
  EXPECT_EQ(admin->key_count, 1u);
  EXPECT_STREQ(admin->default_key_id, "");
  EXPECT_EQ(machine_env.machine->base_state.version, version_before);

  // Even re-installing the SAME identity does not resurrect the revoked
  // capability — revocation is terminal regardless of alignment.
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_P384, p384_sk_a, CRABS_P384_SK_SIZE,
                                  p384_pk_a, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  EXPECT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_ERR_KEY_REVOKED);
  EXPECT_EQ(bootstrap->status, KEY_REVOKED);
  EXPECT_EQ(memcmp(bootstrap->public_key, p384_pk_a, CRABS_P384_PK_SIZE), 0);

  OPENSSL_cleanse(p384_sk_a, sizeof(p384_sk_a));
  OPENSSL_cleanse(p384_sk_b, sizeof(p384_sk_b));
  crypto_ecdsa_keypair_destroy(mint);
}

// Default preservation: an admin's LIVE non-bootstrap default (e.g. a second
// registered key the operator promoted) survives a re-key untouched — fresh
// custody refreshes the identity capability, not the admin's chosen default.
TEST_F(TestIdentityE2E, AdminTrackRekeyPreservesLiveNonBootstrapDefault) {
  ecdsa_keypair_t* mint = crypto_ecdsa_generate();
  ASSERT_NE(mint, nullptr);
  ASSERT_TRUE(_legacy_machine_create("admin", mint, &machine_env));
  user_t* admin = attribute_machine_find_user(machine_env.machine, "admin");
  ASSERT_NE(admin, nullptr);

  // First P-384 install creates 'bootstrap' as the admin's default.
  uint8_t p384_sk_a[CRABS_P384_SK_SIZE];
  uint8_t p384_pk_a[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk_a, p384_sk_a), CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_P384, p384_sk_a, CRABS_P384_SK_SIZE,
                                  p384_pk_a, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);
  user_key_t* bootstrap = user_key_find(admin, "bootstrap");
  ASSERT_NE(bootstrap, nullptr);
  ASSERT_STREQ(admin->default_key_id, "bootstrap");

  // Register a SECOND key and promote it to the admin's live default.
  uint8_t ops_sk[CRABS_P384_SK_SIZE];
  uint8_t ops_pk[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(ops_pk, ops_sk), CRABS_SUCCESS);
  ASSERT_EQ(user_key_register(admin, "ops-key", ECDSA_P384, ops_pk,
                              CRABS_P384_PK_SIZE, "operator daily key"),
            CRABS_SUCCESS);
  ASSERT_EQ(user_key_set_default(admin, "ops-key"), CRABS_SUCCESS);
  ASSERT_STREQ(admin->default_key_id, "ops-key");

  // Re-key the identity to a THIRD P-384 key: the live non-bootstrap default
  // stays untouched, while 'bootstrap' mirrors the new identity in place.
  uint8_t p384_sk_c[CRABS_P384_SK_SIZE];
  uint8_t p384_pk_c[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk_c, p384_sk_c), CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_P384, p384_sk_c, CRABS_P384_SK_SIZE,
                                  p384_pk_c, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);
  EXPECT_STREQ(admin->default_key_id, "ops-key");
  EXPECT_EQ(bootstrap->status, KEY_ACTIVE);
  EXPECT_EQ(bootstrap->scheme, ECDSA_P384);
  EXPECT_EQ(bootstrap->public_key_len, (uint32_t)CRABS_P384_PK_SIZE);
  EXPECT_EQ(memcmp(bootstrap->public_key, p384_pk_c, CRABS_P384_PK_SIZE), 0);
  EXPECT_EQ(admin->key_count, 2u);

  OPENSSL_cleanse(p384_sk_a, sizeof(p384_sk_a));
  OPENSSL_cleanse(ops_sk, sizeof(ops_sk));
  OPENSSL_cleanse(p384_sk_c, sizeof(p384_sk_c));
  crypto_ecdsa_keypair_destroy(mint);
}

// Suspended-clear pin: fresh custody supersedes a temporary hold — a re-key
// onto a SUSPENDED bootstrap key re-activates it (and restores the default
// pointer the suspend cleared, since none survived).
TEST_F(TestIdentityE2E, AdminTrackRekeyReactivatesSuspendedBootstrapKey) {
  ecdsa_keypair_t* mint = crypto_ecdsa_generate();
  ASSERT_NE(mint, nullptr);
  ASSERT_TRUE(_legacy_machine_create("admin", mint, &machine_env));
  user_t* admin = attribute_machine_find_user(machine_env.machine, "admin");
  ASSERT_NE(admin, nullptr);

  uint8_t p384_sk_a[CRABS_P384_SK_SIZE];
  uint8_t p384_pk_a[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk_a, p384_sk_a), CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_P384, p384_sk_a, CRABS_P384_SK_SIZE,
                                  p384_pk_a, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);
  user_key_t* bootstrap = user_key_find(admin, "bootstrap");
  ASSERT_NE(bootstrap, nullptr);

  // Suspend the key (no active replacement: the default pointer clears).
  ASSERT_EQ(user_key_suspend(admin, "bootstrap"), CRABS_SUCCESS);
  ASSERT_EQ(bootstrap->status, KEY_SUSPENDED);
  ASSERT_STREQ(admin->default_key_id, "");

  // The re-key supersedes the hold: ACTIVE again, expiry clear, and the
  // unset default pointer is forced back onto the identity capability.
  uint8_t p384_sk_b[CRABS_P384_SK_SIZE];
  uint8_t p384_pk_b[CRABS_P384_PK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk_b, p384_sk_b), CRABS_SUCCESS);
  ASSERT_EQ(state_set_node_key_ex(&machine_env.machine->base_state,
                                  ECDSA_P384, p384_sk_b, CRABS_P384_SK_SIZE,
                                  p384_pk_b, CRABS_P384_PK_SIZE),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_admin_track_node_identity(machine_env.machine),
            CRABS_SUCCESS);
  EXPECT_EQ(bootstrap->status, KEY_ACTIVE);
  EXPECT_EQ(bootstrap->expires_at, 0u);
  EXPECT_EQ(memcmp(bootstrap->public_key, p384_pk_b, CRABS_P384_PK_SIZE), 0);
  EXPECT_STREQ(admin->default_key_id, "bootstrap");

  OPENSSL_cleanse(p384_sk_a, sizeof(p384_sk_a));
  OPENSSL_cleanse(p384_sk_b, sizeof(p384_sk_b));
  crypto_ecdsa_keypair_destroy(mint);
}
