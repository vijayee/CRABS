#include <gtest/gtest.h>
#include <openssl/crypto.h>  // OPENSSL_cleanse (test secret teardown)
extern "C" {
#include "../src/Attribute/attribute_machine.h"
#include "../src/StateMachine/state_machine.h"
#include "../src/Crypto/crypto.h"
#include "../src/Crypto/pqc.h"
#include "../src/Crypto/crypto_dispatch.h"
}
#include "test_helpers.h"

// Audit N-3: the attribute machine now validates secp256k1 public keys at
// registration, so tests must use real generated keys (not 0xAB/0xCD fill).
static void _gen_pk(uint8_t out[33]) {
  ecdsa_keypair_t* kp = crypto_ecdsa_generate();
  ASSERT_NE(kp, nullptr);
  memcpy(out, kp->public_key, 33);
  crypto_ecdsa_keypair_destroy(kp);
}

class TestAttributeMachine : public ::testing::Test {
protected:
  attribute_machine_t* am;
  uint8_t admin_pk[33];

  void SetUp() override {
    _gen_pk(admin_pk);
    am = attribute_machine_create("admin", admin_pk);
  }

  void TearDown() override {
    attribute_machine_destroy(am);
  }
};

TEST_F(TestAttributeMachine, TestGenesis) {
  ASSERT_NE(am, nullptr);
  EXPECT_EQ(am->user_count, 1u);
  EXPECT_EQ(am->base_state.version, 1u);

  user_t* admin = attribute_machine_find_user(am, "admin");
  ASSERT_NE(admin, nullptr);
  EXPECT_STREQ(admin->user_id, "admin");
  EXPECT_EQ(admin->status, USER_ACTIVE);
  EXPECT_EQ(admin->key_version, 1u);
  EXPECT_EQ(admin->attribute_count, 1u);

  // Admin should have role:admin attribute
  attribute_value_t* attr = attribute_machine_find_attribute(admin, "role");
  ASSERT_NE(attr, nullptr);
  EXPECT_STREQ(attr->value, "role:admin");
  EXPECT_STREQ(attr->verified_by, "admin");
}

TEST_F(TestAttributeMachine, TestGenesisNullParams) {
  attribute_machine_t* null_am = attribute_machine_create(NULL, admin_pk);
  EXPECT_EQ(null_am, nullptr);

  uint8_t pk[33] = {0};
  null_am = attribute_machine_create("admin", NULL);
  EXPECT_EQ(null_am, nullptr);
}

TEST_F(TestAttributeMachine, TestRegisterUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);

  crabs_error_e result = attribute_machine_register_user(am, "alice", user_pk, "dept:eng|level:senior");
  EXPECT_EQ(result, CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_STREQ(alice->user_id, "alice");
  EXPECT_EQ(alice->status, USER_ACTIVE);
  EXPECT_EQ(alice->attribute_count, 2u);

  // Check first attribute: dept:eng
  EXPECT_STREQ(alice->attributes[0].value, "dept:eng");
  // Check second attribute: level:senior
  EXPECT_STREQ(alice->attributes[1].value, "level:senior");

  // Version should have incremented
  EXPECT_EQ(am->base_state.version, 2u);
  EXPECT_EQ(am->user_count, 2u);
}

TEST_F(TestAttributeMachine, TestRegisterUserNullAttrs) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);

  crabs_error_e result = attribute_machine_register_user(am, "bob", user_pk, NULL);
  EXPECT_EQ(result, CRABS_SUCCESS);

  user_t* bob = attribute_machine_find_user(am, "bob");
  ASSERT_NE(bob, nullptr);
  EXPECT_EQ(bob->attribute_count, 0u);
}

// R7-08: register_user must not mint privileged attributes (role, admin,
// owner, ...) from initial_attrs. Privileged attributes are granted only via
// the admin grant_role path; a public register_user call must not be able to
// create a role:admin user.
TEST_F(TestAttributeMachine, TestRegisterUserRejectsPrivilegedAttrs) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);

  crabs_error_e result = attribute_machine_register_user(am, "alice", user_pk, "role:admin");
  EXPECT_EQ(result, CRABS_ERR_INVALID_PARAM);

  // User must not have been created.
  EXPECT_EQ(attribute_machine_find_user(am, "alice"), nullptr);

  // Non-privileged attributes still work.
  result = attribute_machine_register_user(am, "bob", user_pk, "dept:eng|level:senior");
  EXPECT_EQ(result, CRABS_SUCCESS);
}

TEST_F(TestAttributeMachine, TestRegisterDuplicateUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);

  crabs_error_e result = attribute_machine_register_user(am, "alice", user_pk, "dept:eng");
  EXPECT_EQ(result, CRABS_SUCCESS);

  // Try registering same user_id again
  result = attribute_machine_register_user(am, "alice", user_pk, "dept:sales");
  EXPECT_EQ(result, CRABS_ERR_DUPLICATE_OPERATION);
}

TEST_F(TestAttributeMachine, TestRegisterUserNullParams) {
  uint8_t user_pk[33] = {0};
  EXPECT_EQ(attribute_machine_register_user(NULL, "alice", user_pk, NULL), CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attribute_machine_register_user(am, NULL, user_pk, NULL), CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attribute_machine_register_user(am, "alice", NULL, NULL), CRABS_ERR_INVALID_PARAM);
}

TEST_F(TestAttributeMachine, TestGrantRole) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  crabs_error_e result = attribute_machine_grant_role(am, "alice", "role", "editor", "admin");
  EXPECT_EQ(result, CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_TRUE(attribute_machine_user_has_role(alice, "role"));

  attribute_value_t* attr = attribute_machine_find_attribute(alice, "role");
  ASSERT_NE(attr, nullptr);
  EXPECT_STREQ(attr->value, "role:editor");
  EXPECT_STREQ(attr->verified_by, "admin");
}

TEST_F(TestAttributeMachine, TestGrantRoleUpdatesExisting) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  attribute_machine_grant_role(am, "alice", "role", "viewer", "admin");
  attribute_machine_grant_role(am, "alice", "role", "editor", "admin");

  user_t* alice = attribute_machine_find_user(am, "alice");
  EXPECT_EQ(alice->attribute_count, 1u);

  attribute_value_t* attr = attribute_machine_find_attribute(alice, "role");
  ASSERT_NE(attr, nullptr);
  EXPECT_STREQ(attr->value, "role:editor");
}

TEST_F(TestAttributeMachine, TestGrantRoleUserNotFound) {
  crabs_error_e result = attribute_machine_grant_role(am, "nonexistent", "role", "admin", "admin");
  EXPECT_EQ(result, CRABS_ERR_USER_NOT_FOUND);
}

TEST_F(TestAttributeMachine, TestGrantRoleSuspendedUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  attribute_machine_suspend_user(am, "alice", "admin");

  crabs_error_e result = attribute_machine_grant_role(am, "alice", "role", "editor", "admin");
  EXPECT_EQ(result, CRABS_ERR_USER_SUSPENDED);
}

TEST_F(TestAttributeMachine, TestRevokeRole) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  crabs_test_register_user_with_role(am, "alice", user_pk, "role", "editor");

  user_t* alice = attribute_machine_find_user(am, "alice");
  EXPECT_EQ(alice->attribute_count, 1u);
  EXPECT_TRUE(attribute_machine_user_has_role(alice, "role"));

  crabs_error_e result = attribute_machine_revoke_role(am, "alice", "role", "admin");
  EXPECT_EQ(result, CRABS_SUCCESS);

  // Refresh pointer (should still be valid)
  alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->attribute_count, 0u);
  EXPECT_FALSE(attribute_machine_user_has_role(alice, "role"));
}

TEST_F(TestAttributeMachine, TestRevokeRoleNotFound) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  crabs_error_e result = attribute_machine_revoke_role(am, "alice", "nonexistent_role", "admin");
  EXPECT_EQ(result, CRABS_ERR_RESOURCE_NOT_FOUND);
}

TEST_F(TestAttributeMachine, TestRevokeRoleUserNotFound) {
  crabs_error_e result = attribute_machine_revoke_role(am, "nonexistent", "role", "admin");
  EXPECT_EQ(result, CRABS_ERR_USER_NOT_FOUND);
}

TEST_F(TestAttributeMachine, TestRevokeRoleShiftsAttributes) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, "dept:eng|level:senior");
  attribute_machine_grant_role(am, "alice", "role", "editor", "admin");

  user_t* alice = attribute_machine_find_user(am, "alice");
  EXPECT_EQ(alice->attribute_count, 3u);

  // Revoke "dept" which is in the middle
  crabs_error_e result = attribute_machine_revoke_role(am, "alice", "dept", "admin");
  EXPECT_EQ(result, CRABS_SUCCESS);

  alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->attribute_count, 2u);

  // The remaining attributes should still be accessible
  EXPECT_TRUE(attribute_machine_user_has_role(alice, "role"));
  EXPECT_TRUE(attribute_machine_user_has_role(alice, "level"));
  EXPECT_FALSE(attribute_machine_user_has_role(alice, "dept"));
}

TEST_F(TestAttributeMachine, TestSelfAssert) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  crabs_error_e result = attribute_machine_self_assert(am, "email", "alice@example.com", "alice");
  EXPECT_EQ(result, CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->attribute_count, 1u);

  attribute_value_t* attr = attribute_machine_find_attribute(alice, "email");
  ASSERT_NE(attr, nullptr);
  EXPECT_STREQ(attr->value, "email:alice@example.com");
  // Self-asserted: verified_by should be empty
  EXPECT_STREQ(attr->verified_by, "");
}

TEST_F(TestAttributeMachine, TestSelfAssertUpdatesExisting) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  attribute_machine_self_assert(am, "email", "old@example.com", "alice");
  attribute_machine_self_assert(am, "email", "new@example.com", "alice");

  user_t* alice = attribute_machine_find_user(am, "alice");
  EXPECT_EQ(alice->attribute_count, 1u);

  attribute_value_t* attr = attribute_machine_find_attribute(alice, "email");
  ASSERT_NE(attr, nullptr);
  EXPECT_STREQ(attr->value, "email:new@example.com");
  EXPECT_STREQ(attr->verified_by, "");
}

TEST_F(TestAttributeMachine, TestSelfAssertUserNotFound) {
  crabs_error_e result = attribute_machine_self_assert(am, "email", "test@test.com", "nonexistent");
  EXPECT_EQ(result, CRABS_ERR_USER_NOT_FOUND);
}

TEST_F(TestAttributeMachine, TestSelfAssertSuspendedUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);
  attribute_machine_suspend_user(am, "alice", "admin");

  crabs_error_e result = attribute_machine_self_assert(am, "email", "test@test.com", "alice");
  EXPECT_EQ(result, CRABS_ERR_USER_SUSPENDED);
}

TEST_F(TestAttributeMachine, TestVerifyIdentity) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  // Admin verifies alice's identity
  crabs_error_e result = attribute_machine_verify_identity(am, "alice", "email", "alice@example.com", "admin");
  EXPECT_EQ(result, CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->attribute_count, 1u);

  attribute_value_t* attr = attribute_machine_find_attribute(alice, "email");
  ASSERT_NE(attr, nullptr);
  EXPECT_STREQ(attr->value, "email:alice@example.com");
  EXPECT_STREQ(attr->verified_by, "admin");
}

TEST_F(TestAttributeMachine, TestVerifyIdentityUpdatesExisting) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  // Alice self-asserts first
  attribute_machine_self_assert(am, "email", "alice@old.com", "alice");

  // Then admin verifies with updated value
  attribute_machine_verify_identity(am, "alice", "email", "alice@new.com", "admin");

  user_t* alice = attribute_machine_find_user(am, "alice");
  attribute_value_t* attr = attribute_machine_find_attribute(alice, "email");
  ASSERT_NE(attr, nullptr);
  EXPECT_STREQ(attr->value, "email:alice@new.com");
  EXPECT_STREQ(attr->verified_by, "admin");
}

TEST_F(TestAttributeMachine, TestVerifyIdentityUserNotFound) {
  crabs_error_e result = attribute_machine_verify_identity(am, "nonexistent", "email", "test@test.com", "admin");
  EXPECT_EQ(result, CRABS_ERR_USER_NOT_FOUND);
}

TEST_F(TestAttributeMachine, TestVerifyIdentitySuspendedUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);
  attribute_machine_suspend_user(am, "alice", "admin");

  crabs_error_e result = attribute_machine_verify_identity(am, "alice", "email", "test@test.com", "admin");
  EXPECT_EQ(result, CRABS_ERR_USER_SUSPENDED);
}

TEST_F(TestAttributeMachine, TestVerifyIdentityRejectsPrivilegedAttribute) {
  // R8-A-1: verify_identity must not mint privileged attributes (role:admin).
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  crabs_error_e result = attribute_machine_verify_identity(am, "alice", "role", "admin", "admin");
  EXPECT_EQ(result, CRABS_ERR_UNAUTHORIZED);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->attribute_count, 0u);
}

TEST_F(TestAttributeMachine, TestSuspendUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_ACTIVE);

  crabs_error_e result = attribute_machine_suspend_user(am, "alice", "admin");
  EXPECT_EQ(result, CRABS_SUCCESS);

  // Refresh pointer
  alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_SUSPENDED);
}

TEST_F(TestAttributeMachine, TestSuspendUserNotFound) {
  crabs_error_e result = attribute_machine_suspend_user(am, "nonexistent", "admin");
  EXPECT_EQ(result, CRABS_ERR_USER_NOT_FOUND);
}

// Audit follow-up (module-level gates): revoke_role, suspend_user and
// revoke_user previously performed NO signer check — any caller holding a
// reference to the attribute machine could strip roles, suspend or
// permanently revoke any account. All three are admin-gated now.
TEST_F(TestAttributeMachine, TestRevokeRoleByNonAdminRejected) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "bob", user_pk,
                                               "role", "editor"), CRABS_SUCCESS);

  EXPECT_EQ(attribute_machine_revoke_role(am, "bob", "role", "bob"),
            CRABS_ERR_UNAUTHORIZED);

  user_t* bob = attribute_machine_find_user(am, "bob");
  ASSERT_NE(bob, nullptr);
  EXPECT_TRUE(attribute_machine_user_has_role(bob, "role"));
}

TEST_F(TestAttributeMachine, TestSuspendUserByNonAdminRejected) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "bob", user_pk, NULL), CRABS_SUCCESS);

  EXPECT_EQ(attribute_machine_suspend_user(am, "bob", "bob"),
            CRABS_ERR_UNAUTHORIZED);

  user_t* bob = attribute_machine_find_user(am, "bob");
  ASSERT_NE(bob, nullptr);
  EXPECT_EQ(bob->status, USER_ACTIVE);
}

TEST_F(TestAttributeMachine, TestRevokeUserByNonAdminRejected) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "bob", user_pk, NULL), CRABS_SUCCESS);

  EXPECT_EQ(attribute_machine_revoke_user(am, "bob", "bob"),
            CRABS_ERR_UNAUTHORIZED);

  user_t* bob = attribute_machine_find_user(am, "bob");
  ASSERT_NE(bob, nullptr);
  EXPECT_EQ(bob->status, USER_ACTIVE);
}

TEST_F(TestAttributeMachine, TestAdminGateUnknownAndSuspendedSigner) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "bob", user_pk, NULL), CRABS_SUCCESS);

  // Unknown signer → USER_NOT_FOUND (not silently authorized).
  EXPECT_EQ(attribute_machine_revoke_user(am, "bob", "ghost"),
            CRABS_ERR_USER_NOT_FOUND);

  // A suspended admin loses the gate too (status is whitelisted, not just
  // the attribute).
  ASSERT_EQ(attribute_machine_suspend_user(am, "admin", "admin"), CRABS_SUCCESS);
  EXPECT_EQ(attribute_machine_revoke_user(am, "bob", "admin"),
            CRABS_ERR_USER_SUSPENDED);
}

// R8-C-4: revocation is terminal. suspend_user must not downgrade a REVOKED
// user to the recoverable SUSPENDED state, or activate_user could resurrect
// a revoked user.
TEST_F(TestAttributeMachine, TestSuspendRevokedUserIsTerminal) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, NULL), CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_revoke_user(am, "alice", "admin"), CRABS_SUCCESS);

  crabs_error_e result = attribute_machine_suspend_user(am, "alice", "admin");
  EXPECT_NE(result, CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_REVOKED);
}

// R7-07: crypto_revoke_and_rotate suspends the user during key-compromise
// recovery, but there was no reactivation path — the "recovery" was a
// permanent lockout. attribute_machine_activate_user restores a SUSPENDED
// user to ACTIVE under admin authorization.
TEST_F(TestAttributeMachine, TestActivateUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, NULL), CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  uint64_t version_before_suspend = alice->key_version;

  ASSERT_EQ(attribute_machine_suspend_user(am, "alice", "admin"), CRABS_SUCCESS);
  alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_SUSPENDED);
  uint64_t version_after_suspend = alice->key_version;
  EXPECT_EQ(version_after_suspend, version_before_suspend + 1);

  crabs_error_e result = attribute_machine_activate_user(am, "alice", "admin");
  EXPECT_EQ(result, CRABS_SUCCESS);

  alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_ACTIVE);
  // R8-A-5: key_version IS bumped by reactivation, so signatures made during
  // suspension at the old version are invalidated even if the key was not
  // rotated.
  EXPECT_EQ(alice->key_version, version_after_suspend + 1);
}

TEST_F(TestAttributeMachine, TestActivateUserRequiresAdmin) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, NULL), CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_suspend_user(am, "alice", "admin"), CRABS_SUCCESS);

  // bob has role:user, not role:admin — reactivation must be rejected.
  uint8_t bob_pk[33];
  _gen_pk(bob_pk);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "bob", bob_pk, "role", "user"), CRABS_SUCCESS);

  crabs_error_e result = attribute_machine_activate_user(am, "alice", "bob");
  EXPECT_EQ(result, CRABS_ERR_UNAUTHORIZED);

  // alice stays suspended.
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_SUSPENDED);
}

TEST_F(TestAttributeMachine, TestActivateUserNotFound) {
  crabs_error_e result = attribute_machine_activate_user(am, "nonexistent", "admin");
  EXPECT_EQ(result, CRABS_ERR_USER_NOT_FOUND);
}

TEST_F(TestAttributeMachine, TestActivateUserAlreadyActive) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, NULL), CRABS_SUCCESS);

  // An already-active user is not in a recoverable state.
  crabs_error_e result = attribute_machine_activate_user(am, "alice", "admin");
  EXPECT_EQ(result, CRABS_ERR_INVALID_PARAM);
}

TEST_F(TestAttributeMachine, TestActivateRevokedUserRejected) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, NULL), CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_revoke_user(am, "alice", "admin"), CRABS_SUCCESS);

  // Revocation is terminal (audit H-C): a REVOKED user cannot be reactivated.
  crabs_error_e result = attribute_machine_activate_user(am, "alice", "admin");
  EXPECT_EQ(result, CRABS_ERR_INVALID_PARAM);
}

// Regression for audit H-C: attribute_machine_revoke_user sets USER_REVOKED.
// Revocation is terminal — the enum value was previously declared but never
// assigned, so there was no way to actually revoke a user.
TEST_F(TestAttributeMachine, TestRevokeUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, NULL), CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_ACTIVE);

  EXPECT_EQ(attribute_machine_revoke_user(am, "alice", "admin"), CRABS_SUCCESS);
  alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_REVOKED);
}

TEST_F(TestAttributeMachine, TestRevokeUserNotFound) {
  EXPECT_EQ(attribute_machine_revoke_user(am, "nonexistent", "admin"), CRABS_ERR_USER_NOT_FOUND);
}

// Regression for audit H-C: temp attributes with expires_at in the past are
// pruned once the platform injects a wall clock via attribute_machine_set_time.
// Without set_time, current_time_ms stays 0 and expired temp attrs are never
// pruned (they would grant authority indefinitely).
TEST_F(TestAttributeMachine, TestTempAttrExpiredAfterSetTime) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "alice", user_pk, "role", "member"), CRABS_SUCCESS);

  // Issue a temp attribute with 5000ms duration at time 1000 → expires at 6000.
  // issue_temporary grants to users whose attribute NAME matches `role`; alice
  // has "role:member" so name "role" matches.
  attribute_machine_set_time(am, 1000);
  ASSERT_EQ(attribute_machine_issue_temporary(am, "clearance", "confidential", "role", 5000), CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->temp_attrs == NULL, false); // temp attr present

  // Advance time past expiry and prune.
  attribute_machine_set_time(am, 7000);
  uint32_t pruned = attribute_machine_prune_expired_temporary(am);
  EXPECT_GT(pruned, 0u);

  alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->temp_attrs, nullptr); // expired temp attr removed
}

TEST_F(TestAttributeMachine, TestFindUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  user_t* found = attribute_machine_find_user(am, "alice");
  ASSERT_NE(found, nullptr);
  EXPECT_STREQ(found->user_id, "alice");

  user_t* not_found = attribute_machine_find_user(am, "bob");
  EXPECT_EQ(not_found, nullptr);
}

TEST_F(TestAttributeMachine, TestFindUserNullParams) {
  EXPECT_EQ(attribute_machine_find_user(NULL, "admin"), nullptr);
  EXPECT_EQ(attribute_machine_find_user(am, NULL), nullptr);
}

TEST_F(TestAttributeMachine, TestFindAttribute) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, "dept:eng|level:senior");

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  attribute_value_t* attr = attribute_machine_find_attribute(alice, "dept");
  ASSERT_NE(attr, nullptr);
  EXPECT_STREQ(attr->value, "dept:eng");

  attr = attribute_machine_find_attribute(alice, "level");
  ASSERT_NE(attr, nullptr);
  EXPECT_STREQ(attr->value, "level:senior");

  attr = attribute_machine_find_attribute(alice, "nonexistent");
  EXPECT_EQ(attr, nullptr);
}

TEST_F(TestAttributeMachine, TestFindAttributeNullParams) {
  uint8_t user_pk[33] = {0};
  crabs_test_register_user_with_role(am, "test", user_pk, "role", "test");
  user_t* user = attribute_machine_find_user(am, "test");

  EXPECT_EQ(attribute_machine_find_attribute(NULL, "role"), nullptr);
  EXPECT_EQ(attribute_machine_find_attribute(user, NULL), nullptr);
}

TEST_F(TestAttributeMachine, TestUserHasRole) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, "dept:eng");
  attribute_machine_grant_role(am, "alice", "role", "editor", "admin");

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  EXPECT_TRUE(attribute_machine_user_has_role(alice, "role"));
  EXPECT_TRUE(attribute_machine_user_has_role(alice, "dept"));
  EXPECT_FALSE(attribute_machine_user_has_role(alice, "admin"));
  EXPECT_FALSE(attribute_machine_user_has_role(alice, "nonexistent"));
}

TEST_F(TestAttributeMachine, TestUserHasRoleNullParams) {
  uint8_t user_pk[33] = {0};
  crabs_test_register_user_with_role(am, "test", user_pk, "role", "test");
  user_t* user = attribute_machine_find_user(am, "test");

  EXPECT_FALSE(attribute_machine_user_has_role(NULL, "role"));
  EXPECT_FALSE(attribute_machine_user_has_role(user, NULL));
}

TEST_F(TestAttributeMachine, TestIssueTemporaryAttribute) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, "dept:worker");

  am->current_time_ms = 1000;

  // Issue temporary attribute to users with "dept" attribute
  // Note: admin (with "role:admin") won't match "dept"
  crabs_error_e result = attribute_machine_issue_temporary(am, "clearance", "confidential", "dept", 5000);
  EXPECT_EQ(result, CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  ASSERT_NE(alice->temp_attrs, nullptr);

  temp_attr_list_t* temp = alice->temp_attrs;
  EXPECT_STREQ(temp->name, "clearance:confidential");
  EXPECT_STREQ(temp->value, "confidential");
  EXPECT_EQ(temp->issued_at, 1000u);
  EXPECT_EQ(temp->expires_at, 6000u);
}

TEST_F(TestAttributeMachine, TestIssueTemporarySkipsSuspendedUser) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, "dept:worker");
  attribute_machine_suspend_user(am, "alice", "admin");

  am->current_time_ms = 1000;

  crabs_error_e result = attribute_machine_issue_temporary(am, "clearance", "confidential", "dept", 5000);
  EXPECT_EQ(result, CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  // Suspended user should not receive temporary attributes
  EXPECT_EQ(alice->temp_attrs, nullptr);
}

TEST_F(TestAttributeMachine, TestIssueTemporaryNoMatchingUsers) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, "dept:eng");

  am->current_time_ms = 1000;

  // No user (other than admin) has "team:worker" attribute
  // Admin has "role:admin", so searching for "team" won't match admin either
  crabs_error_e result = attribute_machine_issue_temporary(am, "clearance", "confidential", "team", 5000);
  EXPECT_EQ(result, CRABS_SUCCESS);
}

TEST_F(TestAttributeMachine, TestIssueTemporaryZeroDuration) {
  crabs_error_e result = attribute_machine_issue_temporary(am, "clearance", "confidential", "role", 0);
  EXPECT_EQ(result, CRABS_ERR_INVALID_PARAM);
}

TEST_F(TestAttributeMachine, TestIssueTemporaryNullParams) {
  EXPECT_EQ(attribute_machine_issue_temporary(NULL, "a", "v", "r", 100), CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attribute_machine_issue_temporary(am, NULL, "v", "r", 100), CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attribute_machine_issue_temporary(am, "a", NULL, "r", 100), CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attribute_machine_issue_temporary(am, "a", "v", NULL, 100), CRABS_ERR_INVALID_PARAM);
}

TEST_F(TestAttributeMachine, TestPruneExpiredTemporary) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, "dept:worker");

  am->current_time_ms = 1000;
  // Only alice has "dept" attribute (admin has "role")
  attribute_machine_issue_temporary(am, "clearance", "confidential", "dept", 5000);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  ASSERT_NE(alice->temp_attrs, nullptr);

  // Advance time past expiry
  am->current_time_ms = 7000;

  uint32_t pruned = attribute_machine_prune_expired_temporary(am);
  EXPECT_EQ(pruned, 1u);

  // Refresh pointer
  alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->temp_attrs, nullptr);
}

TEST_F(TestAttributeMachine, TestPruneExpiredTemporaryKeepsValid) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, "dept:worker");

  am->current_time_ms = 1000;
  attribute_machine_issue_temporary(am, "clearance", "confidential", "dept", 10000);

  // Advance time but not past expiry
  am->current_time_ms = 5000;

  uint32_t pruned = attribute_machine_prune_expired_temporary(am);
  EXPECT_EQ(pruned, 0u);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  ASSERT_NE(alice->temp_attrs, nullptr);
}

TEST_F(TestAttributeMachine, TestPruneExpiredTemporaryMultipleUsers) {
  uint8_t pk1[33], pk2[33];
  _gen_pk(pk1);
  _gen_pk(pk2);
  attribute_machine_register_user(am, "alice", pk1, "dept:worker");
  attribute_machine_register_user(am, "bob", pk2, "dept:worker");

  am->current_time_ms = 1000;
  // Only alice and bob have "dept" attribute (admin has "role")
  attribute_machine_issue_temporary(am, "clearance", "confidential", "dept", 5000);

  // Both users should have temp attrs
  user_t* alice = attribute_machine_find_user(am, "alice");
  user_t* bob = attribute_machine_find_user(am, "bob");
  ASSERT_NE(alice, nullptr);
  ASSERT_NE(bob, nullptr);
  EXPECT_NE(alice->temp_attrs, nullptr);
  EXPECT_NE(bob->temp_attrs, nullptr);

  // Advance time past expiry
  am->current_time_ms = 7000;
  uint32_t pruned = attribute_machine_prune_expired_temporary(am);
  EXPECT_EQ(pruned, 2u);

  // Both should have no temp attrs now
  alice = attribute_machine_find_user(am, "alice");
  bob = attribute_machine_find_user(am, "bob");
  EXPECT_EQ(alice->temp_attrs, nullptr);
  EXPECT_EQ(bob->temp_attrs, nullptr);
}

TEST_F(TestAttributeMachine, TestPruneExpiredNullMachine) {
  uint32_t pruned = attribute_machine_prune_expired_temporary(NULL);
  EXPECT_EQ(pruned, 0u);
}

TEST_F(TestAttributeMachine, TestPublicKeyStored) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(memcmp(alice->public_key, user_pk, 33), 0);
}

TEST_F(TestAttributeMachine, TestAdminPublicKeyStored) {
  user_t* admin = attribute_machine_find_user(am, "admin");
  ASSERT_NE(admin, nullptr);
  EXPECT_EQ(memcmp(admin->public_key, admin_pk, 33), 0);
}

TEST_F(TestAttributeMachine, TestVersionIncrements) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);

  uint64_t initial_version = am->base_state.version;

  attribute_machine_register_user(am, "alice", user_pk, NULL);
  EXPECT_EQ(am->base_state.version, initial_version + 1);

  attribute_machine_grant_role(am, "alice", "role", "editor", "admin");
  EXPECT_EQ(am->base_state.version, initial_version + 2);

  attribute_machine_self_assert(am, "email", "alice@test.com", "alice");
  EXPECT_EQ(am->base_state.version, initial_version + 3);

  attribute_machine_verify_identity(am, "alice", "email", "alice@test.com", "admin");
  EXPECT_EQ(am->base_state.version, initial_version + 4);

  attribute_machine_revoke_role(am, "alice", "email", "admin");
  EXPECT_EQ(am->base_state.version, initial_version + 5);

  attribute_machine_suspend_user(am, "alice", "admin");
  EXPECT_EQ(am->base_state.version, initial_version + 6);
}

TEST_F(TestAttributeMachine, TestKeyVersionIncrements) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  user_t* alice = attribute_machine_find_user(am, "alice");
  uint64_t initial_kv = alice->key_version;

  attribute_machine_grant_role(am, "alice", "role", "editor", "admin");
  alice = attribute_machine_find_user(am, "alice");
  EXPECT_EQ(alice->key_version, initial_kv + 1);

  attribute_machine_self_assert(am, "email", "a@a.com", "alice");
  alice = attribute_machine_find_user(am, "alice");
  EXPECT_EQ(alice->key_version, initial_kv + 2);
}

TEST_F(TestAttributeMachine, TestMaxAttributes) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  attribute_machine_register_user(am, "alice", user_pk, NULL);

  // Fill up to max attributes
  for (uint32_t i = 0; i < CRABS_MAX_ATTRIBUTES; i++) {
    char name[32];
    snprintf(name, sizeof(name), "attr%u", i);
    crabs_error_e result = attribute_machine_grant_role(am, "alice", name, "val", "admin");
    EXPECT_EQ(result, CRABS_SUCCESS);
  }

  // One more should fail
  crabs_error_e result = attribute_machine_grant_role(am, "alice", "overflow", "val", "admin");
  EXPECT_EQ(result, CRABS_ERR_INVARIANT_VIOLATED);
}

TEST_F(TestAttributeMachine, TestDestroyNull) {
  // Should not crash
  attribute_machine_destroy(NULL);
}
// Regression for audit C-5: a user must not be able to self-assert a
// privileged attribute (role:admin, admin, member, etc.) — those require an
// admin grant.
TEST_F(TestAttributeMachine, TestSelfAssertRejectsPrivileged) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, "dept:eng"), CRABS_SUCCESS);

  EXPECT_EQ(attribute_machine_self_assert(am, "role", "admin", "alice"),
            CRABS_ERR_UNAUTHORIZED);
  EXPECT_EQ(attribute_machine_self_assert(am, "admin", "true", "alice"),
            CRABS_ERR_UNAUTHORIZED);
  EXPECT_EQ(attribute_machine_self_assert(am, "member", "true", "alice"),
            CRABS_ERR_UNAUTHORIZED);

  // A non-privileged self-assert still works.
  EXPECT_EQ(attribute_machine_self_assert(am, "email", "alice@example.com", "alice"),
            CRABS_SUCCESS);
}

// Regression for audit F-1: a self-asserted attribute whose name is not
// privileged but whose value is a privileged word (e.g. clearance:admin) is
// stored as the whole token "clearance:admin". The end-to-end authorization
// regression (that this token does not satisfy "role:admin") lives in
// test_crypto.cpp's VerifyAuthTest.SelfAssertValueDoesNotAuthorize.
TEST_F(TestAttributeMachine, TestSelfAssertValueCollisionStoredNamespaced) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, "dept:eng"), CRABS_SUCCESS);

  ASSERT_EQ(attribute_machine_self_assert(am, "clearance", "admin", "alice"),
            CRABS_SUCCESS);

  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  bool found = false;
  for (uint32_t i = 0; i < alice->attribute_count; i++) {
    if (strcmp(alice->attributes[i].value, "clearance:admin") == 0) found = true;
  }
  EXPECT_TRUE(found);
}

// ============================================================
// Round 4 audit regression tests
// ============================================================

// R4-2: a REVOKED user must be rejected by the direct API paths that
// previously only checked == USER_SUSPENDED. The H-C fix whitelisted
// USER_ACTIVE in the main authorization path but not in these direct APIs.
TEST_F(TestAttributeMachine, TestRevokedUserRejectedByDirectAPIs) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, "dept:eng"), CRABS_SUCCESS);

  // Revoke alice
  ASSERT_EQ(attribute_machine_revoke_user(am, "alice", "admin"), CRABS_SUCCESS);
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_REVOKED);

  // grant_role must reject a revoked target (previously let REVOKED through).
  EXPECT_EQ(attribute_machine_grant_role(am, "alice", "dept", "mgmt", "admin"),
            CRABS_ERR_USER_SUSPENDED);

  // self_assert must reject a revoked signer.
  EXPECT_EQ(attribute_machine_self_assert(am, "email", "a@b.com", "alice"),
            CRABS_ERR_USER_SUSPENDED);

  // verify_identity must reject a revoked target.
  EXPECT_EQ(attribute_machine_verify_identity(am, "alice", "dept", "eng", "admin"),
            CRABS_ERR_USER_SUSPENDED);
}

// R4-3: "verifier" and "issuer" must be in the privileged-attribute blocklist.
// A trigger with issue_attribute="verifier" must not mint a temp attribute.
TEST_F(TestAttributeMachine, TestPrivilegedAttrNamesIncludeVerifierIssuer) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "alice", user_pk, "role", "staff"), CRABS_SUCCESS);

  // self_assert of "verifier" must be rejected.
  EXPECT_EQ(attribute_machine_self_assert(am, "verifier", "admin", "alice"),
            CRABS_ERR_UNAUTHORIZED);

  // self_assert of "issuer" must be rejected.
  EXPECT_EQ(attribute_machine_self_assert(am, "issuer", "admin", "alice"),
            CRABS_ERR_UNAUTHORIZED);

  // issue_temporary with attribute="verifier" must be rejected.
  attribute_machine_set_time(am, 1000);
  EXPECT_EQ(attribute_machine_issue_temporary(am, "verifier", "admin", "role:staff", 60000),
            CRABS_ERR_UNAUTHORIZED);
  EXPECT_EQ(attribute_machine_issue_temporary(am, "issuer", "admin", "role:staff", 60000),
            CRABS_ERR_UNAUTHORIZED);
}

// R4-5: attribute names outside [A-Za-z0-9_-] must be rejected so Unicode
// homoglyphs cannot bypass the case-insensitive privileged-name blocklist.
TEST_F(TestAttributeMachine, TestAttrNameCharsetValidation) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, "dept:eng"), CRABS_SUCCESS);

  // Non-ASCII / special chars in attribute name → rejected.
  EXPECT_EQ(attribute_machine_self_assert(am, "role admin", "true", "alice"),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attribute_machine_self_assert(am, "role;admin", "true", "alice"),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attribute_machine_self_assert(am, "role(admin)", "true", "alice"),
            CRABS_ERR_INVALID_PARAM);

  // issue_temporary with bad charset → rejected.
  attribute_machine_set_time(am, 1000);
  EXPECT_EQ(attribute_machine_issue_temporary(am, "bad name", "val", "role:staff", 60000),
            CRABS_ERR_INVALID_PARAM);

  // Valid charset still works.
  EXPECT_EQ(attribute_machine_self_assert(am, "clearance_level", "secret", "alice"),
            CRABS_SUCCESS);
}

// De-wonk: a comma in an attribute value would inject a separate token into
// the attribute string (which is comma-separated). self_assert("clearance",
// "secret,admin") would produce token "clearance:secret,admin", and the
// attribute string would contain "admin" as a separate token — satisfying a
// bare "admin" policy. Reject values containing commas or spaces.
TEST_F(TestAttributeMachine, TestAttrValueCommaInjectionRejected) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, "dept:eng"), CRABS_SUCCESS);

  // Comma in value → rejected (would inject "admin" as a separate token).
  EXPECT_EQ(attribute_machine_self_assert(am, "clearance", "secret,admin", "alice"),
            CRABS_ERR_INVALID_PARAM);

  // Space in value → rejected (would break policy token parsing).
  EXPECT_EQ(attribute_machine_self_assert(am, "clearance", "secret admin", "alice"),
            CRABS_ERR_INVALID_PARAM);

  // issue_temporary with comma in value → rejected.
  attribute_machine_set_time(am, 1000);
  EXPECT_EQ(attribute_machine_issue_temporary(am, "clearance", "secret,admin", "role", 60000),
            CRABS_ERR_INVALID_PARAM);

  // grant_role with comma in value → rejected.
  EXPECT_EQ(attribute_machine_grant_role(am, "alice", "dept", "secret,admin", "admin"),
            CRABS_ERR_INVALID_PARAM);

  // verify_identity with comma in value → rejected.
  EXPECT_EQ(attribute_machine_verify_identity(am, "alice", "dept", "eng,admin", "admin"),
            CRABS_ERR_INVALID_PARAM);

  // Normal value (no comma/space) still works.
  EXPECT_EQ(attribute_machine_self_assert(am, "clearance", "secret", "alice"),
            CRABS_SUCCESS);
}

// Audit R5-1: grant_role and verify_identity must validate the attribute NAME
// charset (not just the value). self_assert and issue_temporary call
// _is_safe_attr_name, but grant_role and verify_identity previously did not —
// a caller with grant/verify authority could pass a role name like
// "role,admin" which produces the token "role,admin:value", and the comma
// splits into two tokens in the attribute string ("role" and "admin:value"),
// letting a bare "role" token satisfy unrelated policies.
TEST_F(TestAttributeMachine, TestGrantRoleRejectsBadAttrNameCharset) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, "dept:eng"), CRABS_SUCCESS);

  // grant_role with comma in role NAME → rejected (would inject "admin" as a
  // separate token via the name part).
  EXPECT_EQ(attribute_machine_grant_role(am, "alice", "role,admin", "val", "admin"),
            CRABS_ERR_INVALID_PARAM);

  // grant_role with space in role NAME → rejected.
  EXPECT_EQ(attribute_machine_grant_role(am, "alice", "role admin", "val", "admin"),
            CRABS_ERR_INVALID_PARAM);

  // grant_role with parenthesis in role NAME → rejected.
  EXPECT_EQ(attribute_machine_grant_role(am, "alice", "role(admin)", "val", "admin"),
            CRABS_ERR_INVALID_PARAM);

  // grant_role with semicolon in role NAME → rejected.
  EXPECT_EQ(attribute_machine_grant_role(am, "alice", "role;admin", "val", "admin"),
            CRABS_ERR_INVALID_PARAM);

  // Valid charset still works.
  EXPECT_EQ(attribute_machine_grant_role(am, "alice", "clearance", "secret", "admin"),
            CRABS_SUCCESS);
}

TEST_F(TestAttributeMachine, TestVerifyIdentityRejectsBadAttrNameCharset) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, "dept:eng"), CRABS_SUCCESS);

  // verify_identity with comma in attribute NAME → rejected.
  EXPECT_EQ(attribute_machine_verify_identity(am, "alice", "email,admin", "val", "admin"),
            CRABS_ERR_INVALID_PARAM);

  // verify_identity with space in attribute NAME → rejected.
  EXPECT_EQ(attribute_machine_verify_identity(am, "alice", "email admin", "val", "admin"),
            CRABS_ERR_INVALID_PARAM);

  // verify_identity with parenthesis in attribute NAME → rejected.
  EXPECT_EQ(attribute_machine_verify_identity(am, "alice", "email(admin)", "val", "admin"),
            CRABS_ERR_INVALID_PARAM);

  // Valid charset still works.
  EXPECT_EQ(attribute_machine_verify_identity(am, "alice", "email", "alice@test.com", "admin"),
            CRABS_SUCCESS);
}

// Audit R5-2: _parse_attributes (used by register_user for initial attributes)
// must validate the name part of each "name:value" token against the safe
// charset. Previously it only checked for commas in the whole token (de-wonk)
// but did not validate the name part — a name like "role admin" (with a space)
// would be stored without rejection.
TEST_F(TestAttributeMachine, TestRegisterUserRejectsBadAttrNameInInitialAttrs) {
  uint8_t user_pk[33];
  _gen_pk(user_pk);

  // Initial attrs with a space in the name part → the malformed token is
  // skipped (not stored), so the user is registered with fewer attributes.
  ASSERT_EQ(attribute_machine_register_user(am, "alice", user_pk, "bad name:value|dept:eng"),
            CRABS_SUCCESS);
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  // The "bad name:value" token is rejected; only "dept:eng" is stored.
  EXPECT_EQ(alice->attribute_count, 1u);
  EXPECT_STREQ(alice->attributes[0].value, "dept:eng");

  // Initial attrs with a comma in the name part → rejected by the de-wonk
  // comma check (the whole token contains a comma).
  uint8_t user_pk2[33];
  _gen_pk(user_pk2);
  ASSERT_EQ(attribute_machine_register_user(am, "bob", user_pk2, "role,admin:value"),
            CRABS_SUCCESS);
  user_t* bob = attribute_machine_find_user(am, "bob");
  ASSERT_NE(bob, nullptr);
  // The comma-containing token is rejected; bob has no attributes.
  EXPECT_EQ(bob->attribute_count, 0u);

  // Initial attrs with parenthesis in the name part → rejected by charset.
  uint8_t user_pk3[33];
  _gen_pk(user_pk3);
  ASSERT_EQ(attribute_machine_register_user(am, "carol", user_pk3, "name(attr):value|dept:eng"),
            CRABS_SUCCESS);
  user_t* carol = attribute_machine_find_user(am, "carol");
  ASSERT_NE(carol, nullptr);
  // The "name(attr):value" token is rejected; only "dept:eng" is stored.
  EXPECT_EQ(carol->attribute_count, 1u);
  EXPECT_STREQ(carol->attributes[0].value, "dept:eng");

  // Valid charset in all name parts → all attributes stored.
  uint8_t user_pk4[33];
  _gen_pk(user_pk4);
  ASSERT_EQ(attribute_machine_register_user(am, "dave", user_pk4, "dept:eng|clearance:secret"),
            CRABS_SUCCESS);
  ASSERT_EQ(attribute_machine_grant_role(am, "dave", "role", "staff", "admin"),
            CRABS_SUCCESS);
  user_t* dave = attribute_machine_find_user(am, "dave");
  ASSERT_NE(dave, nullptr);
  EXPECT_EQ(dave->attribute_count, 3u);
}

// Change notification: attribute mutations fire CRABS_CHANGE_ATTRIBUTE.
TEST_F(TestAttributeMachine, ChangeHookFiresOnAttributeMutations) {
  static char captured_type[CRABS_MAX_OP_NAME];
  static char captured_target[CRABS_MAX_USER_ID];
  static int captured_kind;
  static int captured_count;
  captured_count = 0;
  state_set_change_hook(&am->base_state, [](state_t* hook_state,
                                            const crabs_change_event_t* event,
                                            void* user_data) {
    (void)hook_state; (void)user_data;
    captured_kind = (int)event->kind;
    if (event->type != NULL) {
      strncpy(captured_type, event->type, sizeof(captured_type) - 1);
      captured_type[sizeof(captured_type) - 1] = '\0';
    }
    if (event->target != NULL) {
      strncpy(captured_target, event->target, sizeof(captured_target) - 1);
      captured_target[sizeof(captured_target) - 1] = '\0';
    }
    captured_count++;
  }, nullptr);

  uint8_t user_pk[33];
  _gen_pk(user_pk);
  ASSERT_EQ(attribute_machine_register_user(am, "bob", user_pk, NULL), CRABS_SUCCESS);
  EXPECT_EQ(captured_count, 1);
  EXPECT_EQ(captured_kind, (int)CRABS_CHANGE_ATTRIBUTE);
  EXPECT_STREQ(captured_type, "register_user");
  EXPECT_STREQ(captured_target, "bob");

  ASSERT_EQ(attribute_machine_grant_role(am, "bob", "role", "member", "admin"), CRABS_SUCCESS);
  EXPECT_EQ(captured_count, 2);
  EXPECT_STREQ(captured_type, "grant_role");

  ASSERT_EQ(attribute_machine_revoke_user(am, "bob", "admin"), CRABS_SUCCESS);
  EXPECT_EQ(captured_count, 3);
  EXPECT_STREQ(captured_type, "revoke_user");

  state_set_change_hook(&am->base_state, nullptr, nullptr);
}

// ============================================================
// Snapshot v20: scheme-aware user identity (Phase 2 Task 4)
// ============================================================

// register_user_ex with a P-384 identity: the key lands in the keyring as the
// bootstrap default key (the legacy [33] slot stays zero-filled) and Mode A
// verification resolves it via the keyring (key_id + scheme). A
// non-qualifying attribute still fails the ABE policy.
TEST_F(TestAttributeMachine, P384UserRegistersAndSignsModeA) {
  uint8_t p384_pk[CRABS_P384_PK_SIZE];
  uint8_t p384_sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk, p384_sk), CRABS_SUCCESS);

  ASSERT_EQ(attribute_machine_register_user_ex(am, "p384user", ECDSA_P384,
                                               p384_pk, sizeof(p384_pk),
                                               "dept:eng"),
            CRABS_SUCCESS);

  user_t* p384user = attribute_machine_find_user(am, "p384user");
  ASSERT_NE(p384user, nullptr);
  // Legacy slot must stay zero-filled for a non-secp identity.
  for (uint32_t slot_index = 0; slot_index < 33; slot_index++) {
    ASSERT_EQ(p384user->public_key[slot_index], 0);
  }
  // Bootstrap default key: the identity lives in the keyring.
  ASSERT_EQ(p384user->key_count, 1u);
  user_key_t* bootstrap = user_key_find(p384user, CRABS_USER_BOOTSTRAP_KEY_ID);
  ASSERT_NE(bootstrap, nullptr);
  EXPECT_EQ(bootstrap->status, KEY_ACTIVE);
  EXPECT_EQ(bootstrap->scheme, ECDSA_P384);
  EXPECT_EQ(bootstrap->public_key_len, (uint32_t)sizeof(p384_pk));
  EXPECT_EQ(memcmp(bootstrap->public_key, p384_pk, sizeof(p384_pk)), 0);
  EXPECT_STREQ(p384user->default_key_id, CRABS_USER_BOOTSTRAP_KEY_ID);

  // Sign with the P-384 secret and verify Mode A against the keyring key.
  const uint8_t message[] = "p384 mode a authorization";
  uint8_t sig[CRABS_MAX_SIG_SIZE];
  uint32_t sig_len = 0;
  ASSERT_EQ(crypto_dispatch_sign(ECDSA_P384, p384_sk, sizeof(p384_sk),
                                 message, sizeof(message) - 1,
                                 sig, sizeof(sig), &sig_len),
            CRABS_SUCCESS);
  EXPECT_EQ(sig_len, CRABS_P384_SIG_SIZE);

  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);
  verify_result_t vr = crypto_verify_operation_auth_v2(
      mk, "role:admin", am,
      message, sizeof(message) - 1,
      sig, sig_len,
      "p384user", CRABS_USER_BOOTSTRAP_KEY_ID, ECDSA_P384, VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized) << "dept:eng must fail the role:admin policy";

  verify_result_t vr_ok = crypto_verify_operation_auth_v2(
      mk, "dept:eng", am,
      message, sizeof(message) - 1,
      sig, sig_len,
      "p384user", CRABS_USER_BOOTSTRAP_KEY_ID, ECDSA_P384, VERIFY_MODE_A);
  EXPECT_TRUE(vr_ok.authorized);

  crypto_abe_master_key_destroy(mk);
  OPENSSL_cleanse(p384_sk, sizeof(p384_sk));
}

// register_user_ex refuses through the same per-scheme validation gate
// user_key_register uses: exact registry size, known scheme with a dispatch
// validator. Unknown schemes (no validator, e.g. ED25519) cannot become an
// identity, cross-scheme payloads refuse on size mismatch.
TEST_F(TestAttributeMachine, RegisterUserExPerSchemeRefusals) {
  uint8_t p384_pk[CRABS_P384_PK_SIZE];
  uint8_t p384_sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk, p384_sk), CRABS_SUCCESS);
  OPENSSL_cleanse(p384_sk, sizeof(p384_sk));

  // Wrong length for the scheme (secp sized buffer on a P-384 identity).
  uint8_t secp_pk[33];
  _gen_pk(secp_pk);
  EXPECT_EQ(attribute_machine_register_user_ex(am, "wronglen", ECDSA_P384,
                                               secp_pk, sizeof(secp_pk), NULL),
            CRABS_ERR_INVALID_PARAM);
  // Cross-scheme payload: ML-DSA sized bytes declared as ECDSA_P384.
  uint8_t mldsa_pk[CRABS_MLDSA65_PK_SIZE];
  uint32_t mldsa_pk_len = 0;
  uint8_t mldsa_sk[CRABS_MLDSA65_SK_SIZE];
  uint32_t mldsa_sk_len = 0;
  ASSERT_EQ(crypto_dispatch_keygen(DILITHIUM_3, mldsa_pk, sizeof(mldsa_pk),
                                   &mldsa_pk_len, mldsa_sk, sizeof(mldsa_sk),
                                   &mldsa_sk_len),
            CRABS_SUCCESS);
  OPENSSL_cleanse(mldsa_sk, sizeof(mldsa_sk));
  EXPECT_EQ(attribute_machine_register_user_ex(am, "crossscheme", ECDSA_P384,
                                               mldsa_pk, sizeof(mldsa_pk), NULL),
            CRABS_ERR_INVALID_PARAM);
  // Unknown scheme: ED25519 has no dispatch validator — no bytes may install.
  uint8_t ed_pk[32];
  memset(ed_pk, 0x5A, sizeof(ed_pk));
  EXPECT_EQ(attribute_machine_register_user_ex(am, "unknownscheme", ED25519,
                                               ed_pk, sizeof(ed_pk), NULL),
            CRABS_ERR_INVALID_PARAM);
  // Unspecified scheme is the legacy sentinel, not an identity.
  EXPECT_EQ(attribute_machine_register_user_ex(am, "unspecified",
                                               SCHEME_UNSPECIFIED,
                                               secp_pk, sizeof(secp_pk), NULL),
            CRABS_ERR_INVALID_PARAM);
  // SCHNORR_SECP256K1 is pinned refused even though its key shape matches the
  // frozen 33-byte secp wire form: it is unregistered in the crypto dispatch
  // table, so it has no dispatch validator. (It was previously accepted by the
  // secp-shaped keyring validation — now intentionally refused until a real
  // Schnorr dispatch validator exists; a wire blob carrying it must fail
  // closed rather than install unverified signing material.) The refusal is
  // scheme-driven: the identical bytes register as ECDSA_SECP256K1.
  EXPECT_EQ(attribute_machine_register_user_ex(am, "schnorr", SCHNORR_SECP256K1,
                                               secp_pk, sizeof(secp_pk), NULL),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(attribute_machine_find_user(am, "schnorr"), nullptr);
  ASSERT_EQ(attribute_machine_register_user_ex(am, "samebytessecp",
                                               ECDSA_SECP256K1,
                                               secp_pk, sizeof(secp_pk), NULL),
            CRABS_SUCCESS);
  // Same pin on the keyring surface: user_key_register refuses the scheme too.
  user_t* samebytes = attribute_machine_find_user(am, "samebytessecp");
  ASSERT_NE(samebytes, nullptr);
  EXPECT_EQ(user_key_register(samebytes, "schnorr", SCHNORR_SECP256K1,
                              secp_pk, sizeof(secp_pk), "schnorr"),
            CRABS_ERR_INVALID_PARAM);

  // Nothing above may have registered a user.
  EXPECT_EQ(attribute_machine_find_user(am, "wronglen"), nullptr);
  EXPECT_EQ(attribute_machine_find_user(am, "crossscheme"), nullptr);
  EXPECT_EQ(attribute_machine_find_user(am, "unknownscheme"), nullptr);
  EXPECT_EQ(attribute_machine_find_user(am, "unspecified"), nullptr);

  // A ML-DSA-65 identity fits the keyring (1952 <= CRABS_MAX_PUBLIC_KEY) and
  // registers once its scheme matches.
  ASSERT_EQ(attribute_machine_register_user_ex(am, "mldsauser", DILITHIUM_3,
                                               mldsa_pk, sizeof(mldsa_pk),
                                               "dept:eng"),
            CRABS_SUCCESS);
  user_t* mldsauser = attribute_machine_find_user(am, "mldsauser");
  ASSERT_NE(mldsauser, nullptr);
  user_key_t* bootstrap = user_key_find(mldsauser, CRABS_USER_BOOTSTRAP_KEY_ID);
  ASSERT_NE(bootstrap, nullptr);
  EXPECT_EQ(bootstrap->scheme, DILITHIUM_3);
  EXPECT_EQ(bootstrap->public_key_len, (uint32_t)CRABS_MLDSA65_PK_SIZE);

  // Scheme mismatch on the keyring surface: the same bytes refusing under a
  // mismatched scheme id through user_key_register.
  EXPECT_EQ(user_key_register(mldsauser, "mismatch", ECDSA_P384, mldsa_pk,
                              sizeof(mldsa_pk), "mismatch"),
            CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(user_key_register(mldsauser, "unknown", ED25519, mldsa_pk, 32,
                              "unknown"),
            CRABS_ERR_INVALID_PARAM);
}

// Non-secp users have NO legacy ECIES recipient key, so the v3 envelope
// constructor cannot issue to them: ECIES refuses the zero-filled slot and
// the envelope create fails closed rather than minting an undecryptable or
// predictable envelope.
TEST_F(TestAttributeMachine, P384UserV3EnvelopeRefused) {
  uint8_t p384_pk[CRABS_P384_PK_SIZE];
  uint8_t p384_sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(crypto_p384_keypair(p384_pk, p384_sk), CRABS_SUCCESS);
  OPENSSL_cleanse(p384_sk, sizeof(p384_sk));

  ASSERT_EQ(attribute_machine_register_user_ex(am, "nopqenv", ECDSA_P384,
                                               p384_pk, sizeof(p384_pk), NULL),
            CRABS_SUCCESS);
  user_t* p384user = attribute_machine_find_user(am, "nopqenv");
  ASSERT_NE(p384user, nullptr);

  uint8_t node_private_key[32];
  ASSERT_EQ(crypto_random_bytes(node_private_key, sizeof(node_private_key)),
            CRABS_SUCCESS);

  // The machine's own ABE master key drives keygen; the v3 constructor then
  // fails at the ECIES step (its recipient is the zeroed legacy slot, which
  // crypto_ecdsa_validate_public_key refuses).
  key_envelope_t* env = crypto_key_envelope_create(
      (abe_master_key_t*)am->base_state.abe_mk, node_private_key, p384user,
      1, 1000, 0);
  EXPECT_EQ(env, nullptr)
      << "a P-384 user has no secp256k1 recipient key — v3 envelopes refuse";

  OPENSSL_cleanse(node_private_key, sizeof(node_private_key));
}
