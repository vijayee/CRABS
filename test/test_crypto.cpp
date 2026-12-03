#include <gtest/gtest.h>
#include <cstring>
#include <climits>
#include <string>
#include <vector>
extern "C" {
#include "../src/Crypto/crypto.h"
#include "../src/Attribute/attribute_machine.h"
}
#include "test_helpers.h"

TEST(TestCrypto, TestEcdsaGenerate) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  // Private key should not be all zeros (extremely unlikely for valid key)
  bool all_zero_priv = true;
  for (int i = 0; i < 32; i++) {
    if (keypair->private_key[i] != 0) {
      all_zero_priv = false;
      break;
    }
  }
  EXPECT_FALSE(all_zero_priv);

  // Public key should start with 0x02 or 0x03 (compressed point prefix)
  EXPECT_TRUE(keypair->public_key[0] == 0x02 || keypair->public_key[0] == 0x03);

  crypto_ecdsa_keypair_destroy(keypair);
}

TEST(TestCrypto, TestEcdsaSignVerify) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  const uint8_t message[] = "Hello, CRABS protocol!";
  uint8_t signature[CRABS_SIG_SIZE];

  crabs_error_e rc = crypto_ecdsa_sign(
    keypair->private_key, message, sizeof(message), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Verify with the correct public key
  bool valid = crypto_ecdsa_verify(
    keypair->public_key, message, sizeof(message), signature);
  EXPECT_TRUE(valid);

  crypto_ecdsa_keypair_destroy(keypair);
}

TEST(TestCrypto, TestEcdsaWrongKey) {
  ecdsa_keypair_t* keypair1 = crypto_ecdsa_generate();
  ecdsa_keypair_t* keypair2 = crypto_ecdsa_generate();
  ASSERT_NE(keypair1, nullptr);
  ASSERT_NE(keypair2, nullptr);

  const uint8_t message[] = "Message signed by keypair1";
  uint8_t signature[CRABS_SIG_SIZE];

  crabs_error_e rc = crypto_ecdsa_sign(
    keypair1->private_key, message, sizeof(message), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Verify with the wrong public key should fail
  bool valid = crypto_ecdsa_verify(
    keypair2->public_key, message, sizeof(message), signature);
  EXPECT_FALSE(valid);

  // Verify with the correct public key should succeed
  valid = crypto_ecdsa_verify(
    keypair1->public_key, message, sizeof(message), signature);
  EXPECT_TRUE(valid);

  crypto_ecdsa_keypair_destroy(keypair1);
  crypto_ecdsa_keypair_destroy(keypair2);
}

// R8-C-7: a zero or out-of-range private key must be rejected, not silently
// produce a point-at-infinity public key.
TEST(TestCrypto, DerivePublicKeyRejectsInvalidPrivateKey) {
  uint8_t public_key[33];

  uint8_t zero_key[32] = {0};
  EXPECT_EQ(crypto_ecdsa_derive_public_key(zero_key, public_key),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);

  uint8_t max_key[32];
  memset(max_key, 0xFF, 32);  // >= secp256k1 order n
  EXPECT_EQ(crypto_ecdsa_derive_public_key(max_key, public_key),
            CRABS_ERR_CRYPTOGRAPHIC_ERROR);
}

TEST(TestCrypto, TestSha256) {
  const uint8_t data[] = "CRABS protocol test data";
  uint8_t hash1[CRABS_HASH_SIZE];
  uint8_t hash2[CRABS_HASH_SIZE];

  crabs_error_e rc = crypto_sha256(data, sizeof(data), hash1);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Same input should produce same hash
  rc = crypto_sha256(data, sizeof(data), hash2);
  EXPECT_EQ(rc, CRABS_SUCCESS);
  EXPECT_EQ(memcmp(hash1, hash2, CRABS_HASH_SIZE), 0);
}

TEST(TestCrypto, TestSha256Consistency) {
  const uint8_t data1[] = "First message";
  const uint8_t data2[] = "Second message";
  uint8_t hash1[CRABS_HASH_SIZE];
  uint8_t hash2[CRABS_HASH_SIZE];

  crabs_error_e rc = crypto_sha256(data1, sizeof(data1), hash1);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  rc = crypto_sha256(data2, sizeof(data2), hash2);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Different inputs should produce different hashes
  EXPECT_NE(memcmp(hash1, hash2, CRABS_HASH_SIZE), 0);
}

TEST(TestCrypto, TestRandomBytes) {
  uint8_t buf1[32];
  uint8_t buf2[32];

  crabs_error_e rc = crypto_random_bytes(buf1, sizeof(buf1));
  EXPECT_EQ(rc, CRABS_SUCCESS);

  rc = crypto_random_bytes(buf2, sizeof(buf2));
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Two random buffers should not be identical (extremely unlikely)
  EXPECT_NE(memcmp(buf1, buf2, 32), 0);
}

// RAND_bytes takes an int length; a size_t len above INT_MAX would truncate
// into a negative/partial fill while the contract promises `len` bytes. Such
// a request must be refused outright.
TEST(TestCrypto, RandomBytesRejectsOversizedLen) {
  uint8_t buf[16];
  EXPECT_EQ(crypto_random_bytes(buf, (size_t)INT_MAX + 1),
            CRABS_ERR_INVALID_PARAM);
}

TEST(TestCrypto, TestAbeNullParams) {
  // Keygen with null master key should return NULL
  abe_user_key_t* sk = crypto_abe_keygen(nullptr, "attr1,attr2");
  EXPECT_EQ(sk, nullptr);

  // Encrypt with null master key should return NULL
  const uint8_t msg[] = "test message";
  abe_ciphertext_t* ct = crypto_abe_encrypt(nullptr, msg, sizeof(msg), "policy");
  EXPECT_EQ(ct, nullptr);

  // Decrypt with null params should return INVALID_PARAM
  uint8_t* out = nullptr;
  size_t out_len = 0;
  crabs_error_e dec_rc = crypto_abe_decrypt(nullptr, nullptr, &out, &out_len);
  EXPECT_EQ(dec_rc, CRABS_ERR_INVALID_PARAM);
}

// ============================================================
// ABE Functional Tests
// ============================================================

TEST(TestAbe, TestSetup) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);
  crypto_abe_master_key_destroy(mk);
}

TEST(TestAbe, TestKeygen) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  abe_user_key_t* sk = crypto_abe_keygen(mk, "admin,editor,auditor");
  ASSERT_NE(sk, nullptr);

  // A key from a different master must not decrypt this master's ciphertext
  // (the key is bound to the master's public params). Verify via a round-trip.
  abe_master_key_t* mk2 = crypto_abe_setup();
  ASSERT_NE(mk2, nullptr);
  abe_user_key_t* sk2 = crypto_abe_keygen(mk2, "admin");
  ASSERT_NE(sk2, nullptr);

  const uint8_t msg[] = "probe";
  abe_ciphertext_t* ct = crypto_abe_encrypt(mk, msg, sizeof(msg), "admin");
  ASSERT_NE(ct, nullptr);
  uint8_t* out = nullptr;
  size_t out_len = 0;
  // sk (from mk) can decrypt mk's ciphertext.
  EXPECT_EQ(crypto_abe_decrypt(sk, ct, &out, &out_len), CRABS_SUCCESS);
  if (out) { free(out); out = nullptr; }
  // sk2 (from mk2) cannot decrypt mk's ciphertext (different domain).
  EXPECT_NE(crypto_abe_decrypt(sk2, ct, &out, &out_len), CRABS_SUCCESS);
  if (out) { free(out); out = nullptr; }

  crypto_abe_user_key_destroy(sk);
  crypto_abe_user_key_destroy(sk2);
  crypto_abe_ciphertext_destroy(ct);
  crypto_abe_master_key_destroy(mk);
  crypto_abe_master_key_destroy(mk2);
}

TEST(TestAbe, TestKeygenNullParams) {
  abe_user_key_t* sk = crypto_abe_keygen(nullptr, "admin");
  EXPECT_EQ(sk, nullptr);

  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);
  sk = crypto_abe_keygen(mk, nullptr);
  EXPECT_EQ(sk, nullptr);

  crypto_abe_master_key_destroy(mk);
}

TEST(TestAbe, TestEncryptDecrypt) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  const char* policy = "admin";
  const uint8_t msg[] = "Hello, ABE world!";
  size_t msg_len = sizeof(msg);

  // Encrypt
  abe_ciphertext_t* ct = crypto_abe_encrypt(mk, msg, msg_len, policy);
  ASSERT_NE(ct, nullptr);

  // Decrypt with matching attributes
  abe_user_key_t* sk = crypto_abe_keygen(mk, "admin,editor");
  ASSERT_NE(sk, nullptr);

  uint8_t* out = nullptr;
  size_t out_len = 0;
  crabs_error_e rc = crypto_abe_decrypt(sk, ct, &out, &out_len);
  EXPECT_EQ(rc, CRABS_SUCCESS);
  ASSERT_NE(out, nullptr);
  EXPECT_EQ(out_len, msg_len);
  EXPECT_EQ(memcmp(out, msg, msg_len), 0);

  free(out);
  crypto_abe_user_key_destroy(sk);
  crypto_abe_ciphertext_destroy(ct);
  crypto_abe_master_key_destroy(mk);
}

TEST(TestAbe, TestDecryptPolicyNotSatisfied) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  const char* policy = "admin";
  const uint8_t msg[] = "Secret data";
  size_t msg_len = sizeof(msg);

  abe_ciphertext_t* ct = crypto_abe_encrypt(mk, msg, msg_len, policy);
  ASSERT_NE(ct, nullptr);

  // Decrypt with non-matching attributes should fail with UNAUTHORIZED
  abe_user_key_t* sk = crypto_abe_keygen(mk, "viewer,editor");
  ASSERT_NE(sk, nullptr);

  uint8_t* out = nullptr;
  size_t out_len = 0;
  crabs_error_e rc = crypto_abe_decrypt(sk, ct, &out, &out_len);
  EXPECT_EQ(rc, CRABS_ERR_UNAUTHORIZED);

  crypto_abe_user_key_destroy(sk);
  crypto_abe_ciphertext_destroy(ct);
  crypto_abe_master_key_destroy(mk);
}

TEST(TestAbe, TestPolicyAnd) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  // OpenABE policy grammar: lowercase "and"/"or" with parentheses.
  const char* policy = "admin and editor";
  const uint8_t msg[] = "AND policy test";
  size_t msg_len = sizeof(msg);

  abe_ciphertext_t* ct = crypto_abe_encrypt(mk, msg, msg_len, policy);
  ASSERT_NE(ct, nullptr);

  // User with both attributes should decrypt
  abe_user_key_t* sk_both = crypto_abe_keygen(mk, "admin,editor");
  ASSERT_NE(sk_both, nullptr);
  uint8_t* out = nullptr;
  size_t out_len = 0;
  crabs_error_e rc = crypto_abe_decrypt(sk_both, ct, &out, &out_len);
  EXPECT_EQ(rc, CRABS_SUCCESS);
  EXPECT_EQ(memcmp(out, msg, msg_len), 0);
  free(out);

  // User with only one attribute should fail
  abe_user_key_t* sk_one = crypto_abe_keygen(mk, "admin,viewer");
  ASSERT_NE(sk_one, nullptr);
  out = nullptr;
  out_len = 0;
  rc = crypto_abe_decrypt(sk_one, ct, &out, &out_len);
  EXPECT_EQ(rc, CRABS_ERR_UNAUTHORIZED);

  crypto_abe_user_key_destroy(sk_both);
  crypto_abe_user_key_destroy(sk_one);
  crypto_abe_ciphertext_destroy(ct);
  crypto_abe_master_key_destroy(mk);
}

TEST(TestAbe, TestPolicyOr) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  const char* policy = "admin or manager";
  const uint8_t msg[] = "OR policy test";
  size_t msg_len = sizeof(msg);

  abe_ciphertext_t* ct = crypto_abe_encrypt(mk, msg, msg_len, policy);
  ASSERT_NE(ct, nullptr);

  // User with first attribute should decrypt
  abe_user_key_t* sk1 = crypto_abe_keygen(mk, "admin,viewer");
  ASSERT_NE(sk1, nullptr);
  uint8_t* out = nullptr;
  size_t out_len = 0;
  crabs_error_e rc = crypto_abe_decrypt(sk1, ct, &out, &out_len);
  EXPECT_EQ(rc, CRABS_SUCCESS);
  EXPECT_EQ(memcmp(out, msg, msg_len), 0);
  free(out);

  // User with second attribute should decrypt
  abe_user_key_t* sk2 = crypto_abe_keygen(mk, "manager,viewer");
  ASSERT_NE(sk2, nullptr);
  out = nullptr;
  out_len = 0;
  rc = crypto_abe_decrypt(sk2, ct, &out, &out_len);
  EXPECT_EQ(rc, CRABS_SUCCESS);
  EXPECT_EQ(memcmp(out, msg, msg_len), 0);
  free(out);

  // User with neither attribute should fail
  abe_user_key_t* sk3 = crypto_abe_keygen(mk, "viewer,auditor");
  ASSERT_NE(sk3, nullptr);
  out = nullptr;
  out_len = 0;
  rc = crypto_abe_decrypt(sk3, ct, &out, &out_len);
  EXPECT_EQ(rc, CRABS_ERR_UNAUTHORIZED);

  crypto_abe_user_key_destroy(sk1);
  crypto_abe_user_key_destroy(sk2);
  crypto_abe_user_key_destroy(sk3);
  crypto_abe_ciphertext_destroy(ct);
  crypto_abe_master_key_destroy(mk);
}

TEST(TestAbe, TestPolicyEvalSimple) {
  // Single attribute
  EXPECT_TRUE(crypto_abe_eval_policy("admin", "admin,editor"));
  EXPECT_FALSE(crypto_abe_eval_policy("admin", "viewer,editor"));
  EXPECT_TRUE(crypto_abe_eval_policy("editor", "admin,editor,viewer"));

  // Audit N-4: an empty policy is NOT authorized by this function. The
  // authorization path handles the "no attribute requirement" case separately
  // (it still requires a valid signature); this function returns false for
  // an empty policy so a bare call cannot be a silent free-pass.
  EXPECT_FALSE(crypto_abe_eval_policy("", "admin"));
}

TEST(TestAbe, TestPolicyEvalAndOr) {
  // AND: both required
  EXPECT_TRUE(crypto_abe_eval_policy("AND admin editor", "admin,editor"));
  EXPECT_FALSE(crypto_abe_eval_policy("AND admin editor", "admin,viewer"));

  // OR: either sufficient
  EXPECT_TRUE(crypto_abe_eval_policy("OR admin manager", "admin,viewer"));
  EXPECT_TRUE(crypto_abe_eval_policy("OR admin manager", "manager,viewer"));
  EXPECT_FALSE(crypto_abe_eval_policy("OR admin manager", "viewer,editor"));
}

// R7-09: the ABE evaluator expected prefix form but the preprocessor emitted
// infix, so compound and comparison policies always denied. Both grammars must
// evaluate correctly.
TEST(TestAbe, TestPolicyInfixAndComparison) {
  // Infix AND (as emitted by the preprocessor's _ast_to_string).
  EXPECT_TRUE(crypto_abe_eval_policy("role:admin AND dept:eng", "role:admin,dept:eng"));
  EXPECT_FALSE(crypto_abe_eval_policy("role:admin AND dept:eng", "role:admin,dept:sales"));

  // Infix OR.
  EXPECT_TRUE(crypto_abe_eval_policy("role:admin OR role:viewer", "role:viewer"));
  EXPECT_FALSE(crypto_abe_eval_policy("role:admin OR role:viewer", "role:guest"));

  // Numeric comparison against the attribute value.
  EXPECT_TRUE(crypto_abe_eval_policy("views >= 5", "views:10"));
  EXPECT_FALSE(crypto_abe_eval_policy("views >= 5", "views:3"));
  EXPECT_TRUE(crypto_abe_eval_policy("views < 5", "views:3"));
  EXPECT_FALSE(crypto_abe_eval_policy("views < 5", "views:10"));
}

TEST(CryptoPolicy, NestedPolicyBeyondDepthCapRefuses) {
  // 200-deep nested parens around a valid attribute: evaluator must refuse
  // (return false) instead of consuming unbounded stack.
  std::string deep;
  for (int depth = 0; depth < 200; depth++) deep += '(';
  deep += "role:admin";
  for (int depth = 0; depth < 200; depth++) deep += ')';
  EXPECT_FALSE(crypto_abe_eval_policy(deep.c_str(), "role:admin"));
}

TEST(CryptoPolicy, NestedPolicyWithinDepthCapWorks) {
  EXPECT_TRUE(crypto_abe_eval_policy("(((role:admin)))", "role:admin"));
  EXPECT_TRUE(crypto_abe_eval_policy("role:admin AND role:writer", "role:admin,role:writer"));
}

// Gap-fill A5: a one-clause prefix policy "AND <clause>" was mis-parsed as a
// two-operand AND whose empty right operand evaluates false, silently
// refusing every valid holder. It must collapse to the clause itself; every
// other dangling shape still fails closed.
TEST(TestAbe, SingleClauseAndPolicyIsTheClause) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  // The eval surface: "AND <clause>" is exactly the clause.
  EXPECT_TRUE(crypto_abe_eval_policy("AND role:member", "role:member"));
  EXPECT_FALSE(crypto_abe_eval_policy("AND role:member", "role:admin"));
  EXPECT_TRUE(crypto_abe_eval_policy("AND role:member ", "role:member"));
  // Baseline: the bare token, the working form before the relaxation.
  EXPECT_TRUE(crypto_abe_eval_policy("role:member", "role:member"));

  // Other dangling shapes keep the fail-closed refusal (a typo'd policy must
  // refuse, never silently drop a required clause).
  EXPECT_FALSE(crypto_abe_eval_policy("AND", "role:member"));
  EXPECT_FALSE(crypto_abe_eval_policy("AND role:member AND", "role:member"));
  EXPECT_FALSE(crypto_abe_eval_policy(
      "AND role:member AND role:editor", "role:member,role:editor"));
  EXPECT_FALSE(crypto_abe_eval_policy("AND (role:member)", "role:member"));

  // A fully-formed prefix multi-clause policy still requires every clause.
  EXPECT_TRUE(crypto_abe_eval_policy("AND role:member adult", "role:member,adult"));
  EXPECT_FALSE(crypto_abe_eval_policy("AND role:member adult", "role:member"));

  // The encrypt surface (OpenABE, infix-only grammar) refuses the prefix
  // form at encrypt time — noisy, fail-closed — and the bare token encrypts
  // with the identical holder semantics. (Keygen attrs must be bare tokens:
  // _crabs_attrs_to_oabe maps ':' to '_' for the OpenABE key, so a colon
  // policy would never match; the eval surface above handles colon tokens.)
  const uint8_t policy_message[] = "single clause";
  abe_ciphertext_t* bare_ct =
      crypto_abe_encrypt(mk, policy_message, sizeof(policy_message), "member");
  ASSERT_NE(bare_ct, nullptr);
  abe_user_key_t* member_key = crypto_abe_keygen(mk, "member,auditor");
  ASSERT_NE(member_key, nullptr);
  abe_user_key_t* outsider_key = crypto_abe_keygen(mk, "auditor");
  ASSERT_NE(outsider_key, nullptr);

  uint8_t* decrypted = nullptr;
  size_t decrypted_len = 0;
  EXPECT_EQ(crypto_abe_decrypt(member_key, bare_ct, &decrypted, &decrypted_len),
            CRABS_SUCCESS);
  EXPECT_EQ(memcmp(decrypted, policy_message, sizeof(policy_message)), 0);
  free(decrypted);
  decrypted = nullptr;
  EXPECT_NE(crypto_abe_decrypt(outsider_key, bare_ct, &decrypted, &decrypted_len),
            CRABS_SUCCESS);
  free(decrypted);
  EXPECT_EQ(crypto_abe_encrypt(mk, policy_message, sizeof(policy_message),
                               "AND member"),
            nullptr);

  crypto_abe_user_key_destroy(member_key);
  crypto_abe_user_key_destroy(outsider_key);
  crypto_abe_ciphertext_destroy(bare_ct);
  crypto_abe_master_key_destroy(mk);
}

TEST(TestAbe, TestEncryptNullParams) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  const uint8_t msg[] = "test";
  EXPECT_EQ(crypto_abe_encrypt(nullptr, msg, sizeof(msg), "admin"), nullptr);
  EXPECT_EQ(crypto_abe_encrypt(mk, nullptr, sizeof(msg), "admin"), nullptr);
  EXPECT_EQ(crypto_abe_encrypt(mk, msg, sizeof(msg), nullptr), nullptr);

  crypto_abe_master_key_destroy(mk);
}

// crypto_abe_ciphertext_load — the bindings' reconstruct path: an opaque
// ciphertext must round-trip from its parts (policy + packed ct bytes),
// exactly the halves the language-binding container exposes.
TEST(TestAbe, TestCiphertextLoadRoundTrip) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  const char* policy = "admin and editor";
  const uint8_t msg[] = "load round trip";
  size_t msg_len = sizeof(msg);

  abe_ciphertext_t* ct = crypto_abe_encrypt(mk, msg, msg_len, policy);
  ASSERT_NE(ct, nullptr);

  // Disassemble into the two halves the container carries...
  size_t data_len = 0;
  const uint8_t* data = crypto_abe_ciphertext_get_data(ct, &data_len);
  ASSERT_NE(data, nullptr);

  // ...and rebuild from those halves; the loaded handle decrypts like the
  // original and reports the same policy.
  abe_ciphertext_t* loaded = crypto_abe_ciphertext_load(policy, data, data_len);
  ASSERT_NE(loaded, nullptr);
  EXPECT_STREQ(crypto_abe_ciphertext_get_policy(loaded), policy);

  abe_user_key_t* sk = crypto_abe_keygen(mk, "admin,editor");
  ASSERT_NE(sk, nullptr);
  uint8_t* out = nullptr;
  size_t out_len = 0;
  EXPECT_EQ(crypto_abe_decrypt(sk, loaded, &out, &out_len), CRABS_SUCCESS);
  ASSERT_NE(out, nullptr);
  EXPECT_EQ(out_len, msg_len);
  EXPECT_EQ(memcmp(out, msg, msg_len), 0);
  free(out);

  // A tampered body must fail closed through the loaded handle too.
  std::vector<uint8_t> tampered(data, data + data_len);
  tampered[tampered.size() - 1] ^= 0xff;
  abe_ciphertext_t* tampered_ct = crypto_abe_ciphertext_load(
      policy, tampered.data(), tampered.size());
  ASSERT_NE(tampered_ct, nullptr);
  out = nullptr;
  out_len = 0;
  EXPECT_EQ(crypto_abe_decrypt(sk, tampered_ct, &out, &out_len),
            CRABS_ERR_UNAUTHORIZED);

  crypto_abe_user_key_destroy(sk);
  crypto_abe_ciphertext_destroy(loaded);
  crypto_abe_ciphertext_destroy(tampered_ct);
  crypto_abe_ciphertext_destroy(ct);
  crypto_abe_master_key_destroy(mk);
}

TEST(TestAbe, TestCiphertextLoadNullParams) {
  const uint8_t data[] = {0x01, 0x02, 0x03};
  EXPECT_EQ(crypto_abe_ciphertext_load(nullptr, data, sizeof(data)), nullptr);
  EXPECT_EQ(crypto_abe_ciphertext_load("admin", nullptr, sizeof(data)), nullptr);
  EXPECT_EQ(crypto_abe_ciphertext_load("admin", data, 0), nullptr);
}

TEST(TestCrypto, TestSignOperation) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  const uint8_t serialized_op[] = {0x01, 0x02, 0x03, 0x04};
  uint8_t signature[CRABS_SIG_SIZE];

  crabs_error_e rc = crypto_sign_operation(
    keypair->private_key, serialized_op, sizeof(serialized_op), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  bool valid = crypto_verify_operation(
    keypair->public_key, serialized_op, sizeof(serialized_op), signature);
  EXPECT_TRUE(valid);

  crypto_ecdsa_keypair_destroy(keypair);
}

// ============================================================
// ABE-Gated Verification Tests (§10.3)
// ============================================================

class VerifyAuthTest : public ::testing::Test {
protected:
  void SetUp() override {
    mk = crypto_abe_setup();
    ASSERT_NE(mk, nullptr);
    am = attribute_machine_create("admin", admin_pk);
    ASSERT_NE(am, nullptr);
  }

  void TearDown() override {
    attribute_machine_destroy(am);
    crypto_abe_master_key_destroy(mk);
  }

  abe_master_key_t* mk = nullptr;
  attribute_machine_t* am = nullptr;
  uint8_t admin_pk[33] = {0x02};  // Compressed point prefix
};

TEST_F(VerifyAuthTest, ModeA_AuthorizedUser) {
  // Register a user with admin role
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  // Register alice with role:admin and department:engineering
  crabs_error_e rc = attribute_machine_register_user(am, "alice", keypair->public_key, "department:engineering");
  ASSERT_EQ(rc, CRABS_SUCCESS);
  rc = attribute_machine_grant_role(am, "alice", "role", "admin", "admin");
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Sign an operation
  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  rc = crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Mode A: Verify alice is authorized with policy "role:admin" (F-1:
  // policies and attributes are matched as whole "name:value" tokens, so a
  // user with "role:admin" satisfies "role:admin" but not bare "admin").
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_TRUE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_SUCCESS);
  EXPECT_STREQ(vr.signer_id, "alice");

  crypto_ecdsa_keypair_destroy(keypair);
}

TEST_F(VerifyAuthTest, ModeA_UnauthorizedUser) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  // Register alice with only "viewer" role
  crabs_error_e rc = crabs_test_register_user_with_role(am, "alice", keypair->public_key, "role", "viewer");
  EXPECT_EQ(rc, CRABS_SUCCESS);

  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  rc = crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Policy requires "role:admin" but alice only has "role:viewer"
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  crypto_ecdsa_keypair_destroy(keypair);
}

TEST_F(VerifyAuthTest, ModeA_UserNotFound) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  crabs_error_e rc = crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  verify_result_t vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, "nonexistent", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  // R7-14: user existence must not leak through a distinct error code.
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  crypto_ecdsa_keypair_destroy(keypair);
}

// R7-14: Mode A must not leak user existence or status through distinct error
// codes. Nonexistent, suspended, and revoked users all yield a single
// CRABS_ERR_UNAUTHORIZED at the trust boundary.
TEST_F(VerifyAuthTest, ModeA_CollapsesUserExistenceAndStatus) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "alice", keypair->public_key,
                                              "role", "admin"), CRABS_SUCCESS);

  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data),
                                    signature), CRABS_SUCCESS);

  // Nonexistent user → UNAUTHORIZED, not USER_NOT_FOUND.
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, "nonexistent", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  // Suspended user → UNAUTHORIZED, not USER_SUSPENDED.
  ASSERT_EQ(attribute_machine_suspend_user(am, "alice", "admin"), CRABS_SUCCESS);
  vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  crypto_ecdsa_keypair_destroy(keypair);
}

TEST_F(VerifyAuthTest, ModeA_LegacyKeyRejectedWhenKeyringExists) {
  // R8-C-2: once a user has a keyring, the legacy bootstrap key must not
  // authorize via the v1 Mode A path (which bypasses _verify_user_signature).
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "alice", keypair->public_key, "role", "admin"),
            CRABS_SUCCESS);

  // Register a key in alice's keyring.
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  ecdsa_keypair_t* new_key = crypto_ecdsa_generate();
  ASSERT_NE(new_key, nullptr);
  ASSERT_EQ(user_key_register(alice, "key1", ECDSA_SECP256K1, new_key->public_key, 33, "primary"),
            CRABS_SUCCESS);

  // Sign an op with the legacy bootstrap key.
  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data), signature),
            CRABS_SUCCESS);

  // v1 Mode A must reject the legacy key now that a keyring exists.
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data), signature, "alice", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  crypto_ecdsa_keypair_destroy(keypair);
  crypto_ecdsa_keypair_destroy(new_key);
}

TEST_F(VerifyAuthTest, ModeB_AuthorizedUser) {
  ecdsa_keypair_t* keypair1 = crypto_ecdsa_generate();
  ecdsa_keypair_t* keypair2 = crypto_ecdsa_generate();
  ASSERT_NE(keypair1, nullptr);
  ASSERT_NE(keypair2, nullptr);

  // Register two users
  crabs_error_e rc = crabs_test_register_user_with_role(am, "alice", keypair1->public_key, "role", "admin");
  EXPECT_EQ(rc, CRABS_SUCCESS);
  rc = crabs_test_register_user_with_role(am, "bob", keypair2->public_key, "role", "viewer");
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Sign with alice's key
  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  rc = crypto_sign_operation(keypair1->private_key, op_data, sizeof(op_data), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // Mode B: Find any user matching policy "role:admin" with valid signature
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, nullptr, VERIFY_MODE_B);
  EXPECT_TRUE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_SUCCESS);
  EXPECT_STREQ(vr.signer_id, "alice");

  crypto_ecdsa_keypair_destroy(keypair1);
  crypto_ecdsa_keypair_destroy(keypair2);
}

TEST_F(VerifyAuthTest, ModeB_NoMatchingUser) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  crabs_error_e rc = crabs_test_register_user_with_role(am, "charlie", keypair->public_key, "role", "viewer");
  EXPECT_EQ(rc, CRABS_SUCCESS);

  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  rc = crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // No user has "role:admin" attribute
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, nullptr, VERIFY_MODE_B);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  crypto_ecdsa_keypair_destroy(keypair);
}

TEST_F(VerifyAuthTest, EmptyPolicyAllowsAll) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  crabs_error_e rc = crabs_test_register_user_with_role(am, "alice", keypair->public_key, "role", "admin");
  EXPECT_EQ(rc, CRABS_SUCCESS);

  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  rc = crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  verify_result_t vr = crypto_verify_operation_auth(
      mk, "", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_TRUE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_SUCCESS);

  crypto_ecdsa_keypair_destroy(keypair);
}

TEST_F(VerifyAuthTest, AndPolicy) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  // Register alice with role:admin AND department:engineering
  crabs_error_e rc = attribute_machine_register_user(am, "alice", keypair->public_key, "department:engineering");
  ASSERT_EQ(rc, CRABS_SUCCESS);
  rc = attribute_machine_grant_role(am, "alice", "role", "admin", "admin");
  EXPECT_EQ(rc, CRABS_SUCCESS);

  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  rc = crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data), signature);
  EXPECT_EQ(rc, CRABS_SUCCESS);

  // alice has both role:admin and department:engineering (F-1: whole-token match)
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "AND role:admin department:engineering", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_TRUE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_SUCCESS);

  crypto_ecdsa_keypair_destroy(keypair);
}

TEST_F(VerifyAuthTest, NullParams) {
  const uint8_t op_data[] = {0x01};
  uint8_t sig[CRABS_SIG_SIZE] = {0};

  verify_result_t vr = crypto_verify_operation_auth(
      nullptr, "admin", am, op_data, sizeof(op_data), sig, "alice", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_INVALID_PARAM);

  vr = crypto_verify_operation_auth(
      mk, nullptr, am, op_data, sizeof(op_data), sig, "alice", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_INVALID_PARAM);
}

// Regression for audit F-1: a user who self-asserts "clearance:admin" (a
// non-privileged name with a privileged value) must NOT satisfy a "role:admin"
// policy. Policies and attribute strings are matched as whole "name:value"
// tokens, so "clearance:admin" != "role:admin". The prior code stripped the
// name, producing token "admin", which matched a bare "admin" policy and was
// minted a real CP-ABE key for attribute "admin".
TEST_F(VerifyAuthTest, SelfAssertValueDoesNotAuthorize) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);

  // alice is a regular member (no role:admin).
  ASSERT_EQ(crabs_test_register_user_with_role(am, "alice", keypair->public_key,
                                              "role", "member"), CRABS_SUCCESS);
  // Self-assert a non-privileged attribute whose value is "admin".
  ASSERT_EQ(attribute_machine_self_assert(am, "clearance", "admin", "alice"),
            CRABS_SUCCESS);

  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data),
                                    signature), CRABS_SUCCESS);

  // Namespaced policy: "role:admin" must NOT match "clearance:admin".
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  // And a bare "admin" policy must also NOT match (token is "clearance:admin",
  // not "admin"). This is the defense-in-depth guarantee: even careless
  // bare-value policies cannot be satisfied by self-asserted values.
  vr = crypto_verify_operation_auth(
      mk, "admin", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  crypto_ecdsa_keypair_destroy(keypair);
}

// Regression for audit H-C: a REVOKED user must not authorize even with a
// valid signature. All gates check status == USER_ACTIVE (whitelist), so
// REVOKED is rejected. (Previously gates checked != SUSPENDED, and REVOKED
// — which was never assigned — would have passed.)
TEST_F(VerifyAuthTest, RevokedUserRejected) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "alice", keypair->public_key,
                                              "role", "admin"), CRABS_SUCCESS);

  ASSERT_EQ(attribute_machine_revoke_user(am, "alice", "admin"), CRABS_SUCCESS);

  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data),
                                    signature), CRABS_SUCCESS);

  verify_result_t vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  // R7-14: status must not leak through a distinct error code.
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  // Mode B must also reject a revoked user (no user satisfies the policy).
  vr = crypto_verify_operation_auth(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, nullptr, VERIFY_MODE_B);
  EXPECT_FALSE(vr.authorized);

  crypto_ecdsa_keypair_destroy(keypair);
}

// Regression for audit R4-1: temporary attributes must use the full
// "name:value" token in the attribute string (not just the value part).
// Before the fix, _build_attr_string read temp->value ("secret") instead of
// temp->name ("clearance:secret"), so a temporary "clearance:secret" attribute
// could not satisfy a "clearance:secret" policy but could satisfy a bare
// "secret" policy — a namespace collision. Now it matches the namespaced
// policy and does not match the bare-value policy.
TEST_F(VerifyAuthTest, TempAttributeUsesFullNameColonToken) {
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "alice", keypair->public_key,
                                              "role", "member"), CRABS_SUCCESS);

  // Issue a temporary attribute clearance:secret to alice (who has role:member).
  // The role parameter matches the attribute NAME ("role"), not the full
  // "role:member" token.
  attribute_machine_set_time(am, 1000);
  ASSERT_EQ(attribute_machine_issue_temporary(am, "clearance", "secret",
                                                 "role", 60000),
            CRABS_SUCCESS);

  const uint8_t op_data[] = {0x01, 0x02, 0x03};
  uint8_t signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data),
                                    signature), CRABS_SUCCESS);

  // The namespaced policy "clearance:secret" MUST be satisfied (the temp
  // attribute token is now "clearance:secret", not just "secret").
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "clearance:secret", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_TRUE(vr.authorized);

  // A bare "secret" policy must NOT be satisfied — the token is
  // "clearance:secret", not "secret", so there is no namespace collision.
  vr = crypto_verify_operation_auth(
      mk, "secret", am, op_data, sizeof(op_data),
      signature, "alice", VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);

  crypto_ecdsa_keypair_destroy(keypair);
}

// ============================================================
// Verify Timing-Oracle Regression Tests (audit pass-3 findings 2/3)
// ============================================================
// The pass-3 fix equalized refuse-path work through a dummy-key ECDSA trial,
// restructuring every verify loop. Latency itself is not CI-assertable;
// these tests pin the SEMANTICS that must survive the restructure: no false
// accepts, no false rejects, and no residual dependence on which candidate
// kind (keyring vs legacy, active vs suspended) sits in the list.

TEST_F(VerifyAuthTest, CryptoVerifyTiming_V2ModeBRefusedStillAuthorizedSemantics) {
  crypto_sig_scheme_init();

  // One user with a keyring (registered, then rotated away).
  ecdsa_keypair_t* ring_kp1 = crypto_ecdsa_generate();
  ecdsa_keypair_t* ring_kp2 = crypto_ecdsa_generate();
  ASSERT_NE(ring_kp1, nullptr);
  ASSERT_NE(ring_kp2, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "ring", ring_kp1->public_key,
                                              "role", "admin"), CRABS_SUCCESS);
  user_t* ring_user = attribute_machine_find_user(am, "ring");
  ASSERT_NE(ring_user, nullptr);
  ASSERT_EQ(user_key_register(ring_user, "rk1", ECDSA_SECP256K1,
                              ring_kp1->public_key, 33, "primary"), CRABS_SUCCESS);
  ASSERT_EQ(user_key_rotate(ring_user, "rk1", "rk2", ECDSA_SECP256K1,
                            ring_kp2->public_key, 33, "rotated"), CRABS_SUCCESS);

  // One legacy user (no keyring).
  ecdsa_keypair_t* legacy_kp = crypto_ecdsa_generate();
  ASSERT_NE(legacy_kp, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "legacy", legacy_kp->public_key,
                                              "role", "admin"), CRABS_SUCCESS);

  // An op signed by NEITHER user.
  ecdsa_keypair_t* mallory_kp = crypto_ecdsa_generate();
  ASSERT_NE(mallory_kp, nullptr);
  const uint8_t op_data[] = {0x07, 0x08, 0x09};
  uint8_t foreign_sig[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(mallory_kp->private_key, op_data, sizeof(op_data),
                                  foreign_sig), CRABS_SUCCESS);

  // Refuse path: explicit key_id that exists on NO user's keyring. The
  // not-found refuse must still run the (dummy) signature trial and must not
  // false-accept — same UNAUTHORIZED as any other refusal (R7-14 / pass-3 f.2).
  verify_result_t vr = crypto_verify_operation_auth_v2(
      mk, "role:admin", am, op_data, sizeof(op_data),
      foreign_sig, CRABS_SIG_SIZE,
      nullptr, "no-such-key", ECDSA_SECP256K1, VERIFY_MODE_B);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  // The part that distinguishes the fix from a break: an op signed by the
  // legacy user's key via Mode B with key_id NULL (legacy scheme path) must
  // still authorize even though a keyring user is also in the candidate list.
  uint8_t legacy_sig[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(legacy_kp->private_key, op_data, sizeof(op_data),
                                  legacy_sig), CRABS_SUCCESS);
  vr = crypto_verify_operation_auth_v2(
      mk, "role:admin", am, op_data, sizeof(op_data),
      legacy_sig, CRABS_SIG_SIZE,
      nullptr, nullptr, SCHEME_UNSPECIFIED, VERIFY_MODE_B);
  EXPECT_TRUE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_SUCCESS);
  EXPECT_STREQ(vr.signer_id, "legacy");

  crypto_ecdsa_keypair_destroy(ring_kp1);
  crypto_ecdsa_keypair_destroy(ring_kp2);
  crypto_ecdsa_keypair_destroy(legacy_kp);
  crypto_ecdsa_keypair_destroy(mallory_kp);
  crypto_sig_scheme_cleanup();
}

TEST_F(VerifyAuthTest, CryptoVerifyTiming_V1ModeBKeyringUsersStillVerified) {
  crypto_sig_scheme_init();

  // Register the legacy signer FIRST so the keyring user (registered after,
  // prepended to the list) is iterated ahead of it in Mode B. The pre-fix
  // code short-circuited per-candidate work on keyring presence; the
  // restructure evaluates every candidate fully — accept must not break.
  ecdsa_keypair_t* legacy_kp = crypto_ecdsa_generate();
  ASSERT_NE(legacy_kp, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "legacy1", legacy_kp->public_key,
                                              "role", "admin"), CRABS_SUCCESS);

  ecdsa_keypair_t* ring_kp = crypto_ecdsa_generate();
  ASSERT_NE(ring_kp, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "kruser", ring_kp->public_key,
                                              "role", "admin"), CRABS_SUCCESS);
  user_t* kruser = attribute_machine_find_user(am, "kruser");
  ASSERT_NE(kruser, nullptr);
  ASSERT_EQ(user_key_register(kruser, "kk1", ECDSA_SECP256K1,
                              ring_kp->public_key, 33, "primary"), CRABS_SUCCESS);

  const uint8_t op_data[] = {0x0A, 0x0B};
  uint8_t signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(legacy_kp->private_key, op_data, sizeof(op_data),
                                  signature), CRABS_SUCCESS);

  // v1 Mode B without an attribute policy: the legacy signer must still
  // match even with a keyring user ahead of it in registration order.
  verify_result_t vr = crypto_verify_operation_auth(
      mk, "", am, op_data, sizeof(op_data), signature, nullptr, VERIFY_MODE_B);
  EXPECT_TRUE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_SUCCESS);
  EXPECT_STREQ(vr.signer_id, "legacy1");

  // And an invalid signature must still be rejected with both user kinds
  // present — the restructure keeps the reject.
  memset(signature, 0x5A, sizeof(signature));
  vr = crypto_verify_operation_auth(
      mk, "", am, op_data, sizeof(op_data), signature, nullptr, VERIFY_MODE_B);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  crypto_ecdsa_keypair_destroy(legacy_kp);
  crypto_ecdsa_keypair_destroy(ring_kp);
  crypto_sig_scheme_cleanup();
}

TEST_F(VerifyAuthTest, CryptoVerifyTiming_ModeARefusalsKeepUniformContract) {
  // v2 Mode A: unknown signer with a garbage signature stays UNAUTHORIZED,
  // and a suspended user with a VALID signature stays UNAUTHORIZED. The
  // dummy-trial equalization is structural (latency is not CI-assertable);
  // these pin that no false-accept/false-reject crept in.
  ecdsa_keypair_t* keypair = crypto_ecdsa_generate();
  ASSERT_NE(keypair, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "alice", keypair->public_key,
                                              "role", "admin"), CRABS_SUCCESS);

  const uint8_t op_data[] = {0x11, 0x22, 0x33};
  uint8_t signature[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(keypair->private_key, op_data, sizeof(op_data),
                                  signature), CRABS_SUCCESS);

  // Unknown signer + garbage signature.
  uint8_t garbage[CRABS_SIG_SIZE];
  memset(garbage, 0x77, sizeof(garbage));
  verify_result_t vr = crypto_verify_operation_auth_v2(
      mk, "role:admin", am, op_data, sizeof(op_data),
      garbage, CRABS_SIG_SIZE,
      "ghost", nullptr, SCHEME_UNSPECIFIED, VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  // Suspended user + VALID signature.
  ASSERT_EQ(attribute_machine_suspend_user(am, "alice", "admin"), CRABS_SUCCESS);
  vr = crypto_verify_operation_auth_v2(
      mk, "role:admin", am, op_data, sizeof(op_data),
      signature, CRABS_SIG_SIZE,
      "alice", nullptr, SCHEME_UNSPECIFIED, VERIFY_MODE_A);
  EXPECT_FALSE(vr.authorized);
  EXPECT_EQ(vr.error, CRABS_ERR_UNAUTHORIZED);

  crypto_ecdsa_keypair_destroy(keypair);
}

TEST_F(VerifyAuthTest, CryptoVerifyTiming_CosignPolicyFailAndSigFailSameResult) {
  // Co-sign: the pass-3 finding-3 fix merged the policy check and the
  // signature check into independent evaluations, so both failures now run
  // the same total work AND return the same code. The UNAUTHORIZED collapse
  // predates (R8-C-6 / Audit LOW); this pins it through the restructure.
  const uint8_t op_data[] = {0xC0, 0x51};

  // Policy-unsatisfying signer (active, no role) + VALID signature.
  ecdsa_keypair_t* mallory_kp = crypto_ecdsa_generate();
  ASSERT_NE(mallory_kp, nullptr);
  ASSERT_EQ(attribute_machine_register_user(am, "mallory", mallory_kp->public_key, ""),
            CRABS_SUCCESS);
  uint8_t valid_sig[CRABS_SIG_SIZE];
  ASSERT_EQ(crypto_sign_operation(mallory_kp->private_key, op_data, sizeof(op_data),
                                  valid_sig), CRABS_SUCCESS);
  crabs_error_e rc = crypto_verify_co_signature(
      am, "role:admin", "mallory", nullptr, SCHEME_UNSPECIFIED,
      op_data, sizeof(op_data), valid_sig, CRABS_SIG_SIZE);
  EXPECT_EQ(rc, CRABS_ERR_UNAUTHORIZED);

  // Policy-satisfying signer + INVALID signature.
  ecdsa_keypair_t* admin_kp = crypto_ecdsa_generate();
  ASSERT_NE(admin_kp, nullptr);
  ASSERT_EQ(crabs_test_register_user_with_role(am, "bob", admin_kp->public_key,
                                              "role", "admin"), CRABS_SUCCESS);
  uint8_t bad_sig[CRABS_SIG_SIZE];
  memset(bad_sig, 0x33, sizeof(bad_sig));
  rc = crypto_verify_co_signature(
      am, "role:admin", "bob", nullptr, SCHEME_UNSPECIFIED,
      op_data, sizeof(op_data), bad_sig, CRABS_SIG_SIZE);
  EXPECT_EQ(rc, CRABS_ERR_UNAUTHORIZED);

  crypto_ecdsa_keypair_destroy(mallory_kp);
  crypto_ecdsa_keypair_destroy(admin_kp);
}

// ============================================================
// Key Envelope Tests (§11.2)
// ============================================================

class KeyEnvelopeTest : public ::testing::Test {
protected:
  void SetUp() override {
    mk = crypto_abe_setup();
    ASSERT_NE(mk, nullptr);
    node_key = crypto_ecdsa_generate();
    ASSERT_NE(node_key, nullptr);
    am = attribute_machine_create("admin", admin_pk);
    ASSERT_NE(am, nullptr);

    // Register alice with role:admin
    alice_key = crypto_ecdsa_generate();
    ASSERT_NE(alice_key, nullptr);
    crabs_error_e rc = crabs_test_register_user_with_role(
        am, "alice", alice_key->public_key, "role", "admin");
    EXPECT_EQ(rc, CRABS_SUCCESS);
  }

  void TearDown() override {
    crypto_ecdsa_keypair_destroy(alice_key);
    attribute_machine_destroy(am);
    crypto_ecdsa_keypair_destroy(node_key);
    crypto_abe_master_key_destroy(mk);
  }

  abe_master_key_t* mk = nullptr;
  ecdsa_keypair_t* node_key = nullptr;
  attribute_machine_t* am = nullptr;
  ecdsa_keypair_t* alice_key = nullptr;
  uint8_t admin_pk[33] = {0x02};
};

TEST_F(KeyEnvelopeTest, CreateAndVerify) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  // Create envelope
  uint64_t now_ms = 1000000;
  key_envelope_t* env = crypto_key_envelope_create(
      mk, node_key->private_key, alice, 42, now_ms, 0);
  ASSERT_NE(env, nullptr);

  // Check envelope fields
  EXPECT_EQ(env->format_version, KEY_ENVELOPE_FORMAT_V1);
  EXPECT_STREQ(env->user_id, "alice");
  EXPECT_EQ(env->state_version, 42u);
  EXPECT_EQ(env->issued_at, now_ms);
  EXPECT_EQ(env->expires_at, 0u);
  EXPECT_GT(env->sk_abe_len, 0u);
  EXPECT_NE(env->sk_abe, nullptr);

  // Verify with node's public key
  bool valid = crypto_key_envelope_verify(node_key->public_key, env, 5000);
  EXPECT_TRUE(valid);

  // Verify with wrong key should fail
  ecdsa_keypair_t* wrong_key = crypto_ecdsa_generate();
  ASSERT_NE(wrong_key, nullptr);
  valid = crypto_key_envelope_verify(wrong_key->public_key, env, 5000);
  EXPECT_FALSE(valid);

  crypto_ecdsa_keypair_destroy(wrong_key);
  crypto_key_envelope_destroy(env);
}

// Regression for audit H-A: the ABE user key in the envelope is ECIES-encrypted
// to the recipient's public key, so the envelope is not shipped in cleartext.
// Decrypting with the recipient's private key recovers the ABE key; a wrong
// private key is rejected (tag mismatch).
TEST_F(KeyEnvelopeTest, EciesDecryptRoundTrip) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  key_envelope_t* env = crypto_key_envelope_create(
      mk, node_key->private_key, alice, 42, 1000, 0);
  ASSERT_NE(env, nullptr);
  ASSERT_GT(env->sk_abe_len, 33u + 12u + 16u);  // ECIES blob layout

  // Decrypt with alice's private key → recovers the ABE key.
  uint8_t plain[4096];
  size_t plain_len = 0;
  crabs_error_e rc = crypto_key_envelope_decrypt_sk(
      env, alice_key->private_key, plain, sizeof(plain), &plain_len);
  EXPECT_EQ(rc, CRABS_SUCCESS);
  EXPECT_GT(plain_len, 0u);

  // The recovered plaintext should round-trip into an ABE user key (deserialize).
  abe_user_key_t* recovered = crypto_abe_user_key_deserialize(mk, plain, plain_len);
  EXPECT_NE(recovered, nullptr);
  if (recovered) crypto_abe_user_key_destroy(recovered);
  memset(plain, 0, plain_len);

  // A wrong private key must be rejected (tag mismatch → UNAUTHORIZED).
  ecdsa_keypair_t* wrong_key = crypto_ecdsa_generate();
  ASSERT_NE(wrong_key, nullptr);
  rc = crypto_key_envelope_decrypt_sk(
      env, wrong_key->private_key, plain, sizeof(plain), &plain_len);
  EXPECT_EQ(rc, CRABS_ERR_UNAUTHORIZED);
  crypto_ecdsa_keypair_destroy(wrong_key);

  crypto_key_envelope_destroy(env);
}

TEST_F(KeyEnvelopeTest, CreateWithExpiry) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  key_envelope_t* env = crypto_key_envelope_create(
      mk, node_key->private_key, alice, 10, 1000, 5000);
  ASSERT_NE(env, nullptr);

  EXPECT_EQ(env->expires_at, 5000u);
  EXPECT_TRUE(crypto_key_envelope_verify(node_key->public_key, env, 5000));

  crypto_key_envelope_destroy(env);
}

TEST_F(KeyEnvelopeTest, NullParams) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  EXPECT_EQ(crypto_key_envelope_create(nullptr, node_key->private_key, alice, 1, 0, 0), nullptr);
  EXPECT_EQ(crypto_key_envelope_create(mk, nullptr, alice, 1, 0, 0), nullptr);
  EXPECT_EQ(crypto_key_envelope_create(mk, node_key->private_key, nullptr, 1, 0, 0), nullptr);
}

TEST_F(KeyEnvelopeTest, VerifyNullParams) {
  EXPECT_FALSE(crypto_key_envelope_verify(nullptr, nullptr, 0));
  EXPECT_FALSE(crypto_key_envelope_verify(node_key->public_key, nullptr, 0));
}

// Audit M-3: expiry is enforced at verify. An envelope expired by one
// millisecond is rejected; at the boundary itself it is still valid (the
// lineage attestation convention), and a 0 expiry never expires.
TEST_F(KeyEnvelopeTest, VerifyRejectsExpiredEnvelope) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  key_envelope_t* env = crypto_key_envelope_create(
      mk, node_key->private_key, alice, 1, 1000, 5000);
  ASSERT_NE(env, nullptr);

  EXPECT_TRUE(crypto_key_envelope_verify(node_key->public_key, env, 4999));
  EXPECT_TRUE(crypto_key_envelope_verify(node_key->public_key, env, 5000));
  EXPECT_FALSE(crypto_key_envelope_verify(node_key->public_key, env, 5001));

  crypto_key_envelope_destroy(env);
}

// Trailing bytes after the signature are unauthenticated and unexamined; a
// deserializer that tolerates them lets two distinct wire blobs decode to the
// same signed envelope. Exact-length refusal keeps the wire canonical.
TEST_F(KeyEnvelopeTest, DeserializeRejectsTrailingBytes) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  key_envelope_t* env = crypto_key_envelope_create(
      mk, node_key->private_key, alice, 1, 1000, 0);
  ASSERT_NE(env, nullptr);

  std::vector<uint8_t> wire(CRABS_KEY_ENVELOPE_MAX_SIZE);
  size_t needed = crypto_key_envelope_serialize(env, wire.data(), wire.size());
  ASSERT_GT(needed, (size_t)0);
  std::vector<uint8_t> blob(wire.begin(), wire.begin() + needed + 8);
  crypto_key_envelope_destroy(env);

  EXPECT_EQ(crypto_key_envelope_deserialize(mk, blob.data(), blob.size()),
            nullptr);
}

// The v3 (legacy ECIES secp256k1) envelope wire bytes are FROZEN: every
// existing consumer — nodes, wasm bindings, CLI — must keep producing and
// accepting byte-identical v3 envelopes across the v4 refactor. Assert the
// exact legacy layout offsets rather than merely a serialize/deserialize
// round trip, so an accidental reshuffle of the v4 struct cannot silently
// re-encode v3.
TEST_F(KeyEnvelopeTest, LegacyV3WireLayoutIsFrozen) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  key_envelope_t* env = crypto_key_envelope_create(
      mk, node_key->private_key, alice, 42, 1000, 0);
  ASSERT_NE(env, nullptr);
  ASSERT_NE(env->sk_abe, nullptr);
  ASSERT_GT(env->sk_abe_len, 33u + 12u + 16u)
      << "sanity: the ECIES blob carries eph_pub(33)+iv(12)+ct+tag(16)";

  // v3 struct-shape expectations (invisible to the wire form): implicit
  // secp256k1 ECIES mode, raw 64-byte signature, no recipient id, no kem blob.
  EXPECT_EQ(env->format_version, KEY_ENVELOPE_FORMAT_V3);
  EXPECT_EQ(env->enc_alg, CRABS_ENVELOPE_ENC_SECP256K1_ECIES);
  EXPECT_EQ(env->signature_scheme, (uint8_t)ECDSA_SECP256K1);
  EXPECT_EQ(env->signature_len, CRABS_SIG_SIZE);
  EXPECT_NE(env->signature, nullptr);
  EXPECT_EQ(env->kem_ct, nullptr);
  EXPECT_EQ(env->kem_ct_len, 0u);
  for (int zero_index = 0; zero_index < CRABS_ENVELOPE_RECIPIENT_ID_SIZE; zero_index++) {
    EXPECT_EQ(env->recipient_key_id[zero_index], 0u);
  }

  std::vector<uint8_t> wire(CRABS_KEY_ENVELOPE_MAX_SIZE);
  size_t total = crypto_key_envelope_serialize(env, wire.data(), wire.size());
  ASSERT_GT(total, 0u);

  const size_t legacy_total = 1 + 64 + 8 + 32 + 8 + 8 + 4 + env->sk_abe_len + 64;
  EXPECT_EQ(total, legacy_total)
      << "v3 wire length must be exactly header(121) + sk_abe_len + sig(64)";

  // Offsets: format_version(1)@0, user_id(64)@[1,65), state_version(8 le)@[65,73),
  // attributes_hash(32)@[73,105), issued_at(8 le)@[105,113), expires_at(8 le)@[113,121),
  // sk_abe_len(4 le)@[121,125), sk_abe@[125,125+sk_abe_len), signature = LAST 64 bytes.
  EXPECT_EQ(wire[0], KEY_ENVELOPE_FORMAT_V3);
  EXPECT_EQ(memcmp(wire.data() + 1, env->user_id, 64), 0);
  EXPECT_EQ(memcmp(wire.data() + 65, &env->state_version, 8), 0)
      << "little-endian u64 in place";
  EXPECT_EQ(memcmp(wire.data() + 73, env->attributes_hash, 32), 0);
  EXPECT_EQ(memcmp(wire.data() + 105, &env->issued_at, 8), 0)
      << "little-endian u64 in place";
  EXPECT_EQ(memcmp(wire.data() + 113, &env->expires_at, 8), 0)
      << "little-endian u64 in place";
  uint32_t wire_sk_len = (uint32_t)wire[121] | ((uint32_t)wire[122] << 8) |
                         ((uint32_t)wire[123] << 16) | ((uint32_t)wire[124] << 24);
  EXPECT_EQ(wire_sk_len, env->sk_abe_len);
  EXPECT_EQ(memcmp(wire.data() + 125, env->sk_abe, env->sk_abe_len), 0);
  EXPECT_EQ(memcmp(wire.data() + total - CRABS_SIG_SIZE, env->signature, CRABS_SIG_SIZE), 0)
      << "raw signature must be the exact trailing 64 bytes";

  // The serialized form must feed back through deserialize into a struct the
  // legacy verify path accepts (round trip on frozen bytes).
  key_envelope_t* round_trip = crypto_key_envelope_deserialize(mk, wire.data(), total);
  ASSERT_NE(round_trip, nullptr);
  EXPECT_TRUE(crypto_key_envelope_verify(node_key->public_key, round_trip, 0));
  crypto_key_envelope_destroy(round_trip);

  crypto_key_envelope_destroy(env);
}

TEST_F(KeyEnvelopeTest, VerifyWrongFormatVersion) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  key_envelope_t* env = crypto_key_envelope_create(
      mk, node_key->private_key, alice, 1, 0, 0);
  ASSERT_NE(env, nullptr);

  // Tamper with format version
  env->format_version = 0x99;
  EXPECT_FALSE(crypto_key_envelope_verify(node_key->public_key, env, 5000));

  crypto_key_envelope_destroy(env);
}

TEST_F(KeyEnvelopeTest, AttributesHash) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);

  // Same user should produce same hash
  uint8_t hash1[CRABS_HASH_SIZE];
  uint8_t hash2[CRABS_HASH_SIZE];
  crabs_error_e rc = crypto_compute_attributes_hash(alice, hash1);
  EXPECT_EQ(rc, CRABS_SUCCESS);
  rc = crypto_compute_attributes_hash(alice, hash2);
  EXPECT_EQ(rc, CRABS_SUCCESS);
  EXPECT_EQ(memcmp(hash1, hash2, CRABS_HASH_SIZE), 0);

  // Register bob with different attributes
  ecdsa_keypair_t* bob_key = crypto_ecdsa_generate();
  ASSERT_NE(bob_key, nullptr);
  rc = crabs_test_register_user_with_role(am, "bob", bob_key->public_key, "role", "viewer");
  EXPECT_EQ(rc, CRABS_SUCCESS);

  user_t* bob = attribute_machine_find_user(am, "bob");
  ASSERT_NE(bob, nullptr);

  uint8_t bob_hash[CRABS_HASH_SIZE];
  rc = crypto_compute_attributes_hash(bob, bob_hash);
  EXPECT_EQ(rc, CRABS_SUCCESS);
  // Different attributes should produce different hashes
  EXPECT_NE(memcmp(hash1, bob_hash, CRABS_HASH_SIZE), 0);

  crypto_ecdsa_keypair_destroy(bob_key);
}

TEST_F(KeyEnvelopeTest, AttributesHashNullParams) {
  uint8_t hash[CRABS_HASH_SIZE];
  EXPECT_EQ(crypto_compute_attributes_hash(nullptr, hash), CRABS_ERR_INVALID_PARAM);
  EXPECT_EQ(crypto_compute_attributes_hash(nullptr, nullptr), CRABS_ERR_INVALID_PARAM);
}

// ============================================================
// Key Compromise Recovery Tests (§11.4)
// ============================================================

TEST_F(KeyEnvelopeTest, RevokeAndRotate) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  uint64_t orig_version = alice->key_version;

  // Audit H-B: node-blind rotation — the caller supplies the user's new
  // public key; the node records it and issues an envelope but never learns
  // the private key.
  ecdsa_keypair_t* user_new_key = crypto_ecdsa_generate();
  ASSERT_NE(user_new_key, nullptr);

  recovery_result_t* result = crypto_revoke_and_rotate(
      mk, node_key->private_key, am, "alice", user_new_key->public_key, 1, 1000);
  ASSERT_NE(result, nullptr);
  ASSERT_NE(result->new_envelope, nullptr);

  // User should be suspended
  EXPECT_EQ(alice->status, USER_SUSPENDED);

  // Key version should be incremented
  EXPECT_EQ(alice->key_version, orig_version + 1);

  // Public key should be updated to the user-supplied key
  EXPECT_EQ(memcmp(alice->public_key, user_new_key->public_key, 33), 0);
  EXPECT_EQ(memcmp(alice->public_key, result->new_public_key, 33), 0);

  // Envelope should be verifiable with node key
  EXPECT_TRUE(crypto_key_envelope_verify(node_key->public_key, result->new_envelope, 5000));

  crypto_recovery_result_destroy(result);
  crypto_ecdsa_keypair_destroy(user_new_key);
}

TEST_F(KeyEnvelopeTest, RevokeAndRotateUserNotFound) {
  ecdsa_keypair_t* user_new_key = crypto_ecdsa_generate();
  recovery_result_t* result = crypto_revoke_and_rotate(
      mk, node_key->private_key, am, "nonexistent", user_new_key->public_key, 1, 1000);
  EXPECT_EQ(result, nullptr);
  crypto_ecdsa_keypair_destroy(user_new_key);
}

TEST_F(KeyEnvelopeTest, RevokeAndRotateNullParams) {
  ecdsa_keypair_t* user_new_key = crypto_ecdsa_generate();
  EXPECT_EQ(crypto_revoke_and_rotate(nullptr, node_key->private_key, am, "alice", user_new_key->public_key, 1, 1000), nullptr);
  EXPECT_EQ(crypto_revoke_and_rotate(mk, nullptr, am, "alice", user_new_key->public_key, 1, 1000), nullptr);
  EXPECT_EQ(crypto_revoke_and_rotate(mk, node_key->private_key, nullptr, "alice", user_new_key->public_key, 1, 1000), nullptr);
  EXPECT_EQ(crypto_revoke_and_rotate(mk, node_key->private_key, am, nullptr, user_new_key->public_key, 1, 1000), nullptr);
  EXPECT_EQ(crypto_revoke_and_rotate(mk, node_key->private_key, am, "alice", nullptr, 1, 1000), nullptr);
  crypto_ecdsa_keypair_destroy(user_new_key);
}

// R7-06: an invalid new public key must be rejected BEFORE any state mutation.
// The prior code suspended the user and overwrote user->public_key first, then
// failed envelope creation — permanently bricking the user record.
TEST_F(KeyEnvelopeTest, RevokeAndRotateInvalidKeyLeavesUserIntact) {
  user_t* alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  uint8_t orig_pk[33];
  memcpy(orig_pk, alice->public_key, 33);
  uint64_t orig_version = alice->key_version;

  // Not a valid compressed secp256k1 point (all zeros).
  uint8_t invalid_pk[33];
  memset(invalid_pk, 0, 33);

  recovery_result_t* result = crypto_revoke_and_rotate(
      mk, node_key->private_key, am, "alice", invalid_pk, 1, 1000);
  EXPECT_EQ(result, nullptr);

  // User must be untouched: still active, key unchanged, version unchanged.
  alice = attribute_machine_find_user(am, "alice");
  ASSERT_NE(alice, nullptr);
  EXPECT_EQ(alice->status, USER_ACTIVE);
  EXPECT_EQ(memcmp(alice->public_key, orig_pk, 33), 0);
  EXPECT_EQ(alice->key_version, orig_version);
}

// Durability Kernel (§11.5): the ABE authority must survive a restart
// unchanged. The restored master key is a full authority — keygen against it
// produces keys in the SAME domain as the original, so ciphertexts encrypted
// under the restored authority decrypt with keys minted from it.
TEST(TestDurability, MasterKeySerializeRoundTripPreservesAuthority) {
  abe_master_key_t* original = crypto_abe_setup();
  ASSERT_NE(original, nullptr);

  size_t needed = crypto_master_key_serialize(original, nullptr, 0);
  ASSERT_GT(needed, (size_t)0);

  std::vector<uint8_t> blob(needed);
  size_t written = crypto_master_key_serialize(original, blob.data(), blob.size());
  ASSERT_EQ(written, needed);

  crypto_abe_master_key_destroy(original);

  abe_master_key_t* restored = crypto_master_key_deserialize(blob.data(), blob.size());
  ASSERT_NE(restored, nullptr);

  // The restored authority must mint keys in the SAME domain: keygen with the
  // restored MSK decrypts ciphertexts encrypted under the restored authority.
  // (keygen takes CRABS "name:value" attrs; encrypt takes the OpenABE
  // identifier that crypto_abe_keygen's conversion produces.)
  abe_user_key_t* sk = crypto_abe_keygen(restored, "role:admin");
  ASSERT_NE(sk, nullptr);

  const uint8_t msg[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  abe_ciphertext_t* ct = crypto_abe_encrypt(restored, msg, sizeof(msg), "role_admin");
  ASSERT_NE(ct, nullptr);

  uint8_t* out = nullptr;
  size_t out_len = 0;
  crabs_error_e err = crypto_abe_decrypt(sk, ct, &out, &out_len);
  ASSERT_EQ(err, CRABS_SUCCESS);
  ASSERT_NE(out, nullptr);
  ASSERT_EQ(out_len, sizeof(msg));
  EXPECT_EQ(memcmp(out, msg, sizeof(msg)), 0);
  free(out);

  crypto_abe_ciphertext_destroy(ct);
  crypto_abe_user_key_destroy(sk);
  crypto_abe_master_key_destroy(restored);
}

TEST(TestDurability, MasterKeyDeserializeRejectsGarbage) {
  EXPECT_EQ(crypto_master_key_deserialize(nullptr, 10), nullptr);
  const uint8_t junk[16] = {0};
  EXPECT_EQ(crypto_master_key_deserialize(junk, sizeof(junk)), nullptr);
}

// The length fields must respect the blob's bounds: a valid magic header with
// a length that overruns `len` is a malformed/truncated blob, not authority.
TEST(TestDurability, MasterKeyDeserializeRejectsOverrun) {
  // Valid magic header, bogus oversized length -> bounds failure.
  uint8_t overrun[11] = {0};
  overrun[0] = 'M'; overrun[1] = 'K'; overrun[2] = 0x01;
  uint32_t fake_len = 0xFFFFFFFF;
  memcpy(overrun + 3, &fake_len, 4);   // pp_len (LE)
  memcpy(overrun + 7, &fake_len, 4);   // ms_len (LE)
  EXPECT_EQ(crypto_master_key_deserialize(overrun, sizeof(overrun)), nullptr);
}

// Trailing bytes after a well-formed authority image must be refused: a wire
// blob that decodes to the same authority as the canonical one but carries
// unexamined slack is a canonicalization hazard (dedup/audit keyed on raw
// wire bytes would treat the two images as different).
TEST(TestDurability, MasterKeyDeserializeRejectsTrailingBytes) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  size_t needed = crypto_master_key_serialize(mk, nullptr, 0);
  ASSERT_GT(needed, (size_t)0);
  std::vector<uint8_t> blob(needed + 8);
  ASSERT_EQ(crypto_master_key_serialize(mk, blob.data(), blob.size()), needed);
  crypto_abe_master_key_destroy(mk);

  EXPECT_EQ(crypto_master_key_deserialize(blob.data(), blob.size()), nullptr);
}

// P4 review: cross-wire confusion. A bytestring wearing the 'MK' magic is an
// AUTHORITY image, not a reader key — crypto_abe_user_key_deserialize used to
// accept it and hand back a "key" that only failed at decrypt time; the
// mirror of crypto_master_key_deserialize's fail-closed on non-'MK' input.
TEST(TestDurability, UserKeyDeserializeRefusesMasterKeyWire) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  size_t needed = crypto_master_key_serialize(mk, nullptr, 0);
  ASSERT_GT(needed, (size_t)0);
  std::vector<uint8_t> blob(needed);
  ASSERT_EQ(crypto_master_key_serialize(mk, blob.data(), blob.size()), needed);

  EXPECT_EQ(crypto_abe_user_key_deserialize(mk, blob.data(), blob.size()),
            nullptr);

  // A genuine reader key still deserializes (the magic gate must not clip
  // the round trip the whole transport surface rests on).
  abe_user_key_t* sk = crypto_abe_keygen(mk, "role:admin");
  ASSERT_NE(sk, nullptr);
  size_t key_needed = crypto_abe_user_key_serialize(sk, nullptr, 0);
  ASSERT_GT(key_needed, (size_t)0);
  std::vector<uint8_t> key_blob(key_needed);
  ASSERT_EQ(crypto_abe_user_key_serialize(sk, key_blob.data(), key_blob.size()),
            key_needed);
  abe_user_key_t* restored = crypto_abe_user_key_deserialize(
      mk, key_blob.data(), key_blob.size());
  ASSERT_NE(restored, nullptr);
  crypto_abe_user_key_destroy(restored);

  crypto_abe_user_key_destroy(sk);
  crypto_abe_master_key_destroy(mk);
}

// P4 review: an authority that is about to be REPLACED still leaks its
// serialized MPK/MSK wire copies when only its context is left untouched
// (the wasm teardown hazard). cleanse_wire_copies zeroes + releases the two
// recoverable wire images so nothing but the (by-policy leaked, in-heap)
// context remains — and a subsequent full destroy stays safe (no double
// free, because the released pointers are nulled).
TEST(TestDurability, MasterKeyCleanseWireCopiesReleasesOnlyTheCopies) {
  abe_master_key_t* mk = crypto_abe_setup();
  ASSERT_NE(mk, nullptr);

  // Before: the authority serializeable (both wire copies live).
  ASSERT_GT(crypto_master_key_serialize(mk, nullptr, 0), (size_t)0);

  crypto_abe_master_key_cleanse_wire_copies(mk);

  // After: the serialized 'MK' image needs both copies — it is gone.
  EXPECT_EQ(crypto_master_key_serialize(mk, nullptr, 0), (size_t)0);

  // Full destroy on the cleansed authority must be safe (no double free).
  crypto_abe_master_key_destroy(mk);
}

// P4 review: a NULL authority (and a borrowed-shape no-op contract) must not
// crash the helper.
TEST(TestDurability, MasterKeyCleanseWireCopiesNullIsNoop) {
  crypto_abe_master_key_cleanse_wire_copies(nullptr);
}

// At-rest sealing (§11.5): AES-256-GCM envelope. Sealed layout is
// IV(12) + ciphertext + tag(16); unseal restores the plaintext exactly and
// rejects any tampering with ciphertext or key authentication.
TEST(TestDurability, SealUnsealRoundTrip) {
  uint8_t seal_key[32];
  ASSERT_EQ(crypto_random_bytes(seal_key, sizeof(seal_key)), CRABS_SUCCESS);

  uint8_t plain[100];
  for (size_t byte_index = 0; byte_index < sizeof(plain); byte_index++) {
    plain[byte_index] = (uint8_t)(byte_index * 3);
  }
  uint8_t sealed[200];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(crypto_seal(seal_key, plain, sizeof(plain),
                        sealed, &sealed_len), CRABS_SUCCESS);
  // 12-byte IV + 100 ciphertext + 16-byte tag
  ASSERT_EQ(sealed_len, sizeof(plain) + 16 + 12);

  uint8_t out[128];
  size_t out_len = 0;
  ASSERT_EQ(crypto_unseal(seal_key, sealed, sealed_len, out, sizeof(out), &out_len),
            CRABS_SUCCESS);
  ASSERT_EQ(out_len, sizeof(plain));
  EXPECT_EQ(memcmp(out, plain, sizeof(plain)), 0);

  // Tamper with one ciphertext byte -> authentication failure.
  sealed[20] ^= 0x01;
  EXPECT_EQ(crypto_unseal(seal_key, sealed, sealed_len, out, sizeof(out), &out_len),
            CRABS_ERR_UNAUTHORIZED);
  sealed[20] ^= 0x01;

  // Wrong key -> authentication failure.
  uint8_t wrong_key[32];
  memcpy(wrong_key, seal_key, 32);
  wrong_key[0] ^= 0xFF;
  EXPECT_EQ(crypto_unseal(wrong_key, sealed, sealed_len, out, sizeof(out), &out_len),
            CRABS_ERR_UNAUTHORIZED);
}

// Validation paths only reachable through bad caller arguments: undersized
// buffers, undersized capacities, and NULL pointers must be rejected before
// any crypto work happens.
TEST(TestDurability, SealRejectsBadArguments) {
  uint8_t seal_key[32];
  uint8_t plain[8] = {0};
  uint8_t sealed[256];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(crypto_random_bytes(seal_key, sizeof(seal_key)), CRABS_SUCCESS);

  // Buffer too small for ciphertext + IV + tag.
  size_t small_capacity = 8 + CRABS_SEAL_OVERHEAD - 1;
  EXPECT_NE(crypto_seal(seal_key, plain, sizeof(plain), sealed, &small_capacity),
            CRABS_SUCCESS);

  // NULL arguments.
  ASSERT_EQ(crypto_seal(NULL, plain, sizeof(plain), sealed, &sealed_len),
            CRABS_ERR_INVALID_PARAM);
  ASSERT_EQ(crypto_seal(seal_key, NULL, sizeof(plain), sealed, &sealed_len),
            CRABS_ERR_INVALID_PARAM);
  ASSERT_EQ(crypto_seal(seal_key, plain, sizeof(plain), NULL, &sealed_len),
            CRABS_ERR_INVALID_PARAM);
  ASSERT_EQ(crypto_seal(seal_key, plain, sizeof(plain), sealed, NULL),
            CRABS_ERR_INVALID_PARAM);
}

TEST(TestDurability, UnsealRejectsBadArguments) {
  uint8_t seal_key[32];
  uint8_t plain[64];
  size_t plain_len = 0;
  ASSERT_EQ(crypto_random_bytes(seal_key, sizeof(seal_key)), CRABS_SUCCESS);

  // Shorter than IV + tag overhead.
  uint8_t short_blob[20] = {0};
  EXPECT_NE(crypto_unseal(seal_key, short_blob, sizeof(short_blob),
                          plain, sizeof(plain), &plain_len), CRABS_SUCCESS);

  // Capacity too small for the contained plaintext.
  uint8_t sealed_full[128];
  size_t sealed_len = sizeof(sealed_full);
  const uint8_t payload[64] = {0};
  ASSERT_EQ(crypto_seal(seal_key, payload, sizeof(payload),
                        sealed_full, &sealed_len), CRABS_SUCCESS);
  EXPECT_NE(crypto_unseal(seal_key, sealed_full, sealed_len,
                          plain, sizeof(plain) - 1, &plain_len), CRABS_SUCCESS);

  // NULL arguments.
  ASSERT_EQ(crypto_unseal(NULL, sealed_full, sealed_len, plain,
                          sizeof(plain), &plain_len), CRABS_ERR_INVALID_PARAM);
  ASSERT_EQ(crypto_unseal(seal_key, NULL, sealed_len, plain,
                          sizeof(plain), &plain_len), CRABS_ERR_INVALID_PARAM);
  ASSERT_EQ(crypto_unseal(seal_key, sealed_full, sealed_len, NULL,
                          sizeof(plain), &plain_len), CRABS_ERR_INVALID_PARAM);
  ASSERT_EQ(crypto_unseal(seal_key, sealed_full, sealed_len, plain,
                          sizeof(plain), NULL), CRABS_ERR_INVALID_PARAM);
}

TEST(TestDurability, SealUnsealZeroLengthPlaintext) {
  uint8_t seal_key[32];
  ASSERT_EQ(crypto_random_bytes(seal_key, sizeof(seal_key)), CRABS_SUCCESS);
  uint8_t sealed[CRABS_SEAL_OVERHEAD];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(crypto_seal(seal_key, NULL, 0, sealed, &sealed_len), CRABS_SUCCESS);
  ASSERT_EQ(sealed_len, (size_t)CRABS_SEAL_OVERHEAD);
  uint8_t plain[8];
  size_t plain_len = 0;
  ASSERT_EQ(crypto_unseal(seal_key, sealed, sealed_len, plain,
                          sizeof(plain), &plain_len), CRABS_SUCCESS);
  ASSERT_EQ(plain_len, (size_t)0);
}
