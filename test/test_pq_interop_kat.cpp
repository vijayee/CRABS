//
// PQ interop known-answer tests: cross-exercise crypto_mlkem768_* /
// crypto_mldsa65_* against an INDEPENDENT minimal EVP probe written here.
// The probe never touches pqc.c helpers — it is a fresh EVP usage written
// directly against libcrypto, so any drift in how pqc.c drives the EVP API
// (key import form, init/one-shot call discipline) shows up as a failure
// here even though libcrypto itself is the shared reference implementation.
//
// KAT semantics:
//   ML-KEM-768 — probe encapsulates against the CRABS public key and the
//   CRABS decapsulate recovers the probe's shared secret (and the reverse:
//   CRABS encapsulates, the probe decapsulates). Ciphertext/shared-secret
//   byte sizes are pinned to FIPS 203.
//   ML-DSA-65 — the probe signs a fixed message and the CRABS verify accepts
//   the probe signature under the probe public-key bytes; the CRABS sign
//   output verifies under the probe's EVP verify with the CRABS public-key
//   bytes, and a shared keypair is cross-exercised in both directions.
//   Cross-verify is the KAT: OpenSSL's default ML-DSA signing is randomized,
//   so the two API surfaces' signatures are not byte-identical by design.
//
#include <gtest/gtest.h>
#include <cstring>
#include <cstdint>

extern "C" {
#include "../src/Crypto/pqc.h"
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
}

// ---- FIPS 203 / 204 shape pins (compile-time, independent of pqc.h) ----
static_assert(CRABS_MLKEM768_PK_SIZE == 1184, "FIPS 203 ML-KEM-768 ek size");
static_assert(CRABS_MLKEM768_SK_SIZE == 2400, "FIPS 203 ML-KEM-768 dk size");
static_assert(CRABS_MLKEM768_CT_SIZE == 1088, "FIPS 203 ML-KEM-768 ct size");
static_assert(CRABS_MLKEM768_SS_SIZE == 32,   "FIPS 203 ML-KEM-768 ss size");
static_assert(CRABS_MLDSA65_PK_SIZE == 1952,  "FIPS 204 ML-DSA-65 pk size");
static_assert(CRABS_MLDSA65_SK_SIZE == 4032,  "FIPS 204 ML-DSA-65 sk size");
static_assert(CRABS_MLDSA65_SIG_SIZE == 3309, "FIPS 204 ML-DSA-65 sig size");

// ============================================================
// Independent EVP probe (fresh usage — does not call pqc.c)
// ============================================================

namespace {

// Generate an ML-KEM-768 or ML-DSA-65 keypair via the string-name form of
// EVP_PKEY_Q_keygen and export the raw byte encodings, asserting the raw
// export lengths match the caller's pinned expectations.
bool probe_generate(const char* keygen_name, size_t expect_pk_len,
                    size_t expect_sk_len,
                    uint8_t* pk_out, uint8_t* sk_out) {
  EVP_PKEY* key = EVP_PKEY_Q_keygen(NULL, NULL, keygen_name);
  if (!key) return false;
  size_t raw_pk_len = expect_pk_len;
  size_t raw_sk_len = expect_sk_len;
  bool ok =
      EVP_PKEY_get_raw_public_key(key, pk_out, &raw_pk_len) == 1 &&
      raw_pk_len == expect_pk_len &&
      EVP_PKEY_get_raw_private_key(key, sk_out, &raw_sk_len) == 1 &&
      raw_sk_len == expect_sk_len;
  EVP_PKEY_free(key);
  return ok;
}

// Probe encapsulation against a raw ML-KEM-768 public key (NID import form,
// matching what the vendored 3.5.10 raw-key loaders dispatch on).
bool probe_encapsulate(const uint8_t* peer_pk, size_t peer_pk_len,
                       uint8_t* ct_out, size_t ct_cap, size_t* ct_len,
                       uint8_t* ss_out, size_t ss_cap, size_t* ss_len) {
  EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(NID_ML_KEM_768, NULL,
                                               peer_pk, peer_pk_len);
  if (!peer) return false;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(peer, NULL);
  EVP_PKEY_free(peer);
  if (!ctx) return false;
  bool ok = false;
  if (EVP_PKEY_encapsulate_init(ctx, NULL) == 1) {
    size_t ct_need = 0;
    size_t ss_need = 0;
    if (EVP_PKEY_encapsulate(ctx, NULL, &ct_need, NULL, &ss_need) == 1 &&
        ct_need <= ct_cap && ss_need <= ss_cap &&
        EVP_PKEY_encapsulate(ctx, ct_out, &ct_need, ss_out, &ss_need) == 1) {
      *ct_len = ct_need;
      *ss_len = ss_need;
      ok = true;
    }
  }
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

// Probe decapsulation of a ct against a raw ML-KEM-768 private key.
bool probe_decapsulate(const uint8_t* sk, size_t sk_len,
                       const uint8_t* ct, size_t ct_len,
                       uint8_t* ss_out, size_t ss_cap, size_t* ss_len) {
  EVP_PKEY* key = EVP_PKEY_new_raw_private_key(NID_ML_KEM_768, NULL,
                                               sk, sk_len);
  if (!key) return false;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key, NULL);
  EVP_PKEY_free(key);
  if (!ctx) return false;
  bool ok = false;
  if (EVP_PKEY_decapsulate_init(ctx, NULL) == 1) {
    size_t ss_need = ss_cap;
    if (EVP_PKEY_decapsulate(ctx, ss_out, &ss_need, ct, ct_len) == 1) {
      *ss_len = ss_need;
      ok = true;
    }
  }
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

// Probe pure ML-DSA-65 one-shot signature (NULL md => pure, no context).
bool probe_sign(const uint8_t* sk, size_t sk_len,
                const uint8_t* message, size_t message_len,
                uint8_t* sig_out, size_t sig_cap, size_t* sig_len) {
  EVP_PKEY* key = EVP_PKEY_new_raw_private_key(NID_ML_DSA_65, NULL,
                                               sk, sk_len);
  if (!key) return false;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  if (!md) { EVP_PKEY_free(key); return false; }
  bool ok = false;
  if (EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, key, NULL) == 1) {
    size_t sig_need = sig_cap;
    if (EVP_DigestSign(md, sig_out, &sig_need, message, message_len) == 1) {
      *sig_len = sig_need;
      ok = true;
    }
  }
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(key);
  return ok;
}

// Probe pure ML-DSA-65 one-shot verification against a raw public key.
bool probe_verify(const uint8_t* pk, size_t pk_len,
                  const uint8_t* message, size_t message_len,
                  const uint8_t* sig, size_t sig_len) {
  EVP_PKEY* key = EVP_PKEY_new_raw_public_key(NID_ML_DSA_65, NULL,
                                              pk, pk_len);
  if (!key) return false;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  if (!md) { EVP_PKEY_free(key); return false; }
  bool ok = false;
  if (EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, key, NULL) == 1 &&
      EVP_DigestVerify(md, sig, sig_len, message, message_len) == 1) {
    ok = true;
  }
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(key);
  return ok;
}

const char kFixedMessage[] =
    "CRABS PQ interop KAT message — fixed bytes 0123456789abcdef";
const size_t kFixedMessageLen = sizeof(kFixedMessage) - 1;

}  // namespace

// ============================================================
// ML-KEM-768 cross-interop
// ============================================================

TEST(PqInteropKat, MlKem768ProbeEncapsulatesCrabsDecapsulates) {
  // CRABS keygen output must be directly consumable by the probe: the probe
  // imports the CRABS pk bytes and encapsulates against them, then the CRABS
  // decapsulate must recover the probe's shared secret from the CRABS sk.
  uint8_t crabs_pk[CRABS_MLKEM768_PK_SIZE];
  uint8_t crabs_sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(crabs_pk, crabs_sk));

  uint8_t ct[CRABS_MLKEM768_CT_SIZE];
  uint8_t probe_ss[CRABS_MLKEM768_SS_SIZE];
  size_t ct_len = 0;
  size_t ss_len = 0;
  ASSERT_TRUE(probe_encapsulate(crabs_pk, CRABS_MLKEM768_PK_SIZE, ct,
                                sizeof(ct), &ct_len, probe_ss,
                                sizeof(probe_ss), &ss_len));
  // Shape pins on actual outputs, not just expectations.
  ASSERT_EQ(CRABS_MLKEM768_CT_SIZE, ct_len);
  ASSERT_EQ(CRABS_MLKEM768_SS_SIZE, ss_len);

  uint8_t crabs_ss[CRABS_MLKEM768_SS_SIZE];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mlkem768_decapsulate(crabs_sk, ct, crabs_ss));
  ASSERT_EQ(0, memcmp(probe_ss, crabs_ss, CRABS_MLKEM768_SS_SIZE));
}

TEST(PqInteropKat, MlKem768CrabsEncapsulatesProbeDecapsulates) {
  uint8_t probe_pk[1184];
  uint8_t probe_sk[2400];
  ASSERT_TRUE(probe_generate("ML-KEM-768", 1184, 2400, probe_pk, probe_sk));

  uint8_t ct[CRABS_MLKEM768_CT_SIZE];
  uint8_t crabs_ss[CRABS_MLKEM768_SS_SIZE];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mlkem768_encapsulate(probe_pk, ct, crabs_ss));

  uint8_t probe_ss[CRABS_MLKEM768_SS_SIZE];
  size_t ss_len = 0;
  ASSERT_TRUE(probe_decapsulate(probe_sk, 2400, ct, CRABS_MLKEM768_CT_SIZE,
                                probe_ss, sizeof(probe_ss), &ss_len));
  ASSERT_EQ(CRABS_MLKEM768_SS_SIZE, ss_len);
  ASSERT_EQ(0, memcmp(crabs_ss, probe_ss, CRABS_MLKEM768_SS_SIZE));
}

// FIPS 203 implicit rejection, pinned at the KAT level in BOTH directions:
// a flipped ciphertext byte must NOT surface as an error rc from either API
// surface. Decapsulation "succeeds" with the deterministic implicitly
// rejected secret (pseudorandom, indistinguishable from an honest secret),
// so the observable is ss != honest_ss with rc == CRABS_SUCCESS — precisely
// the silent-failure semantics callers must build their AEAD-tag mismatch
// handling around (a wrong-secret KEM never raises here by design).
TEST(PqInteropKat, MlKem768TamperedCtImplicitRejection) {
  uint8_t crabs_pk[CRABS_MLKEM768_PK_SIZE];
  uint8_t crabs_sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(crabs_pk, crabs_sk));

  // Direction 1: probe-encapsulated ct, one byte flipped, CRABS decapsulates.
  uint8_t probe_ct[CRABS_MLKEM768_CT_SIZE];
  uint8_t honest_probe_ss[CRABS_MLKEM768_SS_SIZE];
  size_t ct_len = 0;
  size_t ss_len = 0;
  ASSERT_TRUE(probe_encapsulate(crabs_pk, CRABS_MLKEM768_PK_SIZE, probe_ct,
                                sizeof(probe_ct), &ct_len, honest_probe_ss,
                                sizeof(honest_probe_ss), &ss_len));
  uint8_t tampered_ct[CRABS_MLKEM768_CT_SIZE];
  memcpy(tampered_ct, probe_ct, sizeof(tampered_ct));
  tampered_ct[0] ^= 0x01;

  uint8_t rejected_ss[CRABS_MLKEM768_SS_SIZE];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mlkem768_decapsulate(crabs_sk, tampered_ct, rejected_ss));
  EXPECT_NE(0, memcmp(honest_probe_ss, rejected_ss,
                      CRABS_MLKEM768_SS_SIZE))
      << "tampered ct must implicitly reject, not yield the honest ss";

  // Direction 2: CRABS-encapsulated ct, one byte flipped, probe decapsulates.
  uint8_t probe_pk[1184];
  uint8_t probe_sk[2400];
  ASSERT_TRUE(probe_generate("ML-KEM-768", 1184, 2400, probe_pk, probe_sk));

  uint8_t crabs_ct[CRABS_MLKEM768_CT_SIZE];
  uint8_t honest_crabs_ss[CRABS_MLKEM768_SS_SIZE];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mlkem768_encapsulate(probe_pk, crabs_ct, honest_crabs_ss));
  uint8_t tampered_crabs_ct[CRABS_MLKEM768_CT_SIZE];
  memcpy(tampered_crabs_ct, crabs_ct, sizeof(tampered_crabs_ct));
  tampered_crabs_ct[0] ^= 0x80;

  uint8_t probe_rejected_ss[CRABS_MLKEM768_SS_SIZE];
  ss_len = 0;
  ASSERT_TRUE(probe_decapsulate(probe_sk, 2400, tampered_crabs_ct,
                                CRABS_MLKEM768_CT_SIZE, probe_rejected_ss,
                                sizeof(probe_rejected_ss), &ss_len));
  ASSERT_EQ(CRABS_MLKEM768_SS_SIZE, ss_len);
  EXPECT_NE(0, memcmp(honest_crabs_ss, probe_rejected_ss,
                      CRABS_MLKEM768_SS_SIZE))
      << "tampered ct must implicitly reject, not yield the honest ss";
}

// ============================================================
// ML-DSA-65 cross-interop
// ============================================================

TEST(PqInteropKat, Mldsa65CrabsVerifiesProbeSignature) {
  uint8_t probe_pk[CRABS_MLDSA65_PK_SIZE];
  uint8_t probe_sk[CRABS_MLDSA65_SK_SIZE];
  ASSERT_TRUE(probe_generate("ML-DSA-65", CRABS_MLDSA65_PK_SIZE,
                             CRABS_MLDSA65_SK_SIZE, probe_pk, probe_sk));

  uint8_t probe_sig[CRABS_MLDSA65_SIG_SIZE];
  size_t probe_sig_len = 0;
  ASSERT_TRUE(probe_sign(probe_sk, CRABS_MLDSA65_SK_SIZE,
                         (const uint8_t*)kFixedMessage, kFixedMessageLen,
                         probe_sig, sizeof(probe_sig), &probe_sig_len));
  ASSERT_EQ(CRABS_MLDSA65_SIG_SIZE, probe_sig_len);

  // CRABS verify must accept the probe's signature given the probe pk bytes.
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mldsa65_verify(probe_pk, (const uint8_t*)kFixedMessage,
                                  kFixedMessageLen, probe_sig));
  // And reject a mutated signature.
  uint8_t mutated[CRABS_MLDSA65_SIG_SIZE];
  memcpy(mutated, probe_sig, sizeof(mutated));
  mutated[128] ^= 0x80;
  ASSERT_EQ(CRABS_ERR_UNAUTHORIZED,
            crypto_mldsa65_verify(probe_pk, (const uint8_t*)kFixedMessage,
                                  kFixedMessageLen, mutated));
}

TEST(PqInteropKat, Mldsa65ProbeVerifiesCrabsSignature) {
  uint8_t crabs_pk[CRABS_MLDSA65_PK_SIZE];
  uint8_t crabs_sk[CRABS_MLDSA65_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mldsa65_keypair(crabs_pk, crabs_sk));

  uint8_t crabs_sig[CRABS_MLDSA65_SIG_SIZE];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mldsa65_sign(crabs_sk, (const uint8_t*)kFixedMessage,
                                kFixedMessageLen, crabs_sig));

  // The probe must verify the CRABS signature with the CRABS pk bytes.
  ASSERT_TRUE(probe_verify(crabs_pk, CRABS_MLDSA65_PK_SIZE,
                           (const uint8_t*)kFixedMessage, kFixedMessageLen,
                           crabs_sig, CRABS_MLDSA65_SIG_SIZE));
  // And reject under a different message.
  const char other_message[] = "different message";
  ASSERT_FALSE(probe_verify(crabs_pk, CRABS_MLDSA65_PK_SIZE,
                            (const uint8_t*)other_message,
                            sizeof(other_message) - 1,
                            crabs_sig, CRABS_MLDSA65_SIG_SIZE));
}

// Cross-sign/cross-verify on a single shared probe keypair. Unlike ECDSA the
// nonce story does not apply to ML-DSA, but OpenSSL's default ML-DSA signing
// is randomized (FIPS 204 rnd input), so the two API surfaces' signatures are
// NOT byte-identical — cross-VERIFY in both directions is the API-usage proof,
// with the output sizes pinned at 3309.
TEST(PqInteropKat, Mldsa65CrossSignCrossVerifySharedKeypair) {
  uint8_t probe_pk[CRABS_MLDSA65_PK_SIZE];
  uint8_t probe_sk[CRABS_MLDSA65_SK_SIZE];
  ASSERT_TRUE(probe_generate("ML-DSA-65", CRABS_MLDSA65_PK_SIZE,
                             CRABS_MLDSA65_SK_SIZE, probe_pk, probe_sk));

  // Probe signs -> CRABS verify accepts (probe key, CRABS verify path).
  uint8_t probe_sig[CRABS_MLDSA65_SIG_SIZE];
  size_t probe_sig_len = 0;
  ASSERT_TRUE(probe_sign(probe_sk, CRABS_MLDSA65_SK_SIZE,
                         (const uint8_t*)kFixedMessage, kFixedMessageLen,
                         probe_sig, sizeof(probe_sig), &probe_sig_len));
  ASSERT_EQ(CRABS_MLDSA65_SIG_SIZE, probe_sig_len);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mldsa65_verify(probe_pk, (const uint8_t*)kFixedMessage,
                                  kFixedMessageLen, probe_sig));

  // CRABS signs (probe sk bytes) -> probe verify accepts (probe pk bytes).
  uint8_t crabs_sig[CRABS_MLDSA65_SIG_SIZE];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mldsa65_sign(probe_sk, (const uint8_t*)kFixedMessage,
                                kFixedMessageLen, crabs_sig));
  ASSERT_TRUE(probe_verify(probe_pk, CRABS_MLDSA65_PK_SIZE,
                           (const uint8_t*)kFixedMessage, kFixedMessageLen,
                           crabs_sig, CRABS_MLDSA65_SIG_SIZE));
}
