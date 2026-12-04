//
// PQC primitives — OpenSSL 3.5 EVP-based FIPS 203/204 wrappers — plus the
// P-384 classical baseline (EC keypair / ECDH / raw ECDSA), whose deprecated
// EC_KEY plumbing mirrors the secp256k1 discipline in crypto.c.
//
#include "pqc.h"
#include "crypto_internal.h"
#include "../Util/allocator.h"
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/obj_mac.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/sha.h>
#include <string.h>
#include <limits.h>
#include <stdbool.h>

// The vendored OpenSSL 3.5.10 declares the ML-KEM NIDs (obj_mac.h) but no
// public EVP_PKEY_ML_KEM alias in evp.h — the raw-key loaders dispatch on
// the NID, so that is what we pass. Same situation for ML-DSA:
// EVP_PKEY_ML_DSA_65 exists as a NID alias, but a generic EVP_PKEY_ML_DSA
// does not.
#define CRABS_PKEY_ML_KEM_768 NID_ML_KEM_768
#define CRABS_PKEY_ML_DSA_65  NID_ML_DSA_65

static crabs_error_e _extract_raw_key(EVP_PKEY* pkey, bool is_public,
                                      uint8_t* out, size_t out_len, size_t* out_written) {
  size_t actual_len = 0;
  int ok;
  if (is_public) ok = EVP_PKEY_get_raw_public_key(pkey, NULL, &actual_len);
  else           ok = EVP_PKEY_get_raw_private_key(pkey, NULL, &actual_len);
  if (ok != 1 || actual_len != out_len) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (is_public) ok = EVP_PKEY_get_raw_public_key(pkey, out, &actual_len);
  else           ok = EVP_PKEY_get_raw_private_key(pkey, out, &actual_len);
  if (ok != 1) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (out_written) *out_written = actual_len;
  return CRABS_SUCCESS;
}

crabs_error_e crypto_mlkem768_keypair(uint8_t pk[CRABS_MLKEM768_PK_SIZE],
                                      uint8_t sk[CRABS_MLKEM768_SK_SIZE]) {
  if (!pk || !sk) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  crabs_error_e rc = _extract_raw_key(pkey, true, pk, CRABS_MLKEM768_PK_SIZE, NULL);
  if (rc == CRABS_SUCCESS) {
    rc = _extract_raw_key(pkey, false, sk, CRABS_MLKEM768_SK_SIZE, NULL);
  }
  EVP_PKEY_free(pkey);
  // Partial result with a failed private-key extraction could leak the
  // public half's relationship to sk — cleanse both on failure.
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(pk, CRABS_MLKEM768_PK_SIZE);
    OPENSSL_cleanse(sk, CRABS_MLKEM768_SK_SIZE);
  }
  return rc;
}

crabs_error_e crypto_mlkem768_encapsulate(const uint8_t pk[CRABS_MLKEM768_PK_SIZE],
                                          uint8_t ct[CRABS_MLKEM768_CT_SIZE],
                                          uint8_t ss[CRABS_MLKEM768_SS_SIZE]) {
  if (!pk || !ct || !ss) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(CRABS_PKEY_ML_KEM_768, NULL, pk,
                                               CRABS_MLKEM768_PK_SIZE);
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, NULL);
  if (!ctx) { EVP_PKEY_free(pkey); return CRABS_ERR_CRYPTOGRAPHIC_ERROR; }
  size_t ct_len = 0, ss_len = 0;
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (EVP_PKEY_encapsulate_init(ctx, NULL) == 1 &&
      EVP_PKEY_encapsulate(ctx, NULL, &ct_len, NULL, &ss_len) == 1 &&
      ct_len == CRABS_MLKEM768_CT_SIZE && ss_len == CRABS_MLKEM768_SS_SIZE &&
      EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len) == 1) {
    rc = CRABS_SUCCESS;
  }
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(ct, CRABS_MLKEM768_CT_SIZE);
    OPENSSL_cleanse(ss, CRABS_MLKEM768_SS_SIZE);
  }
  return rc;
}

crabs_error_e crypto_mlkem768_decapsulate(const uint8_t sk[CRABS_MLKEM768_SK_SIZE],
                                          const uint8_t ct[CRABS_MLKEM768_CT_SIZE],
                                          uint8_t ss[CRABS_MLKEM768_SS_SIZE]) {
  if (!sk || !ct || !ss) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(CRABS_PKEY_ML_KEM_768, NULL, sk,
                                                CRABS_MLKEM768_SK_SIZE);
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, NULL);
  if (!ctx) { EVP_PKEY_free(pkey); return CRABS_ERR_CRYPTOGRAPHIC_ERROR; }
  size_t ss_len = CRABS_MLKEM768_SS_SIZE;
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  // Per FIPS 203 the decapsulation below does not fail on a wrong key or a
  // tampered ct — it returns the implicitly-rejected ss with rc 0. Only an
  // EVP-level failure (internal error) lands in the else branch.
  if (EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
      EVP_PKEY_decapsulate(ctx, ss, &ss_len, ct, CRABS_MLKEM768_CT_SIZE) == 1 &&
      ss_len == CRABS_MLKEM768_SS_SIZE) {
    rc = CRABS_SUCCESS;
  } else {
    OPENSSL_cleanse(ss, CRABS_MLKEM768_SS_SIZE);
    rc = CRABS_ERR_UNAUTHORIZED;
  }
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  return rc;
}

// ============================================================
// ML-DSA-65 (FIPS 204)
// ============================================================

static EVP_PKEY* _mldsa65_pub_from_raw(const uint8_t pk[CRABS_MLDSA65_PK_SIZE]) {
  return EVP_PKEY_new_raw_public_key(CRABS_PKEY_ML_DSA_65, NULL, pk,
                                     CRABS_MLDSA65_PK_SIZE);
}
static EVP_PKEY* _mldsa65_priv_from_raw(const uint8_t sk[CRABS_MLDSA65_SK_SIZE]) {
  return EVP_PKEY_new_raw_private_key(CRABS_PKEY_ML_DSA_65, NULL, sk,
                                      CRABS_MLDSA65_SK_SIZE);
}

crabs_error_e crypto_mldsa65_keypair(uint8_t pk[CRABS_MLDSA65_PK_SIZE],
                                     uint8_t sk[CRABS_MLDSA65_SK_SIZE]) {
  if (!pk || !sk) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  crabs_error_e rc = _extract_raw_key(pkey, true, pk, CRABS_MLDSA65_PK_SIZE, NULL);
  if (rc == CRABS_SUCCESS) {
    rc = _extract_raw_key(pkey, false, sk, CRABS_MLDSA65_SK_SIZE, NULL);
  }
  EVP_PKEY_free(pkey);
  // Partial result with a failed private-key extraction could leak the
  // public half's relationship to sk — cleanse both on failure (same
  // discipline as the ML-KEM keypair above).
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(pk, CRABS_MLDSA65_PK_SIZE);
    OPENSSL_cleanse(sk, CRABS_MLDSA65_SK_SIZE);
  }
  return rc;
}

crabs_error_e crypto_mldsa65_sign(const uint8_t sk[CRABS_MLDSA65_SK_SIZE],
                                  const uint8_t* message, size_t message_len,
                                  uint8_t sig[CRABS_MLDSA65_SIG_SIZE]) {
  if (!sk || !message || message_len == 0 || !sig) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = _mldsa65_priv_from_raw(sk);
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  size_t sig_len = CRABS_MLDSA65_SIG_SIZE;
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  // ML-DSA is a pure signature: no digest, no streaming — init with NULL md
  // and sign the whole message in one shot.
  if (md && EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, pkey, NULL) == 1 &&
      EVP_DigestSign(md, sig, &sig_len, message, message_len) == 1 &&
      sig_len == CRABS_MLDSA65_SIG_SIZE) {
    rc = CRABS_SUCCESS;
  }
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  if (rc != CRABS_SUCCESS) OPENSSL_cleanse(sig, CRABS_MLDSA65_SIG_SIZE);
  return rc;
}

crabs_error_e crypto_mldsa65_verify(const uint8_t pk[CRABS_MLDSA65_PK_SIZE],
                                    const uint8_t* message, size_t message_len,
                                    const uint8_t sig[CRABS_MLDSA65_SIG_SIZE]) {
  if (!pk || !message || message_len == 0 || !sig) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = _mldsa65_pub_from_raw(pk);
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (md && EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, pkey, NULL) == 1) {
    rc = (EVP_DigestVerify(md, sig, CRABS_MLDSA65_SIG_SIZE,
                           message, message_len) == 1)
         ? CRABS_SUCCESS : CRABS_ERR_UNAUTHORIZED;
  }
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  return rc;
}

crabs_error_e crypto_hkdf_sha256(const uint8_t* ikm, size_t ikm_len,
                                 const uint8_t* salt, size_t salt_len,
                                 const uint8_t* info, size_t info_len,
                                 uint8_t* out, size_t out_len) {
  if (!ikm || ikm_len == 0 || ikm_len > (size_t)INT_MAX || out_len > 255 * 32 ||
      info_len > (size_t)INT_MAX || salt_len > (size_t)INT_MAX ||
      (!info && info_len != 0) || (!salt && salt_len != 0) || !out)
    return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
  if (!ctx) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  // set1_hkdf_salt rejects a NULL pointer even with length 0 — the setter is
  // skipped for the zero-salt case (RFC 5869: missing salt == zero salt);
  // it must also run after derive_init like the other HKDF setters.
  if (EVP_PKEY_derive_init(ctx) == 1 &&
      EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) == 1 &&
      (salt_len == 0 ||
       EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) == 1) &&
      EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, (int)ikm_len) == 1 &&
      EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)info_len) == 1 &&
      EVP_PKEY_derive(ctx, out, &out_len) == 1) {
    rc = CRABS_SUCCESS;
  }
  EVP_PKEY_CTX_free(ctx);
  return rc;
}

// ============================================================
// P-384 classical baseline
// ============================================================

#define CRABS_P384_ORDER_BYTES 48

// Build an EC_KEY over secp384r1 from a fixed-width big-endian private
// scalar. Rejects zero and anything >= the group order; derives the public
// point so sign/verify output is self-consistent.
static EC_KEY* _p384_eckey_from_sk(const uint8_t sk[CRABS_P384_SK_SIZE]) {
  EC_KEY* eckey = EC_KEY_new_by_curve_name(NID_secp384r1);
  if (!eckey) return NULL;
  BIGNUM* priv = BN_bin2bn(sk, CRABS_P384_SK_SIZE, NULL);
  if (!priv || BN_is_zero(priv)) {
    BN_clear_free(priv);
    EC_KEY_free(eckey);
    return NULL;
  }
  const EC_GROUP* group = EC_KEY_get0_group(eckey);
  BIGNUM* order = BN_new();
  if (!order || !group || EC_GROUP_get_order(group, order, NULL) != 1 ||
      BN_cmp(priv, order) >= 0) {
    BN_free(order);
    BN_clear_free(priv);
    EC_KEY_free(eckey);
    return NULL;
  }
  BN_free(order);
  if (EC_KEY_set_private_key(eckey, priv) != 1) {
    BN_clear_free(priv);
    EC_KEY_free(eckey);
    return NULL;
  }
  EC_POINT* point = EC_POINT_new(group);
  if (!point ||
      EC_POINT_mul(group, point, priv, NULL, NULL, NULL) != 1 ||
      EC_KEY_set_public_key(eckey, point) != 1) {
    EC_POINT_free(point);
    BN_clear_free(priv);
    EC_KEY_free(eckey);
    return NULL;
  }
  EC_POINT_free(point);
  BN_clear_free(priv);
  return eckey;
}

// Build an EC_KEY over secp384r1 from a compressed public key. Membership is
// re-checked by callers (N-3 discipline: never trust decode success alone).
static EC_KEY* _p384_eckey_from_pk(const uint8_t pk[CRABS_P384_PK_SIZE]) {
  EC_KEY* eckey = EC_KEY_new_by_curve_name(NID_secp384r1);
  if (!eckey) return NULL;
  const unsigned char* cursor = pk;
  if (o2i_ECPublicKey(&eckey, &cursor, CRABS_P384_PK_SIZE) == NULL) {
    EC_KEY_free(eckey);
    return NULL;
  }
  return eckey;
}

crabs_error_e crypto_p384_keypair(uint8_t pk[CRABS_P384_PK_SIZE],
                                  uint8_t sk[CRABS_P384_SK_SIZE]) {
  if (!pk || !sk) return CRABS_ERR_INVALID_PARAM;
  EC_KEY* eckey = EC_KEY_new_by_curve_name(NID_secp384r1);
  if (!eckey || EC_KEY_generate_key(eckey) != 1) {
    EC_KEY_free(eckey);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const BIGNUM* priv = EC_KEY_get0_private_key(eckey);
  if (!priv || BN_num_bytes(priv) > CRABS_P384_SK_SIZE ||
      BN_bn2binpad(priv, sk, CRABS_P384_SK_SIZE) != CRABS_P384_SK_SIZE) {
    OPENSSL_cleanse(sk, CRABS_P384_SK_SIZE);
    EC_KEY_free(eckey);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  size_t written = EC_POINT_point2oct(
    EC_KEY_get0_group(eckey), EC_KEY_get0_public_key(eckey),
    POINT_CONVERSION_COMPRESSED, pk, CRABS_P384_PK_SIZE, NULL);
  EC_KEY_free(eckey);
  if (written != CRABS_P384_PK_SIZE) {
    OPENSSL_cleanse(sk, CRABS_P384_SK_SIZE);
    OPENSSL_cleanse(pk, CRABS_P384_PK_SIZE);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  return CRABS_SUCCESS;
}

crabs_error_e crypto_p384_derive_public_key(
    const uint8_t sk[CRABS_P384_SK_SIZE],
    uint8_t pk_out[CRABS_P384_PK_SIZE]) {
  if (!sk || !pk_out) return CRABS_ERR_INVALID_PARAM;
  // _p384_eckey_from_sk rejects the zero scalar and any scalar >= the group
  // order, and derives the public point so the output is self-consistent.
  EC_KEY* eckey = _p384_eckey_from_sk(sk);
  if (!eckey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  const size_t written = EC_POINT_point2oct(
      EC_KEY_get0_group(eckey), EC_KEY_get0_public_key(eckey),
      POINT_CONVERSION_COMPRESSED, pk_out, CRABS_P384_PK_SIZE, NULL);
  EC_KEY_free(eckey);
  // A short/partial derive may have already written into pk_out — cleanse it.
  if (written != CRABS_P384_PK_SIZE) {
    OPENSSL_cleanse(pk_out, CRABS_P384_PK_SIZE);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  return CRABS_SUCCESS;
}

crabs_error_e crypto_p384_ecdh(const uint8_t sk[CRABS_P384_SK_SIZE],
                               const uint8_t peer_pk[CRABS_P384_PK_SIZE],
                               uint8_t out[CRABS_P384_ECDH_SIZE]) {
  if (!sk || !peer_pk || !out) return CRABS_ERR_INVALID_PARAM;
  EC_KEY* mine = _p384_eckey_from_sk(sk);
  if (!mine) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EC_KEY* theirs = _p384_eckey_from_pk(peer_pk);
  if (!theirs) {
    EC_KEY_free(mine);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const EC_POINT* peer_point = EC_KEY_get0_public_key(theirs);
  const EC_GROUP* group = EC_KEY_get0_group(theirs);
  // N-3 discipline: reject the point at infinity (predictable zero secret)
  // and any point off the curve before feeding ECDH.
  if (!peer_point || !group || EC_POINT_is_at_infinity(group, peer_point) ||
      EC_POINT_is_on_curve(group, peer_point, NULL) != 1) {
    EC_KEY_free(mine);
    EC_KEY_free(theirs);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  int written = ECDH_compute_key(out, CRABS_P384_ECDH_SIZE, peer_point, mine, NULL);
  EC_KEY_free(mine);
  EC_KEY_free(theirs);
  if (written == CRABS_P384_ECDH_SIZE) {
    return CRABS_SUCCESS;
  }
  // A short/partial derive may have already written into out — cleanse it.
  OPENSSL_cleanse(out, CRABS_P384_ECDH_SIZE);
  return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
}

crabs_error_e crypto_p384_sign(const uint8_t sk[CRABS_P384_SK_SIZE],
                               const uint8_t* message, size_t message_len,
                               uint8_t sig[CRABS_P384_SIG_SIZE]) {
  if (!sk || !message || !sig) return CRABS_ERR_INVALID_PARAM;
  uint8_t digest[CRABS_P384_ORDER_BYTES];
  if (SHA384(message, message_len, digest) != digest) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  EC_KEY* eckey = _p384_eckey_from_sk(sk);
  if (!eckey) {
    OPENSSL_cleanse(digest, sizeof(digest));
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  ECDSA_SIG* ec_sig = ECDSA_do_sign(digest, CRABS_P384_ORDER_BYTES, eckey);
  EC_KEY_free(eckey);
  OPENSSL_cleanse(digest, sizeof(digest));
  if (!ec_sig) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const BIGNUM* sig_r = NULL;
  const BIGNUM* sig_s = NULL;
  ECDSA_SIG_get0(ec_sig, &sig_r, &sig_s);

  // Low-S normalization (BIP-62): if s > order/2, replace s with order - s,
  // eliminating signature malleability (same discipline as crypto.c). A
  // failed check/normalization is a hard error, not a high-S fallback — the
  // result must be verifiable under our own enforced-low-S verify.
  BIGNUM* s_out = NULL;
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp384r1);
  BIGNUM* order = BN_new();
  BIGNUM* half = BN_new();
  if (!group || !order || !half || EC_GROUP_get_order(group, order, NULL) != 1) {
    goto sign_cleanup;
  }
  if (BN_rshift1(half, order) != 1 || BN_cmp(sig_s, half) > 0) {
    s_out = BN_new();
    if (!s_out || BN_sub(s_out, order, sig_s) != 1) {
      goto sign_cleanup;
    }
  } else {
    s_out = BN_dup(sig_s);
    if (!s_out) {
      goto sign_cleanup;
    }
  }
  if (BN_bn2binpad(sig_r, sig, CRABS_P384_ORDER_BYTES) != CRABS_P384_ORDER_BYTES ||
      BN_bn2binpad(s_out, sig + CRABS_P384_ORDER_BYTES, CRABS_P384_ORDER_BYTES)
          != CRABS_P384_ORDER_BYTES) {
    goto sign_cleanup;
  }
  rc = CRABS_SUCCESS;

sign_cleanup:
  BN_free(order);
  BN_free(half);
  EC_GROUP_free(group);
  BN_free(s_out);
  ECDSA_SIG_free(ec_sig);
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(sig, CRABS_P384_SIG_SIZE);
  }
  return rc;
}

bool crypto_p384_verify(const uint8_t pk[CRABS_P384_PK_SIZE],
                        const uint8_t* message, size_t message_len,
                        const uint8_t sig[CRABS_P384_SIG_SIZE]) {
  if (!pk || !message || !sig) return false;
  uint8_t digest[CRABS_P384_ORDER_BYTES];
  if (SHA384(message, message_len, digest) != digest) {
    return false;
  }
  bool verified = false;
  EC_KEY* eckey = _p384_eckey_from_pk(pk);
  if (!eckey) {
    OPENSSL_cleanse(digest, sizeof(digest));
    return false;
  }
  const EC_POINT* peer_point = EC_KEY_get0_public_key(eckey);
  const EC_GROUP* group = EC_KEY_get0_group(eckey);
  // N-3 discipline: a well-formed prefix byte does not guarantee a valid
  // point — verify membership explicitly.
  if (!peer_point || !group || EC_POINT_is_at_infinity(group, peer_point) ||
      EC_POINT_is_on_curve(group, peer_point, NULL) != 1) {
    EC_KEY_free(eckey);
    OPENSSL_cleanse(digest, sizeof(digest));
    return false;
  }

  // Enforce low-S (BIP-62) BEFORE the verify trial: reject high-S signatures
  // to prevent malleability. Fail closed on allocation failure — inability to
  // check must not silently let a high-S signature through (mirrors the
  // high-S check in crypto.c's _ecdsa_verify_prepared_digest).
  {
    EC_GROUP* order_group = EC_GROUP_new_by_curve_name(NID_secp384r1);
    bool low_s_checked = false;
    bool high_s = false;
    if (order_group) {
      BIGNUM* order = BN_new();
      BIGNUM* half = BN_new();
      BIGNUM* sig_s = BN_bin2bn(sig + CRABS_P384_ORDER_BYTES,
                                CRABS_P384_ORDER_BYTES, NULL);
      if (order && half && sig_s &&
          EC_GROUP_get_order(order_group, order, NULL) == 1 &&
          BN_rshift1(half, order) == 1) {
        high_s = (BN_cmp(sig_s, half) > 0);
        low_s_checked = true;
      }
      BN_free(order);
      BN_free(half);
      BN_free(sig_s);
      EC_GROUP_free(order_group);
    }
    if (!low_s_checked || high_s) {
      EC_KEY_free(eckey);
      OPENSSL_cleanse(digest, sizeof(digest));
      return false;
    }
  }

  // Rebuild the ECDSA_SIG from the raw r||s halves. ECDSA_SIG_set0 takes
  // ownership of the BIGNUMs only on success — on failure it returns 0 and
  // ownership stays with the caller, so set0 failure frees them here.
  BIGNUM* sig_r = BN_bin2bn(sig, CRABS_P384_ORDER_BYTES, NULL);
  BIGNUM* sig_s = BN_bin2bn(sig + CRABS_P384_ORDER_BYTES,
                            CRABS_P384_ORDER_BYTES, NULL);
  if (!sig_r || !sig_s) {
    BN_free(sig_r);
    BN_free(sig_s);
    EC_KEY_free(eckey);
    OPENSSL_cleanse(digest, sizeof(digest));
    return false;
  }
  ECDSA_SIG* ec_sig = ECDSA_SIG_new();
  if (!ec_sig || ECDSA_SIG_set0(ec_sig, sig_r, sig_s) != 1) {
    // Either there is no signature object to hand the BIGNUMs to, or set0
    // failed and left ownership with the caller — free them here so neither
    // branch leaks or double-frees.
    BN_free(sig_r);
    BN_free(sig_s);
    ECDSA_SIG_free(ec_sig);
    EC_KEY_free(eckey);
    OPENSSL_cleanse(digest, sizeof(digest));
    return false;
  }
  verified = (ECDSA_do_verify(digest, CRABS_P384_ORDER_BYTES, ec_sig, eckey) == 1);
  ECDSA_SIG_free(ec_sig);
  EC_KEY_free(eckey);
  OPENSSL_cleanse(digest, sizeof(digest));
  return verified;
}

// N-3 discipline for the P-384 identity surface: decode the compressed key,
// then re-check explicitly that the point is (a) not the point at infinity
// and (b) on the curve. _p384_eckey_from_pk's decode success alone is never
// trusted (mirrors crypto_ecdsa_validate_public_key in crypto.c and the
// crypto_p384_ecdh peer gate above; secp384r1 has cofactor 1, so
// small-subgroup attacks do not apply, but the infinity check stays — ECDH
// with infinity yields a predictable zero secret).
bool crypto_p384_validate_public_key(const uint8_t pk[CRABS_P384_PK_SIZE]) {
  if (!pk) return false;
  EC_KEY* eckey = _p384_eckey_from_pk(pk);
  if (!eckey) return false;
  const EC_GROUP* group = EC_KEY_get0_group(eckey);
  const EC_POINT* point = EC_KEY_get0_public_key(eckey);
  bool valid = false;
  if (group != NULL && point != NULL) {
    if (!EC_POINT_is_at_infinity(group, point)) {
      valid = (EC_POINT_is_on_curve(group, point, NULL) == 1);
    }
  }
  EC_KEY_free(eckey);
  return valid;
}

// ============================================================
// ECIES-P-384 (envelope transport, enc_alg 0x01 plumbing layer).
// Sealed layout: eph_pub(49) + iv(12) + ciphertext + tag(16).
// AES key = HKDF-SHA-256(ecdh_ss(48) || eph_pub(49) || label).
// Binding the ephemeral public key into the KDF input pins the
// ciphertext to its own header (contributed-attribute discipline:
// unknown-key-share resistance).
// ============================================================

// crypto_random_bytes lives in crypto.c and is public API via crypto.h.
// pqc.c does NOT include crypto.h (crypto.h already includes pqc.h, and it
// drags in the Attribute module headers) — forward-declare instead.
crabs_error_e crypto_random_bytes(uint8_t* buf, size_t len);

static const char _P384_ECIES_LABEL[] = "CRABS-ENVELOPE-ECIES-P384-V1";

static crabs_error_e _ecies_p384_derive_key(const uint8_t shared[CRABS_P384_ECDH_SIZE],
                                            const uint8_t eph_pub[CRABS_P384_PK_SIZE],
                                            uint8_t aes_key[32]) {
  uint8_t kdf_input[CRABS_P384_ECDH_SIZE + CRABS_P384_PK_SIZE];
  memcpy(kdf_input, shared, CRABS_P384_ECDH_SIZE);
  memcpy(kdf_input + CRABS_P384_ECDH_SIZE, eph_pub, CRABS_P384_PK_SIZE);
  crabs_error_e rc = crypto_hkdf_sha256(kdf_input, sizeof(kdf_input), NULL, 0,
                                        (const uint8_t*)_P384_ECIES_LABEL,
                                        sizeof(_P384_ECIES_LABEL) - 1,
                                        aes_key, 32);
  OPENSSL_cleanse(kdf_input, sizeof(kdf_input));
  return rc;
}

crabs_error_e crypto_ecies_p384_encrypt(const uint8_t recipient_pk[CRABS_P384_PK_SIZE],
                                        const uint8_t* plain, size_t plain_len,
                                        uint8_t* out, size_t* out_len) {
  if (!recipient_pk || (!plain && plain_len != 0) || !out || !out_len)
    return CRABS_ERR_INVALID_PARAM;
  if (plain_len == 0 || plain_len > (size_t)INT_MAX ||
      plain_len > SIZE_MAX - CRABS_ECIES_P384_OVERHEAD)
    return CRABS_ERR_INVALID_PARAM;
  size_t need = CRABS_ECIES_P384_OVERHEAD + plain_len;
  if (*out_len < need) return CRABS_ERR_INVALID_PARAM;
  uint8_t ephemeral_pk[CRABS_P384_PK_SIZE];
  uint8_t ephemeral_sk[CRABS_P384_SK_SIZE];
  crabs_error_e rc = crypto_p384_keypair(ephemeral_pk, ephemeral_sk);
  if (rc != CRABS_SUCCESS) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  uint8_t shared[CRABS_P384_ECDH_SIZE];
  rc = crypto_p384_ecdh(ephemeral_sk, recipient_pk, shared);
  OPENSSL_cleanse(ephemeral_sk, CRABS_P384_SK_SIZE);
  if (rc != CRABS_SUCCESS) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  memcpy(out, ephemeral_pk, CRABS_P384_PK_SIZE);
  uint8_t* iv = out + CRABS_P384_PK_SIZE;
  if (crypto_random_bytes(iv, 12) != CRABS_SUCCESS) {
    OPENSSL_cleanse(shared, CRABS_P384_ECDH_SIZE);
    OPENSSL_cleanse(out, need);          // eph_pub + partial iv must not escape
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  uint8_t aes_key[32];
  if (_ecies_p384_derive_key(shared, ephemeral_pk, aes_key) != CRABS_SUCCESS) {
    OPENSSL_cleanse(shared, CRABS_P384_ECDH_SIZE);
    OPENSSL_cleanse(aes_key, 32);   // defensive: HKDF writes only on success
    OPENSSL_cleanse(out, need);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  uint8_t* ciphertext = out + CRABS_P384_PK_SIZE + 12;
  uint8_t* tag = ciphertext + plain_len;
  int enc_rc = aes256_gcm_encrypt(aes_key, iv, plain, plain_len, ciphertext, tag);
  OPENSSL_cleanse(shared, CRABS_P384_ECDH_SIZE);
  OPENSSL_cleanse(aes_key, 32);
  if (enc_rc != 0) {
    OPENSSL_cleanse(out, need);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  *out_len = need;
  return CRABS_SUCCESS;
}

crabs_error_e crypto_ecies_p384_decrypt(const uint8_t sk[CRABS_P384_SK_SIZE],
                                        const uint8_t* sealed, size_t sealed_len,
                                        uint8_t* out, size_t out_cap, size_t* out_len) {
  if (!sk || !sealed || !out || !out_len) return CRABS_ERR_INVALID_PARAM;
  if (sealed_len < CRABS_ECIES_P384_OVERHEAD) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  const uint8_t* eph_pub = sealed;
  const uint8_t* iv = sealed + CRABS_P384_PK_SIZE;
  size_t cipher_len = sealed_len - CRABS_ECIES_P384_OVERHEAD;
  if (cipher_len > out_cap) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  const uint8_t* ciphertext = sealed + CRABS_P384_PK_SIZE + 12;
  const uint8_t* tag = ciphertext + cipher_len;
  uint8_t shared[CRABS_P384_ECDH_SIZE];
  if (crypto_p384_ecdh(sk, eph_pub, shared) != CRABS_SUCCESS) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  uint8_t aes_key[32];
  crabs_error_e rc = _ecies_p384_derive_key(shared, eph_pub, aes_key);
  OPENSSL_cleanse(shared, CRABS_P384_ECDH_SIZE);
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(aes_key, 32);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  // aes256_gcm_decrypt only releases plaintext into `out` after the tag
  // verifies; on failure `out` is untouched (scratch-buffer discipline).
  int dec_rc = aes256_gcm_decrypt(aes_key, iv, ciphertext, cipher_len, tag, out);
  OPENSSL_cleanse(aes_key, 32);
  if (dec_rc != 0) return CRABS_ERR_UNAUTHORIZED;
  *out_len = cipher_len;
  return CRABS_SUCCESS;
}
