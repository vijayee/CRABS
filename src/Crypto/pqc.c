//
// PQC primitives — OpenSSL 3.5 EVP-based FIPS 203/204 wrappers.
//
#include "pqc.h"
#include "../Util/allocator.h"
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/obj_mac.h>
#include <openssl/crypto.h>
#include <string.h>
#include <limits.h>
#include <stdbool.h>

// The vendored OpenSSL 3.5.10 declares the ML-KEM NIDs (obj_mac.h) but no
// public EVP_PKEY_ML_KEM alias in evp.h — the raw-key loaders dispatch on
// the NID, so that is what we pass.
#define CRABS_PKEY_ML_KEM_768 NID_ML_KEM_768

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
