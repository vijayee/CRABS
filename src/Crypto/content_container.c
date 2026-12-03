//
// Dual-split content container implementation (PQC design 2026-12-03
// §content). See content_container.h for the frozen wire layout and the
// WHY of the CEK = HKDF(H_abe || H_pq) split.
//
// Parse discipline mirrors the v4 key-envelope deserializer: every field
// read is bounds-guarded against the remaining bytes BEFORE it happens
// (crafted length fields cannot drive an over-read), and the container
// must consume exactly container_len bytes (no trailing slack).
//

#include "content_container.h"
#include "crypto_internal.h"
#include "../Util/allocator.h"
#include <openssl/crypto.h>
#include <string.h>
#include <limits.h>

static const char _CONTENT_MAGIC[4] = {'C', 'C', 'S', '1'};

// Fixed bytes excluding the variable policy / abe_part / payload:
// magic(4) + version(1) + policy_len(2) + abe_part_len(4) +
// kem_ct(1088) + half_len(4) + sealed_half(60) + payload_len(4).
#define _CONTENT_HEADER_FIXED_LEN \
  (4 + 1 + 2 + 4 + CRABS_MLKEM768_CT_SIZE + 4 + CRABS_CONTENT_HALF_SEALED_SIZE + 4)

// The ABE part ciphertext of the half is always exactly 32 bytes of
// plaintext, but the CP-ABE ciphertext framing is opaque — parse only
// requires the part to be non-empty.
#define _CONTENT_MIN_PAYLOAD_LEN (12 + 16)
#define _CONTENT_ABE_HALF_INFO   "CRABS-CONTENT-ABE-HALF-V1"
#define _CONTENT_PQ_HALF_INFO    "CRABS-CONTENT-PQ-HALF-V1"
#define _CONTENT_CEK_INFO        "CRABS-CONTENT-CEK-V1"

// ---------------------------------------------------------------------------
// Secret hygiene: every failure path below clears the split seed, the CEK
// and both halves before returning (the kem_ss is cleared at its final use
// site).
// ---------------------------------------------------------------------------

// Split the seed into the two policy-independent halves. The halves are
// HKDF outputs of the seed with distinct info labels, so neither half
// reveals the other, and both are needed to rebuild the CEK.
static crabs_error_e _split_cek(const uint8_t split_seed[32],
                                uint8_t abe_half[32],
                                uint8_t pq_half[32]) {
  crabs_error_e rc = crypto_hkdf_sha256(split_seed, 32, NULL, 0,
                                        (const uint8_t*)_CONTENT_ABE_HALF_INFO,
                                        sizeof(_CONTENT_ABE_HALF_INFO) - 1,
                                        abe_half, 32);
  if (rc != CRABS_SUCCESS) return rc;
  rc = crypto_hkdf_sha256(split_seed, 32, NULL, 0,
                          (const uint8_t*)_CONTENT_PQ_HALF_INFO,
                          sizeof(_CONTENT_PQ_HALF_INFO) - 1,
                          pq_half, 32);
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(abe_half, 32);
    return rc;
  }
  return CRABS_SUCCESS;
}

// Re-derive the CEK from the recovered halves.
static crabs_error_e _content_cek_from_halves(const uint8_t abe_half[32],
                                              const uint8_t pq_half[32],
                                              uint8_t cek[32]) {
  uint8_t joint[64];
  memcpy(joint, abe_half, 32);
  memcpy(joint + 32, pq_half, 32);
  crabs_error_e rc = crypto_hkdf_sha256(joint, sizeof(joint), NULL, 0,
                                        (const uint8_t*)_CONTENT_CEK_INFO,
                                        sizeof(_CONTENT_CEK_INFO) - 1,
                                        cek, 32);
  OPENSSL_cleanse(joint, sizeof(joint));
  return rc;
}

crabs_error_e crypto_content_seal(const crypto_config_t* config,
                                  const abe_master_key_t* mk,
                                  const char* policy,
                                  const uint8_t seal_pub[CRABS_MLKEM768_PK_SIZE],
                                  const uint8_t* plaintext, size_t plaintext_len,
                                  uint8_t* out, size_t* out_len) {
  // Write mode is config-pinned: seal is exclusively the dual-split
  // producer, so a config that wants ABE-only writes (the classic
  // crypto_abe_encrypt path) — or no config at all — refuses before any
  // byte of work. A mismatched write config is a caller programming error.
  if (!config || config->content_write != CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED) {
    return CRABS_ERR_ALG_DISABLED;
  }
  if (!mk || !policy || !seal_pub || !out || !out_len) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (!plaintext && plaintext_len != 0) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // EVP_EncryptUpdate takes an int length: a size_t above INT_MAX would
  // truncate into a partial encrypt (same refusal as crypto_random_bytes).
  if (plaintext_len > (size_t)INT_MAX) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // crypto_abe_encrypt silently strncpy-truncates policies past the cap;
  // refuse so the stored policy is exactly the caller's policy
  // (crypto_abe_ciphertext_load refuses anything >= the cap at open).
  size_t caller_policy_len = strlen(policy);
  if (caller_policy_len == 0 || caller_policy_len >= CRABS_MAX_POLICY_EXPR) {
    // Fail closed on the length: a caller reading out_len after this or any
    // later seal failure sees 0, never a stale capacity. (The earliest
    // param/config refusals above return with *out_len untouched.)
    *out_len = 0;
    return CRABS_ERR_INVALID_PARAM;
  }

  // Fail closed on the output length: reset to 0 up front and only ever
  // set a real length at success, so no seal failure (capacity rejected,
  // random failure, encryption failure) can leave a stale value behind.
  // The capacity is captured first — *out_len doubles as the in-capacity.
  size_t out_cap = *out_len;
  *out_len = 0;

  uint8_t split_seed[32];
  uint8_t cek[32];
  uint8_t abe_half[32];
  uint8_t pq_half[32];
  uint8_t kem_ss[CRABS_MLKEM768_SS_SIZE];
  uint8_t kem_ct[CRABS_MLKEM768_CT_SIZE];
  abe_ciphertext_t* abe_ct = NULL;

  // The payload key (the CEK) is the HKDF of the two halves — see the WHY
  // in content_container.h. The split seed is fresh and never used directly,
  // so the halves are its only recoverable images.
  crabs_error_e rc = crypto_random_bytes(split_seed, sizeof(split_seed));
  if (rc != CRABS_SUCCESS) goto fail;

  rc = _split_cek(split_seed, abe_half, pq_half);
  if (rc != CRABS_SUCCESS) goto fail;

  rc = _content_cek_from_halves(abe_half, pq_half, cek);
  if (rc != CRABS_SUCCESS) goto fail;

  // ABE half: policy layer (WHO). The ct object carries the (policy, data)
  // pair that lands verbatim on the wire.
  abe_ct = crypto_abe_encrypt(mk, abe_half, sizeof(abe_half), policy);
  if (!abe_ct) {
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    goto fail;
  }

  // PQ half: ML-KEM-768 backstop wrap of pq_half under the reader's seal key.
  rc = crypto_mlkem768_encapsulate(seal_pub, kem_ct, kem_ss);
  if (rc != CRABS_SUCCESS) goto fail;

  {
    const char* stored_policy = crypto_abe_ciphertext_get_policy(abe_ct);
    size_t abe_part_len = 0;
    const uint8_t* abe_part =
        crypto_abe_ciphertext_get_data(abe_ct, &abe_part_len);
    if (!stored_policy || !abe_part || abe_part_len == 0 ||
        abe_part_len > UINT32_MAX) {
      rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
      goto fail;
    }
    size_t stored_policy_len = strlen(stored_policy);
    if (stored_policy_len == 0 || stored_policy_len > UINT16_MAX) {
      rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
      goto fail;
    }

    size_t payload_len = plaintext_len + _CONTENT_MIN_PAYLOAD_LEN;
    size_t total = _CONTENT_HEADER_FIXED_LEN + stored_policy_len +
                   abe_part_len + payload_len;
    // Capacity check BEFORE any byte reaches `out` — the ABE part length is
    // only known after the policy encryption, so the check happens here.
    if (out_cap < total) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto fail;
    }

    size_t pos = 0;
    size_t written = 0;

    memcpy(out, _CONTENT_MAGIC, 4); pos += 4;
    out[pos] = CRABS_CONTENT_FORMAT_VERSION; pos += 1;
    pack_u16_le(out + pos, (uint16_t)stored_policy_len); pos += 2;
    memcpy(out + pos, stored_policy, stored_policy_len); pos += stored_policy_len;
    pack_u32_le(out + pos, (uint32_t)abe_part_len); pos += 4;
    memcpy(out + pos, abe_part, abe_part_len); pos += abe_part_len;
    memcpy(out + pos, kem_ct, CRABS_MLKEM768_CT_SIZE); pos += CRABS_MLKEM768_CT_SIZE;
    pack_u32_le(out + pos, (uint32_t)CRABS_CONTENT_HALF_SEALED_SIZE); pos += 4;
    written = pos;

    // Sealed PQ half: iv(12) first (the GCM call reads the IV back from the
    // same bytes), then ct(32) + tag(16).
    rc = crypto_random_bytes(out + pos, 12);
    if (rc != CRABS_SUCCESS) goto fail_written;
    // High-water mark, set BEFORE the GCM call to the full sealed extent:
    // aes256_gcm_encrypt may partially write the ct/tag, so a failure
    // cleanse must claim that whole region (never past the capacity-checked
    // buffer) to keep the fail_written comment literally true.
    written = pos + CRABS_CONTENT_HALF_SEALED_SIZE;
    if (aes256_gcm_encrypt(kem_ss, out + pos, pq_half, 32,
                           out + pos + 12, out + pos + 12 + 32) != 0) {
      rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
      goto fail_written;
    }
    pos += CRABS_CONTENT_HALF_SEALED_SIZE;

    // Sealed payload: iv(12) + ct(plaintext_len) + tag(16), keyed by the CEK.
    pack_u32_le(out + pos, (uint32_t)payload_len);
    pos += 4;
    written = pos;
    rc = crypto_random_bytes(out + pos, 12);
    if (rc != CRABS_SUCCESS) goto fail_written;
    // Same GCM high-water mark as the PQ half: pos + 12 + payload_ct_len +
    // 16 == pos + payload_len, all inside the capacity-checked buffer.
    written = pos + payload_len;
    size_t payload_ct_len = plaintext_len;
    if (aes256_gcm_encrypt(cek, out + pos, plaintext, plaintext_len,
                           out + pos + 12, out + pos + 12 + payload_ct_len) != 0) {
      rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
      goto fail_written;
    }
    pos += payload_len;

    *out_len = pos;
    crypto_abe_ciphertext_destroy(abe_ct);
    OPENSSL_cleanse(split_seed, sizeof(split_seed));
    OPENSSL_cleanse(cek, sizeof(cek));
    OPENSSL_cleanse(abe_half, sizeof(abe_half));
    OPENSSL_cleanse(pq_half, sizeof(pq_half));
    OPENSSL_cleanse(kem_ss, sizeof(kem_ss));
    return CRABS_SUCCESS;

  fail_written:
    // Fail closed, no partial blob: everything placed into `out` so far is
    // cleansed and the returned length reset, exactly like crypto_seal.
    OPENSSL_cleanse(out, written);
    goto fail;
  }

fail:
  crypto_abe_ciphertext_destroy(abe_ct);
  OPENSSL_cleanse(split_seed, sizeof(split_seed));
  OPENSSL_cleanse(cek, sizeof(cek));
  OPENSSL_cleanse(abe_half, sizeof(abe_half));
  OPENSSL_cleanse(pq_half, sizeof(pq_half));
  OPENSSL_cleanse(kem_ss, sizeof(kem_ss));
  return rc;
}

crabs_error_e crypto_content_open(const crypto_config_t* config,
                                  const abe_user_key_t* reader_key,
                                  const uint8_t seal_sk[CRABS_MLKEM768_SK_SIZE],
                                  const uint8_t* container, size_t container_len,
                                  uint8_t* out, size_t out_cap, size_t* out_len) {
  // Accept-mask gate, FIRST substantive check: every v1 container is
  // dual-split (maps to content accept bit 1), so the config's read side
  // decides whether this function runs at all — before the container
  // bytes are examined, parsed, or decrypted. A NULL config refuses the
  // same way.
  if (!config ||
      !crypto_config_content_accepts(config, CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED)) {
    return CRABS_ERR_ALG_DISABLED;
  }
  if (!reader_key || !container || !out || !out_len) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (container_len < _CONTENT_HEADER_FIXED_LEN + 1  /* policy >= 1 */) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Fail closed on the output length: only ever set on success.
  *out_len = 0;

  // A missing PQ half refuses in the UNAUTHORIZED family BEFORE anything is
  // parsed or decrypted — the caller must learn nothing beyond "not
  // authorized" (same no-oracle stance as the v4 hybrid kem_sk check).
  if (!seal_sk) {
    return CRABS_ERR_UNAUTHORIZED;
  }

  // Intermediates cleansed on every path below (parse-fail goto included —
  // they are all-zero there, but the cleanup stays uniform).
  uint8_t abe_half[32];
  uint8_t pq_half[32];
  uint8_t kem_ss[CRABS_MLKEM768_SS_SIZE];
  uint8_t cek[32];
  memset(abe_half, 0, sizeof(abe_half));
  memset(pq_half, 0, sizeof(pq_half));
  memset(kem_ss, 0, sizeof(kem_ss));
  memset(cek, 0, sizeof(cek));

  abe_ciphertext_t* parsed_ct = NULL;
  crabs_error_e rc = CRABS_SUCCESS;

  size_t pos = 0;
  if (memcmp(container, _CONTENT_MAGIC, 4) != 0 ||
      container[4] != CRABS_CONTENT_FORMAT_VERSION) {
    rc = CRABS_ERR_INVALID_PARAM;
    goto cleanup;
  }
  pos = 5;

  uint16_t policy_len = unpack_u16_le(container + pos);
  pos += 2;
  // [1, CRABS_MAX_POLICY_EXPR): crypto_abe_ciphertext_load refuses an empty
  // policy AND any policy whose strlen reaches the cap (no silent
  // truncation), so the wire gate matches the load gate exactly.
  if (policy_len < 1 || policy_len >= CRABS_MAX_POLICY_EXPR) {
    rc = CRABS_ERR_INVALID_PARAM;
    goto cleanup;
  }
  if (policy_len > container_len - pos) {
    rc = CRABS_ERR_INVALID_PARAM;
    goto cleanup;
  }
  {
    // The wire policy is not NUL-terminated; rebuild it into a local buffer
    // so load sees an exact C string.
    char policy_buf[CRABS_MAX_POLICY_EXPR];
    memcpy(policy_buf, container + pos, policy_len);
    policy_buf[policy_len] = '\0';
    pos += policy_len;

    // Defense-in-depth: with the fixed-header gate (container_len >= 1167)
    // and the policy cap (policy_len < 256) above, pos can never exceed 262
    // here today — but this read is cheap and keeps the module's stated
    // discipline ("every field read is bounds-guarded BEFORE it happens")
    // literally true even if those upstream gates ever change.
    if (container_len - pos < 4) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    uint32_t abe_part_len = unpack_u32_le(container + pos);
    pos += 4;
    if (abe_part_len == 0 || abe_part_len > container_len - pos) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    const uint8_t* abe_part = container + pos;
    pos += abe_part_len;

    // kem_ct sits at a FIXED offset — no length field of its own.
    if (CRABS_MLKEM768_CT_SIZE > container_len - pos) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    const uint8_t* kem_ct = container + pos;
    pos += CRABS_MLKEM768_CT_SIZE;

    if (container_len - pos < 4) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    uint32_t half_len = unpack_u32_le(container + pos);
    pos += 4;
    if (half_len != CRABS_CONTENT_HALF_SEALED_SIZE) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    if (CRABS_CONTENT_HALF_SEALED_SIZE > container_len - pos) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    const uint8_t* sealed_half = container + pos;
    pos += CRABS_CONTENT_HALF_SEALED_SIZE;

    if (container_len - pos < 4) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    uint32_t payload_len = unpack_u32_le(container + pos);
    pos += 4;
    if (payload_len < _CONTENT_MIN_PAYLOAD_LEN) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    // Exact fit: the payload must consume exactly the remaining bytes —
    // trailing slack would sit unauthenticated and unexamined.
    if (payload_len != container_len - pos) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    size_t payload_ct_len = payload_len - _CONTENT_MIN_PAYLOAD_LEN;
    // Fail fast BEFORE the expensive pairing decrypt if the caller's buffer
    // cannot hold the payload.
    if (payload_ct_len > out_cap) {
      rc = CRABS_ERR_INVALID_PARAM;
      goto cleanup;
    }
    const uint8_t* payload_iv = container + pos;
    const uint8_t* payload_ct = payload_iv + 12;
    const uint8_t* payload_tag = payload_ct + payload_ct_len;

    // ---- ABE half (policy layer). ANY failure here is the same
    // UNAUTHORIZED signal so a non-qualifying key is not distinguishable
    // from tampering. ----
    parsed_ct = crypto_abe_ciphertext_load(policy_buf, abe_part, abe_part_len);
    if (!parsed_ct) {
      rc = CRABS_ERR_UNAUTHORIZED;
      goto cleanup;
    }
    uint8_t* abe_out = NULL;
    size_t abe_out_len = 0;
    rc = crypto_abe_decrypt(reader_key, parsed_ct, &abe_out, &abe_out_len);
    if (rc != CRABS_SUCCESS) {
      // ABE decrypt failures are already UNAUTHORIZED for the
      // attributes-don't-satisfy case; keep the family uniform regardless.
      rc = CRABS_ERR_UNAUTHORIZED;
      goto cleanup;
    }
    if (abe_out_len != 32) {
      OPENSSL_cleanse(abe_out, abe_out_len);
      free(abe_out);
      rc = CRABS_ERR_UNAUTHORIZED;
      goto cleanup;
    }
    memcpy(abe_half, abe_out, 32);
    OPENSSL_cleanse(abe_out, abe_out_len);
    free(abe_out);
    abe_out = NULL;

    // ---- PQ half (ML-KEM backstop). FIPS 203 decapsulation is silent on a
    // wrong/tampered input: the AEAD tag below is the only failure signal.  ----
    rc = crypto_mlkem768_decapsulate(seal_sk, kem_ct, kem_ss);
    if (rc != CRABS_SUCCESS) {
      rc = CRABS_ERR_UNAUTHORIZED;
      goto cleanup;
    }
    const uint8_t* half_iv = sealed_half;
    if (aes256_gcm_decrypt(kem_ss, half_iv, sealed_half + 12, 32,
                           sealed_half + 12 + 32, pq_half) != 0) {
      rc = CRABS_ERR_UNAUTHORIZED;
      goto cleanup;
    }

    // ---- Rebuild the CEK and open the payload into the caller's buffer.
    // aes256_gcm_decrypt releases plaintext into `out` ONLY after the tag
    // verifies, so a tampered payload never lands in the caller's memory. ----
    rc = _content_cek_from_halves(abe_half, pq_half, cek);
    if (rc != CRABS_SUCCESS) {
      rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
      goto cleanup;
    }
    if (aes256_gcm_decrypt(cek, payload_iv, payload_ct, payload_ct_len,
                           payload_tag, out) != 0) {
      rc = CRABS_ERR_UNAUTHORIZED;
      goto cleanup;
    }
    *out_len = payload_ct_len;
    rc = CRABS_SUCCESS;
  }

cleanup:
  if (parsed_ct) crypto_abe_ciphertext_destroy(parsed_ct);
  OPENSSL_cleanse(abe_half, sizeof(abe_half));
  OPENSSL_cleanse(pq_half, sizeof(pq_half));
  OPENSSL_cleanse(kem_ss, sizeof(kem_ss));
  OPENSSL_cleanse(cek, sizeof(cek));
  return rc;
}
