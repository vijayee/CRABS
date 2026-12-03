//
// Dual-split content container (PQC design 2026-12-03 §content): the
// at-rest/transit envelope for document payloads whose confidentiality
// must survive EITHER a classical pairing break (Shor breaks the CP-ABE
// bilinear map) OR a post-quantum KEM break — but not the loss of either
// half alone.
//
// WHY the dual split: the content-encryption key (CEK) is never stored.
// Seal draws a fresh random 32-byte seed and HKDF-SHA-256-splits it —
// distinct info labels, independent outputs — into the two halves:
//     abe_half = HKDF(seed, info "CRABS-CONTENT-ABE-HALF-V1")
//     pq_half  = HKDF(seed, info "CRABS-CONTENT-PQ-HALF-V1")
// The seed is discarded; only the sealed halves persist on the wire. At
// open the halves rebuild the payload key
//     CEK = HKDF-SHA-256(abe_half || pq_half, info "CRABS-CONTENT-CEK-V1")
// The abe_half is wrapped under the ABE policy (the WHO layer — anyone
// whose attributes satisfy the policy can recover it) and the pq_half is
// wrapped under an ML-KEM-768 encapsulation of the reader's seal key (the
// PQ backstop that stays secure when the pairings fall to Shor). A
// quantum adversary who breaks the ABE layer recovers abe_half alone —
// useless without pq_half; a future break of ML-KEM recovers pq_half
// alone — useless without abe_half. Every open path needs BOTH halves: a
// missing reader key, a missing seal secret key, an ABE decryption
// failure, or a failed AEAD tag on either half fails closed with
// CRABS_ERR_UNAUTHORIZED and releases no bytes.
//
#ifndef CRABS_CONTENT_CONTAINER_H
#define CRABS_CONTENT_CONTAINER_H

#include <stdint.h>
#include <stddef.h>
#include "crypto.h"
#include "pqc.h"

// Wire format version. Magic is 'C','C','S','1' (Content Container v1).
#define CRABS_CONTENT_FORMAT_VERSION 0x01

// One sealed half on the wire: iv(12) + ct(32) + gcm_tag(16).
#define CRABS_CONTENT_HALF_SEALED_SIZE (12 + 32 + 16)

// ---------------------------------------------------------------
// Wire layout (FROZEN; all multi-byte lengths little-endian):
//   magic(4)='C','C','S','1' | version(1)=0x01 | policy_len(2le) |
//   policy(policy_len) | abe_part_len(4le) | abe_part |
//   kem_ct(1088) | half_len(4le)=60 | sealed_half(60) |
//   payload_len(4le) | sealed_payload(iv12 + ct(n) + tag16)
// The ABE policy is stored ONCE (it names the ABE ciphertext, not a
// second copy of the ct); open rebuilds the opaque ciphertext via
// crypto_abe_ciphertext_load(policy, abe_part, abe_part_len).
// ---------------------------------------------------------------

// Seal `plaintext` into a dual-split container under the ABE `policy`
// and the recipient's ML-KEM-768 `seal_pub`. CEK is fresh random bytes;
// the payload is AES-256-GCM(CEK). out_len is in/out: buffer capacity on
// entry, container length on success. On ANY failure after the param/config
// gate and bytes reached `out`, the touched region is cleansed and *out_len
// reset to 0 — no partial blob escapes — except the earliest param/config
// refusals (NULL args, disabled config, plaintext_len above INT_MAX), which
// return with *out_len untouched. plaintext_len is refused above INT_MAX.
//
// Config gate (write mode): `config->content_write` must be
// CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED — anything else
// (CRABS_CONTENT_ALG_ABE_ONLY means the caller seals through the classic
// crypto_abe_encrypt path directly) refuses with CRABS_ERR_ALG_DISABLED
// before any work. Returns CRABS_ERR_ALG_DISABLED for a NULL config.
crabs_error_e crypto_content_seal(const crypto_config_t* config,
                                  const abe_master_key_t* mk,
                                  const char* policy,
                                  const uint8_t seal_pub[CRABS_MLKEM768_PK_SIZE],
                                  const uint8_t* plaintext, size_t plaintext_len,
                                  uint8_t* out, size_t* out_len);

// Open a dual-split container with a reader key (ABE half) and the
// ML-KEM-768 seal secret key (PQ half). seal_sk == NULL refuses with
// CRABS_ERR_UNAUTHORIZED before any decryption — missing either half
// fails closed. Parse is strict: magic + version, policy_len in
// [1, CRABS_MAX_POLICY_EXPR), abe_part_len > 0, half_len == 60,
// payload_len >= 12+16, and pos + payload_len == container_len (exact
// fit — no trailing slack). Any ABE failure (including a non-qualifying
// key) is CRABS_ERR_UNAUTHORIZED. The payload is decrypted into `out`
// only after its GCM tag verifies; on success *out_len = payload length.
//
// Config gate (accept mask): every v1 container is dual-split, so opens
// are gated on crypto_config_content_accepts(config,
// CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED) BEFORE the container is touched —
// a config that refuses dual-split (classic_only) returns
// CRABS_ERR_ALG_DISABLED without parsing anything. Returns
// CRABS_ERR_ALG_DISABLED for a NULL config.
crabs_error_e crypto_content_open(const crypto_config_t* config,
                                  const abe_user_key_t* reader_key,
                                  const uint8_t seal_sk[CRABS_MLKEM768_SK_SIZE],
                                  const uint8_t* container, size_t container_len,
                                  uint8_t* out, size_t out_cap, size_t* out_len);

#endif // CRABS_CONTENT_CONTAINER_H
