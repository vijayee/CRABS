//
// Created by victor on 4/30/25.
//

#ifndef CRABS_CRYPTO_H
#define CRABS_CRYPTO_H

#include <stdint.h>
#include <stdbool.h>
#include "../CRABS/crabs.h"
#include "../Attribute/attribute_machine.h"
#include "pqc.h"   // CRABS_MLKEM768_CT_SIZE for the v4 hybrid kem_ct field
#include "crypto_config.h"   // crypto_config_t for the v4 envelope APIs

// Compressed secp256k1 public key (the legacy ECIES recipient shape; the
// P-384 twin lives in pqc.h as CRABS_P384_PK_SIZE).
#define CRABS_SECP256K1_PK_SIZE 33
// v3-style secp256k1 ECIES sealing overhead: eph_pub(33) + iv(12) + tag(16).
#define CRABS_SECP256K1_ECIES_OVERHEAD (CRABS_SECP256K1_PK_SIZE + 12 + 16)

// ============================================================
// ECDSA Key Pair (§10.2)
// ============================================================
typedef struct {
  uint8_t private_key[32];   // ECDSA private key (secp256k1)
  uint8_t public_key[33];    // ECDSA compressed public key
} ecdsa_keypair_t;

ecdsa_keypair_t* crypto_ecdsa_generate(void);
void             crypto_ecdsa_keypair_destroy(ecdsa_keypair_t* keypair);

// Derive the compressed public key (33 bytes) from a 32-byte private key.
crabs_error_e crypto_ecdsa_derive_public_key(const uint8_t private_key[32],
                                                uint8_t public_key[33]);

// Audit N-3: validate a compressed secp256k1 public key — decodes to a point
// on the curve and is not the point at infinity. Called at user/key
// registration so the ECIES envelope encryption never performs ECDH against
// an invalid recipient key (which could yield a predictable shared secret).
bool crypto_ecdsa_validate_public_key(const uint8_t public_key[33]);

// ============================================================
// ECDSA Signing (§10.2.1)
// ============================================================
crabs_error_e crypto_ecdsa_sign(const uint8_t private_key[32],
                                 const uint8_t* message, size_t message_len,
                                 uint8_t signature[CRABS_SIG_SIZE]);

// ============================================================
// ECDSA Verification (§10.2.2)
// ============================================================
bool crypto_ecdsa_verify(const uint8_t public_key[33],
                          const uint8_t* message, size_t message_len,
                          const uint8_t signature[CRABS_SIG_SIZE]);

// A10-L1: verify a signature against a PRE-COMPUTED 32-byte SHA-256 digest
// instead of the message. crypto_ecdsa_sign signs SHA-256(message) directly
// as the ECDSA digest, so a caller that retains the message's hash but not
// the message itself (lineage genesis provenance, where the manifest stores
// genesis_snapshot_hash == SHA-256(genesis blob) but not the blob) can still
// verify the attestation: the signature binds to exactly that hash. Does NOT
// prove the digest's preimage is any particular body — only that the key
// signed a message whose SHA-256 is this digest. Same low-S enforcement as
// crypto_ecdsa_verify.
bool crypto_ecdsa_verify_digest(const uint8_t public_key[33],
                                 const uint8_t digest[CRABS_HASH_SIZE],
                                 const uint8_t signature[CRABS_SIG_SIZE]);

// ============================================================
// SHA-256 Hash
// ============================================================
crabs_error_e crypto_sha256(const uint8_t* data, size_t len,
                             uint8_t hash[CRABS_HASH_SIZE]);

// ============================================================
// At-Rest Sealing (§11.5): AES-256-GCM envelope for durable
// secrets (MSK at rest). Sealed layout: IV(12) + ciphertext + tag(16).
// ============================================================
#define CRABS_SEAL_OVERHEAD 28   // 12-byte IV + 16-byte GCM tag

// In: *sealed_len = buffer capacity. Out: *sealed_len = sealed blob length.
// On failure the written region of `sealed` is zeroed and *sealed_len is set
// to 0 — no partial blob escapes (audit LOW). Rejects plain_len > INT_MAX
// (EVP_EncryptUpdate takes an int length; see crypto_random_bytes).
crabs_error_e crypto_seal(const uint8_t key[32],
                            const uint8_t* plain, size_t plain_len,
                            uint8_t* sealed, size_t* sealed_len);
// In: plain_cap = plaintext capacity. Out: *plain_len = written length.
// Postcondition: `plain` is not modified unless the GCM tag verified —
// unauthenticated plaintext is never released into the caller's buffer
// (decryption runs into a private scratch that is cleansed on tag failure).
crabs_error_e crypto_unseal(const uint8_t key[32],
                              const uint8_t* sealed, size_t sealed_len,
                              uint8_t* plain, size_t plain_cap,
                              size_t* plain_len);

// Expiry boundary semantics (§11): throughout the crypto layer, an expiry of
// `expires_at` means the credential is VALID at the boundary itself and
// becomes expired once the clock is strictly past it (now_ms > expires_at).
// This applies to key envelopes (crypto_key_envelope_verify) and to keyring
// key expiry in the verification paths. An expiry of 0 means "no expiry";
// a clock of 0 (platform has not injected time) fails closed as
// "expiry unknown" for any credential with a non-zero expires_at.

// ============================================================
// CSPRNG (§14.2)
// ============================================================
crabs_error_e crypto_random_bytes(uint8_t* buf, size_t len);

// ============================================================
// ABE Interface (§10.1) — CP-ABE via OpenABE (Waters '09)
// ============================================================
// The master key, user keys, and ciphertexts are opaque; their internal
// representation (OpenABE contexts and serialized byte strings) is private to
// crypto.c. This replaces the prior "simulated" ABE whose decryption key was
// derivable from public material (audit C-1).

typedef struct abe_master_key_t abe_master_key_t;
typedef struct abe_user_key_t   abe_user_key_t;
typedef struct abe_ciphertext_t abe_ciphertext_t;

// Generate a CP-ABE authority: public parameters (MPK) + master secret key.
abe_master_key_t*  crypto_abe_setup(void);
void               crypto_abe_master_key_destroy(abe_master_key_t* mk);

// Derive a CP-ABE user secret key for the given pipe- or comma-separated
// attribute list. The key can decrypt ciphertexts whose policy is satisfied
// by the attributes.
abe_user_key_t*    crypto_abe_keygen(const abe_master_key_t* mk, const char* attrs);
void               crypto_abe_user_key_destroy(abe_user_key_t* sk);

// Encrypt msg under the given access policy (ABE boolean expression, e.g.
// "admin and member"). Returns NULL on failure.
abe_ciphertext_t*  crypto_abe_encrypt(const abe_master_key_t* mk,
                                        const uint8_t* msg, size_t msg_len,
                                        const char* policy);
void               crypto_abe_ciphertext_destroy(abe_ciphertext_t* ct);

// Accessors for opaque ciphertext (used by language bindings that can't
// access the internal struct). Get the policy string and the raw encrypted
// data + its length.
const char*        crypto_abe_ciphertext_get_policy(const abe_ciphertext_t* ct);
const uint8_t*     crypto_abe_ciphertext_get_data(const abe_ciphertext_t* ct, size_t* len);

// Reconstruct an opaque ciphertext from its parts — the policy string and
// the packed ciphertext bytes (exactly the halves the language-binding
// container exposes). Used by bindings that round-trip the container wire
// into the C decrypt path (the container IS policy + ct bytes). The policy
// must fit CRABS_MAX_POLICY_EXPR and data must be non-empty. Returns NULL
// on failure.
abe_ciphertext_t*  crypto_abe_ciphertext_load(const char* policy,
                                                const uint8_t* data, size_t len);

// Decrypt with a user key. Succeeds only if the key's attributes satisfy the
// ciphertext's policy. Caller frees *out.
crabs_error_e      crypto_abe_decrypt(const abe_user_key_t* sk,
                                        const abe_ciphertext_t* ct,
                                        uint8_t** out, size_t* out_len);

// Serialize a user key for storage/transmission (e.g. into a key envelope).
// Returns the byte length written into out_buf, or 0 on overflow/error.
size_t crypto_abe_user_key_serialize(const abe_user_key_t* sk,
                                       uint8_t* out_buf, size_t buf_len);
// Deserialize a user key from bytes (the master key provides the public params
// needed to reconstruct a decrypt-capable context). Returns NULL on failure.
// The 'MK' master-key magic is REFUSED here (cross-wire confusion): a
// bytestring wearing it is an authority image, not a reader key — the mirror
// image of crypto_master_key_deserialize, which refuses everything NOT
// wearing the magic.
abe_user_key_t* crypto_abe_user_key_deserialize(const abe_master_key_t* mk,
                                                   const uint8_t* buf, size_t len);

// ============================================================
// Master Key Durability (§11.5): serialize + restore the CP-ABE
// authority (MPK + MSK) so a machine's authority survives restart.
// Wire format: 'M','K' magic (2 bytes) + format_version 0x01 +
// u32le public_params_len + public_params + u32le master_secret_len
// + master_secret (lengths little-endian).
// ============================================================
#define CRABS_MSK_FORMAT_VERSION 0x01

size_t crypto_master_key_serialize(const abe_master_key_t* mk,
                                     uint8_t* buf, size_t buf_len);
// Reconstruct a full authority (context + params + secret) from bytes.
// Returns NULL on malformed input.
abe_master_key_t* crypto_master_key_deserialize(const uint8_t* buf, size_t len);

// Cleanse + release an authority's recoverable WIRE copies (the serialized
// master secret and public params bytestrings) WITHOUT touching its context —
// for wasm-style lifetimes where the full teardown of an in-use authority
// poisons later OpenABE calls, but the serialized 'MK'/'params' images must
// not linger on the heap. Pointers are nulled, so crypto_abe_master_key_-
// destroy stays safe afterwards. An authority that has passed through this is
// no longer serializeable (the copies are gone) and its context is not
// guaranteed usable for keygen — it is meant for REPLACE-and-forget reuse.
void crypto_abe_master_key_cleanse_wire_copies(abe_master_key_t* mk);

// Policy evaluation (AND/OR/attribute matching) — a lightweight string-based
// check used by the authorization path; NOT a confidentiality mechanism.
// Real attribute enforcement for the capability vault is provided by
// crypto_abe_encrypt/decrypt above.
bool crypto_abe_eval_policy(const char* policy, const char* attrs);

// ============================================================
// Operation Signing (§10.2.1 + §7.5)
// ============================================================
crabs_error_e crypto_sign_operation(const uint8_t private_key[32],
                                     const uint8_t* serialized_op, size_t op_len,
                                     uint8_t signature[CRABS_SIG_SIZE]);
bool crypto_verify_operation(const uint8_t public_key[33],
                              const uint8_t* serialized_op, size_t op_len,
                              const uint8_t signature[CRABS_SIG_SIZE]);

// ============================================================
// ABE-Gated Signature Verification (§10.3)
// ============================================================
typedef enum {
  VERIFY_MODE_A = 0x01,  // Verify specific user (ECDSA + ABE policy check)
  VERIFY_MODE_B = 0x02   // Verify any authorized user (trial ABE decryption)
} verify_mode_e;

typedef struct {
  bool            authorized;
  crabs_error_e   error;
  char            signer_id[CRABS_MAX_USER_ID];  // Matched user (Mode B)
} verify_result_t;

// Verify operation authorization using ABE-gated signature verification
// Mode A: verify specific signer (ECDSA signature + ABE policy check)
// Mode B: verify against all registered users (trial decryption)
verify_result_t crypto_verify_operation_auth(
    const abe_master_key_t* mk,
    const char* abe_policy,
    const attribute_machine_t* attr_machine,
    const uint8_t* serialized_op, size_t op_len,
    const uint8_t signature[CRABS_SIG_SIZE],
    const char* signer_id,
    verify_mode_e mode);

// ============================================================
// Scheme-Aware Signature Verification (v1.3 §6)
// ============================================================
verify_result_t crypto_verify_operation_auth_v2(
    const abe_master_key_t* mk,
    const char* abe_policy,
    const attribute_machine_t* attr_machine,
    const uint8_t* serialized_op, size_t op_len,
    const uint8_t* signature, uint32_t signature_len,
    const char* signer_id,
    const char* key_id,
    signature_scheme_e sig_scheme,
    verify_mode_e mode);

// ============================================================
// Co-Signature Verification (v1.3 §4.2)
// ============================================================
// Verify a single co-signature against the serialized canonical form of the
// operation. Resolves the co-signer's key via the attribute machine keyring
// (key_id/sig_scheme) or the bootstrap public key (legacy). Returns
// CRABS_SUCCESS only if the signature is valid, the co-signer is an active
// user, and (R7-L-9) the co-signer's attributes satisfy the operation's ABE
// policy — a co-signer is an approver, not merely a witness.
crabs_error_e crypto_verify_co_signature(
    const attribute_machine_t* attr_machine,
    const char* abe_policy,
    const char* signer_id,
    const char* key_id,
    signature_scheme_e sig_scheme,
    const uint8_t* serialized_op, size_t op_len,
    const uint8_t* signature, uint32_t signature_len);

// ============================================================
// Key Envelope (§11.2)
// ============================================================
// Audit H-A: v3 wraps the ABE user key in ECIES (ECDH + AES-256-GCM) to the
// recipient's registered public key, so the envelope is no longer shipped in
// cleartext. v2 (cleartext sk_abe) is rejected by crypto_key_envelope_verify.
//
// Envelope format versions: v3 is the legacy ECIES(secp256k1) envelope whose
// wire bytes are FROZEN (byte-identity covered by the
// LegacyV3WireLayoutIsFrozen test); v4 is the self-describing unified
// envelope whose enc_alg byte picks the mode.
#define KEY_ENVELOPE_FORMAT_V3      0x03
#define KEY_ENVELOPE_FORMAT_V4      0x04
#define KEY_ENVELOPE_FORMAT_V1      KEY_ENVELOPE_FORMAT_V3   // legacy alias

// Envelope enc_alg byte values (format_version 0x04; accepted by
// crypto_config_envelope_accepts).
#define CRABS_ENVELOPE_ENC_SECP256K1_ECIES 0x00
#define CRABS_ENVELOPE_ENC_P384_ECIES      0x01
#define CRABS_ENVELOPE_ENC_HYBRID_MLKEM    0x02

// v4 carries the recipient's registered key id (assigned at registration);
// v3 envelopes carry no recipient id, so the field stays all-zero there.
#define CRABS_ENVELOPE_RECIPIENT_ID_SIZE 32

// Maximum serialized size of a key envelope (used for transport buffers).
// v3 wire: format_version(1) + user_id(64) + state_version(8) +
// attributes_hash(32) + issued_at(8) + expires_at(8) + sk_abe_len(4) +
// sk_abe(<=1024) + signature(64).
// Audit M-I: real Waters'09 CP-ABE user keys with several attributes
// exceed the prior 1200-byte ceiling, so crypto_key_envelope_serialize
// returned 0 and the refresh op reported SUCCESS with envelope_data_len=0
// (an unusable, empty envelope). 8 KiB comfortably fits a key at the 4096-byte
// keygen cap plus the envelope header and signature.
// v4 raises the ceiling: hybrid (ML-KEM-768) wraps add a 1088-byte kem_ct
// and PQ-signed (ML-DSA-65) envelopes carry ~3.3 KiB signatures
// (design §seam-1).
#define CRABS_KEY_ENVELOPE_MAX_SIZE 16384

// ---------------------------------------------------------------
// v4 wire format (FROZEN; parse/emit arrives in the v4 tasks):
//   format_version(1)=0x04 | enc_alg(1) | user_id(64) |
//   state_version(8le) | attributes_hash(32) | issued_at(8le) |
//   expires_at(8le) | recipient_key_id(32) | kem_ct_len(4le) |
//   kem_ct(0 or CRABS_MLKEM768_CT_SIZE) | sk_abe_len(4le) |
//   sk_abe(sk_abe_len) | sig_scheme(1) | sig_len(4le) | sig(sig_len)
// ---------------------------------------------------------------
typedef struct key_envelope_t {
  uint8_t  format_version;                     // 0x03 (legacy) or 0x04
  uint8_t  enc_alg;                            // v4: CRABS_ENVELOPE_ENC_*; v3: 0x00 implicit
  char     user_id[CRABS_MAX_USER_ID];         // User identifier
  uint64_t state_version;                      // State version when issued
  uint8_t  attributes_hash[CRABS_HASH_SIZE];   // SHA-256 of attribute string
  uint64_t issued_at;                          // Unix timestamp ms
  uint64_t expires_at;                         // Expiry (0 = no expiry)
  // v4: 32-byte recipient key id (assigned at registration). v3: all zero.
  uint8_t  recipient_key_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE];
  // Variable-length serialized ABE user key, sealed per enc_alg:
  //  v3 / v4-secp256k1 ECIES: eph_pub(33) + iv(12) + ct + tag(16)
  //  v4-P-384 ECIES:          eph_pub(49) + iv(12) + ct + tag(16)
  //                           (crypto_ecies_p384_* layout)
  //  v4-hybrid ML-KEM:        eph_pub(49) + iv(12) + ct + tag(16), AES key
  //                           = HKDF-SHA-256(ecdh_ss(48) || kem_ss(32),
  //                           info "CRABS-ENVELOPE-HYBRID-V1")
  uint8_t* sk_abe;
  uint32_t sk_abe_len;
  // v4-hybrid only: ML-KEM-768 encapsulation blob (CRABS_MLKEM768_CT_SIZE).
  uint8_t* kem_ct;
  uint32_t kem_ct_len;
  // Signature over the canonical form (v3: secp256k1 raw 64 B); variable
  // length so v4 PQ schemes fit.
  uint8_t* signature;
  uint32_t signature_len;
  uint8_t  signature_scheme;                   // signature_scheme_e id (ECDSA_SECP256K1 for v3)
} key_envelope_t;

// Create a key envelope: generates a real CP-ABE user key for the user's
// attributes, embeds its serialized form, and signs the canonical envelope
// with the node's ECDSA private key. The attribute string (including
// temporary attributes unexpired at `issued_at`) and its SHA-256 hash are
// computed internally against the SAME `issued_at` clock, so the signed
// attributes_hash always describes the key actually issued. Returns NULL on
// failure.
key_envelope_t* crypto_key_envelope_create(
    const abe_master_key_t* mk,
    const uint8_t node_private_key[32],
    const user_t* user,
    uint64_t state_version,
    uint64_t issued_at,
    uint64_t expires_at);

// Verify the node signature on a key envelope. `now_ms` is the caller's
// current time: an envelope with a non-zero `expires_at` is rejected once
// `now_ms > expires_at` (the boundary itself is still valid, 0 = no expiry).
// crypto.c stays clockless, so freshness lives with the caller.
bool crypto_key_envelope_verify(
    const uint8_t node_public_key[33],
    const key_envelope_t* envelope,
    uint64_t now_ms);

// Serialize an envelope into a flat byte buffer (format_version + user_id +
// state_version + attributes_hash + issued_at + expires_at + sk_abe_len +
// sk_abe + signature). Returns bytes written, or 0 on overflow/error.
size_t crypto_key_envelope_serialize(const key_envelope_t* env,
                                       uint8_t* buf, size_t buf_len);
// Deserialize an envelope from bytes. Returns NULL on failure. The master key
// is needed to attach public params to the reconstructed ABE user key.
key_envelope_t* crypto_key_envelope_deserialize(const abe_master_key_t* mk,
                                                   const uint8_t* buf, size_t len);

// Audit H-A: decrypt the ECIES-wrapped ABE user key with the recipient's
// private key. On success, writes the plaintext ABE key to `out` (caller
// must OPENSSL_cleanse it after importing). Returns CRABS_ERR_UNAUTHORIZED on
// tag mismatch (wrong recipient or tampering).
crabs_error_e crypto_key_envelope_decrypt_sk(const key_envelope_t* env,
                                                const uint8_t user_private_key[32],
                                                uint8_t* out, size_t out_cap,
                                                size_t* out_len);

// ---------------------------------------------------------------
// v4 unified envelope API (config-driven; design 2026-12-03 §envelope)
// ---------------------------------------------------------------

// Recipient credentials for v4 envelope creation. enc_alg
// CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4 requires classical_pub (33 B
// secp256k1); CRABS_ENVELOPE_ALG_ECIES_P384 requires classical_pub (49 B);
// CRABS_ENVELOPE_ALG_HYBRID_MLKEM requires classical_pub (49 B) + kem_pub
// (CRABS_MLKEM768_PK_SIZE). The legacy v3 constructor keeps its own user_t
// path and is untouched.
typedef struct crypto_recipient_pub_t {
  const uint8_t* classical_pub;    // 33 (secp256k1) or 49 (P-384) compressed
  uint32_t       classical_pub_len;
  const uint8_t* kem_pub;          // CRABS_MLKEM768_PK_SIZE or NULL
} crypto_recipient_pub_t;

// ---------------------------------------------------------------
// Mint-recipient resolution (phase 3b Task 4): what classical
// recipient key a refresh/mint seals an envelope to, and the v4
// write alg that capability drives.
// ---------------------------------------------------------------

// The mint-recipient decision a mint site (state_machine refresh_key, the
// wasm/node mintKeyEnvelope seams) applies to a user record. The classical_pub
// pointer BORROWS from the user record (keyring entry or the legacy slot) —
// it lives as long as the user does and nothing here copies or owns it.
typedef struct crypto_mint_recipient_t {
  const uint8_t* classical_pub;    // borrowed; 33 (secp) or 49 (P-384) compressed
  uint32_t       classical_pub_len;
  // The v4 write alg this recipient drives — NOT the mint site's config
  // default. Write-side precedence is RECIPIENT CAPABILITY > config
  // envelope_write: a PQ-signed mint still serves a secp-only recipient
  // (v4-secp ECIES) and a P-384-registered user (ECIES-P-384). Read-side
  // accept masks still gate every decrypt per config.
  crabs_envelope_alg_e mint_alg;
  // Recipient key id stamped into the v4 wire: the keyring key id string
  // (NUL-padded) for a keyring recipient, all-zero for the legacy-slot
  // fallback (no registered key id exists on that path).
  uint8_t recipient_key_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE];
} crypto_mint_recipient_t;

// Resolve the classical mint recipient for a user record (deterministic):
//   1. The user's DEFAULT keyring key, when it is ACTIVE and classical —
//      secp256k1 (33 B) → mint_alg ECIES_SECP256K1_V4, P-384 (49 B) →
//      ECIES_P384. A defaulted PQ key (no classical recipient for this user)
//      or a malformed default REFUSES (fail closed) — minting to a PQ
//      recipient KEM key is follow-on scope.
//   2. Otherwise, when the keyring is EMPTY, the legacy user_t.public_key[33]
//      slot holds a valid secp256k1 key → mint_alg ECIES_SECP256K1_V4 with an
//      all-zero recipient id (the register_user shape).
//   3. Otherwise (no resolvable classical recipient, or a non-empty keyring
//      with no classical default) returns false — the mint site refuses.
bool crypto_mint_recipient_for_user(const user_t* user,
                                    crypto_mint_recipient_t* out);

// The CURRENT-attribute token string a refresh/mint seals an envelope key
// for (the exact _build_attr_string convention the v3 constructor used:
// base attributes + temporary attributes unexpired at `now_ms`, empty-string
// convention preserved). Promoted public so every mint site feeds
// crypto_key_envelope_create_ex the SAME attribute string the signed
// attributes_hash describes. Returns CRABS_ERR_INVALID_PARAM on a NULL user
// or undersized buffer; use CRABS_ATTR_STRING_MAX.
crabs_error_e crypto_user_attrs_string(const user_t* user, uint64_t now_ms,
                                       char* buf, size_t buf_len);

// Mint composition seam (state_machine_op_refresh_key, and the wasm/node
// mintKeyEnvelope seams — all three share this exact selection): from the
// recipient user record, the ISSUER's node identity scheme, and the
// machine's live config, produce BOTH the composed mint config and the
// filled crypto_key_envelope_create_ex recipient struct. On success:
//   *out_mint_config      = *live_config with envelope_write <- the
//                           recipient's mint_alg (RECIPIENT CAPABILITY >
//                           config write default) and sig_write_scheme <-
//                           issuer_node_scheme;
//   *out_mint_recipient   = crypto_mint_recipient_for_user resolution
//                           (its recipient_key_id feeds create_ex);
//   *out_recipient_pub    = the create_ex recipient (classical_pub borrows
//                           from the user record, kem_pub NULL — PQ-KEM
//                           recipients are follow-on scope).
// Returns CRABS_ERR_CRYPTOGRAPHIC_ERROR when the user has no resolvable
// classical recipient, CRABS_ERR_INVALID_PARAM on NULL inputs. The user_id
// / attribute-string specifics stay at the call sites.
crabs_error_e crypto_key_envelope_mint_compose(
    const user_t* recipient_user,
    signature_scheme_e issuer_node_scheme,
    const crypto_config_t* live_config,
    crypto_config_t* out_mint_config,
    crypto_mint_recipient_t* out_mint_recipient,
    crypto_recipient_pub_t* out_recipient_pub);

// Create a v4 envelope (alg from config->envelope_write, INCLUSIVE of
// CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4 = v4 enc_alg 0x00 for a secp
// recipient). mk generates the ABE user key for attribute_string;
// signature uses sig_scheme from config->sig_write_scheme. Returns NULL on
// failure including: the legacy V3 alg (the frozen v3 constructor is its
// only producer), hybrid mode with recipient->kem_pub == NULL, recipient
// classical keys of the wrong shape for the alg, malformed recipient keys.
// NOTE on write-side precedence: the mint FLOWS (refresh_key /
// mintKeyEnvelope) do not pass their machine's live config here — they
// compose the alg from the recipient (crypto_mint_recipient_for_user) and
// the sig scheme from the node identity; a direct create_ex caller chooses
// its own selection.
key_envelope_t* crypto_key_envelope_create_ex(
    const crypto_config_t* config,
    const abe_master_key_t* mk,
    const uint8_t* signing_sk, uint32_t signing_sk_len,   // 32|48|4032 per scheme
    const crypto_recipient_pub_t* recipient,
    const uint8_t recipient_key_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE],
    const char* user_id,
    const char* attribute_string,
    uint64_t state_version,
    uint64_t issued_at, uint64_t expires_at);

// Verify an envelope signature + expiry (v3 or v4). Refuses schemes that
// don't match the envelope's signature_scheme byte or the config mask.
bool crypto_key_envelope_verify_ex(
    const crypto_config_t* config,
    const uint8_t* node_public_key, uint32_t node_public_key_len,
    signature_scheme_e expected_scheme,
    const key_envelope_t* envelope, uint64_t now_ms);

// Decrypt the sealed ABE key. classical_sk: 32 (secp256k1) or 48 (P-384)
// matching env->enc_alg. kem_sk: 2400-byte ML-KEM-768 secret for hybrid, NULL
// otherwise. Fails CRABS_ERR_ALG_DISABLED when config refuses the format.
crabs_error_e crypto_key_envelope_decrypt_sk_ex(
    const crypto_config_t* config,
    const key_envelope_t* env,
    const uint8_t* classical_sk, uint32_t classical_sk_len,
    const uint8_t* kem_sk, uint32_t kem_sk_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

// v4 serialize (exact layout frozen in the wire-format comment block above).
// Returns bytes written, or 0 on overflow/capacity/non-v4 env input.
size_t crypto_key_envelope_serialize_v4(const key_envelope_t* env,
                                        uint8_t* buf, size_t buf_len);
// Strict v4 parse: canonical fit only (no trailing slack), rejects non-0x04
// formats and enc_alg/kem_ct_len combinations that do not cohere. Returns
// NULL on failure.
key_envelope_t* crypto_key_envelope_deserialize_v4(const uint8_t* buf, size_t len);

// Secure cleanup
void crypto_key_envelope_destroy(key_envelope_t* envelope);

// Compute SHA-256 hash of a user's attribute string
crabs_error_e crypto_compute_attributes_hash(
    const user_t* user,
    uint8_t hash[CRABS_HASH_SIZE]);

// ============================================================
// Key Compromise Recovery (§11.4)
// ============================================================
typedef struct {
  uint8_t new_public_key[33];   // Echoed: the user's new public key
  key_envelope_t*  new_envelope;     // New ABE key envelope
} recovery_result_t;

// Audit H-B: node-blind key rotation. The node never generates or learns the
// user's new ECDSA private key. The user generates their own keypair
// out-of-band and submits the new public key; the node records it, suspends
// the compromised key, and issues a new ABE envelope bound to the user's
// current attributes. The envelope is returned for out-of-band delivery.
// Only a USER_ACTIVE user may be rotated — a SUSPENDED or REVOKED user is
// refused (NULL) so a decommissioned identity cannot regain a working ABE
// capability through rotation. NULL is the universal failure signal (invalid
// params, invalid/unusable new key, unknown or non-active user, or any
// internal failure); on NULL the user record is left untouched.
recovery_result_t* crypto_revoke_and_rotate(
    const abe_master_key_t* mk,
    const uint8_t node_private_key[32],
    attribute_machine_t* attr_machine,
    const char* user_id,
    const uint8_t new_public_key[33],
    uint64_t state_version,
    uint64_t issued_at);

// Secure cleanup
void crypto_recovery_result_destroy(recovery_result_t* result);

#endif // CRABS_CRYPTO_H