//
// Cryptography algorithm selection (spec: 2026-12-03 PQC design §config).
// Write/accept split: *_write picks what NEW artifacts use; accept masks pick
// what READS are permitted to process. Config is never serialized in-band;
// wire formats are self-describing (format_version + enc_alg / scheme id).
//

#ifndef CRABS_CRYPTO_CONFIG_H
#define CRABS_CRYPTO_CONFIG_H

#include <stdint.h>
#include <stdbool.h>
#include "../CRABS/crabs.h"
#include "sig_scheme.h"
// NOTE: crypto.h includes this header (the v4 envelope APIs are
// config-driven), so including crypto.h back here would create a cycle that
// breaks when crypto_config.h itself is included first. Consumers of this
// header that need the crypto.h declarations must include crypto.h directly.

typedef enum {
  CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3 = 0,
  CRABS_ENVELOPE_ALG_ECIES_P384         = 1,
  CRABS_ENVELOPE_ALG_HYBRID_MLKEM       = 2,
} crabs_envelope_alg_e;

typedef enum {
  CRABS_CONTENT_ALG_ABE_ONLY          = 0,
  CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED = 1,
} crabs_content_alg_e;

// Envelope accept-mask bits.
typedef enum {
  CRABS_ACCEPT_BIT_ENVELOPE_V3_SECP256K1 = 0,   // format_version 0x03
  CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1 = 1,   // 0x04 enc_alg 0x00
  CRABS_ACCEPT_BIT_ENVELOPE_ECIES_P384   = 2,   // 0x04 enc_alg 0x01
  CRABS_ACCEPT_BIT_ENVELOPE_HYBRID_MLKEM = 3,   // 0x04 enc_alg 0x02
} crabs_envelope_accept_bit_e;

// Content accept-mask bits.
typedef enum {
  CRABS_CONTENT_ACCEPT_BIT_ABE_ONLY          = 0,
  CRABS_CONTENT_ACCEPT_BIT_DUAL_SPLIT_SEALED = 1,
} crabs_content_accept_bit_e;

// Signature accept-mask bits.
typedef enum {
  CRABS_SIG_ACCEPT_BIT_SECP256K1 = 0,
  CRABS_SIG_ACCEPT_BIT_P384      = 1,
  CRABS_SIG_ACCEPT_BIT_MLDSA65   = 2,
} crabs_sig_accept_bit_e;

typedef struct crypto_config_t {
  crabs_envelope_alg_e envelope_write;
  uint32_t             envelope_accept_mask;   // 1u << accept bit
  crabs_content_alg_e  content_write;
  uint32_t             content_accept_mask;    // 1u << content accept bit
  // Crypto-layer-only selection metadata: consumed exclusively by
  // crypto_key_envelope_create_ex (v4 key envelopes). It is NOT what protocol
  // op or snapshot-trailer signing uses — those always derive from
  // node_identity.sig_scheme, since state_set_node_key[_ex] overwrites this
  // field with the installed identity's scheme (P2 Task 5 constraint on
  // state_t.crypto_config, see data_model.h).
  signature_scheme_e   sig_write_scheme;
  // READ-side seam: the sig accept mask is honored by EVERY seam that
  // verifies a signature as a read — key-envelope verify_ex (v3/v4 modes),
  // op authorization (state-machine steps 3 + evidence verification, which
  // refuse a refused scheme with the same UNAUTHORIZED family a bad
  // signature produces so the refusal carries no scheme-enumeration oracle).
  uint32_t             sig_accept_mask;
} crypto_config_t;

// Default: new writes use the classical P-384 baseline; every implemented
// read path stays accepted. (Spec decision: the classical upgrade is a
// DEFAULT; PQ remains opt-in.)
crypto_config_t crypto_config_default(void);

// Strict pin: v3/ABE-only/secp256k1 write, classic-accept only.
crypto_config_t crypto_config_classic_only(void);

// PQ write mode; classical still accepted on read.
crypto_config_t crypto_config_pq_preferred(void);

bool crypto_config_envelope_accepts(const crypto_config_t* config,
                                    uint8_t format_version, uint8_t enc_alg);
bool crypto_config_content_accepts(const crypto_config_t* config,
                                   crabs_content_alg_e alg);
bool crypto_config_sig_accepts(const crypto_config_t* config,
                               signature_scheme_e scheme);

#endif // CRABS_CRYPTO_CONFIG_H
