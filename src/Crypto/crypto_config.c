#include "crypto_config.h"
#include "crypto.h"   // CRABS_ENVELOPE_ENC_* bytes (no longer via crypto_config.h)

static const crypto_config_t _CONFIG_DEFAULT = {
  .envelope_write       = CRABS_ENVELOPE_ALG_ECIES_P384,
  .envelope_accept_mask = (1u << CRABS_ACCEPT_BIT_ENVELOPE_V3_SECP256K1) |
                          (1u << CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1) |
                          (1u << CRABS_ACCEPT_BIT_ENVELOPE_ECIES_P384) |
                          (1u << CRABS_ACCEPT_BIT_ENVELOPE_HYBRID_MLKEM),
  .content_write        = CRABS_CONTENT_ALG_ABE_ONLY,
  .content_accept_mask  = (1u << CRABS_CONTENT_ACCEPT_BIT_ABE_ONLY) |
                          (1u << CRABS_CONTENT_ACCEPT_BIT_DUAL_SPLIT_SEALED),
  .sig_write_scheme     = ECDSA_P384,
  .sig_accept_mask      = (1u << CRABS_SIG_ACCEPT_BIT_SECP256K1) |
                          (1u << CRABS_SIG_ACCEPT_BIT_P384) |
                          (1u << CRABS_SIG_ACCEPT_BIT_MLDSA65),
};

crypto_config_t crypto_config_default(void) { return _CONFIG_DEFAULT; }

crypto_config_t crypto_config_classic_only(void) {
  crypto_config_t config = _CONFIG_DEFAULT;
  config.envelope_write       = CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3;
  config.envelope_accept_mask = (1u << CRABS_ACCEPT_BIT_ENVELOPE_V3_SECP256K1) |
                                (1u << CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1);
  config.content_write        = CRABS_CONTENT_ALG_ABE_ONLY;
  config.content_accept_mask  = 1u << CRABS_CONTENT_ACCEPT_BIT_ABE_ONLY;
  config.sig_write_scheme     = ECDSA_SECP256K1;
  config.sig_accept_mask      = 1u << CRABS_SIG_ACCEPT_BIT_SECP256K1;
  return config;
}

crypto_config_t crypto_config_pq_preferred(void) {
  crypto_config_t config = _CONFIG_DEFAULT;
  config.envelope_write   = CRABS_ENVELOPE_ALG_HYBRID_MLKEM;
  config.content_write    = CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED;
  config.sig_write_scheme = DILITHIUM_3;   // ML-DSA-65
  return config;
}

// ============================================================
// Packed host-side image (see crypto_config.h for the layout contract)
// ============================================================
// Single encode/decode for every consumer of the 15-byte image — the wasm
// seams (wasm_helpers.c) and the N-API binding call these instead of each
// keeping a private copy, and the JS wrapper documents the same offsets
// against this header.

void crypto_config_pack(const crypto_config_t* config, uint8_t* out) {
  out[0] = (uint8_t)config->envelope_write;
  out[1] = (uint8_t)(config->envelope_accept_mask & 0xFFu);
  out[2] = (uint8_t)((config->envelope_accept_mask >> 8) & 0xFFu);
  out[3] = (uint8_t)((config->envelope_accept_mask >> 16) & 0xFFu);
  out[4] = (uint8_t)((config->envelope_accept_mask >> 24) & 0xFFu);
  out[5] = (uint8_t)config->content_write;
  out[6] = (uint8_t)(config->content_accept_mask & 0xFFu);
  out[7] = (uint8_t)((config->content_accept_mask >> 8) & 0xFFu);
  out[8] = (uint8_t)((config->content_accept_mask >> 16) & 0xFFu);
  out[9] = (uint8_t)((config->content_accept_mask >> 24) & 0xFFu);
  out[10] = (uint8_t)config->sig_write_scheme;
  out[11] = (uint8_t)(config->sig_accept_mask & 0xFFu);
  out[12] = (uint8_t)((config->sig_accept_mask >> 8) & 0xFFu);
  out[13] = (uint8_t)((config->sig_accept_mask >> 16) & 0xFFu);
  out[14] = (uint8_t)((config->sig_accept_mask >> 24) & 0xFFu);
}

crabs_error_e crypto_config_unpack(const uint8_t* packed, size_t len,
                                   crypto_config_t* out_config) {
  if (!packed || !out_config || len != CRABS_CRYPTO_CONFIG_PACKED_SIZE) {
    return CRABS_ERR_INVALID_PARAM;
  }
  out_config->envelope_write = (crabs_envelope_alg_e)packed[0];
  out_config->envelope_accept_mask =
      (uint32_t)packed[1] | ((uint32_t)packed[2] << 8) |
      ((uint32_t)packed[3] << 16) | ((uint32_t)packed[4] << 24);
  out_config->content_write = (crabs_content_alg_e)packed[5];
  out_config->content_accept_mask =
      (uint32_t)packed[6] | ((uint32_t)packed[7] << 8) |
      ((uint32_t)packed[8] << 16) | ((uint32_t)packed[9] << 24);
  out_config->sig_write_scheme = (signature_scheme_e)packed[10];
  out_config->sig_accept_mask =
      (uint32_t)packed[11] | ((uint32_t)packed[12] << 8) |
      ((uint32_t)packed[13] << 16) | ((uint32_t)packed[14] << 24);
  return CRABS_SUCCESS;
}

static uint32_t _envelope_accept_bit(uint8_t format_version, uint8_t enc_alg) {
  if (format_version == 0x03) return 1u << CRABS_ACCEPT_BIT_ENVELOPE_V3_SECP256K1;
  if (format_version != 0x04) return 0;
  switch (enc_alg) {
    case CRABS_ENVELOPE_ENC_SECP256K1_ECIES: return 1u << CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1;
    case CRABS_ENVELOPE_ENC_P384_ECIES:      return 1u << CRABS_ACCEPT_BIT_ENVELOPE_ECIES_P384;
    case CRABS_ENVELOPE_ENC_HYBRID_MLKEM:    return 1u << CRABS_ACCEPT_BIT_ENVELOPE_HYBRID_MLKEM;
    default: return 0;
  }
}

bool crypto_config_envelope_accepts(const crypto_config_t* config,
                                    uint8_t format_version, uint8_t enc_alg) {
  if (!config) return false;
  return (_envelope_accept_bit(format_version, enc_alg) & config->envelope_accept_mask) != 0;
}

static uint32_t _sig_accept_bit(signature_scheme_e scheme) {
  switch (scheme) {
    case ECDSA_SECP256K1: return 1u << CRABS_SIG_ACCEPT_BIT_SECP256K1;
    case ECDSA_P384:      return 1u << CRABS_SIG_ACCEPT_BIT_P384;
    case DILITHIUM_3:     return 1u << CRABS_SIG_ACCEPT_BIT_MLDSA65;
    default: return 0;
  }
}

bool crypto_config_sig_accepts(const crypto_config_t* config,
                               signature_scheme_e scheme) {
  if (!config) return false;
  return (_sig_accept_bit(scheme) & config->sig_accept_mask) != 0;
}

static uint32_t _content_accept_bit(crabs_content_alg_e alg) {
  switch (alg) {
    case CRABS_CONTENT_ALG_ABE_ONLY:          return 1u << CRABS_CONTENT_ACCEPT_BIT_ABE_ONLY;
    case CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED: return 1u << CRABS_CONTENT_ACCEPT_BIT_DUAL_SPLIT_SEALED;
    default: return 0;
  }
}

bool crypto_config_content_accepts(const crypto_config_t* config,
                                   crabs_content_alg_e alg) {
  if (!config) return false;
  return (_content_accept_bit(alg) & config->content_accept_mask) != 0;
}
