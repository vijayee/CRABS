//
// Internal cross-file helpers for the Crypto module. NOT public API —
// symbol-less declarations only; implementations stay in the .c files that
// own them. Include from src/Crypto/*.c only.
//
#ifndef CRABS_CRYPTO_INTERNAL_H
#define CRABS_CRYPTO_INTERNAL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

// AES-256-GCM primitives (implemented in crypto.c). Both return 0 on success,
// -1 on failure. Decrypt releases plaintext into `pt` ONLY after the tag
// verifies (scratch-buffer discipline, audit MEDIUM).
int aes256_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12],
                       const uint8_t* pt, size_t pt_len,
                       uint8_t* ct, uint8_t tag[16]);
int aes256_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12],
                       const uint8_t* ct, size_t ct_len,
                       const uint8_t tag[16], uint8_t* pt);

// Fixed-width little-endian wire helpers (implemented in crypto.c). Used by
// the wire-framing layers (v4 envelope, content container) so every writer
// and reader shares one byte order implementation.
void     pack_u16_le(uint8_t* buf, uint16_t val);
void     pack_u32_le(uint8_t* buf, uint32_t val);
void     pack_u64_le(uint8_t* buf, uint64_t val);
uint16_t unpack_u16_le(const uint8_t* buf);
uint32_t unpack_u32_le(const uint8_t* buf);
uint64_t unpack_u64_le(const uint8_t* buf);

#endif // CRABS_CRYPTO_INTERNAL_H
