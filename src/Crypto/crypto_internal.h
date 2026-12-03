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

#endif // CRABS_CRYPTO_INTERNAL_H
