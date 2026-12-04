//
// CRABS v1.3: Scheme-generic signature dispatch over the sig_scheme registry
// (Phase 2, Task 1)
//
// The single place protocol code converts a scheme id into keygen/sign/
// verify. Callers carry variable-length key/sig buffers; per-scheme exact
// sizes come from the crypto_dispatch_*_size() queries so fixed
// CRABS_SIG_SIZE buffers stop leaking into protocol code.
//

#ifndef CRABS_CRYPTO_DISPATCH_H
#define CRABS_CRYPTO_DISPATCH_H

#include <stdint.h>
#include <stddef.h>
#include "../CRABS/crabs.h"
#include "sig_scheme.h"

// Generous ceilings for caller-side stack buffers (ML-DSA-65 is the max).
#define CRABS_MAX_SIG_SIZE      4096
#define CRABS_MAX_PUBLIC_KEY    2048
#define CRABS_MAX_SECRET_KEY    4096

// Per-scheme exact sizes (registry properties). Unknown scheme -> 0.
uint32_t crypto_dispatch_signature_size(signature_scheme_e scheme);
uint32_t crypto_dispatch_public_key_size(signature_scheme_e scheme);
uint32_t crypto_dispatch_secret_key_size(signature_scheme_e scheme);

crabs_error_e crypto_dispatch_keygen(signature_scheme_e scheme,
                                     uint8_t* pk, uint32_t pk_cap, uint32_t* pk_len,
                                     uint8_t* sk, uint32_t sk_cap, uint32_t* sk_len);
crabs_error_e crypto_dispatch_sign(signature_scheme_e scheme,
                                   const uint8_t* sk, uint32_t sk_len,
                                   const uint8_t* message, size_t message_len,
                                   uint8_t* sig, uint32_t sig_cap, uint32_t* sig_len);
crabs_error_e crypto_dispatch_verify(signature_scheme_e scheme,
                                     const uint8_t* pk, uint32_t pk_len,
                                     const uint8_t* message, size_t message_len,
                                     const uint8_t* sig, uint32_t sig_len);

// Scheme-generic public-key validation seam (snapshot v20 identity gate).
// Validates the ADVERTISED length against the registry property, then runs
// the scheme's native N-3 discipline (decode + on-curve + not-infinity for
// EC schemes; ML-DSA keys have no point structure — the exact-size check is
// the whole validation). Unknown scheme or any mismatch -> false, so callers
// can trust the contract: a true answer means the bytes are a well-formed
// public key for that scheme.
bool crypto_dispatch_validate_public_key(signature_scheme_e scheme,
                                         const uint8_t* pk, uint32_t pk_len);

#endif // CRABS_CRYPTO_DISPATCH_H
