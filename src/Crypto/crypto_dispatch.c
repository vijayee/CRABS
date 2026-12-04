//
// CRABS v1.3: Scheme-generic signature dispatch over the sig_scheme registry
// (Phase 2, Task 1)
//

#include "crypto_dispatch.h"
#include "crypto.h"
#include "pqc.h"
#include <stdint.h>
#include <string.h>

// ============================================================
// Per-scheme exact sizes (registry properties)
// ============================================================
// crypto_sig_scheme_get() lazily seeds the built-in schemes on first use,
// so no explicit crypto_sig_scheme_init() call is needed here. An unknown
// scheme resolves to a NULL vtable and the queries return 0.

uint32_t crypto_dispatch_signature_size(signature_scheme_e scheme) {
  const signature_vtable_t* vtable = crypto_sig_scheme_get(scheme);
  if (vtable == NULL) return 0;
  return (uint32_t)vtable->properties.signature_size;
}

uint32_t crypto_dispatch_public_key_size(signature_scheme_e scheme) {
  const signature_vtable_t* vtable = crypto_sig_scheme_get(scheme);
  if (vtable == NULL) return 0;
  return (uint32_t)vtable->properties.public_key_size;
}

uint32_t crypto_dispatch_secret_key_size(signature_scheme_e scheme) {
  const signature_vtable_t* vtable = crypto_sig_scheme_get(scheme);
  if (vtable == NULL) return 0;
  return (uint32_t)vtable->properties.secret_key_size;
}

// ============================================================
// Dispatched operations
// ============================================================
// Every entry point resolves the vtable (crypto_sig_scheme_get lazily seeds
// the builtins) and validates EXACT sizes against the registry properties
// before delegating, so scheme-generic callers can trust the contract:
// on success, *pk_len/*sk_len/*sig_len always equal the property size.

crabs_error_e crypto_dispatch_keygen(signature_scheme_e scheme,
                                     uint8_t* pk, uint32_t pk_cap, uint32_t* pk_len,
                                     uint8_t* sk, uint32_t sk_cap, uint32_t* sk_len) {
  const signature_vtable_t* vtable = crypto_sig_scheme_get(scheme);
  if (vtable == NULL) {
    if (pk_len != NULL) *pk_len = 0;
    if (sk_len != NULL) *sk_len = 0;
    return CRABS_ERR_INVALID_PARAM;
  }
  if (pk == NULL || pk_len == NULL || sk == NULL || sk_len == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Failure contract: the output lengths are zeroed on every refusal, so
  // callers never see stale sizes carried over from a previous call.
  *pk_len = 0;
  *sk_len = 0;
  const uint32_t public_key_size = (uint32_t)vtable->properties.public_key_size;
  const uint32_t secret_key_size = (uint32_t)vtable->properties.secret_key_size;
  if (pk_cap < public_key_size || sk_cap < secret_key_size) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // The vtable wrappers read the incoming *pk_len/*sk_len as buffer capacity
  // and overwrite it with the generated size, so seed them with the caps.
  *pk_len = pk_cap;
  *sk_len = sk_cap;
  crabs_error_e result = vtable->generate_keypair(pk, pk_len, sk, sk_len);
  if (result != CRABS_SUCCESS) {
    *pk_len = 0;
    *sk_len = 0;
    return result;
  }
  // Post-condition: the generated sizes match the registered properties.
  if (*pk_len != public_key_size || *sk_len != secret_key_size) {
    *pk_len = 0;
    *sk_len = 0;
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  return CRABS_SUCCESS;
}

crabs_error_e crypto_dispatch_sign(signature_scheme_e scheme,
                                   const uint8_t* sk, uint32_t sk_len,
                                   const uint8_t* message, size_t message_len,
                                   uint8_t* sig, uint32_t sig_cap, uint32_t* sig_len) {
  const signature_vtable_t* vtable = crypto_sig_scheme_get(scheme);
  if (vtable == NULL) {
    if (sig_len != NULL) *sig_len = 0;
    return CRABS_ERR_INVALID_PARAM;
  }
  if (sk == NULL || message == NULL || sig == NULL || sig_len == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Failure contract: the output length is zeroed on every refusal, so
  // callers never see a stale size carried over from a previous call.
  *sig_len = 0;
  const uint32_t secret_key_size = (uint32_t)vtable->properties.secret_key_size;
  const uint32_t signature_size = (uint32_t)vtable->properties.signature_size;
  // The vtable sign functions take a 32-bit message length; reject anything
  // that cannot be represented rather than truncating. Empty messages are
  // also refused here deliberately: the dispatch layer refuses empty
  // messages uniformly, while direct vtable use is looser.
  if (message_len == 0 || message_len > (size_t)UINT32_MAX) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (sk_len != secret_key_size || sig_cap < signature_size) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // The vtable wrappers read the incoming *sig_len as buffer capacity and
  // overwrite it with the produced size, so seed it with the cap.
  *sig_len = sig_cap;
  crabs_error_e result = vtable->sign(sk, sk_len, message, (uint32_t)message_len,
                                      sig, sig_len);
  if (result != CRABS_SUCCESS) {
    *sig_len = 0;
    return result;
  }
  if (*sig_len != signature_size) {
    // Malformed vtable implementation: refuse rather than hand callers a
    // signature that does not match the advertised property size.
    *sig_len = 0;
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  return CRABS_SUCCESS;
}

crabs_error_e crypto_dispatch_verify(signature_scheme_e scheme,
                                     const uint8_t* pk, uint32_t pk_len,
                                     const uint8_t* message, size_t message_len,
                                     const uint8_t* sig, uint32_t sig_len) {
  const signature_vtable_t* vtable = crypto_sig_scheme_get(scheme);
  if (vtable == NULL) return CRABS_ERR_INVALID_PARAM;
  if (pk == NULL || message == NULL || sig == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Empty messages are refused here deliberately, for symmetry with
  // crypto_dispatch_sign: the dispatch layer refuses empty messages
  // uniformly, while direct vtable use is looser.
  if (message_len == 0 || message_len > (size_t)UINT32_MAX) {
    return CRABS_ERR_INVALID_PARAM;
  }
  const uint32_t public_key_size = (uint32_t)vtable->properties.public_key_size;
  const uint32_t signature_size = (uint32_t)vtable->properties.signature_size;
  if (pk_len != public_key_size || sig_len != signature_size) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return vtable->verify(pk, pk_len, message, (uint32_t)message_len,
                        sig, sig_len);
}

// ============================================================
// Scheme-generic public-key validation seam
// ============================================================
// Snapshot v20 gates every wire-carried identity public key here before it
// reaches a trust surface. The registry property check refuses wrong-size
// bytes uniformly; the native check is the scheme's own N-3 discipline.
// EC schemes carry a point structure (decode + on-curve + not-infinity);
// ML-DSA public keys have no native point structure, so the exact-size
// check against the registry property is the whole validation there.

bool crypto_dispatch_validate_public_key(signature_scheme_e scheme,
                                         const uint8_t* pk, uint32_t pk_len) {
  if (pk == NULL) return false;
  switch (scheme) {
    case ECDSA_SECP256K1:
      if (pk_len != crypto_dispatch_public_key_size(scheme)) return false;
      return crypto_ecdsa_validate_public_key(pk);
    case ECDSA_P384:
      if (pk_len != crypto_dispatch_public_key_size(scheme)) return false;
      return crypto_p384_validate_public_key(pk);
    case DILITHIUM_3:  // ML-DSA-65 in the registry (no point structure)
      return pk_len == crypto_dispatch_public_key_size(scheme) &&
             crypto_dispatch_public_key_size(scheme) > 0;
    default:
      // Unknown or unimplemented scheme: never validate to true.
      return false;
  }
}
