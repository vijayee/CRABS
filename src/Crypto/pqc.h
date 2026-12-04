//
// PQC primitives (FIPS 203/204) implemented with OpenSSL 3.5's EVP API,
// plus the HKDF-SHA-256 helper shared by the PQ-era layers.
//

#ifndef CRABS_PQC_H
#define CRABS_PQC_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "../CRABS/crabs.h"

// ML-KEM-768 (FIPS 203) wire sizes.
#define CRABS_MLKEM768_PK_SIZE  1184
#define CRABS_MLKEM768_SK_SIZE  2400
#define CRABS_MLKEM768_CT_SIZE  1088
#define CRABS_MLKEM768_SS_SIZE   32

// ML-DSA-65 (FIPS 204) wire sizes.
#define CRABS_MLDSA65_PK_SIZE   1952
#define CRABS_MLDSA65_SK_SIZE   4032
#define CRABS_MLDSA65_SIG_SIZE  3309

// P-384 classical baseline sizes (used by later tasks).
#define CRABS_P384_SK_SIZE  48
#define CRABS_P384_PK_SIZE  49   // compressed form
#define CRABS_P384_SIG_SIZE 96   // raw r||s
#define CRABS_P384_ECDH_SIZE 48

// RFC 5869 HKDF extract-then-expand (SHA-256). salt may be NULL with
// salt_len 0 (zero salt per RFC); out_len max 255*32.
crabs_error_e crypto_hkdf_sha256(const uint8_t* ikm, size_t ikm_len,
                                 const uint8_t* salt, size_t salt_len,
                                 const uint8_t* info, size_t info_len,
                                 uint8_t* out, size_t out_len);

// P-384 classical baseline (EC keypair / ECDH / ECDSA), the NIST curve
// counterpart to the secp256k1 helpers in crypto.h.

crabs_error_e crypto_p384_keypair(uint8_t pk[CRABS_P384_PK_SIZE],
                                  uint8_t sk[CRABS_P384_SK_SIZE]);
// Derive the compressed public key (49 bytes) from a 48-byte private scalar.
// The counterpart to crypto_ecdsa_derive_public_key (secp256k1, crypto.h) —
// lets a custodied P-384 secret re-derive its own identity half instead of
// forcing callers to carry both halves out-of-band.
crabs_error_e crypto_p384_derive_public_key(
    const uint8_t sk[CRABS_P384_SK_SIZE],
    uint8_t pk_out[CRABS_P384_PK_SIZE]);
// ECDH(P-384): 48-byte shared secret from our sk and their compressed pk.
// Invalid/off-curve peer keys fail cleanly (N-3 audit discipline mirrors
// src/Crypto/crypto.c's crypto_ecdsa_validate_public_key).
crabs_error_e crypto_p384_ecdh(const uint8_t sk[CRABS_P384_SK_SIZE],
                               const uint8_t peer_pk[CRABS_P384_PK_SIZE],
                               uint8_t out[CRABS_P384_ECDH_SIZE]);
// SHA-384-digested ECDSA over P-384, raw r||s (48+48 = CRABS_P384_SIG_SIZE),
// low-S normalization on sign and fail-closed enforced-low-S on verify.
crabs_error_e crypto_p384_sign(const uint8_t sk[CRABS_P384_SK_SIZE],
                               const uint8_t* message, size_t message_len,
                               uint8_t sig[CRABS_P384_SIG_SIZE]);
bool crypto_p384_verify(const uint8_t pk[CRABS_P384_PK_SIZE],
                        const uint8_t* message, size_t message_len,
                        const uint8_t sig[CRABS_P384_SIG_SIZE]);
// N-3 audit discipline: validate that a compressed P-384 public key decodes
// to a point that is on the curve and is not the point at infinity. The
// counterpart to crypto_ecdsa_validate_public_key (secp256k1, crypto.h) —
// called wherever a P-384 public key enters the trust surface (identity
// registration, snapshot load) so invalid keys never verify anything.
bool crypto_p384_validate_public_key(const uint8_t pk[CRABS_P384_PK_SIZE]);

crabs_error_e crypto_mlkem768_keypair(uint8_t pk[CRABS_MLKEM768_PK_SIZE],
                                      uint8_t sk[CRABS_MLKEM768_SK_SIZE]);
crabs_error_e crypto_mlkem768_encapsulate(const uint8_t pk[CRABS_MLKEM768_PK_SIZE],
                                          uint8_t ct[CRABS_MLKEM768_CT_SIZE],
                                          uint8_t ss[CRABS_MLKEM768_SS_SIZE]);
// FIPS 203 decapsulation is silent: a wrong sk or tampered ct does not
// change the rc — decapsulation succeeds with the deterministic
// implicitly-rejected ss (indistinguishable from the true ss to a caller).
// Wrongness only manifests as a peer mismatch (e.g. the AEAD tag check on
// key folded from this ss). CRABS_ERR_UNAUTHORIZED is still returned for
// EVP-level failures, with ss cleansed.
crabs_error_e crypto_mlkem768_decapsulate(const uint8_t sk[CRABS_MLKEM768_SK_SIZE],
                                          const uint8_t ct[CRABS_MLKEM768_CT_SIZE],
                                          uint8_t ss[CRABS_MLKEM768_SS_SIZE]);

// ML-DSA-65 (FIPS 204) signatures, the post-quantum signer counterpart to
// the ML-KEM-768 KEM above.

crabs_error_e crypto_mldsa65_keypair(uint8_t pk[CRABS_MLDSA65_PK_SIZE],
                                     uint8_t sk[CRABS_MLDSA65_SK_SIZE]);
// Pure one-shot message signing (ML-DSA has no streaming API in OpenSSL).
crabs_error_e crypto_mldsa65_sign(const uint8_t sk[CRABS_MLDSA65_SK_SIZE],
                                  const uint8_t* message, size_t message_len,
                                  uint8_t sig[CRABS_MLDSA65_SIG_SIZE]);
// Tampered signature -> CRABS_ERR_UNAUTHORIZED (verify failure family).
crabs_error_e crypto_mldsa65_verify(const uint8_t pk[CRABS_MLDSA65_PK_SIZE],
                                    const uint8_t* message, size_t message_len,
                                    const uint8_t sig[CRABS_MLDSA65_SIG_SIZE]);

// ECIES-P-384 (envelope transport). Layout: eph_pub(49) + iv(12) + ct + tag(16);
// key = HKDF-SHA-256(ecdh_ss(48) || eph_pub(49) || label
//                    "CRABS-ENVELOPE-ECIES-P384-V1").
#define CRABS_ECIES_P384_OVERHEAD (CRABS_P384_PK_SIZE + 12 + 16)

crabs_error_e crypto_ecies_p384_encrypt(const uint8_t recipient_pk[CRABS_P384_PK_SIZE],
                                        const uint8_t* plain, size_t plain_len,
                                        uint8_t* out, size_t* out_len);
// out_len is in/out: capacity on entry, sealed length on success.
// Wrong key / tamper -> CRABS_ERR_UNAUTHORIZED (tag failure); malformed
// lengths -> CRABS_ERR_CRYPTOGRAPHIC_ERROR; out untouched on failure.
crabs_error_e crypto_ecies_p384_decrypt(const uint8_t sk[CRABS_P384_SK_SIZE],
                                        const uint8_t* sealed, size_t sealed_len,
                                        uint8_t* out, size_t out_cap,
                                        size_t* out_len);

#endif // CRABS_PQC_H
