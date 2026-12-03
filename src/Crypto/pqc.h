//
// PQC primitives (FIPS 203/204) implemented with OpenSSL 3.5's EVP API,
// plus the HKDF-SHA-256 helper shared by the PQ-era layers.
//

#ifndef CRABS_PQC_H
#define CRABS_PQC_H

#include <stdint.h>
#include <stddef.h>
#include "../CRABS/crabs.h"

// ML-KEM-768 (FIPS 203) wire sizes.
#define CRABS_MLKEM768_PK_SIZE  1184
#define CRABS_MLKEM768_SK_SIZE  2400
#define CRABS_MLKEM768_CT_SIZE  1088
#define CRABS_MLKEM768_SS_SIZE   32

// ML-DSA-65 (FIPS 204) wire sizes (sized here; implementations arrive with
// the signature-vtable task).
#define CRABS_MLDSA65_PK_SIZE   1952
#define CRABS_MLDSA65_SK_SIZE   4032
#define CRABS_MLDSA65_SIG_SIZE  3309

// P-384 classical baseline sizes (used by later tasks).
#define CRABS_P384_SK_SIZE  48
#define CRABS_P384_PK_SIZE  49   // compressed form
#define CRABS_P384_SIG_SIZE 96   // raw r||s

// RFC 5869 HKDF extract-then-expand (SHA-256). salt may be NULL with
// salt_len 0 (zero salt per RFC); out_len max 255*32.
crabs_error_e crypto_hkdf_sha256(const uint8_t* ikm, size_t ikm_len,
                                 const uint8_t* salt, size_t salt_len,
                                 const uint8_t* info, size_t info_len,
                                 uint8_t* out, size_t out_len);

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

#endif // CRABS_PQC_H
