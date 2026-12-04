//
// index.d.ts — TypeScript type definitions for crabs-node
//

/// <reference types="node" />

/** Protocol state words (protocol_state_e, src/CRABS/data_model.h:58-65). */
export type ProtocolStateWord = 'idle' | 'locked' | 'modified' | 'verified' | 'error';

/**
 * Live lock state of a RESOURCE item (data_item_t.lock_state_t — runtime
 * only, never serialized). lockTokenHex is the 32-byte CSPRNG bearer token
 * the executor minted at __lock__ ('' when the item carries no valid
 * token): claim it into the next op's addLockClaim BEFORE signing — the
 * signature binds the claims.
 */
export interface LockStateView {
  protocolState: ProtocolStateWord;
  lockOwner: string;
  lockTokenHex: string;
  /** Expiry in epoch ms (0 = the item is IDLE / un-locked). */
  lockExpiry: number;
  /** Number of __extend__ extensions granted this lease. */
  lockExtensions: number;
}

/**
 * NOTE (frozen legacy — plan Task 7): KeyPair is the machine identity path
 * and stays BYTE-EXACT 65-byte legacy (33-byte compressed secp256k1 public
 * key + 32-byte scalar secret): publicKeyHex is ALWAYS 66 hex chars,
 * privateKeyHex ALWAYS 64. It does not grow scheme parameters — the
 * scheme-generic MATERIAL surfaces are PqKeyMaterial producers
 * (KeyEnvelope.generateSigningKeypair / Dispatch.keygen). See
 * docs/superpowers/plans/2026-12-04-pq-bindings-parity.md Task 7.
 */
export interface KeyPair {
  publicKeyHex(): string;
  privateKeyHex(): string;
}

/**
 * The scheme-tagged PQ/EC key MATERIAL shape — what the Task 2 keygen seams
 * (KeyEnvelope.generateSigningKeypair / generateMlkem768Keypair) and the
 * Task 4 Materializer (Dispatch.keygen) return. This is the NEW key surface:
 * KeyPair stays frozen legacy (see that note); every scheme-tagged key
 * material in the bindings flows through this documented shape.
 *
 * `scheme` echoes the Task 1 registry-map name ('mlkem768' for the KEM
 * generator). publicKeyHex/secretKeyHex are plain hex with REGISTRY-EXACT
 * lengths per scheme — validate on receipt if you persist:
 *   'ecdsa-secp256k1' → publicKeyHex 66 / secretKeyHex 64 hex
 *                       (33-byte compressed point / 32-byte scalar);
 *   'ecdsa-p384'      → 98 / 96 hex (49-byte compressed point / 48-byte
 *                       scalar);
 *   'mldsa65'         → 3904 / 8064 hex (1952/4032-byte
 *                       CRABS_MLDSA65_* blobs);
 *   'mlkem768'        → 2368 / 4800 hex (1184/2400-byte ML-KEM-768 pk/sk).
 * secretKeyHex IS THE KEY — a bearer instrument; every binding-side staging
 * copy is cleansed, and the material must be treated as secret at rest.
 */
export type PqScheme =
    'ecdsa-secp256k1' | 'ecdsa-p384' | 'mldsa65' | 'mlkem768';

export interface PqKeyMaterial {
  scheme: PqScheme;
  publicKeyHex: string;
  secretKeyHex: string;
}

/**
 * A v4 key envelope handle — the scheme-parameterized TRANSPORT PRIMITIVE
 * beneath the refresh/mint flow (Node.mintKeyEnvelope /
 * Node.decryptKeyEnvelope). The caller names the ISSUER'S signing key, the
 * RECIPIENT's compressed classical public key (P-384, or secp256k1 with the
 * v4-secp write alg [+ optional ML-KEM-768]), the
 * 32-byte recipient id, the identity, and the config selection — C mints
 * the CP-ABE key from the machine's authority (the same abe_mk the legacy
 * flow uses), seals it per the config's envelope_write alg, and signs it
 * per the config's sig_write_scheme. JS owns the handle (destroy():
 * idempotent; the destructor releases it too). The wire bytes are opaque
 * beyond serialize/deserialize, and the recovered plaintext of decrypt is
 * the serialized CP-ABE key for Node.abeKeyFromWire.
 *
 * Scheme names mirror the registry map (the crypto.sigWrite option):
 * 'ecdsa-secp256k1' | 'ecdsa-p384' | 'mldsa65'. Accept-mask conventions
 * (crypto_config.h): sig bits 0 secp256k1 / 1 p384 / 2 mldsa65, envelope
 * bits 0 v3-secp256k1 / 1 v4-secp256k1 / 2 ecies-p384 / 3 hybrid-mlkem.
 *
 * Failure surfacing (the C seam contract): create/deserialize signal
 * refusal by NULL only → typed 'invalid_param' (documented crypto.h gates);
 * decrypt surfaces its C code VERBATIM ('alg_disabled' when the config's
 * envelope accept mask refuses the format, 'unauthorized' on tag mismatch /
 * missing hybrid kem secret — no error oracle); verify is a boolean —
 * a refusal IS the answer (a cleared sig accept bit or a scheme byte
 * mismatch refuses FALSE, never a thrown error).
 */
export interface KeyEnvelope {
  /**
   * The FROZEN v4 wire image (crypto_key_envelope_serialize_v4:
   * format_version 0x04 | enc_alg | user_id(64) | state_version(8le) |
   * attributes_hash(32) | issued_at(8le) | expires_at(8le) |
   * recipient_key_id(32) | kem_ct | sk_abe | sig_scheme(1) | sig_len(4le) |
   * sig). Only a v4 envelope serializes; a destroyed envelope refuses.
   */
  serialize(): Buffer;
  destroy(): void;
}

export interface KeyEnvelopeStatic {
  /**
   * Create a v4 envelope from the machine's authority. `node` — the
   * minting machine (its authority stays inside it). options:
   *   signingSecretKeyHex    — the ISSUER's signing key; length pinned by
   *                            the config's sig_write_scheme (secp256k1 64
   *                            hex | p384 96 | mldsa65 8064);
   *   recipientPublicKeyHex  — the recipient's compressed classical public
   *                            key, fixed by the write alg: P-384 (98 hex /
   *                            49 bytes) for 'ecies-p384'/'hybrid-mlkem',
   *                            secp256k1 (66 hex / 33 bytes) for the
   *                            'ecies-secp256k1-v4' alg (v4 enc_alg 0x00 —
   *                            a PQ-signed mint serving a secp-only
   *                            recipient, phase 3b Task 4);
   *   recipientKemPublicKeyHex — hybrid-mlkem ONLY: the ML-KEM-768 public
   *                            key (2368 hex / 1184 bytes) — hybrid without
   *                            it refuses (no silent downgrade);
   *   recipientKeyIdHex      — the recipient's registered key id (64 hex /
   *                            32 bytes; default all-zero);
   *   userId, attributes     — the named identity the CP-ABE key is minted
   *                            for (the signed attributes_hash describes
   *                            EXACTLY this string; empty = no attributes);
   *   stateVersion / issuedAt / expiresAt — number or BigInt stamps
   *                            (expiresAt 0 = no expiry);
   *   config                 — the packed 15-byte crypto config image
   *                            (getCryptoConfig shape, optionally
   *                            modified). DEFAULT: the machine's CURRENT
   *                            config. envelope_write picks the seal alg
   *                            (the legacy v3 ALG refuses — the frozen C
   *                            v3 constructor is its only producer);
   *                            sig_write_scheme picks
   *                            the signer.
   */
  create(node: Node, options: {
    signingSecretKeyHex: string;
    recipientPublicKeyHex: string;
    recipientKemPublicKeyHex?: string;
    recipientKeyIdHex?: string;
    userId: string;
    attributes: string;
    stateVersion?: number | bigint;
    issuedAt?: number | bigint;
    expiresAt?: number | bigint;
    config?: Buffer;
  }): KeyEnvelope;
  /**
   * Strict v4 parse of a serialize() wire (crypto_key_envelope_deserialize_
   * v4). Malformed/truncated/non-0x04 input — a legacy 0x03 wire refuses
   * the same way (the frozen C v3 constructor is that form's only
   * producer) — is the typed 'invalid_param'.
   */
  deserialize(wire: Buffer): KeyEnvelope;
  /**
   * Verify signature + freshness (crypto_key_envelope_verify_ex). config —
   * the packed 15-byte image (its sig accept mask must admit the envelope's
   * scheme). nodePublicKeyHex — length per expectedScheme (66 | 98 |
   * 3904 hex). expectedScheme — 'ecdsa-secp256k1'|'ecdsa-p384'|'mldsa65'
   * (the envelope's own scheme byte must EQUAL it). envelope — a handle or
   * its raw wire Buffer. nowMs — the caller's epoch-ms clock (boundary
   * convention: valid AT expires_at, expired strictly past it; 0 = no
   * clock). Returns boolean.
   */
  verify(config: Buffer, nodePublicKeyHex: string,
         expectedScheme: 'ecdsa-secp256k1' | 'ecdsa-p384' | 'mldsa65',
         envelope: KeyEnvelope | Buffer, nowMs?: number | bigint): boolean;
  /**
   * Open the sealed CP-ABE key (crypto_key_envelope_decrypt_sk_ex).
   * config — the packed 15-byte image: the envelope accept mask GATES, so a
   * refused format is the C seam code VERBATIM ('alg_disabled'). envelope —
   * a handle or its raw wire Buffer. options.classicalSecretKeyHex — the
   * P-384 scalar (96 hex) whose public key sealed the envelope (64 hex for
   * a secp256k1-classical form read through this seam; the C seam pins the
   * exact length per envelope mode). options.kemSecretKeyHex — hybrid ONLY:
   * the ML-KEM-768 secret (4800 hex / 2400 bytes); hybrid WITHOUT it
   * refuses with the SAME 'unauthorized' a wrong key produces (no oracle).
   * The returned bytes are the PLAINTEXT SERIALIZED CP-ABE KEY —
   * cleanse-after-import semantics: import with Node.abeKeyFromWire, never
   * persist.
   */
  decrypt(config: Buffer,
          envelope: KeyEnvelope | Buffer,
          options: { classicalSecretKeyHex: string;
                     kemSecretKeyHex?: string }): Buffer;
  /**
   * Key MATERIAL seam for the envelope parameters (raw fixed-size keygen;
   * the fuller scheme-generic surface is Dispatch.keygen). scheme:
   * 'ecdsa-secp256k1' → 33/32-byte compressed pair;
   * 'ecdsa-p384' → 49/48; 'mldsa65' → 1952/4032. The secretKeyHex IS THE
   * KEY — a bearer instrument.
   */
  generateSigningKeypair(
      scheme: 'ecdsa-secp256k1' | 'ecdsa-p384' | 'mldsa65'): PqKeyMaterial;
  /**
   * The recipient KEM material for hybrid-mlkem envelopes (1184-byte pk /
   * 2400-byte sk). The secretKeyHex IS THE KEY — a bearer instrument.
   */
  generateMlkem768Keypair(): PqKeyMaterial;
}

/**
 * The dual-split at-rest/transit content envelope (crypto_content_seal/
 * open, crypto_container wire v1 'CCS1'): seal wraps a fresh content key
 * (HKDF-split CEK — the halves are useless alone) under an ABE policy (the
 * WHO layer, via the machine's own authority — the same abe_mk
 * encrypt/abeKeygen mint from) PLUS an ML-KEM-768 encapsulation of the
 * reader's seal key (the PQ backstop that survives a pairing break); open
 * needs BOTH halves — a reader key (a live AbeKey) AND the matching
 * ML-KEM-768 seal secret. Config conventions mirror KeyEnvelope: seal's
 * config is an OPTION (packed 15-byte image, else the machine's live
 * config); open has no machine, so its packed config is REQUIRED. The
 * container bytes are opaque beyond open.
 *
 * Failure surfacing (the C seam contract): codes surface VERBATIM —
 * 'alg_disabled' for a config/mask refusal (a classic-only WRITE config
 * refuses seal too; an accept mask without the dual-split bit refuses
 * open), 'unauthorized' for the no-oracle refusals (a missing seal secret
 * refuses BEFORE the container is parsed — indistinguishable from a
 * non-qualifying key or tampered bytes), and 'invalid_param' for
 * malformed/truncated containers.
 */
export interface ContentStatic {
  /**
   * Seal `plaintext` (a string = UTF-8 encoded — the same encoding the wasm
   * seam applies — Buffer, or a typed array view) under `policy` for the
   * reader whose ML-KEM-768 seal key is `sealPublicKeyHex` (2368 hex /
   * 1184 bytes, from KeyEnvelope.generateMlkem768Keypair). open() takes
   * byte views only: the container is binary data, not safely expressible
   * as text. options.config — the packed 15-byte crypto config image;
   * DEFAULT the machine's CURRENT config. Its contentWrite gate applies: a
   * config whose content_write is not the dual-split alg refuses with
   * 'alg_disabled'.
   */
  seal(node: Node, policy: string, sealPublicKeyHex: string,
       plaintext: string | Buffer | Uint8Array,
       options?: { config?: Buffer }): Buffer;
  /**
   * Open a container: config — the packed 15-byte image (REQUIRED; its
   * content accept mask gates BEFORE the container is touched),
   * readerKey — a live AbeKey (Node.abeKeygen), container — the bytes
   * seal() produced (Buffer or a typed array view). options.
   * sealSecretKeyHex — the ML-KEM-768 seal secret (4800 hex / 2400 bytes)
   * owning the seal key the container was sealed to. A MISSING or
   * wrong-shaped one refuses with the SAME 'unauthorized' a wrong key
   * produces (no oracle). Returns the plaintext Buffer.
   */
  open(config: Buffer, readerKey: AbeKey, container: Buffer | Uint8Array,
       options?: { sealSecretKeyHex?: string }): Buffer;
}

/** A served dispatch scheme name, or a raw signature_scheme_e id byte
 *  (src/Crypto/sig_scheme.h: 0x01 secp256k1 / 0x09 mldsa65 / 0x0E p384).
 *  An unserved raw id (no built-in vtable, hence no registered key shape)
 *  refuses everywhere except validatePublicKey, where it answers false:
 *  the size surfaces refuse invalid_param, keygen refuses at entry with the
 *  typed shapeless-id rule (PqKeyMaterial.scheme can only echo a map name). */
export type DispatchScheme =
    'ecdsa-secp256k1' | 'ecdsa-p384' | 'mldsa65' | number;

/**
 * The scheme-generic signature dispatch (crypto_dispatch_keygen/sign/
 * verify, crypto_dispatch_validate_public_key and the three size queries,
 * phase-3a Task 4) — the SAME seam native code uses, so every exact size is
 * read from the C registry (no per-scheme tables in the binding) and the
 * scheme names reuse the Task 1 registry map (KeyEnvelope's kSchemeShapes).
 * Surfaces hex strings for keys/signatures (the
 * KeyEnvelope.generateSigningKeypair Task 2 shape); secretKeyHex IS THE
 * KEY — every decoded copy (and its hex source) is cleansed via
 * SecretBytesGuard.
 *
 * NOTE (frozen legacy — plan Task 7): KeyPair is the machine identity path
 * and stays as-is — the legacy node-key surface does NOT grow scheme
 * parameters; this class is the scheme-generic MATERIAL surface, returning
 * PqKeyMaterial.
 *
 * Failure surfacing (the C seam contract): verify maps the wrong-signature
 * refusal codes to FALSE (a wrong signature is the ANSWER to the question,
 * the KeyEnvelope.verify convention) — the code is per-scheme (ECDSA
 * vtables surface cryptographic_error; the ML-DSA path mirrors the
 * op-signature convention and surfaces unauthorized) — and throws every
 * other code verbatim: wrong-length key/sig blobs, empty messages and
 * unknown/unserved schemes are invalid_param. validatePublicKey is a
 * QUESTION, not an assertion: a wrong-LENGTH blob (the length the caller
 * claims IS the test) and unknown raw scheme ids answer false — only
 * malformed hex throws.
 */
export interface DispatchStatic {
  signatureSize(scheme: DispatchScheme): number;
  publicKeySize(scheme: DispatchScheme): number;
  secretKeySize(scheme: DispatchScheme): number;
  /**
   * Scheme-generic keygen → { scheme, publicKeyHex, secretKeyHex } with
   * registry-exact shapes (secp256k1 66/64 hex | p384 98/96 |
   * mldsa65 3904/8064). A raw numeric scheme canonicalizes to the name; a
   * shapeless raw id (no registered key shape) refuses at entry — the
   * PqKeyMaterial contract echoes only registry-map names.
   */
  keygen(scheme: DispatchScheme): PqKeyMaterial;
  /**
   * Sign with a registry-exact secret key (secretKeyHex length pins per
   * scheme: 64 | 96 | 8064 hex). message — a UTF-8 string or a byte view
   * (an empty message refuses invalid_param by the C seam's uniform
   * convention). Returns the signature hex (128 | 192 | 6618).
   */
  sign(scheme: DispatchScheme, secretKeyHex: string,
       message: string | Buffer | Uint8Array): string;
  /**
   * Verify with registry-exact key/signature blobs. boolean: a bad-math or
   * wrong-key signature is FALSE (the per-scheme wrong-signature refusal
   * codes — cryptographic_error / unauthorized — map to false); malformed
   * shapes throw.
   */
  verify(scheme: DispatchScheme, publicKeyHex: string,
         message: string | Buffer | Uint8Array,
         signatureHex: string): boolean;
  /**
   * Is publicKeyHex a well-formed public key for scheme? Wrong lengths and
   * unknown raw ids answer FALSE; the EC schemes run their native point
   * discipline (decode + on-curve + not-infinity), ML-DSA keys answer by
   * exact-size shape alone.
   */
  validatePublicKey(scheme: DispatchScheme, publicKeyHex: string): boolean;
}


/**
 * A machine-derived CP-ABE reader key (gap-fill A11 + parity-fill P4):
 * Node.abeKeygen derives it from the machine's OWN master authority, so JS
 * never touches the master secret — the machine mints it, JS holds only the
 * derived key. JS OWNS the pointer: destroy() releases it (the destructor
 * releases it too, matching the KeyPair/Blueprint convention). Portable
 * bytes exist through toWire() (parity-fill P4): a SELF-SUFFICIENT BEARER
 * image of the key (crypto_abe_user_key_serialize) — it carries its own
 * minting domain, restores on any machine via Node.abeKeyFromWire (the
 * restored key opens exactly what its minting authority sealed, wherever it
 * was restored), and has NO integrity check — carry it over an
 * authenticated channel, or move keys with the key envelope flow
 * (Node.mintKeyEnvelope / Node.decryptKeyEnvelope) instead.
 */
export interface AbeKey {
  /**
   * Portable reader-key wire image (crypto_abe_user_key_serialize). The
   * bytes ARE the key — treat the return like a bearer token. Refuses on a
   * destroyed key.
   */
  toWire(): Buffer;
  destroy(): void;
}

/**
 * One parent-signed attestation, field-wise — the canonical attestation body
 * (attestation_t, src/Lineage/lineage.h) parsed out of lineageAttest's wire
 * image, ready for Operation.addAttestation. Signature carries the parent's
 * ECDSA over the body; the chain-TIP version stamp rides in
 * parentKeyVersion.
 *
 * Phase 3b wire note: the attestation wire may now carry v3 scheme-tagged
 * signatures (P-384/ML-DSA parent identities alongside the classic
 * secp256k1 form). These wrapper surfaces remain secp-exact — attach
 * (Operation.addAttestation) still refuses signature_len != 64 with the
 * typed error — so a scheme-tagged attestation parses but will not attach
 * here; PQ attestation attach is a follow-on binding-parity task (still deferred after Phase 3b).
 */
export interface AttestationFields {
  parentId: string;
  childId: string;
  userId: string;
  /** Comma-separated name:value pairs; an endorsement resolves when the
   *  list CONTAINS the token exactly. */
  attributes: string;
  /** Epoch ms; 0 = no lower fence. */
  notBefore?: bigint;
  /** Epoch ms; 0 is a legal (instant-then-expired) window. */
  expiresAt?: bigint;
  /** The chain TIP version the parent stamped (required — tip-only verify). */
  parentKeyVersion: bigint;
  /** 128 hex chars (64 bytes = CRABS_SIG_SIZE). */
  signatureHex: string;
}

/** FROZEN legacy statics (plan Task 7) — see the KeyPair interface note. */
export interface KeyPairStatic {
  new (): KeyPair;
  generate(): KeyPair;
  fromPrivateHex(hex: string): KeyPair;
  derivePublicHex(hex: string): string;
}

export interface Operation {
  type: string;
  signerId: string;
  nodeId: string;
  payload: Buffer | string | undefined;
  lamportTime: number;
  /** Append a resource name to the op (capacity 8). */
  addResource(name: string): this;
  /**
   * Write-domains v1: set the sovereign chain prefix (item_seq, prev digest
   * as 64 hex chars) at prefixIndex — parallel to the op's sovereign
   * resources in declaration order. Signed (format v4) and wire-carried
   * (op format v6).
   */
  setSovereignPrefix(prefixIndex: number, seq: number, digestHex: string): this;
  /**
   * Recipe 9 (lock protocol): set the per-slot required_state at slotIndex —
   * the executor refuses the op with protocol_violation unless every named
   * resource is in exactly that state before anything moves. Slots are
   * created 'idle' by addResource. Signed (format v4) — set BEFORE signing.
   * Chainable.
   */
  setRequiredState(slotIndex: number, state: ProtocolStateWord): this;
  /** The per-slot next_state (the state the driver says the op leaves the
   * resource in). Signed — set BEFORE signing. Chainable. */
  setNextState(slotIndex: number, state: ProtocolStateWord): this;
  /**
   * Recipe 9 (lock protocol): append one lock claim — the resource name plus
   * the 32-byte bearer token the op claims to hold (getLockState's
   * lockTokenHex). The executor verifies presented claims against the item's
   * live lock token; a forged claim is refused lock_token_mismatch BEFORE
   * any effect. tokenHex: 64 hex chars. Signed — set BEFORE signing.
   * Chainable.
   */
  addLockClaim(resource: string, tokenHex: string): this;
  /**
   * Recipe 12 (attestation bridge): attach one parent-signed attestation to
   * the op — the credential an executor `@parent/` endorsement policy
   * resolves against (_verify_parent_endorsements, src/StateMachine/
   * state_machine.c). Parse the fields out of lineageAttest's wire image
   * (canonical body: format_version + string16 parent/child/user/attributes
   * + u64le not_before/expires_at/parent_key_version + 64-byte signature).
   * The executor re-verifies everything during authorization (chain TIP,
   * ids, window, exact coverage) — every bad field fails closed
   * ('unauthorized'). signatureHex must be 128 hex chars
   * (64 bytes = CRABS_SIG_SIZE) or the attach refuses loudly. Attestations
   * ride the op WIRE (format v5+) but are NOT part of the canonical signing
   * form. Set BEFORE signing. Chainable.
   */
  // Phase 3b wire note: the wire may now carry v3 scheme-tagged
  // attestations (P-384/ML-DSA signatures), but attach stays secp-exact —
  // a signature_len != 64 refuses with the typed error. PQ attestation
  // attach is a follow-on binding-parity task (still deferred after Phase 3b).
  addAttestation(attestation: AttestationFields): this;
  /** Wire bytes of the op as currently staged (sign first, then serialize). */
  serialize(): Buffer;
  /**
   * Op format version this op carries. Fresh ops report the build's
   * wireVersions.op; deserialized ops report the version declared on the
   * wire.
   */
  getWireVersion(): number;
  sign(keyPair: KeyPair): this;
  signWithPrivateKey(privateKeyHex: string): this;
}

export interface OperationStatic {
  new (type: string): Operation;
  /**
   * Parse a wire image (any Operation.serialize() output, from either
   * binding) into an op object. The wrapper adopts the CRABS
   * `crabs_deserialize_operation` result (Serialization/serialization.h:102)
   * directly: type/signerId/nodeId/resources/payload/signature/uuid ride the
   * wire, `getWireVersion()` reports the version declared on the image, and
   * re-serializing is byte-identical. A malformed image refuses loudly
   * (never a silent empty op); the adopted op signs, executes and schedules
   * exactly like a locally-created one — this is the transport surface the
   * cross-machine op flows (report equivocation, attestation carriers, the
   * raft pipeline's persisted ops) consume. The deserialized op keeps the
   * SIGNATURE it carried; it is NOT re-signed at the door.
   */
  deserialize(wire: Buffer): Operation;
}

/** Pagination options for getSetElements (Node and the wasm HandlerState). */
export interface GetSetElementsOptions {
  /** 0-based start index into the sorted distinct-element list. Default 0. */
  offset?: number;
  /** Page size, integer in [1, 256]. Default 256. Anything larger throws. */
  limit?: number;
}

export interface UserInfo {
  userId: string;
  publicKeyHex: string;
  keyVersion: number;
  status: 'active' | 'suspended' | 'revoked' | 'unknown';
  attributes: Array<{
    value: string;
    verifiedBy: string;
    temporary: boolean;
    expiresAt?: number;
  }>;
}

/**
 * One keyring entry (a C `user_key_t`, attribute_machine.h:62-76) mirrored
 * from the user's linked key list — index 0 is the MOST RECENTLY registered
 * key (list-prepend order inside user_key_register).
 */
export interface UserKeyInfo {
  keyId: string;
  /** sig_scheme.h id (1 = ECDSA_SECP256K1). */
  schemeId: number;
  /** key_status_e word (attribute_machine.h:48-53). */
  status: 'active' | 'suspended' | 'revoked' | 'expired' | 'unknown';
  /** '' when the key was registered without a label. */
  label: string;
  /** '' unless the key was minted by rotateKey. */
  predecessorKeyId: string;
  /** The key's declared public bytes, hex. */
  publicKeyHex: string;
}

/**
 * Keyring rotation material (parity-fill P2). Shape follows the C rotate
 * signature exactly (user_key_rotate — attribute_machine.h:221): (old, new,
 * scheme, pk bytes, label). Nothing is auto-generated — the caller owns the
 * new key material; the old key is left in the state it had (it must be
 * ACTIVE) and reads back 'revoked' after the rotation.
 */
export interface RotateKeyOptions {
  /** sig_scheme.h word or raw id; defaults to 'ecdsa_secp256k1'. */
  scheme?: string | number;
  /** REQUIRED — the new key's public bytes, hex (even-length, ≤ 2048 bytes). */
  publicKeyHex: string;
  label?: string;
}

/**
 * Keyring registration material (phase-3a Task 5, user_key_register):
 * scheme-aware from the start, so nothing here pins the legacy fixed-33
 * shape.
 */
export interface RegisterKeyOptions {
  /** DispatchScheme name-or-id; default 'ecdsa-secp256k1'. */
  scheme?: string | number;
  /** REQUIRED — the key's public bytes, hex (registry-exact per scheme). */
  publicKeyHex: string;
  label?: string;
}

/** The v20 identity readback (Node.getUserIdentity). */
export interface UserIdentity {
  /** The served scheme NAME, or the raw signature_scheme_e id when
   *  unserved by the Task-1 map (SCHEME_UNSPECIFIED = 0 = absent). */
  scheme: string | number;
  /** signature_scheme_e id (1 = ECDSA_SECP256K1, 0 = absent). */
  schemeId: number;
  /** The identity key bytes, hex ('' = absent). */
  publicKeyHex: string;
}

/**
 * The LEGACY mint export (Phase 3b): the wrapper's own mint-time secp256k1
 * pair — created once at Node construction, unchanged by setNodeKey re-keys.
 * NOTHING signs with it anymore (the identity-gated seams sign the
 * machine's INSTALLED identity, phase-3b Task 5b); it remains the adopted-
 * child seam gate (a borrowed wrapper has none and refuses) and the legacy
 * export shape. After a PQ re-key the exported pair no longer matches the
 * live identity.
 */
export interface NodeKey {
  publicKeyHex: string;
  privateKeyHex: string;
}

// ============================================================
// Lineage (v1.7: machines mint machines)
// ============================================================

/** Trust mode for a spawned child: string word or the wire number. */
export type TrustMode =
  | 'shared_root' | 'shared'
  | 'delegated_copy' | 'delegated'
  | 'sovereign'
  | number;

/**
 * A serializable machine definition a parent instantiates via
 * Node.lineageSpawn (or ships between processes as a __spawn_machine__
 * op payload). JS owns the blueprint; release it with destroy().
 */
export interface Blueprint {
  /**
   * Append a replicated data item to the child's definition. With an
   * options object the item carries a write-domains v1 declaration at MINT
   * time (blueprint_add_item_with_domain, lineage.h:147): a SOVEREIGN item
   * requires its writer id and stays v1-restricted to COUNTER/REGISTER
   * (type_mismatch otherwise); a writer on any other domain refuses
   * invalid_param. Without options the plain FREE-MERGE append runs.
   */
  addItem(name: string, dataType: string | number, crdtType: string | number,
          opts?: { domain?: 'free' | 'sovereign' | 'group'; writer?: string }): void;
  /**
   * Author a dedup spec INTO the spawned child's registry
   * (blueprint_add_op_type_def, lineage.h:157 → state_register_op_type_def
   * at spawn): recipe-2 semantics without the child ever running
   * defineOperationType itself. Same shape/refusal discipline as
   * Node.defineOperationType (the 'custom' shape is C-native only).
   */
  addOpType(opType: string, spec: {
    dedup: 'per-user' | 'global' | 'none';
    trackerPath?: string;
    flagPath?: string;
    rejectionMessage?: string;
  }): void;
  /** Append an authorization policy: operation type + condition expression. */
  addPolicy(operation: string, expression: string): void;
  /** Recompute the blueprint's SHA-256 over its canonical body. */
  stampHash(): void;
  /** Wire image: u32le length + canonical body + 32-byte blueprint hash. */
  serialize(): Buffer;
  /** Release the underlying C blueprint. */
  destroy(): void;
}

export interface BlueprintStatic {
  new (childId: string, trustMode: TrustMode, bootstrapAdmin: string, ttlMs: number): Blueprint;
  new (wire: Buffer): Blueprint;
  create(childId: string, trustMode: TrustMode, bootstrapAdmin: string, ttlMs: number): Blueprint;
  /** Parse a wire image; verifies the embedded hash + structural validation. */
  deserialize(wire: Buffer): Blueprint;
}

/** One entry of the parent's (borrowed) child manifest view. */
export interface ChildManifestEntry {
  childId: string;
  mode: 'shared_root' | 'delegated_copy' | 'sovereign' | 'unknown';
  status: 'active' | 'dissolved' | 'withdrawn' | 'attestation_revoked' | 'unknown';
  spawnedAtMs: number;
  attestationTtlMs: number;
}

export interface HLC {
  seconds: number;
  nanos: number;
  logicalCounter: number;
  nodeId: string;
  formatted: string;
}
/* getHLC semantics (parity-fill P10 alignment): the readback above is a
   READ-ONLY watermark — the machine's last-issued timestamp, identical
   across consecutive reads. The clock advances only when an op executes
   (every sign/execute path issues crabs_hlc_next). crabs-wasm's getHLC
   shares this shape and these semantics verbatim (CrabsHLC). */

/** Write-domains v1 item options for Node.defineItem. */
export interface DefineItemOptions {
  /** Write domain declared at mint; immutable on a live item in v1. */
  domain?: 'free' | 'sovereign' | 'group';
  /** Required for 'sovereign': the item's single-writer user id. */
  writer?: string;
  /** 'group' only; must match the moduleId of the attached raft module. */
  orderingModule?: number;
}

export interface TriggerConfig {
  triggerId: string;
  condition: string;
  description?: string;
  effectType: 'issue_attribute' | 'change_policy';
  cooldownMs?: number;
  oneShot?: boolean;
  // For issue_attribute:
  issueAttribute?: string;
  targetRole?: string;
  attributeValue?: string;
  durationMs?: number;
  // For change_policy:
  policyOperation?: string;
  policyExpression?: string;
}

/**
 * Options for Node.defineOperationType — a machine-enforced DedupSpec
 * registered for a user-defined operation type (v1.4 §7). The executor
 * resolves the spec for every later op of that type; a registered spec wins
 * over anything the op carries on the wire.
 */
export interface DefineOperationTypeOptions {
  /**
   * 'per-user': one op per signer, tracked in the ONE_SHOT_SET item named
   * by trackerPath (created with addOneShotSet; the executor validates the
   * tracker exists before any handler runs).
   * 'global': the op can execute once, ever — the ONE_SHOT_FLAG item named
   * by flagPath (created with addOneShotFlag) is set by the first run and
   * refuses every later run.
   * 'none': removes a previously defined guard for the type (the registry
   * entry is replaced in place) and seals it against op-carried specs.
   */
  dedup: 'per-user' | 'global' | 'none';
  /** 'per-user' only: the ONE_SHOT_SET once-record item name. */
  trackerPath?: string;
  /** 'global' only: the ONE_SHOT_FLAG once-record item name. */
  flagPath?: string;
  /**
   * Stored metadata on the spec (serialized with it, surfaced by tooling).
   * The refusal itself always surfaces as the machine's dedup domain error
   * ('already_performed' for per-user, 'already_executed' for global).
   */
  rejectionMessage?: string;
}

export interface NodeOptions {
  ordering?: 'hlc' | 'lamport';
  /** Bounded-skew replay fix (wasm parity): maxSkewMs must be a safe
   *  non-negative integer; 0 keeps the C default (5000ms) — it is NOT
   *  "unbounded". replayPolicy 'reject' (default) refuses a beyond-window
   *  stamp; 'clamp' accepts aged stamps through the replayOp ingest path.
   *  maxReplayAgeMs opts a clamp node into an age ceiling (0 = unbounded,
   *  the default). */
  skew?: { maxSkewMs?: number; replayPolicy?: 'reject' | 'clamp';
           maxReplayAgeMs?: number;
           strategy?: 'naive' | 'bounded' | 'quorum' | 'strict' | 'trusted'; };
  /** Process-local crypto selection, applied via the config setter after
   *  create (see CryptoConfigOption). PROCESS-LOCAL — re-apply after
   *  Node.deserialize: the loaded state always re-seeds the default. */
  crypto?: CryptoConfigOption;
}

/**
 * Process-local crypto selection (crypto_config_t, src/Crypto/crypto_config.h)
 * applied through the machine's config setter AFTER create. PROCESS-LOCAL:
 * never serialized anywhere — after Node.deserialize the config is the C
 * default again and the host must re-apply its selection.
 * Omitted fields keep the current value (defaults seed
 * crypto_config_default()); the sig write scheme follows the identity —
 * the C setter re-pins sigWrite to the installed identity's scheme for any
 * machine that holds a node key, so a sigWrite pin only sticks on a keyless
 * machine.
 */
export interface CryptoConfigOption {
  /** What NEW key envelopes use: 'ecies-secp256k1-v3' | 'ecies-p384' |
   *  'hybrid-mlkem' | 'ecies-secp256k1-v4' (crabs_envelope_alg_e ids 0|1|2|
   *  3 — the v4 variant is enc_alg 0x00, the legacy-style secp ECIES blob
   *  inside the 0x04 frame; phase 3b Task 4). */
  envelopeWrite?: 'ecies-secp256k1-v3' | 'ecies-p384' | 'hybrid-mlkem' |
      'ecies-secp256k1-v4';
  /** u32 accept mask (crabs_envelope_accept_bit_e): bit 0 = v3-secp256k1,
   *  bit 1 = v4-secp256k1, bit 2 = p384, bit 3 = hybrid-mlkem. Reads of a
   *  cleared envelope format refuse. */
  envelopeAcceptMask?: number;
  /** What NEW content writes use: 'abe-only' | 'dual-split-sealed'
   *  (crabs_content_alg_e ids 0|1). */
  contentWrite?: 'abe-only' | 'dual-split-sealed';
  /** u32 accept mask (crabs_content_accept_bit_e): bit 0 = ABE-only,
   *  bit 1 = dual-split-sealed. */
  contentAcceptMask?: number;
  /** Scheme name for NEW sig material: 'ecdsa-secp256k1' | 'ecdsa-p384' |
   *  'mldsa65' (wire ids 0x01 | 0x0E | 0x09, signature_scheme_e). */
  sigWrite?: 'ecdsa-secp256k1' | 'ecdsa-p384' | 'mldsa65';
  /** u32 accept mask (crabs_sig_accept_bit_e): bit 0 = secp256k1,
   *  bit 1 = p384, bit 2 = mldsa65. Ops signed with a REFUSED scheme fail
   *  authorization with the same 'unauthorized' a bad signature produces
   *  (no scheme-enumeration oracle). */
  sigAcceptMask?: number;
}

export interface TimeSourceOptions {
  /** 'https' attaches the authenticated HTTPS time source; 'system' detaches (local clock). */
  mode: 'https' | 'system';
  /** https:// endpoint (max 255 chars). Omit for the default endpoint. */
  url?: string;
  /** Omitted numbers use the documented defaults (30000/1000/5000); 0 is a real override. */
  resyncMs?: number;
  timeoutMs?: number;
  maxSkewMs?: number;
}

export type TimeSourceInfo =
  | { mode: 'system' }
  | { mode: 'https'; url: string | null; resyncMs: number;
      timeoutMs: number; maxSkewMs: number; created: boolean };

export interface CrabsChangeEvent {
  kind: 'op' | 'schedule' | 'trigger' | 'attribute' | 'spawn' | 'lineage' | 'merge';
  type: string;
  signer: string | null;
  node: string | null;
  target: string | null;
  preview: string;
  result: number;  // crabs_error_e
}

/**
 * The machine wrapper. Lifetime note (DELIBERATE divergence, not an
 * oversight — the two bindings state their ownership models in prose):
 * node wrappers OWN their machines and are garbage-collected like any JS
 * object — there is no Node.destroy() here (crabs-wasm's `Node.destroy()`
 * is its borrow-lifetime counterpart, and its rootIds convenience differs
 * in `getOTTree` the same way). The custom-handler surface
 * (`registerHandlerJs`/`HandlerState`) is likewise wasm-only BY DESIGN —
 * node recipes drive state directly through this typed read/mutation
 * surface. Everything else is mirrored binding-to-binding (the honest-noise
 * divergences — pagination, byte registers, BigInt registers,
 * evaluateTriggers, Operation.deserialize, selfAssert/verifyIdentity,
 * getHLC — were closed in the parity-fill alignment).
 */
export interface Node {
  registerUser(userId: string, publicKeyHex: string, initialAttrs?: string): void;
  /**
   * Scheme-generic user registration (attribute_machine_register_user_ex,
   * phase-3a Task 5). The key installs into the user's KEYRING as their
   * bootstrap DEFAULT key (id "bootstrap"); for 'ecdsa-secp256k1' the
   * legacy [33] slot is ALSO filled, but an ex-registered user must sign
   * ops through signEx (key_id + scheme) — the legacy op path refuses once
   * a keyring exists (R8-C-2, fail-closed). Non-secp identities leave the
   * legacy slot zero-filled: their only wire identity is the keyring.
   * `scheme` follows the DispatchScheme name-or-id convention; the exact
   * key length is pre-gated from the registry, and every deeper validation
   * (exact size, dispatch validator, privileged-attribute gate,
   * cross-identity exclusivity) is the C surface's own and surfaces typed.
   */
  registerUserEx(userId: string, publicKeyHex: string, scheme: DispatchScheme,
                 initialAttrs?: string): void;
  grantRole(targetUser: string, role: string, value: string, signerId: string): void;
  selfAssert(attribute: string, value: string, signerId: string): void;
  verifyIdentity(targetUser: string, attribute: string, value: string, signerId: string): void;
  revokeUser(userId: string, signerId?: string): void;
  /**
   * Admin demotion (parity-fill P3): strip ONE role attribute (attribute
   * NAME match, no value — the C signature is (targetUser, role, signer)).
   * Works on suspended/REVOKED targets by design (audit R4-4 — the
   * decommission path); ADMIN-GATED: the signer must be an ACTIVE user
   * holding role:admin (unauthorized / user_suspended refusals otherwise).
   * signerId defaults to the node's bootstrap admin id (the revokeUser
   * convention). Bumps the target's keyVersion readback.
   */
  revokeRole(targetUser: string, role: string, signerId?: string): void;
  /**
   * Suspend a user (parity-fill P3, admin-gated). Recoverable — a REVOKED
   * user refuses (revocation is terminal, audit R8-C-4); bumps the user's
   * keyVersion (the suspension kills the stamps made before it) and the
   * suspended signer fails every authorization gate after it.
   */
  suspendUser(userId: string, signerId?: string): void;
  /**
   * Reactivate a SUSPENDED user (parity-fill P3, admin-gated) — the
   * key-compromise recovery path. ACTIVE/REVOKED targets refuse
   * (invalid_param: revocation is terminal). Bumps keyVersion again
   * (R8-A-5), so ops stamped pre-suspension replay into key_stale.
   */
  activateUser(userId: string, signerId?: string): void;
  /**
   * Keyring lifecycle (parity-fill P2): suspend/activate/rotate the named
   * key of the RESOLVED user. The C primitives are user_t-scoped and carry
   * NO signer gate by design — the wire ops (__suspend_key__ / ...)
   * own the policy story; these run through the module's own authority.
   * suspend/activate bump the user's keyVersion readback (the R7-04
   * staleness anchor: ops stamped pre-bump refuse with key_stale).
   */
  // Keyring-direct helpers carry NO signer gate and emit NO change event
  // (only user key_version moves) — unlike the __suspend_key__ wire ops, they
  // leave no op-log trail; replicas observe the change only via state sync.
  suspendKey(userId: string, keyId: string): void;
  activateKey(userId: string, keyId: string): void;
  rotateKey(userId: string, oldKeyId: string, newKeyId: string,
            opts: RotateKeyOptions): void;
  /**
   * Register a NEW keyring key (user_key_register, v1.3 Amendment 3 §4.1;
   * phase-3a Task 5). Scheme-aware from the start: opts.scheme follows the
   * DispatchScheme convention (default 'ecdsa-secp256k1') and
   * opts.publicKeyHex is REQUIRED — mirrors rotateKey, the C register signs
   * no auto-generated material. The first keyring key becomes the user's
   * default; the exact key length is pre-gated from the registry.
   */
  registerKey(userId: string, keyId: string, opts: RegisterKeyOptions): void;
  /** Readback: the user's keyring (see UserKeyInfo). Unknown users refuse. */
  listKeys(userId: string): UserKeyInfo[];
  /** Readback: the user's default key id ('' when the user has none). */
  getDefaultKey(userId: string): string;
  /**
   * The v20 identity readback (phase-3a Task 5): the SAME identity the v20
   * user-slot wire form encodes (a non-zero legacy [33] slot = the
   * ECDSA_SECP256K1 identity; a zeroed slot = absent on the slot wire) PLUS
   * the keyring DEFAULT key identity ex-registered users carry. Resolution:
   * non-zero legacy slot → scheme 'ecdsa-secp256k1' + the 33 slot bytes;
   * keyring default key → that key's scheme + bytes; neither →
   * SCHEME_UNSPECIFIED (schemeId 0) + '' (no identity now). Unknown users
   * return undefined (the getUser convention).
   */
  getUserIdentity(userId: string): UserIdentity | undefined;
  // ============================================================
  // v20 node identity surfaces (phase-3a Task 6) — the machine's OWN
  // identity block (what it signs with: snapshot trailers, lineage
  // attestations). Custody rules:
  //   - the SECRET half never leaves the C state through these accessors —
  //     no nodeSecretKey(). The export-at-creation path is the legacy
  //     getNodeKey()'s wrapper-minted secp256k1 pair; PQ material is minted
  //     host-side (Dispatch.keygen), held out-of-band, injected via
  //     setNodeKey;
  //   - identity bytes NEVER travel on the snapshot wire (v20 rule) —
  //     deserialize keeps only the in-process continuity identity, and its
  //     {dropNodeKey} option drops even that (see deserialize).
  // Reads are FAIL-OPEN (null on a keyless machine); the fail-closed
  // behavior lives on the signing surfaces (serialize({signed: true}) and
  // every identity-gated C seam refuse on a keyless machine).
  // ============================================================
  /** Whether the machine carries a usable identity (installed AND both
   *  registry-exact halves readable through the state_node_* accessors). */
  nodeKeyValid(): boolean;
  /**
   * The identity's scheme: the served registry NAME
   * ('ecdsa-secp256k1'|'ecdsa-p384'|'mldsa65') or the raw
   * signature_scheme_e id for unserved ids (the name-or-id convention,
   * getUserIdentity's mapping). null when the machine carries no identity.
   */
  nodeScheme(): DispatchScheme | null;
  /** The identity's PUBLIC key, variable-length hex. null when keyless. */
  nodePublicKey(): string | null;
  /**
   * Install / replace the machine's identity (state_set_node_key_ex).
   * BOTH hex blobs are required — the native validator checks the PAIR
   * (a pk derivable from the sk stays the caller's prerogative and never
   * weakens the validation); `scheme` follows the DispatchScheme name-or-id
   * convention, and the exact registry key lengths are pre-gated here
   * BEFORE staging (the decoded secret bytes and their hex source are
   * cleansed on every path). Every deeper check (scheme served, dispatch
   * validator on the public half, deep-copy install) is the C surface's
   * own. Success re-pins the crypto config's sig write scheme to the
   * installed identity (the identity-derived contract), and — Phase 3b
   * Task 5b — RE-KEYS the bootstrap admin's registered capability to the
   * installed identity (the register_user H-1 bootstrap-admin exception:
   * for the admin those are the same key by design). A keyring-less secp
   * admin keeps the fixed-slot registration (no keyring, legacy unstamped
   * ops still verify); any other install puts the identity in the admin's
   * 'bootstrap' keyring key (created or updated in place). Note: a node
   * identity key still cannot double as an ORDINARY user keyring key (C's
   * Audit H-1 exclusivity) — register users with their OWN keys.
   */
  setNodeKey(scheme: DispatchScheme, secretKeyHex: string,
             publicKeyHex: string): void;
  // IDENTITY-GATED SEAMS (Phase 3b): createTrigger, the OT appliers
  // (otInsertText/otDeleteRange/otApplyStyle/otMergeSpans/otSplitSpan and
  // the ordered-set sugar, all through the internal OtOpExecute path),
  // reportEquivocation and defineOperationType sign with the machine's
  // INSTALLED node identity (scheme-tagged ops via crypto_dispatch_sign op
  // wire v7) — NOT with the wrapper's minted secp pair. The old PQ-rekey
  // fail-closed limitation is GONE: after setNodeKey re-keys the machine to
  // 'ecdsa-p384' or 'mldsa65', these seams sign AND execute (the executor's
  // scheme-gated verify accepts the stamped op). Byte-compat: on a
  // keyring-less secp256k1 mint the seams keep the pre-v7 legacy shape
  // (unstamped sig_scheme + 64-byte r||s block) — byte-identical signing
  // serialization to the pre-Phase-3b seams. setNodeKey completes the
  // re-key by re-keying the bootstrap admin's registered capability (the
  // register_user H-1 exception: for the bootstrap admin those are the same
  // key by design), so the admin id's registry always verifies these ops.
  // Note: on a machine whose admin now carries a keyring (any PQ re-key,
  // or an explicit keyring registration), the seams scheme-stamp ops and
  // the admin can no longer authorize UNSTAMPED legacy ops (the C R7-04
  // rule). Borrowed (spawned) child wrappers still refuse: no minted key,
  // no signing seams.
  /** Subscribe to state-change events ('change' only). Returns an off() function. */
  on(eventName: 'change', listener: (event: CrabsChangeEvent) => void): () => void;
  getUser(userId: string): UserInfo | undefined;
  getNodeKey(): NodeKey;
  /**
   * Packed crypto_config_t readback — 15-byte Buffer, LITTLE-ENDIAN masks
   * (byte-exact layout of _crypto_config_pack, crabs_node.cc / the C
   * wasm_helpers.c layout comment):
   *   [0] u8 envelope_write, [1..4] u32le envelope_accept_mask,
   *   [5] u8 content_write,  [6..9] u32le content_accept_mask,
   *   [10] u8 sig_write_scheme, [11..14] u32le sig_accept_mask.
   * PROCESS-LOCAL: never serialized — after Node.deserialize this returns
   * the C default (crypto_config_default()) and the host must re-apply its
   * selection via setCryptoConfig or the create-time { crypto } option.
   */
  getCryptoConfig(): Buffer;
  /**
   * Replace the crypto config with a packed 15-byte Buffer (exactly the
   * layout getCryptoConfig returns — WHOLESALE, not merged).
   * Once the machine holds an installed node identity, the C setter
   * re-pins sig_write_scheme (field [10]) to that identity's scheme —
   * config may not demand a scheme the key cannot wield.
   */
  setCryptoConfig(packed: Buffer): void;

  // Data items
  addCounter(name: string): void;
  addPNCounter(name: string): void;
  addORSet(name: string): void;
  addOneShotSet(name: string): void;
  addOneShotFlag(name: string): void;
  addRegister(name: string, initialValue?: number): void;
  /**
   * Recipe 9: mint a lock-capable RESOURCE item ("PN-Counter + lock"). The
   * value is a raw int64 balance (dedup mutations, the lock snapshot and
   * destroy all take the raw path for RESOURCE); `initial` seeds it. Pair
   * with getLockState / Operation.setRequiredState + addLockClaim to drive
   * the lock ceremony from JS.
   */
  addResource(name: string, initial?: number): void;
  /**
   * Raw int64 readback of the RESOURCE balance (previously machine-read
   * only). Undefined for an unknown name (getCounter's convention);
   * type_mismatch for anything that is not a RESOURCE item. Unlike the wasm
   * binding's HandlerState.getResource (which throws on failure), this one
   * signals a missing name by returning undefined. Balances beyond ±2^53
   * lose precision through Number.
   */
  getResource(name: string): number | undefined;
  /**
   * Recipe 9: LIVE lock state of a RESOURCE item — the driver reads the
   * bearer token here and claims it into the next op's addLockClaim BEFORE
   * signing. Lock state is runtime only — never serialized (and never
   * part of the chain digest).
   */
  getLockState(name: string): LockStateView;
  /**
   * Recipe 9: attach a replay-protection manager to the machine's state
   * (src/TxManager/tx_manager.h). 'memory' records committed op uuids — the
   * executor's signature-verified step 3b refuses a duplicate submission
   * with already_executed; 'none' is the accept-everything hook
   * (crabs_tx_manager_none). With NO manager attached, the ordering-
   * monotonicity backstop still rejects a replayed op, including after a
   * restart. Runtime only — never serialized; attach again after a state
   * round trip. Replacing an attached manager destroys the previous one;
   * the machine's own teardown destroys whatever remains attached
   * (attribute_machine_destroy — the binding does not double-manage it).
   */
  attachTxManager(kind: 'memory' | 'none'): void;
  /**
   * Write-domains v1: item creation with an explicit write-domain
   * declaration. v1 supports 'counter'/'register' (the SOVEREIGN-legal
   * types; other shapes keep their dedicated add* methods).
   */
  defineItem(name: string, dataType: string | number,
             crdtType: string | number, options?: DefineItemOptions): void;
  /**
   * Write-domains v1: the live chain head of a SOVEREIGN item — what the
   * writer's next op must claim in its signed prefix. digestHex is the
   * FULL 32-byte digest as 64 hex chars. Throws resource_not_found for an
   * unknown item.
   */
  itemChainHead(name: string): { seq: number; digestHex: string };
  /**
   * Write-domains v1: file a __report_equivocation__ op against the
   * SOVEREIGN item `itemName`, carrying two serialized writer ops as the
   * evidence pair. Submitted through the node's sign path (admin signer,
   * node key). On success the writer is quarantined on the item; failures
   * throw typed crabs errors and set nothing.
   */
  reportEquivocation(itemName: string, opABytes: Buffer, opBBytes: Buffer): void;

  // Queries
  getCounter(name: string): number | undefined;
  getPNCounter(name: string): number | undefined;
  getRegister(name: string): number | undefined;
  /**
   * Integer-only: a register carries an int64. Numbers must be integers
   * within ±Number.MAX_SAFE_INTEGER; for the full int64 range pass a
   * BigInt (accepted on BOTH bindings since the parity-fill alignment —
   * the exact int64 is stored, getRegister renders it as a number).
   * Fractional values are rejected — encode scaled units instead
   * (e.g. store 12.5% as 125 per-mille).
   */
  setRegister(name: string, value: number | bigint, nodeId?: string): void;
  /**
   * Store arbitrary bytes as a register payload — the byte-exact inverse
   * of getRegisterBytes (an opaque payload beside the integer register
   * API). LWW bookkeeping is the same as setRegister (timestamp = the
   * state's next version, state version advances). Typed refusals mirror
   * the wasm export exactly: an unknown name OR a non-register item is
   * `resource_not_found` on the write path, and a payload over UINT32_MAX
   * bytes refuses rather than truncating the recorded length.
   */
  setRegisterBytes(name: string, bytes: Buffer, nodeId?: string): void;
  /**
   * Raw bytes of an LWW register — the byte-exact inverse of
   * setRegisterBytes. Empty register → an empty Buffer. Known name that is
   * not a register · type_mismatch; unknown name · resource_not_found.
   * A register payload shorter than an int64 is INVISIBLE to getRegister
   * (the integer view only reports a full int64 payload) — byte registers
   * are opaque by design.
   */
  getRegisterBytes(name: string): Buffer;
  setContains(name: string, element: string): boolean;
  /**
   * Distinct visible element count of an OR-set / one-shot set (alive
   * after tombstones, deduped at the element level). 0 for an unknown name
   * or a non-set item. Pair with getSetElements for pagination math.
   */
  getSetSize(name: string): number;
  /**
   * Bounded enumerator: a page of DISTINCT LIVE elements sorted ascending
   * by byte-wise strcmp (OR-set insertion order is not stable across
   * replicas; the sort is). Hard cap 256 per call — larger limits throw;
   * use getSetSize + successive offsets to paginate bigger sets. Each call
   * is an independent point-in-time snapshot, not a cursor — if elements
   * are added/removed between page calls, offsets shift (re-read
   * getSetSize when paginating a set that may be changing). Unknown name ·
   * resource_not_found, non-set item · type_mismatch.
   */
  getSetElements(name: string, options?: GetSetElementsOptions): string[];
  /**
   * LIVE tags of `element` of an OR-set, sorted ascending (pair semantics
   * post-Task-1: one element may be carried by several tags — all live
   * ones read back). Unknown name · resource_not_found, a one-shot set (an
   * element list with no tag axis) or any other non-OR-set ·
   * type_mismatch, an element with no live tags · [].
   */
  getSetTags(name: string, element: string): string[];

  // Direct counter operations (for setup/testing)
  incrementCounter(name: string, delta?: number, nodeId?: string): void;
  incrementPNCounter(name: string, delta?: number, nodeId?: string): void;
  decrementPNCounter(name: string, delta?: number, nodeId?: string): void;

  // Direct set operations (for setup/testing)
  setAdd(name: string, element: string, tag?: string): void;
  setRemove(name: string, element: string): void;
  flagSet(name: string, setBy: string, setAt?: number): void;
  flagValue(name: string): boolean;

  // ============================================================
  // Ordered set (OT_ORDERED_SET, v1.5 §5 — recipe 8)
  // ============================================================
  /**
   * Create an OT ordered-set item (data type 0x10) on this machine. The
   * item carries its own op log + transform matrix; apply ops with
   * orderedInsert/orderedDelete/orderedMove/orderedSwap, read it back with
   * getOrderedSet.
   */
  addOrderedSet(name: string): void;
  /**
   * Visible elements of the ordered set in materialized order (tombstones
   * skipped), each element's payload value decoded as UTF-8. Throws
   * resource_not_found for an unknown or non-ordered-set name.
   */
  getOrderedSet(name: string): { elements: string[] };
  /**
   * Apply ONE ordered-set op through the machine executor, signed with the
   * node key under this machine's admin (the reportEquivocation idiom —
   * install the op type's policy first:
   * setPolicy('__execute_ot__', 'role:admin')).
   *
   * options.id is required: { node, seq, ts? } is the op's OT identity —
   * replaying the SAME id (and the same payload/position) is a silent no-op.
   * options.deps (optional, max 16) is the causal context the ISSUER had at
   * issue time; cross-replica replays need it or the transform treats the
   * replica's prior ops as concurrent and shifts positions.
   */
  orderedInsert(name: string, element: string, position: number,
                options: OrderedSetApplyOptions): void;
  /** Tombstone the element at `position` (deletes travel like any other op). */
  orderedDelete(name: string, position: number,
                options: OrderedSetApplyOptions): void;
  /** Move the element at `fromPosition` to `toPosition`. */
  orderedMove(name: string, fromPosition: number, toPosition: number,
              options: OrderedSetApplyOptions): void;
  /**
   * Exchange the VALUES of the two positions' elements in place — a local
   * value exchange, not a placement op (recipe 8's caveat).
   */
  orderedSwap(name: string, positionA: number, positionB: number,
              options: OrderedSetApplyOptions): void;

  // ============================================================
  // OT document (OT_DOCUMENT, v1.5 §6) + OT tree (v1.5 §7) — parity-fill P6
  //
  // PRESENT maturity, EXPLICITLY UNBLESSED — the recipe-8b boundary bars
  // re-verified against the current tree (see the facts below):
  //
  // - MERGE: there is NO merge function for documents and NO dispatch for
  //   trees — crdt_merge.c holds every OT_DOCUMENT/OT_TREE item on a
  //   mergeState fresh arrival (__merge_held__,
  //   CRABS_ERR_TYPE_MISMATCH 0x3004) and silently no-ops a same-name
  //   merge. Held-on-merge IS this type's honest merge status; the tree's
  //   crabs_ot_tree_merge (src/OT/ot_tree.c:583) exists but is not wired
  //   into any merge state flow.
  // - TIE-BREAK: the priority GENERATOR (crabs_ot_data_item_next_priority,
  //   src/OT/ot_types.c:200) has no production caller — ops composed here
  //   carry priority 0, so concurrent-same-position inserts resolve through
  //   the transform's (node_id, seq) total order (ot_transform.c:57-85),
  //   which is deterministic but is NOT the named priority mechanism.
  // - BENCHMARK: none. The O(N) transform/per-op cost of document-style
  //   concurrency is a design-table claim, unmeasured.
  //
  // => implemented, unbenchmarked. Do not build rich text on this until a
  //    benchmark exists (recipe 8's rich-text boundary note).
  // ============================================================
  /**
   * Create an OT document item (data type 0x11) on this machine. The item
   * carries its own op log + transform matrix; apply ops with
   * otInsertText/otDeleteRange/otApplyStyle/otMergeSpans/otSplitSpan (or
   * the generic otDocumentApply), read it back with getOTDocument.
   */
  addOTDocument(name: string): void;
  /**
   * Readback of one OT document: `text` — the visible characters in
   * document order concatenated; `spans` — one record per VISIBLE span
   * (tombstones skipped), each { text, styles: [{name, value}, ...] };
   * `charCount` — the live visible character count (a BYTE count in C).
   * Throws resource_not_found for an unknown or non-document name.
   */
  getOTDocument(name: string):
    { text: string;
      spans: { text: string; styles: { name: string; value: string }[] }[];
      charCount: number };
  /**
   * Apply ONE document op through the machine executor, signed with the
   * node key under this machine's admin (the ordered-set idiom — install
   * the op type's policy first: setPolicy('__execute_ot__', 'role:admin')).
   *
   * options.id is required ({ node, seq, ts? } — the op's OT identity; a
   * replayed same id is a silent no-op); options.deps (optional, max 16)
   * is the causal context the ISSUER had — cross-replica replays need it
   * or the transform treats the replica's prior ops as concurrent.
   *
   * The args are validated against the LIVE document before anything is
   * signed (an out-of-range offset or a boundary split is refused with
   * ot_position_bounds, never logged as a doing-nothing op).
   */
  otInsertText(name: string, position: number, text: string,
               options: OrderedSetApplyOptions): void;
  /** Delete `length` characters at `position` (a tombstoning range op). */
  otDeleteRange(name: string, position: number, length: number,
                options: OrderedSetApplyOptions): void;
  /**
   * Apply one style (style = { name: string, value?: string }, the C
   * crabs_style_t model) to `length` characters at `position`.
   */
  otApplyStyle(name: string, position: number, length: number,
               style: { name: string; value?: string },
               options: OrderedSetApplyOptions): void;
  /** Merge the two VISIBLE SPAN indexes' texts in place (b is tombstoned). */
  otMergeSpans(name: string, spanPositionA: number, spanPositionB: number,
               options: OrderedSetApplyOptions): void;
  /** Split the span crossing `position` (a mid-span character offset). */
  otSplitSpan(name: string, position: number,
              options: OrderedSetApplyOptions): void;
  /**
   * The generic document-op route: op = { kind, position, length?, text?,
   * style?, id, deps? } — kind is one of 'insertText' | 'deleteRange' |
   * 'applyStyle' | 'mergeSpans' | 'splitSpan'. The five ot* sugars above
   * are thin fronts over the same path.
   */
  otDocumentApply(name: string, op: {
    kind: 'insertText' | 'deleteRange' | 'applyStyle' |
          'mergeSpans' | 'splitSpan';
    position: number;
    length?: number;
    second?: number;
    text?: string;
    style?: { name: string; value?: string };
  } & OrderedSetApplyOptions): void;

  // ============================================================
  // OT tree (OT_TREE, v1.5 §7) — same UNBLESSED caveat as the document
  // (no merge dispatch — mergeState holds it; no tie-break generator
  // caller; no benchmark).
  // ============================================================
  /**
   * Create an OT tree item (data type 0x13) on this machine. Apply ops
   * with otInsertNode/otDeleteNode/otReparent/otReorder (or the generic
   * otTreeApply), read it back with getOTTree.
   */
  addOTTree(name: string): void;
  /**
   * Readback of one OT tree: `nodes` — every VISIBLE node in DFS order
   * (roots first, then each node's children left to right; a tombstoned
   * subtree is skipped wholesale), each { id, parentId, value, childIds }.
   * An empty parentId marks a root; the array order IS the sibling order.
   * Throws resource_not_found for an unknown or non-tree name.
   *
   * Binding difference (known, deliberate): no `rootIds` field here — the
   * wasm binding's readback returns one as a convenience. Consumers wanting
   * parity derive the same list with
   * nodes.filter((node) => node.parentId === '').map((node) => node.id).
   */
  getOTTree(name: string):
    { nodes: { id: string; parentId: string; value: string;
               childIds: string[] }[] };
  /**
   * Insert node `nodeId` under `parentId` ('' = a root node) at the child
   * ordinal `position` (0 prepends). The parent must exist and `nodeId`
   * must be NEW (an id is minted once).
   */
  otInsertNode(name: string, parentId: string, position: number,
               nodeId: string, value: string | null,
               options: OrderedSetApplyOptions): void;
  /** Delete the node (its subtree tombstones with it). */
  otDeleteNode(name: string, nodeId: string,
               options: OrderedSetApplyOptions): void;
  /**
   * Move `nodeId` under `newParentId` ('' = becomes a root) at `position`.
   * A cycle (the new parent is the node or its descendant) is refused with
   * invalid_param.
   */
  otReparent(name: string, nodeId: string, newParentId: string,
             position: number, options: OrderedSetApplyOptions): void;
  /**
   * Reorder `nodeId` to child ordinal `position` under its CURRENT parent
   * (root-level nodes can't be reordered — the C op requires a parent).
   */
  otReorder(name: string, nodeId: string, position: number,
            options: OrderedSetApplyOptions): void;
  /**
   * The generic tree-op route: op = { kind, nodeId, parentId?,
   * newParentId?, position, value?, id, deps? } — kind is one of
   * 'insertNode' | 'deleteNode' | 'reparent' | 'reorder'.
   */
  otTreeApply(name: string, op: {
    kind: 'insertNode' | 'deleteNode' | 'reparent' | 'reorder';
    nodeId: string;
    parentId?: string;
    newParentId?: string;
    position: number;
    value?: string;
  } & OrderedSetApplyOptions): void;

  // Policies & Operations
  setPolicy(opType: string, expression: string): void;
  /**
   * Registers a machine-enforced DedupSpec for a user-defined op type
   * (v1.4 §7): builds a '__define_operation_type__' op, signs it with the
   * node key under the machine's real admin identity and executes it; the
   * spec lands in the machine registry and guards every later op of that
   * type (the registry entry is replaced in place on re-definition, so
   * dedup 'none' removes a guard). Installing the define type's own policy
   * first is the caller's job (setPolicy('__define_operation_type__',
   * 'role:admin')). The 'custom' dedup shape is C-native and not
   * surfaceable from the bindings.
   */
  defineOperationType(opType: string, options: DefineOperationTypeOptions): void;
  sign(op: Operation, key: KeyPair | string): void;
  /**
   * Scheme-aware operation signing (phase-3a Task 5): the same HLC stamp +
   * key_version stamp + canonical serialize + dispatch-sign body the legacy
   * sign(op, key) drives, but `scheme` names the vtable (DispatchScheme
   * name-or-id) and `keyId` names the SIGNER'S KEYRING KEY the executing
   * machine resolves the Mode-A/B verify against
   * (crypto_verify_operation_auth_v2). secretKeyHex must be the EXACT
   * registry secret size for the scheme (64 | 96 | 8064 hex) and is
   * cleansed on every path. keyId OPTIONAL: omitted → the signer's keyring
   * DEFAULT key id is stamped instead (ex-registered users carry
   * "bootstrap"); a signer with an empty default keeps the field unset —
   * the same fail-closed verify shape the legacy path surfaces.
   *
   * MUST be used for any user whose identity is a keyring non-secp key: the
   * legacy sign(op, key) stays the fixed 32-byte secp path and the executor
   * refuses its ops the moment the signer's keyring is non-empty (R8-C-2).
   * After signing, sig_scheme + key_id are IN the signed canonical bytes —
   * they cannot be changed post-signature. (Shape divergence from the wasm
   * signEx(op, opts) surface is per-host design: the positional args mirror
   * the legacy sign(op, key) seam this binding carries.)
   */
  signEx(op: Operation, scheme: DispatchScheme, secretKeyHex: string,
         keyId?: string): this;
  execute(op: Operation): void;

  // Replay ingest (bounded-skew replay fix; wasm parity). Never throws for a
  // failed VALID op — failures return a skipped outcome so a bulk log
  // ingest can converge.
  replayOp(op: Operation): { status: 'applied' | 'pending' | 'skipped'; code?: number; message?: string };
  replayOps(operations: Operation[]): { applied: number[]; skipped: { index: number; code: number; message: string }[] };

  // Timed transactions (v1) — mirror of the wasm surface
  // (bindings/wasm/index.d.ts:501-510). The submission-time authorization
  // gate lives in the wrapper: every schedule* call runs the machine's
  // read-only validate pass (policy + signature + key version +
  // co-signatures + domain check, state_machine_validate) BEFORE queueing,
  // and throws the typed crabs error on refusal. Materialization (below)
  // deliberately skips re-authorization — the fire re-runs only the domain
  // check and the engine's guards; a failed fire is recorded as an
  // '__schedule_failed__' entry and never propagated.
  /**
   * Queue a signed op for materialization at executeAtMs (epoch ms).
   * Returns the schedule id (per-state monotonic, persists past a
   * serialize/restore round trip) as a bigint.
   */
  schedule(innerOp: Operation, executeAtMs: number): bigint;
  /**
   * Queue a recurring series: fires at startAtMs, then every intervalMs,
   * until repeatCount fires have happened (0 = infinite) or the slots pass
   * endAtMs (0 = no end), whichever comes first.
   */
  scheduleRecurring(innerOp: Operation, startAtMs: number, intervalMs: number,
                    repeatCount: number, endAtMs: number): bigint;
  /** Remove one pending schedule before it fires (resource_not_found when absent). */
  cancelSchedule(scheduleId: bigint | number): void;
  /**
   * Explicit clock poke: materialize everything due against `nowMs`
   * (epoch ms). Defaults to the wall clock — pass it explicitly in demos
   * and tests.
   */
  processSchedules(nowMs?: number): void;
  /** Per-tick ceiling on materialized scheduled occurrences (0 = unlimited). */
  setScheduleOccurrenceBudget(maxPerTick: number): void;
  scheduleOccurrenceBudget(): number;
  /** The pending queue in submission order. */
  pendingSchedules(): Array<{ id: bigint; executeAt: bigint;
                              intervalMs: bigint; repeatCount: bigint;
                              endAt: bigint; submitter: string }>;

  // Triggers
  createTrigger(config: TriggerConfig): void;
  /**
   * The explicit trigger tick (C trigger_process_all, Trigger/trigger.h:80)
   * — prune-expires-temp-attrs plus one condition pass over the machine's
   * triggers that drives every matched effect. The executor ALSO runs this
   * pass after each executed op (state_machine.c step 9), so op-driven
   * mutations tick the triggers themselves; call this when the machine's
   * state was mutated WITHOUT the op path (direct read/mutation surface
   * writes) or for deterministic ticking in tests. Returns the number of
   * triggers fired this tick; a machine clock that cannot report time
   * fails closed; a nested tick (this call inside a change hook's own
   * trigger pass) is a guarded no-op, mirroring the C reentrancy rule.
   */
  evaluateTriggers(): number;

  // ABE
  encrypt(payload: Buffer, policy: string): Buffer;
  /**
   * Derives a CP-ABE reader key from THE MACHINE'S OWN master authority:
   * whoever controls the machine can mint a key for any attribute set it
   * names — the same trust position as encrypt. The master key itself never
   * leaves the machine (no JS handle for it exists; no portable serialized
   * key in v1). attrs is the comma-separated token list the C API takes,
   * with the ':' → '_' token map applied machine-side (crypto.c:98-111) —
   * a key derived from 'role:member,role:moderator' carries the ABE words
   * role_member / role_moderator, so the seal policy must be written with
   * those same words. The returned key is JS-owned: destroy() it.
   */
  abeKeygen(attrs: string): AbeKey;
  /**
   * Opens the container encrypt() returned (u16le policy byte length +
   * policy bytes + u32le ciphertext length + ciphertext). Refuses with the
   * typed error word 'unauthorized' when the key's attributes do not satisfy
   * the container's policy — the same typed path tampering fails closed on.
   * Malformed containers refuse at the binding boundary. No portable keys:
   * `key` must be the AbeKey abeKeygen returned (a destroyed key refuses).
   */
  abeDecrypt(key: AbeKey, encrypted: Buffer): Buffer;

  // ============================================================
  // ABE key transport (parity-fill P4)
  // ============================================================
  /**
   * Re-import a reader key the AbeKey.toWire() form carries. The restore
   * runs on THIS machine's authority (crypto_abe_user_key_deserialize takes
   * mk) and refuses on a machine without one — but the CAPABILITY is the
   * wire's own: the restored key binds to its MINTING domain (pinned
   * cross-machine in test/abe.js). The wire is integrity-blind: carry it
   * authenticated or use the envelope flow.
   */
  abeKeyFromWire(wire: Buffer): AbeKey;
  /**
   * Mint a key envelope for a REGISTERED user — the refresh_key
   * materialization shape without the protocol bookkeeping: the machine's
   * authority + node IDENTITY issue a real CP-ABE key for the user's
   * CURRENT attribute set (one value per attribute NAME, the token map
   * applies), with the key ECIES-wrapped to the recipient's registered
   * CLASSICAL key (never cleartext — audit H-A). Phase 3b Task 4: the wire
   * is ALWAYS the unified v4 form and the signature rides the identity's
   * SCHEME TAG — a PQ-identity machine (ML-DSA / P-384) mints through this
   * same seam (it previously refused outright), sealed per the recipient
   * capability (33-byte secp → v4 enc_alg 0x00, 49-byte P-384 → 0x01).
   * Fail-closed gates mirrored from the refresh path: ACTIVE users only
   * (suspended → user_suspended, unknown → user_not_found), a live node
   * key, authority, and classical recipient required (a defaulted PQ key
   * refuses — PQ-recipient minting is follow-on). Mutates NOTHING.
   * options.expiresAt — epoch-ms expiry stamped into the envelope (default
   * 0 = no expiry, what refresh issues; expiry enforcement is
   * integrator-side in C). Returns the envelope wire
   * (crypto_key_envelope_serialize_v4 — the unified 0x04 form; the legacy
   * 0x03 mint wire retired in phase 3b). expiresAt accepts number or
   * BigInt (the wasm wrapper's shared shape), capped at MAX_SAFE_INTEGER.
   */
  mintKeyEnvelope(userId: string, options?: { expiresAt?: number | bigint }): Buffer;
  /**
   * Open a mintKeyEnvelope wire on the recipient side and return the
   * restored AbeKey — the C KeyEnvelope battery's flow: parse (against THIS
   * machine's authority), verify the ISSUER's scheme-tagged signature (v3
   * wires keep the frozen secp256k1 verify; v4 wires verify through _ex
   * with the envelope's own scheme byte under THIS machine's live accept
   * mask), open the ECIES blob with the recipient's private key, import
   * the recovered key.
   * Both tamper paths fail closed with the typed 'unauthorized' (wrong
   * recipient key or tampered blob → GCM tag; tampered wire → signature).
   * options.privateKeyHex — the recipient's 64-hex private key (the KeyPair
   * whose public key was registered); options.nodePublicKeyHex — the ISSUER
   * node's public key (66 hex) for out-of-machine verification (default:
   * this machine's own node key, which refuses envelopes another machine
   * issued — fail-closed). The recovered plaintext key never leaves C:
   * staging is cleansed on every path, the recipient private key bytes and
   * their hex-string copies included.
   */
  decryptKeyEnvelope(envelope: Buffer,
                     options: { privateKeyHex: string;
                                nodePublicKeyHex?: string }): AbeKey;
  /**
   * TRUST FACT — this is the machine's CROWN JEWEL: whoever holds these
   * bytes mints keys for ANY policy and decrypts EVERYTHING the authority
   * ever sealed. serializeMasterKey() emits the authority in its 'MK' wire
   * form (crypto_master_key_serialize, §11.5) for durability backup — the
   * C battery's MasterKeySerializeRoundTripPreservesAuthority: the restored
   * form is a FULL authority minting keys in the same domain. Refuses with
   * protocol_violation on a machine whose authority is merely BORROWED (a
   * SHARED_ROOT lineage child — only the OWNING machine may export the
   * 'MK' wire). Treat the return like an unencrypted private key; ship it
   * only encrypted.
   */
  serializeMasterKey(): Buffer;
  /**
   * Plant a serialized authority as THIS machine's master key
   * (masterKeyFromWire — the recovery path a sealed snapshot's MSK section
   * already runs, serialization.c:2862-2866). A fresh authority makes the
   * machine mint keys in the restored domain; the replaced (owned)
   * authority is destroyed and cleansed. Refuses: malformed wire (bad
   * magic, overrun lengths — the C battery's garbage/overrun pins) with
   * invalid_param, and a machine whose authority is merely BORROWED (a
   * delegated lineage child) with protocol_violation — never replaces a
   * borrowed authority.
   */
  masterKeyFromWire(wire: Buffer): void;

  // Serialization
  /**
   * Snapshot serialization — the C families at serialization.h:55-90:
   *   serialize()                    plain, SHA-256 checksummed;
   *   serialize({sealKey})           sealed — the MSK is AES-256-GCM-wrapped
   *                                  under `sealKey` (64 hex chars, 32 bytes;
   *                                  needs the machine's LIVE master key);
   *   serialize({signed: true})      a node-key ECDSA trailer is appended
   *                                  (needs the machine's node key);
   *   serialize({sealKey, signed})   sealed + signed (both at-rest
   *                                  guarantees in one blob).
   * Staged seal-key bytes are cleansed on every path. A snapshot blob
   * carries the FULL machine (items, log, registry) — but the bare SHA-256
   * inside it is an INTEGRITY check, not authentication: anyone who can
   * write the blob can recompute that checksum. Loading from an untrusted
   * source belongs to the signed variants (see deserialize).
   */
  serialize(options?: { sealKey?: string; signed?: boolean }): Buffer;
  /**
   * RESTORE a snapshot produced by serialize(): the wrapper's underlying
   * machine is REPLACED with the restored state — the same Node stays
   * usable (reads, writes). The previous machine is destroyed
   * when this wrapper owned it; a spawned (borrowed) child wrapper re-points
   * instead — the borrowed machine stays with its parent. Returns the
   * restore report { authorityRestored: boolean, mskSectionPresent: boolean }
   * which only means something for a SEALED blob:
   *   authorityRestored  — the sealed MSK unsealed with `sealKey`; a wrong or
   *                        missing key still loads, on the substrate-only
   *                        compatibility path, with a FRESH authority
   *                        (serialization.h:50-54) — treat authority as
   *                        unproven then;
   *   mskSectionPresent  — the blob carried the authority section at all.
   *
   * options: { sealKey?: '64-hex' } restores a sealed snapshot's master key;
   * { verify: 'node-key' } verifies a SIGNED snapshot's scheme-tagged
   * trailer with THIS machine's node identity BEFORE any parse (R7-03 — a
   * machine without a node key cannot verify; the signed blob is refused
   * rather than silently accepted unauthenticated). { dropNodeKey: true }
   * is the v20 CUSTODY-RESTART mode (phase-3a Task 6): the identity
   * continuity is skipped — the restored machine comes up KEYLESS
   * (nodeKeyValid() false, nodeScheme()/nodePublicKey() null,
   * serialize({signed: true}) refuses) and the host re-injects via
   * setNodeKey. The snapshot wire NEVER carries identity material (v20
   * rule); without the option the restore re-applies the DESTINATION
   * machine's own in-process identity (continuity — read through the v20
   * state accessors, so a PQ identity re-keyed via setNodeKey survives a
   * self-restore instead of flipping back to the mint). All three combine
   * where they make sense. Continuity: the machine's node identity
   * (skipped under {dropNodeKey}), change hook, attached time source and
   * raft module ride over from the previous machine, as do the
   * wrapper-owned ordering config and the HLC clock state (the restored
   * machine's clock CONTINUES the previous machine's HLC, so inbound-op
   * skew validation stays at the previous watermark; a borrowed previous
   * machine — whose owner wrapper also re-applies them — loses the config
   * and clock); the tx manager is runtime-only — attachTxManager again
   * after a restore.
   */
  deserialize(wire: Buffer,
              options?: { sealKey?: string; verify?: 'node-key';
                          dropNodeKey?: boolean }):
      { authorityRestored: boolean; mskSectionPresent: boolean };
  /**
   * Merge a foreign snapshot INTO this machine via crdt_merge_state — the
   * general item rules: counters max-per-node / sum-across-nodes, register
   * LWW (timestamp, then node id on tie), OR/2P-set union, one-shot
   * take-any; op logs merge by lamport time and dedupe by uuid. This
   * machine MUTATES toward the union; the source snapshot is untouched (it
   * is never attached to a machine). Throws, machine untouched, on a
   * malformed snapshot. Ordered-set items (recipe 8's merge layer) merge
   * through crabs_ot_ordered_set_merge: a fresh item is adopted whole
   * (value + op-log machinery), a same-name item merges in place (src-only
   * elements, larger placement per element, deletions win), and a refusal
   * — the same op id carrying a DIFFERENT payload (writer equivocation) —
   * leaves this machine untouched and fires one __merge_held__ change
   * event ('merge' events) with result 0xA003 (CRABS_ERR_FORK_DETECTED).
   * Other held items are NOT a failure: content the merge layer cannot
   * apply (an OT document/tree/table/ordered-map item — no merge machinery
   * yet — or any type without a dispatch) surfaces as a __merge_held__
   * change event on the machine's hook and the merge returns SUCCESS.
   */
  mergeState(wire: Buffer): void;

  // HLC
  /**
   * HLC watermark readback — the machine's LAST-issued hybrid timestamp,
   * WITHOUT advancing the clock (see the `HLC` interface note: parity-fill
   * P10 unified this with crabs-wasm — both getters are the read-only
   * watermark; the clock advances only when an op executes). Returns
   * undefined on an uninitialized clock (lamport-ordered machine). After a
   * restore the watermark CONTINUES the previous machine's HLC
   * (deserialize's Continuity note).
   */
  getHLC(): HLC | undefined;
  setTime(nowMs: number): void;
  pruneExpiredTempAttrs(): number;

  /**
   * Direct temporary-attribute issuance (Amendment 1 §7.1) — the
   * moderation-trigger effect's C call driven by hand. The grant fans out to
   * EVERY ACTIVE holder of the audience attribute NAME (options.audienceRole
   * is a NAME match — 'role', never 'role:member'), stamps
   * issued_at / expires_at from the attribute machine's clock (setTime for
   * test timelines), and bumps each holder's key_version. Refusals surface
   * typed: unauthorized for a privileged attribute name (the
   * 'role'/'admin' blocklist), invalid_param for ttl 0, an unsafe-charset
   * name, or a comma/space value.
   */
  issueTemporary(attribute: string, value: string,
                 options: { audienceRole: string; ttlMs: number }): void;

  // Authenticated time source (A10-L9 wiring, R7-01). Machine-local
  // configuration — adopted child wrappers may set it on their own machine.
  // 'https' attaches the authenticated HTTPS source; no fetch happens at
  // attach time (queries run lazily inside authenticated-time checks, and a
  // fetch failure fails closed per R7-02 — never a local-clock fallback).
  // A11-L6: the source rides the MACHINE, not the wrapper. When two Node
  // wrappers wrap the same machine (lineageSpawn / lineageResidentChild),
  // destroying EITHER wrapper detaches the machine's clock from its state —
  // teardown always clears the ops pointer it installed first, so a sibling
  // wrapper's live configuration is silently stripped (fail-closed from then
  // on). Re-apply setTimeSource on the surviving wrapper if you destroy a
  // sibling that had configured one.
  setTimeSource(options: TimeSourceOptions): void;
  getTimeSource(): TimeSourceInfo;

  // Lineage (v1.7: machines mint machines)
  /** Register the five __lineage__ op types, policies and handlers. Idempotent. */
  lineageInstall(): void;
  /**
   * Instantiate a child machine from a blueprint. The returned Node BORROWS
   * the spawned machine — this Node owns it (destroyed when the parent is
   * collected); the wrapper keeps the parent alive.
   */
  lineageSpawn(blueprint: Blueprint): Node;
  /** Borrowed view over the child manifest. */
  lineageChildren(): ChildManifestEntry[];
  /** The still-resident in-process spawned child, or null when unknown/dissolved. */
  lineageResidentChild(childId: string): Node | null;
  /**
   * Parent-signed, TTL-bounded attribute grant — returns the attestation
   * wire image (u32le length + canonical body + signature). Requires an
   * authenticated time source (setTime) and an ACTIVE manifest entry.
   */
  lineageAttest(childId: string, userId: string, attributes?: string): Buffer;
  /**
   * Off-chain dissolution proof for an already-DISSOLVED child: canonical
   * tagged tombstone body (u8 body version 0x10 + u8 LINEAGE_DISSOLVED tag +
   * string16 childId + u64le parent_key_version key-stamp) + the
   * scheme-tagged parent signature (sig_scheme + sig_len + bytes) over the
   * body — the exact bytes a __receive_dissolution__ op transports.
   * Honesty-gate refusals surface as typed errors (resource_not_found /
   * unauthorized / cryptographic_error).
   */
  lineageTombstone(childId: string): Buffer;
  /**
   * Rotate this machine's lineage parent key (lineage_key_rotate,
   * lineage.h:285) and return the signed transition record Buffer
   * (old_pk + new_pk + created_at + 64-byte ECDSA). The wrapper pairs the
   * rotation with state_set_node_key, so the machine signs its NEXT
   * transition (and new attestations) under the NEW key immediately — one
   * record serves EVERY child of this parent through
   * lineageAcceptKeyTransition (deliver to every child BEFORE the next
   * rotation: A11-L1's single-slot stash). Requires an authenticated time
   * source (setTime) for the record's created_at stamp.
   */
  lineageRotateKey(newKey: KeyPair): Buffer;
  /**
   * Child side: ingest a parent-minted transition record (the exact bytes
   * the parent's lineageRotateKey returned). Refusals surface typed:
   * invalid_param (malformed image, wrong parent_id, rollback/replay gap),
   * unauthorized (machine unbound or lineage dissolved), cryptographic_error
   * (tip or signature mismatch), already_performed (exact re-delivery of an
   * accepted record, A11-L5). Endorsement verification is TIP-only (A11-4):
   * pre-rotation attestations refuse once the chain advances.
   */
  lineageAcceptKeyTransition(record: Buffer): void;
  /**
   * Parse a parent-issued attestation wire image (lineageAttest's output or
   * any conforming transport) into the fields Operation.addAttestation
   * consumes — parse-ONLY (attestation_deserialize, lineage.h:666): no
   * verdict, verification happens at op attach/execution (a
   * SIGNATURE-tampered image parses; only malformed STRUCTURE refuses with
   * a loud 'malformed' error, never a partial parse). Stamps ride as
   * numbers (JS safe-integer range).
   *
   * Phase 3b wire note: a v3 scheme-tagged attestation (P-384/ML-DSA
   * signature) parses fine but will NOT attach — addAttestation stays
   * secp-exact (signature_len != 64 refuses, typed error); PQ attestation
   * attach is a follow-on binding-parity task (still deferred after Phase 3b).
   */
  attestationFromWire(wire: Buffer): AttestationFields;

  // ============================================================
  // Raft ordering module (GROUP_ORDERED writes)
  // ============================================================
  /** The bootstrap admin id — the machine's HLC identity and default raft node id. */
  readonly adminId: string;
  /**
   * Attach a raft ordering module to this machine's state. The reference
   * host loop (createRaftHost in index.js) wraps these surfaces with the
   * setTimeout tick loop and the user-replaceable transport/storage seams.
   * Before any attach, group-item writes fail closed (ordering_path).
   */
  attachRaft(options: { nodeId?: string; peers: string[];
                        electionMinMs?: number; electionMaxMs?: number;
                        heartbeatMs?: number; seed?: number }): this;
  /** Manual tick at an explicit time (Date.now() when omitted). Returns the crabs_error_e. */
  raftTick(nowMs?: number): number;
  /** Inject one inbound raft control blob from peerId. Returns the crabs_error_e. */
  raftDeliver(peerId: string, blob: Buffer): number;
  /** Acknowledge a persist window from raftPollPersistRequest. Returns the crabs_error_e. */
  raftPersistComplete(handle: bigint | number, ok: boolean): number;
  /**
   * Crash recovery: replay one stored persist batch into the module's
   * durable state — the host's batch record is the durable raft history
   * that survives a module/host restart whose machine blob is stale.
   * Corrupt/contradictory batches fail closed. Returns the crabs_error_e.
   */
  raftRecoverFromPersist(batch: Buffer): number;
  /**
   * Materialize committed ops through the machine's pipeline (fires
   * 'change' events, shelves ordered retries). Returns the crabs_error_e.
   */
  raftPump(nowMs?: number): number;
  /**
   * Drain outbound control blobs ({kind, to, blob}) — TRANSFERS each blob;
   * drain until empty.
   */
  raftPollOutbound(): Array<{ kind: number; to: string; blob: Buffer }>;
  /**
   * Report the outstanding persist window ({handle: bigint, blob}) — a
   * VIEW: the handle stays module-open until raftPersistComplete; the same
   * handle is re-reported while unresolved. Undefined when drained.
   */
  raftPollPersistRequest(): { handle: bigint; blob: Buffer } | undefined;
  /**
   * Raw committed-op / leadership notifications ({kind, peerId, proposalId,
   * commitIndex, opBytes?}). With the reference host's pumpNotifications:
   * false mode, hosts drain this queue themselves.
   */
  raftPollNotifications(): Array<{ kind: number; peerId: string;
                                   proposalId: number; commitIndex: number;
                                   opBytes?: Buffer }>;
  /** Point diagnostics of the attached module (null when detached). */
  raftStatus(): { nodeId: string; isLeader: boolean; term: number;
                  commitTip: number; logLength: number;
                  configChangePending: boolean; peerCount: number } | null;
  /**
   * Joint-consensus membership change (Raft §6, parity-fill P9): the leader
   * appends the C_old,new joint entry to its own config log; when committed
   * the module auto-appends C_new, and THAT entry's commit ends the
   * transition. Returns the assigned proposal_id (the config entry's log
   * index); throws on every refusal — ordering_not_leader (leader-only),
   * ordering_change_in_flight (one change at a time: an
   * appended-but-uncommitted config entry or an active joint phase blocks),
   * invalid_param (0 or >16 members, empty ids).
   */
  raftChangeMembership(members: string[]): number;
  /**
   * The ACTIVE committed config member list (the election/voting list) in
   * C config order (not sorted). Throws when no module is attached.
   */
  raftCommittedMembers(): string[];
  /**
   * The SECOND list of an active joint consensus — empty while the cluster
   * runs a plain single consensus (visible between the joint C_old,new
   * entry's commit and the automatic C_new successor's commit).
   * Throws when no module is attached.
   */
  raftJointMembers(): string[];
  /** Detach and destroy the attached module (the destructor does this too). */
  raftDetach(): void;
}

export interface NodeStatic {
  new (adminId: string, options?: NodeOptions): Node;
}

export const KeyPair: KeyPairStatic;
export const AbeKey: { new (): AbeKey };
export const KeyEnvelope: KeyEnvelopeStatic;
export const Content: ContentStatic;
export const Dispatch: DispatchStatic;
export const Operation: OperationStatic;
export const Blueprint: BlueprintStatic;
export const Node: NodeStatic;

export const TRUST_MODE: {
  SHARED_ROOT: number;
  DELEGATED_COPY: number;
  SOVEREIGN: number;
};

/** An OT op identity: (node, seq) is the dedup key, ts the issuing stamp. */
export interface OrderedSetOpId {
  /** Issuing replica's id (max 63 bytes, UTF-8). */
  node: string;
  /** Per-replica sequence number (integer >= 0). */
  seq: number;
  /** Issuing ms stamp. Optional, defaults to 0. */
  ts?: number;
}

/** Options for the ordered-set/OT op sugars (the same id/deps contract). */
export interface OrderedSetApplyOptions {
  /** Required — the op's OT identity (see Node's ordered* docs). */
  id: OrderedSetOpId;
  /**
   * Optional causal context (max 16), i.e. the op ids the issuing replica
   * had already seen when it issued this op. Required for cross-replica
   * replays; omit for locally-issued ops.
   */
  deps?: OrderedSetOpId[];
}

export const DATA_TYPE: {
  COUNTER: number;
  PN_COUNTER: number;
  SET: number;
  REGISTER: number;
  RESOURCE: number;
  ONE_SHOT_SET: number;
  ONE_SHOT_FLAG: number;
  OT_ORDERED_SET: number;
  CUSTOM: number;
};

export const CRDT_TYPE: {
  G_COUNTER: number;
  PN_COUNTER: number;
  OR_SET: number;
  LWW_REG: number;
  ONE_SHOT_SET: number;
  ONE_SHOT_FLAG: number;
  CUSTOM: number;
};

/**
 * Active wire-format versions, mirrored from the C library (no JS
 * hardcoding). Frozen at module load.
 *   state   — CRABS_SERIAL_VERSION (state wire format)
 *   op      — CRABS_OP_FORMAT_VERSION (op wire format)
 *   signing — CRABS_SIGNING_FORMAT_VERSION (signing canonical form)
 */
export const wireVersions: {
  readonly state: number;
  readonly op: number;
  readonly signing: number;
};
/**
 * Raft reference host — wraps a Node's attached raft module with the
 * setTimeout tick loop and the user-replaceable transport/storage seams
 * (mirroring bindings/wasm's RaftHost). Transport: drained control blobs go
 * anywhere; incoming blobs return through node.raftDeliver. Storage:
 * persist windows stored anywhere durable; a resolved promise acks the
 * window (persist_complete true), a rejected one marks it failed. With
 * pumpNotifications: false (raw-host mode) the committed-op queue is left
 * for the host to drain via raftPollNotifications — use it when no
 * materialization handlers are registered, otherwise every committed op
 * fails the pipeline and piles onto the retry shelf.
 */
export function createRaftHost(node: Node, options?: {
  nodeId?: string;
  peers?: string[];
  tickMs?: number;
  timers?: { electionMinMs?: number; electionMaxMs?: number; heartbeatMs?: number };
  seed?: number;
  pumpNotifications?: boolean;
}): {
  readonly nodeId: string;
  readonly peers: string[];
  setRaftTransport(fn?: (peerId: string, blob: Buffer) => void | Promise<void>): void;
  setRaftStorage(fn?: (handle: bigint, blob: Buffer) => void | Promise<void>): void;
  startRaftHost(): void;
  stopRaftHost(): void;
  raftTick(nowMs?: number): void;
  pumpInbound(peerId: string, blob: Buffer): void;
  raftPollOutbound(): Array<{ kind: number; to: string; blob: Buffer }>;
  raftPollPersistRequest(): { handle: bigint; blob: Buffer } | undefined;
  raftPersistComplete(handle: bigint | number, ok: boolean): void;
  /** Replay one stored persist batch (crash recovery); throws on refusal. */
  raftRecoverFromPersist(batch: Buffer): void;
  raftPollNotifications(): Array<{ kind: number; peerId: string;
                                   proposalId: number; commitIndex: number;
                                   opBytes?: Buffer }>;
  raftPump(nowMs?: number): void;
  /**
   * Joint-consensus membership change (Raft §6): leader-only; appends the
   * C_old,new joint entry to the module's own config log, auto-appends C_new
   * after its commit, and returns the assigned proposal_id. Throws on every
   * refusal (ordering_change_in_flight / ordering_not_leader / invalid
   * members — see Node.raftChangeMembership).
   */
  changeMembership(members: string[]): number;
  /** Joint second list of an active joint consensus; empty when plain. */
  jointMembers(): string[];
  /** The ACTIVE committed config member list (C config order, not sorted). */
  committedMembers(): string[];
  status(): { nodeId: string; isLeader: boolean; term: number; commitTip: number;
              logLength: number; configChangePending: boolean; peerCount: number };
  destroy(): void;
};
