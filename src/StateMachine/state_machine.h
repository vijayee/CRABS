//
// Created by victor on 4/30/25.
//

#ifndef CRABS_STATE_MACHINE_H
#define CRABS_STATE_MACHINE_H

#include <stdint.h>
#include <stdbool.h>
#include "../CRABS/crabs.h"
#include "../CRABS/data_model.h"
#include "../Trigger/trigger.h"
#include "../Crypto/sig_scheme.h"
#include "../Crypto/crypto.h"
#include "../HLC/hlc.h"
#include "../Lineage/lineage.h"

// ============================================================
// Lock Claim (§7.2)
// ============================================================
typedef struct {
  char    resource[CRABS_MAX_USER_ID];
  uint8_t lock_token[CRABS_LOCK_TOKEN_SIZE];
} lock_claim_t;

// ============================================================
// Co-Signature (v1.3 Amendment 3, §4.2)
// ============================================================
#define CRABS_MAX_CO_SIGNERS  8

// Parent attestations an operation may carry (v1.7 §attestation bridge).
// Matches the per-policy endorsement slot cap in condition.h — a policy
// cannot name more endorsements than CRABS_MAX_PARENT_ENDORSEMENTS, so an
// op never needs more attestations than that either.
#define CRABS_MAX_OP_ATTESTATIONS  CRABS_MAX_PARENT_ENDORSEMENTS

typedef struct {
  char               signer_id[CRABS_MAX_USER_ID];
  char               key_id[CRABS_MAX_KEY_ID];
  signature_scheme_e  sig_scheme;
  // Scheme-raw signature bytes, heap-owned by the owning operation (freed by
  // operation_destroy). Variable length co-signatures carry PQ schemes
  // (op-wire v7); an empty entry keeps signature == NULL / signature_len == 0
  // — the verify step fails closed on it.
  uint8_t*           signature;
  uint32_t           signature_len;
} co_signature_t;

// ============================================================
// Sovereign op prefix (write domains v1, spec §Sovereign op payload
// envelope). Every op whose resources include a SOVEREIGN item carries a
// per-resource chain prefix: the item_seq the writer believes is current
// and the digest of the item state at that sequence. The DOMAIN_CHECK
// pipeline step matches these against the item at execute time; the wire
// and signing formats bind them so a relay cannot rewire them.
// ============================================================
typedef struct {
  uint64_t item_seq;                               // expected: == item.item_seq
  uint8_t  prev_item_digest[CRABS_HASH_SIZE];      // expected: == item.item_digest
} crabs_sovereign_op_prefix_t;

// ============================================================
// Operation (§7.1 + v1.3 §4.2)
// ============================================================
// Current operation wire format version (the u32le heading every serialized
// op). v3: dedup_spec; v4: ordering_system + HLC; v5: parent attestations;
// v6: per-resource sovereign op prefixes (write domains);
// v7: len-prefixed, scheme-tagged signature (sig_scheme(1) + sig_len(4le) +
// sig bytes) replacing the fixed 64-byte slot — PQ signatures (ML-DSA-65)
// no longer truncate. Readers accept every version 1..7; v6-and-earlier ops
// parse to a 64-byte ECDSA signature unchanged.
#define CRABS_OP_FORMAT_VERSION  7

// Tagged so lineage.h can forward-declare the name for its op handlers
// (those declarations land before this header's own definition of the type).
typedef struct crabs_operation {
  char     type[CRABS_MAX_OP_NAME];
  uint8_t  uuid[CRABS_UUID_SIZE];
  uint8_t* payload;
  uint32_t payload_size;
  uint8_t  payload_format;
  char(*resources)[CRABS_MAX_USER_ID];
  uint32_t resource_count;
  protocol_state_e* required_state;
  protocol_state_e* next_state;
  lock_claim_t* lock_claims;
  uint32_t      lock_claim_count;
  char     policy[CRABS_MAX_POLICY_EXPR];
  // Scheme-raw signature bytes, heap-owned (freed by operation_destroy; use
  // operation_signature_set to store). Variable length because the signature
  // scheme is no longer fixed at ECDSA secp256k1: ML-DSA-65 signatures are
  // 3309 bytes (op-wire v7 carries sig_scheme + sig_len + bytes; versions
  // <= 6 keep the fixed 64-byte slot). sig_scheme (below) names the scheme;
  // an unsigned op keeps signature == NULL / signature_len == 0.
  uint8_t* signature;
  uint32_t signature_len;
  char     signer_id[CRABS_MAX_USER_ID];
  uint64_t signer_key_version;
  uint64_t lamport_time;
  char     node_id[CRABS_MAX_USER_ID];
  // v1.3: Scheme-aware signing
  signature_scheme_e sig_scheme;
  char               key_id[CRABS_MAX_KEY_ID];
  co_signature_t*    co_signers;
  uint32_t           co_signer_count;
  // v1.7 lineage: parent attestations carried by the op (§attestation
  // bridge). Verified in the authorization pipeline against the machine's
  // lineage parent binding; on the wire each entry reuses the attestation
  // wire format. Single-owner heap array like co_signers: allocated by the
  // deserializer, freed by operation_destroy; value copies of the struct
  // only borrow the pointer.
  attestation_t*     attestations;
  uint32_t           attestation_count;
  // v1.4: Dedup specification
  dedup_spec_t       dedup;
  // v1.6 Amd6: Ordering system support
  crabs_ordering_system_e ordering_system;  // LAMPORT (default) or HLC
  crabs_hlc_t        hlc;                   // HLC timestamp (used when ordering_system == HLC)
  // A10-L7: wire format version this op was parsed from / will be emitted as.
  // The deserializer validates 1..CRABS_OP_FORMAT_VERSION and stores it here
  // (previously discarded); operation_create stamps the current version.
  // Included in the signed canonical form (signing format v3) so a relay
  // cannot strip the attestation/dedup/HLC tail by downgrading the version
  // byte — the rewritten op re-serializes to different signed bytes.
  uint32_t           op_version;
  // Write domains (op format v6, signing format v4): per-resource sovereign
  // chain prefixes, parallel to `resources` (index i of the array
  // corresponds to a sovereign resource; DOMAIN_CHECK enforces the exact
  // correspondence at execute time — here the prefixes are just
  // signed/wire-carried).
  // Inline array mirroring the per-resource capacity; zero-initialized by
  // operation_create (count 0 = not a sovereign op). No heap ownership, so
  // operation_destroy needs no change.
  crabs_sovereign_op_prefix_t sovereign_prefixes[CRABS_MAX_RESOURCES];
  uint32_t                    sovereign_prefix_count;
} operation_t;

// ============================================================
// User-Defined Operation Handler Registry
// ============================================================
#define CRABS_MAX_OP_HANDLERS  32

typedef crabs_error_e (*op_handler_fn)(state_t* state, operation_t* op);

typedef struct op_handler_entry_t {
  char           op_type[CRABS_MAX_OP_NAME];
  op_handler_fn  handler;
} op_handler_entry_t;

// ============================================================
// State Change Notification (core; not devtools-gated)
// ============================================================
// Register a callback fired after every state-mutating completion: direct
// execution (kind OP), scheduled materialization (kind SCHEDULE), trigger
// effects (kind TRIGGER), attribute-machine mutations (kind ATTRIBUTE).
// Idempotent skips (CRABS_ERR_ALREADY_EXECUTED) do NOT fire. The hook must
// not mutate state. Pass NULL to clear. Runtime state; not serialized.
void state_set_change_hook(state_t* state, crabs_change_hook_fn hook,
                           void* user_data);

// Fire a change event manually (used by the attribute machine and trigger
// engine, which mutate without going through state_machine_execute). Does
// nothing when no hook is registered. All strings are borrowed for the
// duration of the hook call only.
void state_notify_change(state_t* state, crabs_change_kind_e kind,
                         const char* type, const uint8_t* uuid,
                         const char* signer_id, const char* node_id,
                         const char* target, const char* preview,
                         crabs_error_e result);

// Convenience: build the event from an operation's fields. preview_override
// replaces the default (NULL) preview when non-NULL.
void state_notify_change_for_op(state_t* state, crabs_change_kind_e kind,
                                const operation_t* op,
                                const char* preview_override,
                                crabs_error_e result);

// ============================================================
// Lock Response (§7.3.1)
// ============================================================
typedef struct {
  bool      success;
  uint8_t   lock_tokens[CRABS_MAX_RESOURCES][CRABS_LOCK_TOKEN_SIZE];
  uint32_t  token_count;
  uint64_t  expiry;
  crabs_hlc_t acquired_at;  // v1.6 Amd6 §8: HLC timestamp when lock was acquired
} lock_response_t;

// ============================================================
// State Machine Functions
// ============================================================
bool           state_machine_is_valid_transition(protocol_state_e current, const char* op_type);
crabs_error_e  state_machine_execute(state_t* state, operation_t* op);

// Replay ingest (bounded-skew replay fix): execute a signed op as BULK
// HISTORY ingest governed by the ordering config's hlc.replay_policy
// (CRABS_HLC_REPLAY_REJECT — byte-compatible default — or
// CRABS_HLC_REPLAY_CLAMP: stamps older than max_skew_ms are accepted
// for ordering instead of CRABS_ERR_PROTOCOL_VIOLATION — no observable
// rewrite: the op keeps its as-authored stamp, the real clock adopts
// nothing). Future-stamped ops fail on both paths under a WINDOWED
// strategy (BOUNDED default); under NAIVE or STRICT neither path rejects
// future stamps (STRICT accepts them as ACCEPTED_STRICT; NAIVE is the
// pre-existing behavior). Authorization, dedup and ordering
// monotonicity behave exactly as state_machine_execute.
crabs_error_e  state_machine_execute_replay(state_t* state, operation_t* op);

// Authorization-only pipeline: signature + policy + key staleness + scheme +
// co-signatures + transition feasibility, applied to nothing. Used by the
// scheduler to authorize a scheduled operation at submission time.
crabs_error_e  state_machine_validate(state_t* state, const operation_t* op);

// Internal executor for scheduled materialization: transitions, dedup,
// handlers, and logging apply; user-facing authorization is skipped. The
// R7-11 ordering check does not apply to scheduled materializations — it is
// replaced by the scheduler's idempotency guard (pending-list removal + uuid
// presence in the log, enforced in scheduler_process_due).
crabs_error_e  state_machine_execute_scheduled(state_t* state, operation_t* op);

// Record a failed scheduled materialization in the audit log (system entry,
// no signature, lamport 0 / LAMPORT ordering). Used by the scheduler; never
// fails the caller's op.
void state_machine_log_schedule_failure(state_t* state,
                                        const uint8_t uuid[CRABS_UUID_SIZE],
                                        const char* signer_id);

// ============================================================
// Raft ordering module seam (raft-ordering plan, Phase 1)
// ============================================================
// Two-phase pipeline for GROUP_ORDERED items, following the scheduler's
// pending-op precedent: an op reaching the executor is VALIDATED through the
// full pre-handler gate chain (via state_machine_validate), then routed to
// the attached module's propose path and enqueued as a pending proposal
// keyed by the op's uuid, WITHOUT executing. The uuid keeps the pending
// entry resolvable when the module later reports the commit, so the
// committed op may materialize through the executor's non-authorizing
// materialization path (validated once, at submission). The entry is NOT a
// durability record — the module's own log (v16 module section) is the
// source of truth for what was proposed.
typedef struct raft_pending_proposal_t {
  uint8_t  uuid[CRABS_UUID_SIZE];
  uint64_t proposal_id;      // module-assigned log index (0 while unknown)
  uint8_t* op_bytes;         // crabs_serialize_operation form (heap)
  uint32_t op_len;
  struct raft_pending_proposal_t* next;
} raft_pending_proposal_t;

// Bound on the pending list like every other pending store (the scheduler
// caps due-per-tick; this caps in-flight proposals): a wedged module or
// runaway submitter cannot grow it without limit.
#define CRABS_RAFT_MAX_PENDING_PROPOSALS 1024

// Ordered materialization retry shelf (raft-ordering plan, carried from the
// phase-2 review): the delivery pump is STRICTLY ORDERED — a committed op
// whose materialization fails retains its op wire here and BLOCKS every
// newer delivery until the retry succeeds (the module's commit stream is an
// ordered log; machine application must preserve that order — skipping a
// failed op would reorder group-item content folding, so the honest failure
// semantics halt the machine's group path while the shelf retries). The
// strict rule bounds the shelf to ONE entry by construction: nothing newer
// is attempted while the head is failing.
#define CRABS_RAFT_MAX_SHELF_ENTRIES 1
// Poison-pill visibility: after this many consecutive failed attempts the
// pump surfaces a change notification on EVERY retry attempt (loud alert —
// the stream stays blocked, the host learns why).
#define CRABS_RAFT_SHELF_POISON_ATTEMPTS 8u
// Bounded retry backoff (per pump invocation): attempt n waits
// 1000 ms * n, capped at 30 s, measured on the pump's now_ms domain.
#define CRABS_RAFT_SHELF_BACKOFF_STEP_MS 1000ull
#define CRABS_RAFT_SHELF_BACKOFF_CAP_MS  30000ull

typedef struct raft_retry_shelf_t {
  uint8_t* op_wire;         // crabs_serialize_operation form (heap copy)
  uint32_t op_len;
  uint32_t attempt_count;   // consecutive failed materialization attempts
  uint64_t retry_not_before_ms;  // pump now_ms must reach this before a retry
  struct raft_retry_shelf_t* next;
} raft_retry_shelf_t;

// Attach (or detach with NULL) the machine's ordering module. RUNTIME-ONLY:
// the module object is host-created and host-owned, never serialized and
// never freed by the state. Module state persists through the v16 section.
// Carries-section rule: attaching to a state that was loaded from a blob
// imports the parsed v16 snapshot (crabs_raft_module_import_state) into the
// fresh module object and consumes it — the WRITER then re-emits the
// last-known module state from the attached module on every save (the
// import/emit state-drop hazard is closed both ways). Fails closed on a
// snapshot the module cannot accept (foreign module_id, malformed counts).
crabs_error_e state_attach_raft_module(state_t* state, void* raft_module);

// The attached module (NULL when none) — passthrough view of the runtime
// pointer; typed crabs_raft_module_t* at the caller.
void* state_raft_module(const state_t* state);

// Executor for MODULE-COMMITTED operations (the "raft materialization"
// sibling of state_machine_execute_scheduled): full pipeline with
// non-authorizing skip semantics (validated at submission), then removes
// the matching pending proposal. The DOMAIN_CHECK GROUP_ORDERED arm admits
// an op through here only when its uuid is still pending on the state —
// a committed op that was never proposed is a protocol violation.
// Preview prefix "committed".
crabs_error_e state_machine_execute_committed(state_t* state, operation_t* op);

// Host-side notification pump: drains the attached module's notifications;
// RAFT_NOTIFY_COMMITTED_OP deserializes the carried op wire and materializes
// it with state_machine_execute_committed (removing the pending proposal).
// Other notification kinds return their codes' CRABS_SUCCESS (leadership
// changes are host concerns). Materialization semantics (carried item C):
// the pump is STRICTLY ORDERED — a failed materialization retains its op in
// the retry shelf and blocks every newer delivery (the committed log order
// must be preserved machine-side); an UNPARSEABLE committed op is parked on
// the same shelf (the poll consumed the module's notification — dropping it
// would silently skip an ordered slot); retries run on pump invocations with a
// bounded per-attempt backoff, and CRABS_RAFT_SHELF_POISON_ATTEMPTS
// consecutive failures surface a loud change notification per attempt (the
// stream stays blocked — availability halts, order never breaks).
// Returns SUCCESS after a full drain; the shelf's error code while it
// retried and failed.
crabs_error_e state_raft_process_notifications(state_t* state);
// Deterministic variant driven by an explicit now_ms (tests and hosts with
// their own clock domain): same semantics, shelf backoff measured on this
// clock instead of the HLC physical time.
crabs_error_e state_raft_process_notifications_at(state_t* state, uint64_t now_ms);

// Shelf queries (harness assertions, host diagnostics).
bool state_raft_shelf_active(const state_t* state);
uint32_t state_raft_shelf_attempt_count(const state_t* state);

// Free the pending-proposal list (called from state_destroy).
void state_raft_destroy_pending(state_t* state);

// Audit H-2: re-arm the per-signer replay-watermark authority of every log
// entry after a caller has AUTHENTICATED the state's provenance (e.g. the CLI
// verifies a state blob's node-key signature). Never call this on a state
// whose provenance is unverified — the flag anchors the watermark, and a
// forged log would otherwise poison it into a permanent ALREADY_EXECUTED
// denial. Loaded entries default to barrier=false exactly so an
// unauthenticated load is poison-resistant by construction.
void state_restore_log_barriers(state_t* state);

uint32_t       state_machine_prune_expired(state_t* state, uint64_t now_ms);

// Built-in trigger operations (Amendment 1, §4) — defined in trigger.c
crabs_error_e  state_machine_op_create_trigger(state_t* state, operation_t* op);
crabs_error_e  state_machine_op_delete_trigger(state_t* state, operation_t* op);
crabs_error_e  state_machine_op_disable_trigger(state_t* state, operation_t* op);
crabs_error_e  state_machine_op_enable_trigger(state_t* state, operation_t* op);

// These handlers are called from CLI and must remain public. All other
// built-in operation handlers are static in state_machine.c — they can
// only be reached through state_machine_execute, which enforces auth.
crabs_error_e  state_machine_op_define_operation(state_t* state, operation_t* op);
crabs_error_e  state_machine_op_check_dedup(state_t* state, operation_t* op);

// Timed transactions (v1): __schedule__ stores a validated pending entry;
// __cancel_schedule__ removes one by id. Both are dispatched from
// state_machine_execute's builtin chain.
crabs_error_e  state_machine_op_schedule(state_t* state, operation_t* op);
crabs_error_e  state_machine_op_cancel_schedule(state_t* state, operation_t* op);

// Auto-compact items that need compaction (v1.5.2 §4)
// Returns count of items compacted. Requires compaction_config on state.
uint32_t       state_machine_auto_compact(state_t* state);

// Key refresh operation (§11.3)
typedef struct {
  // Audit M-I: sized large enough for a real Waters'09 CP-ABE user key
  // (up to ~4096 bytes) plus the envelope header and signature. The prior
  // 1024-byte buffer overflowed in crypto_key_envelope_serialize, which
  // returned 0 and left the op reporting SUCCESS with an unusable empty
  // envelope. Must stay >= CRABS_KEY_ENVELOPE_MAX_SIZE (crypto.h); bound
  // directly to the constant so the two cannot drift apart.
  uint8_t         envelope_data[CRABS_KEY_ENVELOPE_MAX_SIZE];
  uint32_t        envelope_data_len;
} refresh_key_response_t;

crabs_error_e  state_machine_op_refresh_key(state_t* state, operation_t* op,
                                             refresh_key_response_t* response);

// User-defined operation handler registry
crabs_error_e  state_machine_register_handler(state_t* state, const char* op_type,
                                               op_handler_fn handler);
void           state_machine_unregister_handler(state_t* state, const char* op_type);
op_handler_fn  state_machine_find_handler(const state_t* state, const char* op_type);

// Default authorization policies for the administrative built-in op types
// (audit M-10/M-11): the executor refuses any op type with no registered
// policy, and these built-ins previously had none because their mutations
// bypassed the pipeline entirely. Seeding is ADD-ONLY — a policy the state
// already carries (operator-set, or restored from a snapshot) is never
// overwritten. The CLI seeds at node init and after snapshot load so the
// signed forms of compact / item add / policy add / op define / grant /
// revoke / suspend are authorized for the bootstrap admin out of the box;
// hosts embedding the machine directly call this when they want the same
// posture, or register their own policies first.
void           state_machine_seed_admin_builtin_policies(state_t* state);

// Operation lifecycle
operation_t*   operation_create(const char* type);
// Store a scheme-raw signature on the op (op-wire v7 heap form): deep-copies
// signature_len bytes into op->signature, replacing any previous signature.
// Fails CRABS_ERR_INVALID_PARAM for NULL op/signature, an empty length, or a
// length above CRABS_MAX_SIG_SIZE; CRABS_ERR_OOM on allocation failure.
crabs_error_e  operation_signature_set(operation_t* op,
                                       const uint8_t* signature,
                                       uint32_t signature_len);
void           operation_destroy(operation_t* op);
bool           operation_is_builtin(const char* type);
// Superset of operation_is_builtin that also covers the lineage op types
// (handler-registered custom ops that must not be re-policyable by triggers
// or re-definable by __define_operation_type__ — audit A10-M1).
bool           operation_is_protected(const char* type);

// Cross-system operation ordering (v1.6 Amd6 §10.2)
// Compares two operations by their ordering system (Lamport or HLC).
// Returns: -1 if a < b, 0 if equal, 1 if a > b
// Rule: Lamport operations always sort before HLC operations.
int            crabs_operation_compare(const operation_t* a, const operation_t* b);

// HLC-aware lock expiry check (v1.6 Amd6 §8)
// When ordering_config is HLC, uses crabs_hlc_lock_expired for expiry check.
// Otherwise falls back to wall-clock millisecond comparison using now_ms.
bool           state_machine_lock_expired(state_t* state, const lock_state_t* lock, uint64_t now_ms);

// Current time in ms from the state's HLC time source. The default
// SYSTEM_CLOCK source backs reads with the UNAUTHENTICATED platform clock
// (R8-H-1); every other source requires attached ops and fails closed —
// returns false — when it reports no valid time. Callers that treat time as
// an authorization input (attestation windows, expiry) must run on an
// authenticated source; on a false return they treat time as unavailable
// rather than reading the wall clock themselves. Lineage spawn stamps the
// manifest's spawned_at through this helper (0 when unavailable).
bool           state_get_time_ms(const state_t* state, uint64_t* now_ms);

// Misc
void           state_machine_generate_lock_token(uint8_t token[CRABS_LOCK_TOKEN_SIZE]);
// Raw-value contract: `value` is a bare int64_t* for counter types. Kept for
// legacy callers; item-aware evaluation belongs to invariant_check_item.
bool           invariant_check(invariant_t* inv, void* value, data_type_e type);
// Item-aware invariant evaluation: reads the LOGICAL numeric value across
// both value representations (struct g_counter → entry sum, struct pn →
// pos−neg, struct lww register → payload int64, raw → stored int64) via
// data_item_logical_value, so a struct-backed counter no longer hashes its
// heap address into the comparison. Types/reprs without a numeric value
// skip the invariant (return true), mirroring invariant_check's historical
// non-counter behavior.
bool           invariant_check_item(invariant_t* inv, const data_item_t* item);

#endif // CRABS_STATE_MACHINE_H
