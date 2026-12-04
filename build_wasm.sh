#!/bin/bash
#
# build_wasm.sh — Cross-compile CRABS to WebAssembly.
#
# Links against the WASM-built RELIC and OpenABE static libraries from
# the openabe-to-c project. Produces crabs.wasm + crabs.js.
#
# Usage:
#   source /home/victor/emsdk/emsdk_env.sh
#   ./build_wasm.sh
#
set -e

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
# Default to the tracked submodule pin so artifacts always match deps/openabe-c.
# Override only when building against an unbuilt dev workspace.
OPENABE_DIR="${OPENABE_DIR:-$ROOT_DIR/deps/openabe-c}"
RELIC_WASM="$OPENABE_DIR/deps/relic/build-wasm"
OPENABE_WASM="$OPENABE_DIR/build-wasm"
OPENSSL_SRC="${OPENSSL_SRC:-/tmp/openssl-3.5.0}"
OPENSSL_WASM_LIB="$OPENSSL_SRC"
BUILD_DIR="$ROOT_DIR/build-wasm"

echo "=== CRABS WASM Build ==="
echo "  Root: $ROOT_DIR"
echo "  OpenABE: $OPENABE_DIR"
echo ""

# Verify dependencies exist
if [ ! -f "$RELIC_WASM/lib/librelic_s.a" ]; then
  echo "ERROR: RELIC WASM build not found at $RELIC_WASM/lib/librelic_s.a"
  echo "Run the openabe-to-c build_wasm.sh first."
  exit 1
fi
if [ ! -f "$OPENABE_WASM/liboabe_c_wasm.a" ]; then
  echo "ERROR: OpenABE WASM build not found at $OPENABE_WASM/liboabe_c_wasm.a"
  echo "Run the openabe-to-c build_wasm.sh first."
  exit 1
fi

rm -rf "$BUILD_DIR" "$BUILD_DIR.dev"
mkdir -p "$BUILD_DIR"

CRABS_SRCS=$(find "$ROOT_DIR/src" -name '*.c' | sort)
INCLUDES="-I$ROOT_DIR/src -I$OPENABE_DIR/include -I$RELIC_WASM/include -I$OPENABE_DIR/deps/relic/include -I$OPENSSL_SRC/include"
# CRABS_WASM_COPT: override the C optimization level (UB hunts: try -O0/-O1 —
# the wasm OOB flake is codegen-sensitive; see src/Util/wasm_alloc_pad.c).
CRABS_WASM_COPT="${CRABS_WASM_COPT:--O2}"
CFLAGS="-std=c11 $CRABS_WASM_COPT -DWITH_RELIC -DBP_WITH_OPENSSL -D_POSIX_C_SOURCE=200809L -include strings.h -D__GLIBC_PREREQ\(x,y\)=0 -fPIC"
# CRABS_WASM_ASAN=1: ASan-instrument CRABS (and the link) for OOB hunts.
# Pair with CRABS_WASM_ALLOC_PAD=0 and ASan-built RELIC/OpenABE archives.
if [ "${CRABS_WASM_ASAN:-0}" = "1" ]; then
  CFLAGS="$CFLAGS -O1 -g -fsanitize=address -fno-omit-frame-pointer"
  ASAN_LINK_FLAG="-fsanitize=address"
else
  ASAN_LINK_FLAG=""
fi

BASE_EXPORTS='[
  "_crypto_ecdsa_generate",
  "_crypto_ecdsa_sign",
  "_crypto_ecdsa_verify",
  "_crypto_ecdsa_keypair_destroy",
  "_crypto_ecdsa_derive_public_key",
  "_crypto_ecdsa_validate_public_key",
  "_crypto_sha256",
  "_crypto_random_bytes",
  "_crypto_abe_setup",
  "_crypto_abe_master_key_destroy",
  "_crypto_abe_keygen",
  "_crypto_abe_user_key_destroy",
  "_crypto_abe_encrypt",
  "_crypto_abe_decrypt",
  "_crypto_abe_ciphertext_destroy",
  "_crypto_abe_ciphertext_get_policy",
  "_crypto_abe_ciphertext_get_data",
  "_crypto_abe_ciphertext_load",
  "_crypto_abe_user_key_serialize",
  "_crypto_abe_user_key_deserialize",
  "_crypto_sign_operation",
  "_crypto_verify_operation",
  "_crypto_key_envelope_create",
  "_crypto_key_envelope_destroy",
  "_crypto_key_envelope_verify",
  "_crypto_key_envelope_serialize",
  "_crypto_key_envelope_deserialize",
  "_crypto_key_envelope_decrypt_sk",
  "_crypto_compute_attributes_hash",
  "_crypto_revoke_and_rotate",
  "_crypto_recovery_result_destroy",
  "_crabs_wasm_abe_key_serialize",
  "_crabs_wasm_abe_key_deserialize",
  "_crabs_wasm_mint_key_envelope",
  "_crabs_wasm_key_envelope_import",
  "_crypto_key_envelope_serialize_v4",
  "_crypto_key_envelope_deserialize_v4",
  "_crypto_p384_keypair",
  "_crypto_mlkem768_keypair",
  "_crypto_mldsa65_keypair",
  "_crabs_wasm_key_envelope_create_ex",
  "_crabs_wasm_key_envelope_verify_ex",
  "_crabs_wasm_key_envelope_decrypt_sk_ex",
  "_crabs_wasm_dispatch_keygen",
  "_crabs_wasm_dispatch_sign",
  "_crabs_wasm_dispatch_verify",
  "_crabs_wasm_dispatch_signature_size",
  "_crabs_wasm_dispatch_public_key_size",
  "_crabs_wasm_dispatch_secret_key_size",
  "_crabs_wasm_dispatch_validate_public_key",
  "_crabs_wasm_master_key_serialize",
  "_crabs_wasm_master_key_restore",
  "_attribute_machine_create",
  "_attribute_machine_destroy",
  "_attribute_machine_register_user",
  "_crabs_wasm_register_user_ex",
  "_crabs_wasm_user_key_register",
  "_crabs_wasm_user_identity_scheme",
  "_crabs_wasm_user_identity_public_key",
  "_attribute_machine_grant_role",
  "_attribute_machine_self_assert",
  "_attribute_machine_verify_identity",
  "_attribute_machine_revoke_role",
  "_attribute_machine_suspend_user",
  "_attribute_machine_activate_user",
  "_attribute_machine_revoke_user",
  "_attribute_machine_find_user",
  "_attribute_machine_user_has_role",
  "_attribute_machine_set_time",
  "_attribute_machine_prune_expired_temporary",
  "_attribute_machine_issue_temporary",
  "_crabs_wasm_self_assert",
  "_crabs_wasm_verify_identity",
  "_crabs_wasm_evaluate_triggers",
  "_state_create",
  "_state_destroy",
  "_state_add_item",
  "_state_find_item",
  "_state_add_policy",
  "_state_find_policy",
  "_state_set_node_key",
  "_crabs_wasm_node_identity_valid",
  "_crabs_wasm_node_identity_scheme",
  "_crabs_wasm_node_identity_public_key",
  "_crabs_wasm_set_node_key_ex",
  "_crabs_wasm_node_identity_drop",
  "_crabs_wasm_get_crypto_config",
  "_crabs_wasm_set_crypto_config",
  "_state_machine_execute",
  "_operation_create",
  "_operation_destroy",
  "_crabs_serialize_for_signing",
  "_crabs_serialize_state",
  "_crabs_wasm_serialize_state_sealed",
  "_crabs_wasm_serialize_state_signed",
  "_crabs_wasm_serialize_state_sealed_signed",
  "_crabs_wasm_deserialize_state",
  "_crabs_wasm_merge_state",
  "_crabs_wasm_get_hlc",
  "_serialized_buffer_destroy",
  "_malloc",
  "_free",
  "_crabs_wasm_register_handler",
  "_crabs_wasm_unregister_handler",
  "_crabs_wasm_handler_get_am",
  "_crabs_wasm_handler_op_get_payload_str",
  "_crabs_wasm_schedule",
  "_crabs_wasm_schedule_recurring",
  "_crabs_wasm_cancel_schedule",
  "_crabs_wasm_process_schedules",
  "_crabs_wasm_schedule_count",
  "_crabs_wasm_schedule_first",
  "_crabs_wasm_schedule_next",
  "_crabs_wasm_schedule_id",
  "_crabs_wasm_set_change_trampoline",
  "_crabs_wasm_set_schedule_occurrence_budget",
  "_crabs_wasm_schedule_occurrence_budget",
  "_crabs_wasm_schedule_execute_at",
  "_crabs_wasm_schedule_submitter",
  "_crabs_wasm_schedule_interval",
  "_crabs_wasm_schedule_repeat_count",
  "_crabs_wasm_schedule_end_at",
  "_crabs_time_source_https_create",
  "_crabs_time_source_https_create_with_transport",
  "_crabs_time_source_destroy",
  "_crabs_wasm_set_time_source",
  "_crabs_wasm_time_source_attached",
  "_crabs_wasm_lineage_blueprint_new",
  "_crabs_wasm_lineage_blueprint_destroy",
  "_crabs_wasm_lineage_blueprint_add_item",
  "_crabs_wasm_lineage_blueprint_add_item_domain",
  "_crabs_wasm_lineage_blueprint_add_op_type",
  "_crabs_wasm_lineage_blueprint_add_policy",
  "_crabs_wasm_lineage_blueprint_stamp_hash",
  "_crabs_wasm_lineage_blueprint_serialize",
  "_crabs_wasm_lineage_blueprint_deserialize",
  "_crabs_wasm_lineage_spawn",
  "_crabs_wasm_lineage_query_resident_child",
  "_crabs_wasm_lineage_children_count",
  "_crabs_wasm_lineage_children_get_id",
  "_crabs_wasm_lineage_children_get_mode",
  "_crabs_wasm_lineage_children_get_status",
  "_crabs_wasm_lineage_children_get_ttl_ms",
  "_crabs_wasm_lineage_children_get_spawned_at",
  "_crabs_wasm_lineage_attest",
  "_crabs_wasm_lineage_tombstone",
  "_crabs_wasm_lineage_key_rotate",
  "_crabs_wasm_lineage_child_accept_key_transition",
  "_crabs_wasm_attestation_parse",
  "_crabs_wasm_attestation_free",
  "_crabs_wasm_attestation_parent_id",
  "_crabs_wasm_attestation_child_id",
  "_crabs_wasm_attestation_user_id",
  "_crabs_wasm_attestation_attributes",
  "_crabs_wasm_attestation_not_before",
  "_crabs_wasm_attestation_expires_at",
  "_crabs_wasm_attestation_parent_key_version",
  "_crabs_wasm_attestation_signature",
  "_crabs_wasm_lineage_find_manifest_entry",
  "_crabs_wasm_register_lineage_ops",
  "_crabs_wasm_raft_create",
  "_crabs_wasm_raft_destroy",
  "_crabs_wasm_raft_tick",
  "_crabs_wasm_raft_inbound",
  "_crabs_wasm_raft_propose",
  "_crabs_wasm_raft_change_membership",
  "_crabs_wasm_raft_persist_complete",
  "_crabs_wasm_raft_recover_from_persist",
  "_crabs_wasm_raft_pump",
  "_crabs_wasm_raft_poll_outbound",
  "_crabs_wasm_raft_poll_persist_request",
  "_crabs_wasm_raft_poll_notification",
  "_crabs_wasm_raft_is_leader",
  "_crabs_wasm_raft_committed_tip",
  "_crabs_wasm_raft_current_term",
  "_crabs_wasm_raft_log_length",
  "_crabs_wasm_raft_config_change_pending",
  "_crabs_wasm_raft_rejected_message_count",
  "_crabs_wasm_raft_committed_members",
  "_crabs_wasm_raft_joint_members",
  "_crabs_wasm_node_create_ex",
  "_crabs_wasm_sign_operation_ex",
  "_crabs_wasm_execute_replay"
]'

DEVTOOLS_EXPORTS='[
  "_crabs_wasm_devtools_snapshot",
  "_crabs_wasm_devtools_drain_events",
  "_crabs_wasm_devtools_drain_events_for",
  "_crabs_wasm_devtools_string_destroy"
]'

build_variant() {
  VARIANT_SUFFIX="$1"   # "" for production, ".dev" for devtools build
  EXTRA_DEFINES="$2"    # "" or "-DCRABS_ENABLE_DEVTOOLS"
  EXPORT_NAME="$3"
  EXPORTS_JSON="$4"
  EXTRA_SFLAGS="$5"     # extra emcc -s link flags (dev-only runtime checks)

  VARIANT_DIR="$BUILD_DIR$VARIANT_SUFFIX"
  mkdir -p "$VARIANT_DIR"

  echo "Compiling CRABS sources (variant: ${VARIANT_SUFFIX:-prod})..."
  OBJECTS=""
  for src in $CRABS_SRCS; do
    obj="$VARIANT_DIR/$(basename ${src%.c}).o"
    # CRABS_WASM_O2_LIST: space-separated basenames compiled at -O2 when the
    # base $CRABS_WASM_COPT is lower — per-TU bisection for the wasm OOB hunt.
    src_base="$(basename "$src")"
    if [ -n "${CRABS_WASM_O2_LIST:-}" ] && echo " $CRABS_WASM_O2_LIST " | grep -q " ${src_base%.c} "; then
      emcc "$(echo "$CFLAGS" | sed "s/$CRABS_WASM_COPT/-O2 -g/")" $EXTRA_DEFINES $INCLUDES -c "$src" -o "$obj" 2>&1
    else
      emcc $CFLAGS $EXTRA_DEFINES $INCLUDES -c "$src" -o "$obj" 2>&1
    fi
    OBJECTS="$OBJECTS $obj"
  done

  echo "Linking WASM module (${VARIANT_SUFFIX:-prod})..."
  # -Wl,--wrap=malloc/calloc: every allocation in the module lands through
  # src/Util/wasm_alloc_pad.c, which pads by 32 bytes — the OpenSSL 3.4.0
  # CAUSE RESOLVED (2026-10-15): the OOB the pad absorbed was the OpenABE
  # owned-alias refcount UAF (deps/openabe-c e158293) in the pre-Oct-14-16:42
  # wasm archives — NOT OpenSSL. See src/Util/wasm_alloc_pad.c. The pad is
  # kept as cheap insurance on the now UAF-free stack.
  # CRABS_WASM_ALLOC_PAD=0 drops the wrap shim (upgrade experiments only:
  # tests MUST run the ec-soak canary before trusting an unpadded build).
  if [ "${CRABS_WASM_ALLOC_PAD:-1}" = "1" ]; then
    WRAP_FLAGS="-Wl,--wrap=malloc -Wl,--wrap=calloc"
  else
    WRAP_FLAGS=""
  fi
  GUARD_DEFINE=""
  if [ "${CRABS_WASM_ALLOC_PAD:-1}" = "1" ] && [ "${CRABS_WASM_ALLOC_GUARD:-0}" = "1" ]; then
    GUARD_DEFINE="-DCRABS_WASM_ALLOC_GUARD"
  fi
  emcc $CFLAGS $GUARD_DEFINE $EXTRA_DEFINES \
    $OBJECTS \
    "$OPENABE_WASM/liboabe_c_wasm.a" \
    "$RELIC_WASM/lib/librelic_s.a" \
    "$OPENSSL_WASM_LIB/libcrypto.a" \
    "$OPENSSL_WASM_LIB/libssl.a" \
    -o "$VARIANT_DIR/crabs$VARIANT_SUFFIX.js" \
    -s WASM=1 \
    -s MODULARIZE=1 \
    -s EXPORT_NAME="$EXPORT_NAME" \
    -s ALLOW_TABLE_GROWTH=1 \
    -s ALLOW_MEMORY_GROWTH=1 \
    -s INITIAL_MEMORY=64MB \
    -s STACK_SIZE=5MB \
    -s STACK_OVERFLOW_CHECK=2 \
    $EXTRA_SFLAGS \
    -s EXPORTED_FUNCTIONS="$EXPORTS_JSON" \
    -s EXPORTED_RUNTIME_METHODS='["ccall","cwrap","getValue","setValue","UTF8ToString","stringToUTF8","lengthBytesUTF8","addFunction","removeFunction","HEAP8","HEAPU8","HEAP16","HEAPU16","HEAP32","HEAPU32","HEAPF32","HEAPF64"]' \
    --js-library "$ROOT_DIR/src/TimeSource/wasm_time_library.js" \
    $WRAP_FLAGS \
    $ASAN_LINK_FLAG \
    -O2 \
    2>&1
}

build_variant "" "" "createCRABSModule" "$BASE_EXPORTS" ""
# Merge the two JSON arrays into one (emcc's -s parser splits on commas and
# cannot handle a "],[" junction between the lists).
# The dev variant adds SAFE_HEAP=1 + ASSERTIONS=2 for memory-safety checking.
# The dev variant adds SAFE_HEAP=1 + ASSERTIONS=2 for memory-safety checking.
# SAFE_HEAP is incompatible with ASan (emcc hard-errors) — drop it on ASan
# hunts; ASSERTIONS alone stays.
if [ "${CRABS_WASM_ASAN:-0}" = "1" ]; then
  build_variant ".dev" "-DCRABS_ENABLE_DEVTOOLS" "createCRABSModuleDev" "${BASE_EXPORTS%]},${DEVTOOLS_EXPORTS#[}" "-s ASSERTIONS=2"
else
  build_variant ".dev" "-DCRABS_ENABLE_DEVTOOLS" "createCRABSModuleDev" "${BASE_EXPORTS%]},${DEVTOOLS_EXPORTS#[}" "-s SAFE_HEAP=1 -s ASSERTIONS=2"
fi

# Copy artifacts into the binding package: tests load the bindings/wasm copies
# FIRST, so a stale copy silently runs the old binary.
BINDINGS_WASM="$ROOT_DIR/bindings/wasm"
if [ -d "$BINDINGS_WASM" ]; then
  cp "$BUILD_DIR/crabs.js" "$BUILD_DIR/crabs.wasm" \
     "$BUILD_DIR.dev/crabs.dev.js" "$BUILD_DIR.dev/crabs.dev.wasm" "$BINDINGS_WASM/"
fi

echo ""
echo "=== CRABS WASM Build Complete ==="
ls -lh "$BUILD_DIR"/crabs*.js "$BUILD_DIR"/crabs*.wasm \
       "$BUILD_DIR.dev"/crabs*.js "$BUILD_DIR.dev"/crabs*.wasm 2>/dev/null
