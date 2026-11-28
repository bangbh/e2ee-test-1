#!/usr/bin/env bash
# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
STRUCTURED_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STRUCTURED_REPO_ROOT="$(cd "$STRUCTURED_SCRIPT_DIR/../.." && pwd)"
cd "$STRUCTURED_REPO_ROOT"

set -euo pipefail

FEATURES="${FEATURES:-production}"

echo "== P1 E2EE hardening checks =="
echo "features: ${FEATURES}"

cargo test --no-default-features --features "${FEATURES}" --test e2ee_p1_backup_export_recovery
cargo test --no-default-features --features "${FEATURES}" --test e2ee_p1_identity_evidence_kt_cross_signing
cargo test --no-default-features --features "${FEATURES}" --test e2ee_p1_secret_store_redaction_contract
cargo test --no-default-features --features "${FEATURES}" --test e2ee_p1_release_audit_gate

# Keep the existing P0 suite in the release gate. These targets must exist if
# you copied the earlier P0 files.
for target in \
  e2ee_alice_bob_full_system_flow \
  e2ee_p0_common_smoke \
  e2ee_p0_room_key_policy \
  e2ee_p0_room_epoch_policy \
  e2ee_p0_cross_context_replay \
  e2ee_p0_storage_rollback \
  e2ee_p0_parser_negative_vectors \
  e2ee_p0_handshake_downgrade \
  e2ee_p0_multi_device_rotation \
  e2ee_p0_concurrency_race \
  e2ee_p0_anti_rollback_marker; do
  echo "== cargo test --test ${target} =="
  cargo test --no-default-features --features "${FEATURES}" --test "${target}"
done

echo "== cargo test --tests =="
cargo test --no-default-features --features "${FEATURES}" --tests

echo "P1 hardening checks completed."
