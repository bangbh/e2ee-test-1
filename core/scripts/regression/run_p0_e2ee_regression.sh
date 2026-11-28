#!/usr/bin/env bash
# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
STRUCTURED_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STRUCTURED_REPO_ROOT="$(cd "$STRUCTURED_SCRIPT_DIR/../.." && pwd)"
cd "$STRUCTURED_REPO_ROOT"

set -euo pipefail

FEATURES="${FEATURES:-production}"

run_test() {
  local target="$1"
  echo "\n==> cargo test --no-default-features --features \"${FEATURES}\" --test ${target}"
  cargo test --no-default-features --features "${FEATURES}" --test "${target}"
}

run_test e2ee_alice_bob_full_system_flow
run_test e2ee_p0_common_smoke
run_test e2ee_p0_room_key_policy
run_test e2ee_p0_room_epoch_policy
run_test e2ee_p0_cross_context_replay
run_test e2ee_p0_storage_rollback
run_test e2ee_p0_parser_negative_vectors
run_test e2ee_p0_handshake_downgrade
run_test e2ee_p0_multi_device_rotation
run_test e2ee_p0_concurrency_race
run_test e2ee_p0_anti_rollback_marker

echo "\n==> Running all integration tests"
cargo test --no-default-features --features "${FEATURES}" --tests

echo "\nP0 E2EE regression completed."
