#!/usr/bin/env bash
# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
STRUCTURED_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STRUCTURED_REPO_ROOT="$(cd "$STRUCTURED_SCRIPT_DIR/../.." && pwd)"
cd "$STRUCTURED_REPO_ROOT"

set -euo pipefail

echo "== Sprint 2: format check =="
cargo fmt --all --check

echo "== Sprint 2: existing structural behavior vectors =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production current_behavior_vector_tests::tests::vector_ec_pq_epoch_envelope -- --nocapture

echo "== Sprint 2: HKDF combiner and V2 frame tests =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production --test e2ee_sprint2_hkdf_combiner -- --nocapture

echo "== Sprint 1 regression: crossed sends =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production --test e2ee_sprint1_crossed_send -- --nocapture

echo "== Sprint 2: library tests =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production --lib

echo "== Sprint 2: full production tests =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production

echo "== Sprint 2: clippy =="
cargo clippy -p safe-e2ee-core --locked --no-default-features --features production -- -D warnings

echo "== Sprint 2 checks completed successfully =="
