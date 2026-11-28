#!/usr/bin/env bash
# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
STRUCTURED_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STRUCTURED_REPO_ROOT="$(cd "$STRUCTURED_SCRIPT_DIR/../.." && pwd)"
cd "$STRUCTURED_REPO_ROOT"

set -euo pipefail

cargo fmt --check
cargo check --no-default-features --features production
cargo test --no-default-features --features production --test phase11_audit_package
python3 ./scripts/ci/check_release_hygiene.py
python3 ./scripts/audit/generate_audit_manifest.py

echo "Phase 11 audit package checks passed."
