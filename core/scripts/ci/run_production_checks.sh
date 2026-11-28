#!/usr/bin/env bash
# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
STRUCTURED_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STRUCTURED_REPO_ROOT="$(cd "$STRUCTURED_SCRIPT_DIR/../.." && pwd)"
cd "$STRUCTURED_REPO_ROOT"

set -euo pipefail

echo "== cargo fmt =="
cargo fmt --check

echo "== production check =="
cargo check --no-default-features --features production

echo "== production tests =="
cargo test --no-default-features --features production

echo "== phase tests =="
for test_name in \
  phase1_production_lock \
  phase2_safe_api_surface \
  phase3_replay_ratchet_persistence \
  phase4_e2ee_secret_state_contract \
  phase5_identity_trust_device_state \
  phase6_room_group_key_hardening \
  phase7_parser_envelope_negative_vectors \
  phase8_key_transparency_cross_signing_interface \
  phase9_backup_export_encryption_envelope \
  phase10_release_hygiene_audit_prep
  do
    cargo test --no-default-features --features production --test "$test_name"
  done

echo "== release hygiene =="
python3 ./scripts/ci/check_release_hygiene.py

echo "== negative feature gates =="
for features in \
  "production test-support" \
  "production legacy-migration" \
  "production kyber-legacy" \
  "production post-quantum-all" \
  "production mlkem-rustcrypto"
  do
    if cargo check --no-default-features --features "$features"; then
      echo "negative feature gate unexpectedly passed: $features" >&2
      exit 1
    fi
  done

echo "Phase 10 production checks passed."
