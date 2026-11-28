#!/usr/bin/env bash
set -euo pipefail

cargo test --no-default-features --features production --test generated_01_protocol_encoding_boundaries
cargo test --no-default-features --features production --test generated_02_room_session_transaction_store
cargo test --no-default-features --features production --test generated_03_identity_room_policy_matrix
cargo test --no-default-features --features production --test generated_04_backup_secret_store_contract

echo "Regression generated tests passed."
echo "Run strict release gate separately:"
echo "cargo test --no-default-features --features production --test generated_05_strict_production_gates"
