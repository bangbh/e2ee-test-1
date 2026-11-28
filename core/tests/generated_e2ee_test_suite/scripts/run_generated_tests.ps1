$ErrorActionPreference = "Stop"

cargo test --no-default-features --features production --test generated_01_protocol_encoding_boundaries
cargo test --no-default-features --features production --test generated_02_room_session_transaction_store
cargo test --no-default-features --features production --test generated_03_identity_room_policy_matrix
cargo test --no-default-features --features production --test generated_04_backup_secret_store_contract

Write-Host "Regression generated tests passed."
Write-Host "Run strict release gate separately:"
Write-Host "cargo test --no-default-features --features production --test generated_05_strict_production_gates"
