#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
command -v cargo >/dev/null || { echo 'Cargo not installed' >&2; exit 1; }
cargo generate-lockfile
cargo fetch --locked
dep_tree="$(cargo tree --locked -i vodozemac)"
printf '%s
' "$dep_tree"
grep -q 'vodozemac v0.11.2' <<< "$dep_tree"
cargo check --locked --no-default-features --features mlkem-pqcrypto --examples
cargo test --locked --no-default-features --features mlkem-pqcrypto --all-targets
cargo test --locked --no-default-features --features mlkem-pqcrypto --release --all-targets
cargo test --locked --no-default-features --features mlkem-pqcrypto --doc
cargo check --locked --no-default-features --features production --lib
cargo test --locked --no-default-features --features production --lib
cargo check --locked --no-default-features --features production --examples
for i in {1..8}; do
  cargo run --locked --release --no-default-features --features mlkem-pqcrypto --example "flow_$i"
done
cargo clippy --locked --no-default-features --features production --lib -- -D warnings
python3 scripts/ci/check_release_hygiene.py
printf 'PASS: commands in this script completed. Security audit and server integration not covered.\n'
