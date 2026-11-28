# Bộ test bổ sung cho safe-e2ee-core

Bộ này được sinh để bổ sung cho test Alice/Bob full-system-flow. Nó không thể chứng minh “an toàn tuyệt đối”, nhưng giúp bạn tăng coverage theo hướng production-readiness.

## Các file test

| File | Mục đích |
|---|---|
| `generated_01_protocol_encoding_boundaries.rs` | Parser/encoding boundary: truncation, trailing bytes, invalid UTF-8, unknown frame version/suite/type. |
| `generated_02_room_session_transaction_store.rs` | Room session transaction: prepare không mutate, stale commit fail, save/load qua `E2eeSecretStore` có AAD. |
| `generated_03_identity_room_policy_matrix.rs` | Matrix test cho room-key policy và identity evidence binding. |
| `generated_04_backup_secret_store_contract.rs` | Backup envelope malformed/trailing/context drift + typed secret store AAD/version/delete/CAS default. |
| `generated_05_strict_production_gates.rs` | Production gate nghiêm ngặt. File này có thể FAIL hiện tại vì repo còn nested `src/Cargo.toml`, `FakeKeyServer`, legacy APIs, `InMemoryE2eeStateTransaction` trong prelude. |

## Cách copy vào repo

Từ thư mục gốc repo:

```bash
cp /path/to/generated_e2ee_test_suite/tests/generated_*.rs tests/
```

Hoặc nếu bạn giải nén zip này vào repo:

```bash
cp generated_e2ee_test_suite/tests/generated_*.rs tests/
```

## Chạy regression tests thường xuyên

Chạy 4 file đầu trước:

```bash
cargo test --no-default-features --features production --test generated_01_protocol_encoding_boundaries
cargo test --no-default-features --features production --test generated_02_room_session_transaction_store
cargo test --no-default-features --features production --test generated_03_identity_room_policy_matrix
cargo test --no-default-features --features production --test generated_04_backup_secret_store_contract
```

Chạy toàn bộ suite production:

```bash
cargo test --no-default-features --features production
```

## Chạy strict production gates

File này dùng để chặn release, không phải lúc nào cũng pass trong giai đoạn candidate:

```bash
cargo test --no-default-features --features production --test generated_05_strict_production_gates
```

Nếu fail, đọc message lỗi. Ví dụ:

- Nested `src/Cargo.toml` nghĩa là package bị lồng duplicate project.
- `FakeKeyServer` public nghĩa là mock server chưa được chuyển vào tests hoặc `cfg(test)`.
- `from_legacy_bytes` public nghĩa là legacy parser helper chưa bị cfg-gate khỏi production API.
- `InMemoryE2eeStateTransaction` trong prelude nghĩa là production app có thể import nhầm helper in-memory.

## Đo coverage

```bash
cargo install cargo-llvm-cov
cargo llvm-cov --no-default-features --features production --html
```

Mở report:

```bash
open target/llvm-cov/html/index.html
```

Windows PowerShell:

```powershell
start target/llvm-cov/html/index.html
```

## Lưu ý quan trọng

Test không thay thế external audit, fuzzing, cargo audit, threat modeling và review crypto. Sau khi thêm test này, vẫn cần:

```bash
cargo fmt --check
cargo test --no-default-features --features production
cargo audit
cargo llvm-cov --no-default-features --features production --html
```
