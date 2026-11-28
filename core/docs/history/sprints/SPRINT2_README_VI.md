# Hướng dẫn áp dụng Sprint 2

## Mục tiêu

Sprint 2 thay bộ kết hợp khóa cuối của General Sparse Triple Ratchet từ phép băm SHA-256 tùy biến sang HKDF-SHA-256 extract/expand.

## Quyết định versioning

- Payload `GeneralSparseTripleEnvelope` vẫn giữ `version = 1`.
- Canonical `MPQFRAME` của triple envelope chuyển sang `ProtocolVersion::V2`.
- Canonical triple frame V1 bị từ chối.

Cách này giữ nguyên các behavior vector cấu trúc cũ. Vì vậy không được đổi các positive payload vector từ byte đầu `01` sang `02`.

## Chép file

Giải nén gói vào thư mục cha của `safe-e2ee-core-production` và ghi đè các file trùng tên.

## Chạy kiểm tra nhanh

Từ thư mục `safe-e2ee-core-production`:

```powershell
cargo fmt --all
cargo test -p safe-e2ee-core --locked --no-default-features --features production current_behavior_vector_tests::tests::vector_general_sparse_triple_envelope -- --nocapture
cargo test -p safe-e2ee-core --locked --no-default-features --features production --test e2ee_sprint2_hkdf_combiner -- --nocapture
```

Sau đó chạy toàn bộ:

```powershell
.\scripts\run_sprint2_checks.ps1
```

## Kết quả cần có

- 3 behavior-vector tests của `GeneralSparseTripleEnvelope` pass.
- 2 Sprint 2 integration tests pass.
- Sprint 1 crossed-send tests vẫn pass.
- Full production suite và Clippy pass.
