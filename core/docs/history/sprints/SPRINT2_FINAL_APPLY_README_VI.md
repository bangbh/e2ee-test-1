# SafeMeet Sprint 2 — bản sửa nhất quán cuối

## Quyết định versioning

- `GeneralSparseTripleEnvelope` structural payload giữ `version = 1`.
- Outer canonical `MPQFRAME` của triple envelope dùng `ProtocolVersion::V2`.
- V1 canonical triple frame bị từ chối.
- Bộ kết hợp message key cuối dùng HKDF-SHA-256 V2.

Không được đổi byte đầu của raw structural payload vector từ `01` sang `02`.
Byte `02` trong raw payload là negative vector và phải bị parser từ chối.

## Chạy

```powershell
python .\scripts\check_sprint2_consistency.py
cargo fmt --all
cargo test -p safe-e2ee-core --locked --no-default-features --features production current_behavior_vector_tests::tests::vector_general_sparse_triple_envelope -- --nocapture
cargo test -p safe-e2ee-core --locked --no-default-features --features production --test e2ee_sprint2_hkdf_combiner -- --nocapture
.\scripts\run_sprint2_checks.ps1
```
