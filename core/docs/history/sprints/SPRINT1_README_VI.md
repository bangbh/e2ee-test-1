# SafeMeet Sprint 1 Hardening

## Mục tiêu Sprint 1

Sprint 1 xử lý hai release blocker đã được phát hiện khi đối chiếu source code với white paper:

1. **Crossed/simultaneous sends của EC ratchet**: hai phía gửi trước khi nhận message của nhau phải vẫn giải mã được.
2. **Initial handshake replay protection**: mọi API production mở initial hybrid payload phải bắt buộc nhận `ReplayProtectionState` và chỉ commit replay record sau khi xác thực thành công.

Sprint này chưa xử lý atomic persistence hoàn chỉnh, hybrid combiner V2, scalable replay store, formal model hoặc stateful fuzzing. Các hạng mục đó thuộc Sprint 2 trở đi.

## Thay đổi chính

### 1. EC ratchet giữ lịch sử receiving key có giới hạn

`ECMessageRatchetState` trước đây chỉ giữ receiving key mới nhất. Khi Alice và Bob cùng gửi, message của đối phương có thể vẫn được mã hóa cho public key trước đó, khiến AEAD thất bại.

Bản Sprint 1:

- giữ `VecDeque<ECKeyPair>` theo thứ tự cũ → mới;
- giữ tối đa `max_skipped_message_keys + 1` keypair;
- tạo nhiều candidate EC key từ các keypair được giữ;
- thử AEAD theo thứ tự newest-first;
- chỉ stage/commit candidate xác thực thành công;
- không thay đổi wire format hiện tại.

Đây là hardening tương thích wire hiện tại. Cơ chế trial-candidate vẫn cần được audit về hiệu năng và side-channel trước production release.

### 2. Initial replay protection trở thành bắt buộc

Chữ ký mới của API production:

```rust
pub fn open_initial_payload(
    self,
    replay: &mut ReplayProtectionState,
    peer_device_id: &str,
    classical_olm_session_id: &str,
    initiator_expected: ExpectedDeviceIdentity<'_>,
    initiator_bundle: &DevicePublicBundle,
    responder_expected: ExpectedDeviceIdentity<'_>,
    responder_bundle: &DevicePublicBundle,
    responder_pq_private_key: &PQKeyPair,
    envelope_bytes: &[u8],
) -> Result<HybridOlmPqxdhInboundOpen>
```

Thứ tự xử lý:

```text
reject replay
→ verify bundles / decapsulate / authenticate AEAD
→ stage replay identifier
→ commit replay state
→ return plaintext
```

Nếu authentication hoặc replay commit thất bại, plaintext bị zeroize và không được trả về.

## Test mới

- `src/ec_message_ratchet.rs`
  - `crossed_send_retains_the_previous_receiving_key`
  - `retained_receiving_key_history_is_bounded`
- `tests/e2ee_sprint1_crossed_send.rs`
  - crossed send hai chiều;
  - nhiều vòng crossed send liên tiếp.
- `tests/e2ee_p2_production_api_surface.rs`
  - xác nhận API initial open bắt buộc replay state, reject, stage và commit.

## Yêu cầu môi trường

- Rust stable mới nhất;
- `rustfmt` và `clippy`;
- Git tùy chọn.

Cài Rust:

### Windows PowerShell

```powershell
winget install Rustlang.Rustup
rustup default stable
rustup component add rustfmt clippy
```

Đóng PowerShell và mở lại nếu `cargo` chưa được nhận diện.

### Linux / macOS

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup default stable
rustup component add rustfmt clippy
```

## Chạy nhanh

Tại thư mục gốc `SafeMeet_Sprint1`:

### Linux / macOS

```bash
chmod +x scripts/run_sprint1_checks.sh
./scripts/run_sprint1_checks.sh
```

### Windows PowerShell

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\run_sprint1_checks.ps1
```

## Chạy từng lệnh

```bash
cargo fmt --all --check
cargo metadata --locked
cargo test -p safe-e2ee-core --locked --no-default-features --features production
cargo clippy -p safe-e2ee-core --locked --no-default-features --features production -- -D warnings
```

Chỉ chạy test Sprint 1:

```bash
cargo test -p safe-e2ee-core \
  --locked \
  --no-default-features \
  --features production \
  --test e2ee_sprint1_crossed_send \
  -- --nocapture
```

## Kết quả mong đợi

- `cargo fmt --check`: pass;
- toàn bộ production tests: pass;
- hai crossed-send tests: pass;
- clippy không có warning;
- các feature combination nguy hiểm bị từ chối biên dịch.

## Lưu ý bảo mật

Bản này là **Sprint 1 hardening**, chưa phải production-certified release. Trước khi production cần tiếp tục:

- atomic persistence cho actual ratchet + replay state;
- thay/review hybrid message-key combiner;
- PQ epoch transport và decapsulation-key lifecycle;
- stateful fuzzing;
- formal model;
- independent cryptographic audit.
