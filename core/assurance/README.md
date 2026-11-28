# SafeMeet E2EE Assurance v1.0 additions

This source package includes the SafeMeet Core E2EE v1.0 implementation together with assurance artifacts. The assurance directory documents formal models, security analysis, stateful testing, and review support; it does not by itself constitute independent verification or audit.

Added:

- `assurance/formal/*.spthy` — initial Tamarin models.
- `assurance/security_analysis/` — designer-authored Security Analysis v1.0.
- `assurance/audit/` — peer-review/audit scope, claim matrix and release gates.
- `stateful-fuzz/` — standalone high-throughput EC-PQ stateful fuzz crate.
- `tests/e2ee_assurance_stateful_trace.rs` — randomized replay-aware long trace.
- `tests/e2ee_assurance_fault_injection.rs` — receive-state transaction fault injection.

The authoring environment did not contain Cargo/Rust or Tamarin. Therefore this package does not claim that the new Rust harnesses compile or that formal lemmas are proved until they are run on the project build machine.

Recommended one-line PowerShell checks:

```powershell
$env:RUST_BACKTRACE="1"; cargo test --features mlkem-pqcrypto --all-targets -- --nocapture
```

```powershell
cargo test --features mlkem-pqcrypto --test e2ee_assurance_stateful_trace -- --nocapture
```

```powershell
cargo test --features mlkem-pqcrypto --test e2ee_assurance_fault_injection -- --nocapture
```

For the standalone fuzzer:

```powershell
cd stateful-fuzz; cargo fuzz run ec_pq_epoch_trace_fuzz -- -max_total_time=3600
```
