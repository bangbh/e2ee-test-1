# P2 E2EE Assurance Patch

This P2 patch does not change the chat-server contract and does not introduce MLS/DMLS. It adds assurance around the E2EE core after P0/P1:

- verified-room-state invariant tests;
- a fuzz target for signed room-state transitions;
- production CI/security-gate scripts;
- a cargo-deny baseline for dependency/license/advisory checks;
- audit/threat-model documentation.

## Apply order

Apply after the consolidated P0/P1 hotfix.

## Commands

PowerShell:

```powershell
.\scripts\run_p2_e2ee_assurance.ps1 -ProjectRoot .
```

Bash:

```bash
./scripts/run_p2_e2ee_assurance.sh .
```

Strict CI mode with external tools required:

```powershell
.\scripts\run_p2_e2ee_assurance.ps1 -ProjectRoot . -RequireExternalTools
```

```bash
REQUIRE_EXTERNAL_TOOLS=1 ./scripts/run_p2_e2ee_assurance.sh .
```

## External tools

Recommended:

```bash
cargo install cargo-deny
cargo install cargo-fuzz
```

## What P2 is intended to catch

P2 is focused on mistakes that can creep in after the P0/P1 security boundary exists:

- accidental acceptance of tampered signed room-state events;
- accidental weakening of the linear event-chain invariant;
- accidental ability for a non-admin joined user to invite another device;
- state hash not changing when membership changes;
- production policy regressions;
- malformed input parser/envelope crashes through fuzzing;
- dependency/advisory/license drift.

## What P2 does not solve

P2 is not a replacement for:

- a production secure-storage backend;
- real platform rollback resistance;
- a key-transparency backend;
- external cryptographic audit;
- a DAG/MLS/DMLS group protocol.

Those remain higher-assurance production work items.
