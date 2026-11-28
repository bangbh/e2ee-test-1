# Phase 8 — Key Transparency / Cross-Signing Verification Interface

Phase 8 adds the E2EE-side identity-verification interface. It does **not**
implement a production key-transparency backend, transparency log, auditor,
monitor, gossip protocol, or app UX ceremony.

## Boundary

SERVER / SYSTEM / APP:

- publishes public device bundles
- may provide cross-signing chains
- may provide key-transparency inclusion/consistency/freshness proofs
- implements the real transparency log and monitors
- implements safety-number / QR / cross-signing UX

CLIENT E2EE CORE:

- verifies the downloaded bundle against caller-supplied expected identity
- validates that proof subject matches the expected user/device
- validates that proof fingerprint matches the bundle identity keys
- rejects stale or incomplete key-transparency proofs
- rejects silent downgrade from verified identity to TOFU
- rejects terminal negative trust states such as blocked/revoked/removed

## Main module

```rust
safe_e2ee_core::identity_verification
```

Important types:

```rust
IdentityVerificationRequirement
IdentityAssuranceLevel
DeviceIdentityVerificationStatus
DeviceIdentityEvidence
DeviceIdentityVerificationDecision
CrossSigningVerifier
KeyTransparencyVerifier
CrossSigningVerification
KeyTransparencyVerification
```

## Production usage

```rust
use safe_e2ee_core::production::prelude::*;

let decision = ProductionE2eeContext::new().evaluate_device_identity_evidence(
    expected_device,
    &device_public_bundle,
    IdentityVerificationRequirement::RequireKeyTransparency,
    evidence,
)?;

if decision.can_promote_to_verified {
    // app may promote this device in TrustStore after committing local state
}
```

## Security note

A successful Phase 8 `KeyTransparencyVerification` means the **caller supplied**
a proof object that E2EE core accepted. This crate still does not provide the
backend transparency log. Until the system/backend implements a real log and
monitoring, products must not claim full server key-substitution resistance from
Phase 8 alone.
