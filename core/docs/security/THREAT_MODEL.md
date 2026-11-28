# Threat Model

## Protected assets

| Asset | Security goal |
|---|---|
| Device private identity keys | Never leave authorized client device. |
| PQ private keys / prekey private material | Never disclosed to server or unauthorized clients. |
| Olm session state | Protected from server and replay/tamper. |
| Sparse-triple ratchet state | Not rollbackable without detection in production; never exposed to server. |
| Room keys | Shared only with authorized verified devices in current room/member epoch. |
| Replay-protection state | Prevent duplicate plaintext exposure. |
| Trust-store state | Prevent silent key substitution, revoked-device reauthorization, and TOFU replacement. |
| Backup/recovery key | Required to decrypt backup; wrong/tampered context fails. |
| Plaintext messages | Exposed only on authorized clients after successful authentication and commit. |

## Trusted components

- Local client cryptographic implementation.
- Local secure storage backend, only if configured and reviewed.
- User/device verification UX, only if it correctly surfaces identity changes.
- Production Key Transparency/cross-signing backend, only if implemented and audited.

## Untrusted or partially trusted components

- Message relay server.
- Public key directory server.
- Network.
- Push-notification service.
- Local disk without secure storage/anti-rollback support.
- Other devices until verified by policy.

## Attacker capabilities

The attacker may:

- observe network traffic;
- replay ciphertext;
- reorder messages;
- drop messages;
- inject malformed envelopes;
- modify ciphertext bytes;
- return wrong public device bundles;
- return stale public device bundles;
- replace a TOFU-pinned bundle with a new key;
- provide wrong PQ prekeys or no PQ prekeys;
- attempt classical-only downgrade;
- send room keys to wrong recipients;
- replay room-key events;
- replay room-message envelopes across rooms/devices/sessions;
- trigger transaction commit failure;
- attempt local state rollback if storage is not protected;
- attempt parser/canonicalization confusion;
- attempt to cause resource exhaustion with malformed messages.

## Attacker limitations assumed by the core

Unless explicitly tested by platform storage/backend integration, the core does not assume it can defeat:

- a fully compromised authorized endpoint after plaintext has been decrypted;
- malware reading process memory;
- physical compromise of a device without secure storage;
- rollback of local files when there is no monotonic storage primitive;
- server-side equivocation without Key Transparency or comparable evidence.

## Security invariants

### Identity binding

```text
Downloaded public state is untrusted until matched against ExpectedDeviceIdentity.
```

### Fail-closed policy

```text
On malformed input, stale policy, wrong identity, replay, tamper, or failed commit, return error or buffered state; never expose plaintext.
```

### Canonical production parsing

```text
Production receive paths must prefer canonical frames and reject legacy/non-canonical inputs unless explicitly in migration/test policy.
```

### Replay protection

```text
The same authenticated ciphertext/event must not cause plaintext exposure or session reinstall twice.
```

### Room-key authorization

```text
Verified device state alone is not enough; recipient, membership, room epoch, member/device epoch, and PQ transport requirements must also hold.
```

### Transactional plaintext exposure

```text
Plaintext is delivered only after replay/ratchet/commit records are durably staged and committed.
```

### Anti-rollback honesty

```text
If the core relies on a backend monotonic counter or platform secure storage for rollback protection, that dependency must be documented and tested separately.
```

## Out of scope unless explicitly added

- Full metadata privacy.
- Deniability analysis.
- Advanced traffic analysis resistance.
- Push notification confidentiality.
- Abuse prevention / rate limiting.
- Server account takeover recovery.
- Formal verification.
- Hardware side-channel resistance.
