# Security Architecture Overview

## Goal

The SAFE E2EE core protects message contents and room/session keys from an untrusted server, network adversary, and malicious replay/tamper attempts. Plaintext and private key material should only exist on authorized client devices after the relevant identity, policy, replay, ratchet, and transaction checks have succeeded.

## Primary actors

### Client device

Client devices own and use:

- device identity material;
- classical Olm account/session state;
- post-quantum key material;
- EC/PQ/EC-PQ epoch ratchet ratchet state;
- replay-protection state;
- trust-store state;
- room outbound/inbound session state;
- room keys;
- backup/recovery secret material;
- plaintext.

### Server / key directory / relay

The server may store or relay:

- public device bundles;
- public PQ epoch prekeys;
- encrypted Olm events;
- encrypted room-key events;
- encrypted room-message envelopes;
- signed/transparent device-list evidence, if a production backend exists.

The server must not need:

- private identity keys;
- private PQ keys;
- room keys;
- ratchet private state;
- backup recovery keys;
- plaintext.

### Attacker model summary

The attacker may:

- replay ciphertext;
- reorder ciphertext;
- tamper with envelopes;
- substitute device bundles;
- return stale public keys;
- attempt TOFU replacement;
- route room keys to the wrong recipient;
- downgrade transport or protocol paths;
- cause commit/storage failures;
- attempt parser confusion and non-canonical frame attacks.

See `THREAT_MODEL.md` for the full model.

## Critical security boundaries

### Identity boundary

All downloaded device bundles are untrusted until checked against caller-provided `ExpectedDeviceIdentity`.

Security invariant:

```text
A valid self-signed bundle is not enough.
The bundle must match the expected user_id and device_id from trusted conversation/routing context.
```

### Initial handshake boundary

Initial SafeMeet Olm-ML-KEM Session Binding setup should bind:

- classical Olm session id;
- initiator expected identity;
- responder expected identity;
- initiator bundle;
- responder bundle;
- PQ public/private material;
- canonical envelope encoding;
- policy requiring production-safe parsing and AAD.

Security invariant:

```text
Wrong identity, wrong bundle, wrong PQ key, wrong session id, stale/legacy envelope, or tamper => no plaintext.
```

### 1:1 message boundary

SafeMeet EC-PQ Epoch Ratchet message decrypt should require:

- correct hybrid session id;
- authenticated envelope;
- replay check;
- ratchet state update;
- transaction commit before exposing plaintext.

Security invariant:

```text
Plaintext is exposed only after authenticated decrypt + replay/state commit.
```

### Room-key boundary

Room keys must be shared only when:

- recipient bundle is verified/pinned according to policy;
- device state is not blocked, revoked, or removed;
- recipient matches exact user_id + device_id;
- recipient is a current room member;
- room epoch and member/device epoch are current;
- transport is PQ-protected if production policy requires it;
- encrypted room-key event is not replayed/reinstalled.

Security invariant:

```text
Room key leak is catastrophic; all authorization gates must fail closed.
```

### Room-message boundary

Room messages should bind:

- room id;
- room session id;
- sender user/device;
- message index or ratchet position;
- canonical envelope encoding;
- AEAD/AAD context.

Security invariant:

```text
Room A ciphertext must not decrypt in Room B.
Ciphertext for one sender/session/index must not be replayed under another context.
```

### Storage/transaction boundary

State updates that make a message non-replayable must be committed before plaintext is returned.

Security invariant:

```text
If commit fails, plaintext is not returned.
If rollback is possible, production storage must provide monotonic anti-rollback support.
```

## Non-goals unless separately implemented

The core does not automatically guarantee:

- traffic-analysis resistance;
- sender/recipient metadata hiding from the server;
- production anti-rollback without secure storage/backend support;
- real Key Transparency backend guarantees without a real backend/log;
- secure platform storage unless the integrating app uses one;
- push-notification privacy;
- abuse/rate-limit protection.

These are listed in `KNOWN_LIMITATIONS.md` when not fully implemented.
