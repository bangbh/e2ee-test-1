# P3 Crash Consistency Contract

P3 defines the crash-consistency contract for E2EE state. The E2EE core cannot guarantee atomicity by itself; production apps must implement the storage boundary so these sequences fail closed.

## Critical state groups

- `VerifiedRoomState`
- replay protection state
- trust/device state
- room inbound/outbound sessions
- rollback markers
- backup metadata

## Required write order for rollback-protected state

1. Encode `MPQSTATE` envelope with expected context.
2. Write encrypted state blob with authenticated AAD.
3. Advance monotonic marker/CAS generation.
4. Re-read and verify marker + envelope.
5. Commit application transaction.

## Crash cases that must be tested by host apps

- crash after state blob write but before marker advance;
- crash after marker advance but before app transaction commit;
- crash during room-key rotation after a member kick;
- crash after `VerifiedRoomState` update but before session retirement;
- crash after replay marker update but before plaintext delivery commit.

## Expected behavior

When uncertain, the client must fail closed: reject decryption/share, re-sync signed room-state events, or require local recovery. It must not silently fall back to older membership or trust state.
