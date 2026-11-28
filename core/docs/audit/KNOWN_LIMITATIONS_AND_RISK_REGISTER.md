# Known Limitations and Risk Register

This document records limitations that remain after Phase 11.

| Area | Current status | Risk | Owner |
|---|---|---|---|
| Production CryptoStore | Contract exists; implementation not provided | Secrets/state may be stored insecurely if app implements storage poorly | System/app |
| Anti-rollback | Not solved in E2EE core alone | Attacker may restore old local state snapshot | System/app, possibly backend or hardware |
| Real key server | Not implemented | Server consistency, auth, and prekey atomicity still need production design | Backend |
| Key Transparency backend | Interface only | Cannot claim complete server key-substitution resistance without real log/auditor/gossip | Backend + client verification UX |
| Cross-signing UX | Interface only | User may not verify devices correctly | Product/app |
| Full group agreement | Sender-key + PQ room-key distribution only | Not a full PQ group agreement / MLS replacement | E2EE roadmap |
| Metadata privacy | Out of scope | Server can still see metadata such as sender, recipient, room, timing, sizes | System/backend/privacy design |
| External audit | Not completed | Undiscovered crypto/protocol bugs may remain | Project owner |
| Formal verification | Not completed | Protocol invariants are test-backed, not formally proven | Project owner |
| Side-channel hardening | Not comprehensively reviewed | Timing/memory side channels may remain | Security review |

## Accepted interim position

The project is a strong E2EE core production candidate, not a complete production messenger. Production deployment requires additional system/backend/app work and external review.
