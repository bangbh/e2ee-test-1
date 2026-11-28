# Request for specialist cryptographic peer review

## Subject

SafeMeet Olm-ML-KEM Session Binding and EC-PQ Epoch Ratchet — pre-audit protocol/security review.

## Materials supplied

- Normative Protocol Specification & Audit Readiness.
- Security Whitepaper.
- Frozen Rust source archive and dependency lockfile.
- Security Analysis v1.0.
- Tamarin symbolic models and model-to-Rust correspondence.
- Deterministic/negative test vectors.
- Stateful fuzz/fault-injection harness and campaign logs when available.

## Requested review questions

1. Is the HKDF-SHA256 V2 combiner an appropriate robust combiner for the exact EC/PQ input distributions and context construction?
2. Are the EC and sparse-PQ branches sufficiently independent under every reachable asynchronous state?
3. What is the exact forward-secrecy exposure window created by retained X25519 receiving keys/skipped keys?
4. What event should formally define post-compromise recovery after full endpoint compromise?
5. Can selective dropping of PQ epoch updates indefinitely suppress quantum-resistant recovery while allowing apparently normal traffic?
6. What is a defensible maximum number of simultaneously retained ML-KEM decapsulation keys?
7. Does binding to the vodozemac/Olm session identifier provide the classical authenticity/uniqueness assumption required by the initial SafeMeet construction?
8. Are any context fields missing from KDF/AAD/signature/replay binding?
9. Do the supplied symbolic models faithfully represent the security-relevant Rust state machine?
10. Which claims should be weakened or removed before publication?

## Requested output

Please classify findings as Critical / High / Medium / Low / Informational and distinguish:

- protocol-design issue;
- proof/model issue;
- implementation-correspondence issue;
- deployment/host assumption;
- documentation/claim-discipline issue.

Counterexamples and suggested minimal protocol changes are preferred over broad recommendations.
