# SafeMeet E2EE assurance artifact index v1.0

## Frozen implementation basis

- Source archive: `safe-e2ee-core-production-v1.0.zip`
- SHA-256: recorded in the external release manifest
- Public protocol names:
  - **SafeMeet Olm-ML-KEM Session Binding**
  - **SafeMeet EC-PQ Epoch Ratchet**

## Assurance artifacts in this package

1. `formal/` — Tamarin symbolic models and model-to-Rust correspondence.
2. `security_analysis/SafeMeet_Core_E2EE_Security_Analysis_v1.0.docx` — designer-authored pre-audit analysis.
3. `stateful_fuzz/` — long-trace libFuzzer target, randomized replay-aware trace test, persistence fault-injection test.
4. `audit/reference_docs/` — renamed whitepaper and normative protocol specification.
5. `audit/AUDITOR_SCOPE_OF_WORK.md` — recommended independent implementation-audit scope.
6. `audit/PEER_REVIEW_REQUEST.md` — reviewer-facing request and questions.
7. `audit/RELEASE_GATES.md` — evidence gates before an unqualified production security claim.
8. `audit/CLAIM_EVIDENCE_MATRIX.md` — claim-to-evidence mapping.
9. `scripts/` — formal-model and assurance runner scripts.

## Assurance status

This package prepares evidence for independent review. It does **not** itself create peer review or an independent audit. Those labels are reserved for external reviewers/auditors who are organizationally independent of the implementation team.

The formal models were authored in an environment without Tamarin installed. They therefore remain **FORMAL-PENDING** until a pinned Tamarin run produces preserved proof logs and an independent expert reviews the model-to-code correspondence.
