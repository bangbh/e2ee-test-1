# SafeMeet E2EE assurance release gates

An unqualified production-security claim should be blocked until all P0 items below are either closed with evidence or the public claim is explicitly downgraded.

## P0

- [ ] Pinned Tamarin models execute successfully; intended lemmas have preserved proof logs.
- [ ] Independent cryptographic reviewer accepts or revises the hybrid-composition argument.
- [ ] PQ epoch progress under selective drop is explicitly specified and modeled.
- [ ] ML-KEM decapsulation-key retention/lifecycle policy is explicit and tested.
- [ ] Exact vodozemac source boundary and session-ID assumptions are reviewed.
- [ ] Receive durable state transition has an auditable atomic equivalent for actual ratchet+replay state.
- [ ] Outbound send has a staged/durable/idempotent crash-recovery design.

## P1

- [ ] Long stateful fuzz campaigns complete with corpus, coverage and crash logs retained.
- [ ] Target-platform persistence fault injection is captured, including Windows if supported.
- [ ] Production secret store and monotonic rollback source are reviewed if those properties are claimed.
- [ ] First-contact high-assurance trust mechanism is deployed if server-substitution resistance is claimed.
- [ ] Room-key transport PQ protection is verified by construction/evidence, not only a boolean assertion.

## Audit freeze gate

- [ ] Source archive SHA-256 recorded.
- [ ] Cargo.lock and sibling vodozemac commit/source hash recorded.
- [ ] `cargo test --features mlkem-pqcrypto --all-targets` passes on frozen source.
- [ ] Documentation tests pass.
- [ ] clippy/rustfmt/build logs preserved.
- [ ] Test-vector hashes and formal-model hashes preserved.
- [ ] Fuzz campaign logs and unresolved crash list preserved.
- [ ] All accepted residual risks signed off before release/audit publication.
