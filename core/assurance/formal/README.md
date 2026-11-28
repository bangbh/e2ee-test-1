# SafeMeet formal-model package v1.0

This directory contains the initial symbolic models for the SafeMeet E2EE v1.0 implementation profile.

## Files

- `01_olm_mlkem_binding.spthy` — SafeMeet Olm-ML-KEM Session Binding: identity subject binding, ML-KEM contribution, initial AEAD, replay-at-most-once abstraction, and compromise events.
- `02_ec_pq_epoch_ratchet.spthy` — SafeMeet EC-PQ Epoch Ratchet: staged receive, sparse PQ update, replay-at-most-once, prekey consumption after commit, and branch compromise events.
- `03_combined_e2ee.spthy` — small combined query model for branch compromise and post-compromise-recovery questions.
- `MODEL_TO_RUST_MAP.md` — correspondence between model facts/rules and the Rust implementation.

## Status

**INITIAL FORMAL MODEL / FORMAL-PENDING. NOT A FORMAL PROOF YET.**

The authoring environment did not contain `tamarin-prover`, so this package does not claim that the lemmas have been discharged. The required next step is to run the models under a pinned Tamarin release, preserve the generated proof logs, fix any syntax/model errors, and retain all counterexample traces.

## Reproducible execution

The repository includes evidence-collection wrappers that record the Tamarin
version, SHA-256 of each model, raw proof logs, and command exit status:

```powershell
.\scripts\audit\run_tamarin_evidence.ps1
```

```bash
./scripts/audit/run_tamarin_evidence.sh
```

These scripts deliberately fail if `tamarin-prover` is unavailable. A zero
exit code is execution evidence, not by itself an independent proof review; the
lemma summaries and model-to-Rust correspondence still require inspection.

## Model abstractions

1. The classical Olm layer is treated as an authenticated established-session fact. Its security must be reviewed separately at the vodozemac boundary.
2. ML-KEM is represented by symbolic encapsulation/decapsulation equations, not by FIPS-203 arithmetic.
3. HKDF, SHA-256, XChaCha20-Poly1305, Ed25519, and ML-DSA are idealized as symbolic constructors/security boundaries.
4. Exact implementation resource bounds are checked by Rust tests/stateful fuzzing rather than encoded as large arithmetic state in Tamarin.
5. Durable storage is abstracted as commit/no-commit; the fault-injection harness tests concrete file persistence.
6. Selective dropping of PQ updates is a required next refinement before claiming active-adversary PCS.

## Proof acceptance rule

A property may be called "formally verified" only if:

- the exact `.spthy` file hash is recorded;
- the exact Tamarin version is recorded;
- `--prove` completes with all intended lemmas proved;
- no unreviewed `sorry`/manual assumption is used for the claimed property;
- the model-to-Rust correspondence is independently reviewed;
- proof logs are included in the frozen audit evidence package.
