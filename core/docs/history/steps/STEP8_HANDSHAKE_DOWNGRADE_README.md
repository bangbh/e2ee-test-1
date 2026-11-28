# Step 8 — P0 Handshake Downgrade / PQXDH Binding

This step adds integration tests for the initial 1:1 handshake boundary.

New target:

```bash
cargo test --no-default-features --features production --test e2ee_p0_handshake_downgrade
```

If your local feature setup requires the PQ feature explicitly:

```bash
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_p0_handshake_downgrade
```

The tests check that:

- missing PQ prekey inventory fails closed instead of falling back to classical-only;
- exhausted PQ prekeys are not silently reused;
- PQXDH setup rejects responder bundle substitution;
- PQXDH setup rejects initiator bundle substitution;
- the initial PQXDH envelope is bound to the exact classical Olm session id;
- opening the initial payload rejects the wrong responder PQ private key;
- opening the initial payload rejects same-user/device key replacement;
- expected identity rebinding is rejected.

These tests intentionally focus on production entrypoints and fail-closed behavior.
If any of these fail, inspect `src/hybrid_olm_pqxdh.rs`, `src/production.rs`,
`src/device_bundle.rs`, and server/prekey claim code before accepting the change.
