# Test vector fix

This package restores `tests/test_vectors/`, which is required by `tests/protocol_test_vectors.rs`.

The previous production-candidate cleanup removed runtime demo artifacts, but also removed canonical JSON test vectors by mistake. These files are not demo secrets and are safe to keep in the repository:

- `tests/test_vectors/canonical/frame_v2_hybrid_envelope.json`
- `tests/test_vectors/canonical/frame_v2_device_bundle_payload_stub.json`
- `tests/test_vectors/current/*.json`

They are deterministic public test vectors used to verify protocol encoding/decoding. They do not contain private keys or production secrets.
