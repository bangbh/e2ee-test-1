//! Generated strict production gates.
//!
//! These tests are intentionally stricter than ordinary regression tests. They are designed to
//! FAIL while the repository still contains packaging/API-surface blockers.
//!
//! Use them as a production-readiness checklist:
//! - No nested duplicate project under src/.
//! - No production prelude re-export of test-only in-memory transaction helpers.
//! - No public FakeKeyServer in production modules.
//! - No public legacy parsing helpers compiled as normal production API.
//!
//! If a failure is intentional during migration, keep this test file out of the default suite and
//! run it only before release.

use std::fs;
use std::path::Path;

fn read(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path).expect("source file should be readable")
}

#[test]
fn generated_strict_repo_must_not_contain_nested_duplicate_project() {
    assert!(
        !Path::new("src/Cargo.toml").exists(),
        "production package contains nested src/Cargo.toml; remove duplicate project copy from src/"
    );
    assert!(
        !Path::new("src/src/lib.rs").exists(),
        "production package contains nested src/src/lib.rs; remove duplicate project copy from src/"
    );
    assert!(
        !Path::new("src/tests").exists(),
        "production package contains duplicate tests under src/tests; keep tests only at repository tests/"
    );
}

#[test]
fn generated_strict_production_prelude_must_not_export_in_memory_test_transaction() {
    let production_rs = read("src/runtime/production.rs");
    assert!(
        !production_rs.contains("InMemoryE2eeStateTransaction"),
        "production::prelude currently exposes InMemoryE2eeStateTransaction; move it behind test-support or remove from production prelude"
    );
}

#[test]
fn generated_strict_public_fake_key_server_must_not_be_in_production_module() {
    let device_bundle_rs = read("src/identity/device_bundle.rs");
    assert!(
        !device_bundle_rs.contains("pub struct FakeKeyServer"),
        "FakeKeyServer is public in device_bundle.rs; move mock server into tests or cfg(test/test-support)"
    );
}

#[test]
fn generated_strict_legacy_parsers_must_be_cfg_gated_out_of_production_api() {
    let files = [
        "src/identity/device_bundle.rs",
        "src/protocol/hybrid_envelope.rs",
        "src/identity/signed_pq_key.rs",
        "src/group/room_session.rs",
        "src/protocol/ec_pq_epoch_envelope.rs",
        "src/legacy/pq_ratchet_envelope.rs",
    ];

    for file in files {
        let source = read(file);
        assert!(
            !source.contains("pub fn from_legacy_bytes"),
            "{file} exposes pub fn from_legacy_bytes; cfg-gate legacy parser helpers away from production API"
        );
    }
}
