//! Phase 10 release-hygiene checks.
//!
//! This is not a cryptographic test. It is a production packaging test that
//! makes release hygiene machine-checkable before pushing to GitLab.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path.as_ref())
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.as_ref().display()))
}

fn assert_missing(path: impl AsRef<Path>) {
    assert!(
        !path.as_ref().exists(),
        "forbidden release artifact exists: {}",
        path.as_ref().display()
    );
}

#[test]
fn phase10_forbidden_demo_and_local_secret_artifacts_are_absent() {
    let root = root();

    for name in [
        "demo_key_material",
        "store",
        "serialized_matrix_pq_demo",
        "test_key_material",
    ] {
        assert_missing(root.join(name));
        assert_missing(root.join("src").join(name));
    }

    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "target" || name == ".git" {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            assert!(
                !name.ends_with(".bak") && !name.contains(".bak."),
                "backup file should not be committed: {}",
                path.display()
            );
        }
    }
}

#[test]
fn phase10_public_protocol_test_vectors_are_retained() {
    let root = root();

    for rel in [
        "tests/test_vectors/canonical/frame_v2_hybrid_envelope.json",
        "tests/test_vectors/canonical/frame_v2_device_bundle_payload_stub.json",
    ] {
        assert!(
            root.join(rel).exists(),
            "missing required test vector: {rel}"
        );
    }
}

#[test]
fn phase10_production_feature_guard_is_documented_and_present() {
    let root = root();
    let cargo = read(root.join("Cargo.toml"));
    let lib = read(root.join("src/lib.rs"));

    for feature in [
        "production",
        "test-support",
        "legacy-migration",
        "kyber-legacy",
        "post-quantum-all",
        "mlkem-rustcrypto",
    ] {
        assert!(
            cargo.contains(feature),
            "Cargo.toml missing feature: {feature}"
        );
    }

    assert!(
        lib.contains("production build must not enable test-support"),
        "src/lib.rs must keep fail-closed production feature guard"
    );
}

#[test]
fn phase10_release_and_audit_docs_exist() {
    let root = root();

    for rel in [
        "README.md",
        "SECURITY.md",
        "docs/security/RELEASE_CHECKLIST.md",
        "docs/audit/AUDIT_PREP.md",
        "docs/history/phases/PHASE10_RELEASE_HYGIENE_AUDIT_PREP.md",
        "scripts/ci/check_release_hygiene.py",
        "scripts/ci/run_production_checks.ps1",
        "scripts/ci/run_production_checks.sh",
        ".gitlab-ci.example.yml",
        ".gitlab/CODEOWNERS",
    ] {
        assert!(root.join(rel).exists(), "missing release/audit file: {rel}");
    }
}

#[test]
fn phase10_test_support_modules_are_not_exported_unconditionally() {
    let root = root();
    let lib = read(root.join("src/lib.rs"));

    let test_file_store_idx = lib
        .find("pub mod test_file_key_store")
        .expect("test_file_key_store module declaration missing");
    let public_directory_idx = lib
        .find("pub mod public_key_directory")
        .expect("public_key_directory module declaration missing");

    let before_test_store = &lib[..test_file_store_idx];
    let before_public_dir = &lib[..public_directory_idx];

    assert!(
        before_test_store
            .rfind("feature = \"test-support\"")
            .is_some(),
        "test_file_key_store must stay gated behind tests/test-support"
    );
    assert!(
        before_public_dir
            .rfind("feature = \"test-support\"")
            .is_some(),
        "public_key_directory must stay gated behind tests/test-support"
    );
}
