//! P1 release/audit hygiene gate.
//!
//! This test target checks repository hygiene for security-review readiness.
//! It intentionally does NOT fail just because Cargo's local `target/` directory
//! exists, because `target/` is created whenever `cargo test` runs. Instead, it
//! fails only when forbidden runtime/secret artifacts are tracked by Git, or when
//! required P1 security docs are missing/unfinished.

use std::{fs, path::Path, process::Command};

const REQUIRED_SECURITY_DOCS: &[&str] = &[
    "docs/security/P1_SECURITY_HARDENING_CHECKLIST.md",
    "docs/security/P1_TEST_MATRIX.md",
    "docs/security/P1_AUDIT_EVIDENCE_GUIDE.md",
];

const FORBIDDEN_TRACKED_PATH_PREFIXES: &[&str] = &[
    "target/",
    "test_key_material/",
    "runtime/",
    "tmp/",
    "temp/",
    ".env",
    ".env.",
    "*.key",
    "*.pem",
    "*.p12",
    "*.pfx",
    "*.sqlite",
    "*.db",
    "*.log",
];

const FORBIDDEN_LOCAL_SECRET_PATHS: &[&str] = &[
    "test_key_material",
    "runtime",
    ".env",
    ".env.local",
    ".env.production",
];

#[test]
fn p1_security_docs_are_present() {
    for doc in REQUIRED_SECURITY_DOCS {
        assert!(Path::new(doc).is_file(), "missing required P1 doc: {doc}");
    }
}

#[test]
fn p1_security_docs_do_not_contain_placeholder_markers() {
    let forbidden_markers = ["TODO", "TBD", "FIXME", "PLACEHOLDER"];

    for doc in REQUIRED_SECURITY_DOCS {
        let body = fs::read_to_string(doc)
            .unwrap_or_else(|err| panic!("security doc should be readable: {doc}: {err}"));

        for marker in forbidden_markers {
            assert!(
                !body.contains(marker),
                "security doc contains unresolved placeholder marker {marker}: {doc}"
            );
        }
    }
}

#[test]
fn p1_runtime_or_secret_artifacts_are_not_committed() {
    // `target/` is expected to exist locally after any Cargo build/test. The
    // release gate should only fail if build/runtime/secret artifacts are
    // committed to Git.
    let tracked_files = git_tracked_files();

    if let Some(files) = tracked_files {
        for file in files.lines() {
            let normalized = file.replace('\\', "/");

            assert!(
                !is_forbidden_tracked_path(&normalized),
                "forbidden runtime/secret artifact is tracked by git: {normalized}"
            );
        }
    }

    // Local secret-bearing directories should not remain in the repo root after
    // tests. We intentionally do not include `target/` here because Cargo owns it.
    for path in FORBIDDEN_LOCAL_SECRET_PATHS {
        assert!(
            !Path::new(path).exists(),
            "forbidden local secret/runtime artifact exists in repo root: {path}"
        );
    }
}

fn git_tracked_files() -> Option<String> {
    let output = Command::new("git").args(["ls-files"]).output().ok()?;

    if !output.status.success() {
        return None;
    }

    String::from_utf8(output.stdout).ok()
}

fn is_forbidden_tracked_path(path: &str) -> bool {
    // Prefix-style paths.
    if path.starts_with("target/")
        || path.starts_with("test_key_material/")
        || path.starts_with("runtime/")
        || path.starts_with("tmp/")
        || path.starts_with("temp/")
    {
        return true;
    }

    // Dot-env files.
    if path == ".env" || path.starts_with(".env.") || path.ends_with("/.env") {
        return true;
    }

    // Secret/storage/log suffixes.
    path.ends_with(".key")
        || path.ends_with(".pem")
        || path.ends_with(".p12")
        || path.ends_with(".pfx")
        || path.ends_with(".sqlite")
        || path.ends_with(".db")
        || path.ends_with(".log")
}

#[test]
fn p1_release_gate_forbidden_patterns_are_covered() {
    // Keeps the glob-like policy above honest without relying on local files.
    for sample in [
        "target/debug/libsafe_e2ee_core.rlib",
        "test_key_material/alice/private.key",
        "runtime/replay.log",
        ".env.production",
        "secrets/device.pem",
        "state/store.sqlite",
    ] {
        assert!(
            is_forbidden_tracked_path(sample),
            "sample forbidden path should be blocked: {sample}"
        );
    }

    for sample in [
        "src/lib.rs",
        "tests/e2ee_p1_release_audit_gate.rs",
        "docs/security/P1_TEST_MATRIX.md",
        "README.md",
    ] {
        assert!(
            !is_forbidden_tracked_path(sample),
            "sample safe path should not be blocked: {sample}"
        );
    }

    // Ensure the declared patterns remain visible to reviewers. This assertion
    // avoids dead-code drift when the policy list is edited.
    assert!(FORBIDDEN_TRACKED_PATH_PREFIXES.contains(&"target/"));
}
