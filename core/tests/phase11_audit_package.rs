//! Phase 11 audit-package tests.
//!
//! These tests do not prove protocol security. They make sure the release tree
//! contains the review artifacts needed by a security reviewer and that those
//! artifacts preserve the project boundary: E2EE core here, system/backend/app
//! integration elsewhere.

use std::{fs, path::Path};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|err| panic!("failed to read {rel}: {err}"))
}

#[test]
fn phase11_required_audit_documents_exist() {
    for rel in [
        "docs/history/phases/PHASE11_SECURITY_REVIEW_AUDIT_PACKAGE.md",
        "docs/audit/PROTOCOL_SECURITY_SPEC.md",
        "docs/audit/SECURITY_INVARIANTS.md",
        "docs/audit/THREAT_MODEL_TRACEABILITY.md",
        "docs/audit/TEST_AND_NEGATIVE_VECTOR_INDEX.md",
        "docs/audit/AUDITOR_REVIEW_GUIDE.md",
        "docs/audit/KNOWN_LIMITATIONS_AND_RISK_REGISTER.md",
        "docs/audit/API_SURFACE_REVIEW.md",
        "docs/audit/CRYPTO_BOUNDARY_MAP.md",
        "scripts/audit/generate_audit_manifest.py",
        "scripts/audit/run_audit_package_checks.ps1",
        "scripts/audit/run_audit_package_checks.sh",
    ] {
        assert!(
            root().join(rel).exists(),
            "missing Phase 11 audit artifact: {rel}"
        );
    }
}

#[test]
fn phase11_protocol_spec_mentions_core_security_controls() {
    let spec = read("docs/audit/PROTOCOL_SECURITY_SPEC.md");

    for needle in [
        "ProductionE2eeContext",
        "canonical `MPQFRAME`",
        "expected identity",
        "Plaintext must not be considered committed if state persistence fails",
        "sender-key group encryption",
        "Secret-state storage contract",
        "Backup/export envelope",
    ] {
        assert!(spec.contains(needle), "protocol spec missing: {needle}");
    }
}

#[test]
fn phase11_invariants_cover_production_replay_room_and_backup() {
    let invariants = read("docs/audit/SECURITY_INVARIANTS.md");

    for needle in [
        "production + test-support",
        "Production accepts canonical `MPQFRAME` only",
        "Production verification requires expected `user_id` and `device_id`",
        "Plaintext is exposed only after the persistence transaction commits",
        "Room keys are never distributed over non-PQ-protected transport",
        "Secret record AAD must bind user, device, record type, scope, and version",
        "Wrong recovery key must fail",
    ] {
        assert!(invariants.contains(needle), "invariants missing: {needle}");
    }
}

#[test]
fn phase11_traceability_maps_threats_to_tests() {
    let trace = read("docs/audit/THREAT_MODEL_TRACEABILITY.md");

    for needle in [
        "Legacy downgrade",
        "Server key substitution",
        "Replay attack",
        "Malformed frame/parser confusion",
        "Revoked device receives room key",
        "Backup tampering",
        "phase7",
        "phase8",
        "phase9",
    ] {
        assert!(trace.contains(needle), "traceability missing: {needle}");
    }
}

#[test]
fn phase11_known_limitations_keep_system_boundary_explicit() {
    let limitations = read("docs/audit/KNOWN_LIMITATIONS_AND_RISK_REGISTER.md");
    let boundary = read("docs/audit/CRYPTO_BOUNDARY_MAP.md");

    for needle in [
        "Production CryptoStore",
        "Anti-rollback",
        "Real key server",
        "Key Transparency backend",
        "External audit",
    ] {
        assert!(
            limitations.contains(needle),
            "limitations missing: {needle}"
        );
    }

    for needle in [
        "E2EE core responsibilities",
        "System/app/backend responsibilities",
        "must not store or generate",
        "room keys",
        "plaintext messages",
    ] {
        assert!(boundary.contains(needle), "boundary map missing: {needle}");
    }
}

#[test]
fn phase11_test_index_lists_all_phase_tests_and_negative_gates() {
    let index = read("docs/audit/TEST_AND_NEGATIVE_VECTOR_INDEX.md");

    for test_name in [
        "phase1_production_lock",
        "phase2_safe_api_surface",
        "phase3_replay_ratchet_persistence",
        "phase4_e2ee_secret_state_contract",
        "phase5_identity_trust_device_state",
        "phase6_room_group_key_hardening",
        "phase7_parser_envelope_negative_vectors",
        "phase8_key_transparency_cross_signing_interface",
        "phase9_backup_export_encryption_envelope",
        "phase10_release_hygiene_audit_prep",
        "phase11_audit_package",
    ] {
        assert!(index.contains(test_name), "test index missing: {test_name}");
    }

    for forbidden_combo in [
        "production test-support",
        "production legacy-migration",
        "production kyber-legacy",
        "production post-quantum-all",
        "production mlkem-rustcrypto",
    ] {
        assert!(
            index.contains(forbidden_combo),
            "test index missing negative feature gate: {forbidden_combo}"
        );
    }
}

#[test]
fn phase11_scripts_are_dependency_light_and_manifest_script_targets_json() {
    let manifest_script = read("scripts/audit/generate_audit_manifest.py");
    let hygiene_script = read("scripts/ci/check_release_hygiene.py");

    assert!(manifest_script.contains("AUDIT_MANIFEST.generated.json"));
    assert!(manifest_script.contains("hashlib"));
    assert!(manifest_script.contains("sha256"));

    // Keep these scripts runnable on a fresh CI image without Python packages.
    assert!(!manifest_script.contains("import requests"));
    assert!(!manifest_script.contains("import yaml"));
    assert!(!hygiene_script.contains("import requests"));
}
