use std::path::Path;

const REQUIRED_FUZZ_TARGETS: &[(&str, &str)] = &[
    (
        "protocol_frame_fuzz",
        "fuzz/fuzz_targets/protocol_frame_fuzz.rs",
    ),
    (
        "backup_envelope_fuzz",
        "fuzz/fuzz_targets/backup_envelope_fuzz.rs",
    ),
    (
        "verified_room_state_fuzz",
        "fuzz/fuzz_targets/verified_room_state_fuzz.rs",
    ),
    (
        "room_key_envelope_fuzz",
        "fuzz/fuzz_targets/room_key_envelope_fuzz.rs",
    ),
];

#[test]
fn security_fuzz_targets_are_declared_in_fuzz_cargo_toml() {
    let cargo_toml = include_str!("../fuzz/Cargo.toml");

    for (target_name, target_path) in REQUIRED_FUZZ_TARGETS {
        assert!(
            cargo_toml.contains(&format!("name = \"{target_name}\"")),
            "missing fuzz target declaration for {target_name}"
        );
        assert!(
            cargo_toml.contains(&format!("path = \"{}\"", target_path.replace("fuzz/", ""))),
            "missing fuzz target path declaration for {target_name}"
        );
    }
}

#[test]
fn security_fuzz_target_files_exist_and_use_libfuzzer_entrypoint() {
    for (target_name, target_path) in REQUIRED_FUZZ_TARGETS {
        let path = Path::new(target_path);
        assert!(path.exists(), "missing fuzz target file for {target_name}");

        let source = std::fs::read_to_string(path)
            .unwrap_or_else(|err| panic!("failed to read {target_path}: {err}"));
        assert!(
            source.contains("#![no_main]"),
            "{target_name} must be a cargo-fuzz no_main target"
        );
        assert!(
            source.contains("fuzz_target!"),
            "{target_name} must define a libfuzzer fuzz_target! entrypoint"
        );
    }
}
