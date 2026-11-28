#!/usr/bin/env bash
# Collect reproducible audit evidence for the E2EE production profile.
#
# Windows note:
# - Prefer scripts/audit/collect_audit_evidence.ps1 from PowerShell.
# - This Bash script also tries to add the common rustup/cargo paths used by Git Bash/WSL.

set -u

FEATURES="${FEATURES:-production}"
EVIDENCE_DIR="${EVIDENCE_DIR:-docs/security/evidence}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

cd "$REPO_ROOT"

add_path_if_dir() {
  local dir="$1"
  if [[ -n "$dir" && -d "$dir" ]]; then
    case ":$PATH:" in
      *":$dir:"*) ;;
      *) export PATH="$dir:$PATH" ;;
    esac
  fi
}

# Normal Unix/macOS/Linux rustup location.
add_path_if_dir "${HOME:-}/.cargo/bin"

# Git Bash/MSYS: USERPROFILE is often C:\Users\name.
if command -v cygpath >/dev/null 2>&1 && [[ -n "${USERPROFILE:-}" ]]; then
  add_path_if_dir "$(cygpath -u "$USERPROFILE")/.cargo/bin"
fi

# Common Git Bash and WSL Windows paths.
if [[ -n "${USERNAME:-}" ]]; then
  add_path_if_dir "/c/Users/$USERNAME/.cargo/bin"
  add_path_if_dir "/mnt/c/Users/$USERNAME/.cargo/bin"
fi

mkdir -p "$EVIDENCE_DIR"
# Avoid mixing old failed evidence with the new run.
find "$EVIDENCE_DIR" -mindepth 1 -maxdepth 1 -type f ! -name ".gitkeep" ! -name "README.md" -delete

write_environment_error() {
  local output_file="$EVIDENCE_DIR/environment_error.txt"
  {
    echo "COMMAND: environment preflight"
    date -u +"TIMESTAMP: %Y-%m-%dT%H:%M:%SZ"
    echo
    echo "ERROR: required Rust tooling is not visible to this shell."
    echo
    echo "Missing tools: $*"
    echo
    echo "Current shell: ${SHELL:-unknown}"
    echo "Current working directory: $(pwd)"
    echo "PATH: $PATH"
    echo
    echo "Windows PowerShell recommended command:"
    echo "  powershell -ExecutionPolicy Bypass -File scripts/audit/collect_audit_evidence.ps1"
    echo
    echo "Git Bash workaround:"
    echo '  export PATH="$HOME/.cargo/bin:$PATH"'
    echo "  bash scripts/audit/collect_audit_evidence.sh"
    echo
    echo "EXIT_CODE: 127"
  } > "$output_file"
}

missing_tools=()
for tool in cargo rustc; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    missing_tools+=("$tool")
  fi
done

if [[ ${#missing_tools[@]} -ne 0 ]]; then
  write_environment_error "${missing_tools[*]}"
  echo "ERROR: missing required tools: ${missing_tools[*]}" >&2
  echo "See $EVIDENCE_DIR/environment_error.txt" >&2
  exit 127
fi

run_and_capture() {
  local name="$1"
  shift
  local output_file="$EVIDENCE_DIR/$name.txt"
  echo "==> Running $name"
  {
    echo "COMMAND: $*"
    date -u +"TIMESTAMP: %Y-%m-%dT%H:%M:%SZ"
    echo
  } > "$output_file"

  "$@" 2>&1 | tee -a "$output_file"
  local exit_code=${PIPESTATUS[0]}
  {
    echo
    echo "EXIT_CODE: $exit_code"
  } >> "$output_file"

  if [[ "$exit_code" -ne 0 ]]; then
    echo "WARNING: $name failed with exit code $exit_code" >&2
  fi
}

run_git_metadata() {
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    run_and_capture git_status git status --short
    run_and_capture git_rev_parse_head git rev-parse HEAD
  else
    for name in git_status git_rev_parse_head; do
      local output_file="$EVIDENCE_DIR/$name.txt"
      {
        echo "COMMAND: $name"
        date -u +"TIMESTAMP: %Y-%m-%dT%H:%M:%SZ"
        echo
        echo "UNAVAILABLE: this directory is not a valid Git checkout."
        echo "Use a real Git clone if commit-hash evidence is required."
        echo
        echo "EXIT_CODE: 0"
      } > "$output_file"
    done
  fi
}

run_git_metadata
run_and_capture rustc_version rustc --version
run_and_capture cargo_version cargo --version
run_and_capture cargo_fmt_check cargo fmt --check
run_and_capture cargo_clippy cargo clippy --no-default-features --features "$FEATURES" --all-targets -- -D warnings
run_and_capture cargo_test_tests cargo test --no-default-features --features "$FEATURES" --tests
run_and_capture cargo_test_full cargo test --no-default-features --features "$FEATURES"

targets=(
  e2ee_alice_bob_full_system_flow
  e2ee_p0_common_smoke
  e2ee_p0_room_key_policy
  e2ee_p0_room_epoch_policy
  e2ee_p0_cross_context_replay
  e2ee_p0_storage_rollback
  e2ee_p0_parser_negative_vectors
  e2ee_p0_handshake_downgrade
  e2ee_p0_multi_device_rotation
  e2ee_p0_concurrency_race
  e2ee_p0_anti_rollback_marker
  e2ee_p1_backup_export_recovery
  e2ee_p1_identity_evidence_kt_cross_signing
  e2ee_p1_secret_store_redaction_contract
  e2ee_p1_release_audit_gate
)

for target in "${targets[@]}"; do
  run_and_capture "test_$target" cargo test --no-default-features --features "$FEATURES" --test "$target"
done

echo "Evidence written to $EVIDENCE_DIR"
