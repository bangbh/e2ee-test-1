#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
formal_dir="$repo_root/assurance/formal"
evidence_dir="$repo_root/docs/security/evidence/formal"
mkdir -p "$evidence_dir"

if ! command -v tamarin-prover >/dev/null 2>&1; then
  echo "tamarin-prover is not installed or not on PATH. No formal-proof claim may be made." >&2
  exit 127
fi

tamarin-prover --version > "$evidence_dir/tamarin_version.txt" 2>&1
models=(01_olm_mlkem_binding.spthy 02_ec_pq_epoch_ratchet.spthy 03_combined_e2ee.spthy)
: > "$evidence_dir/model_run_summary.tsv"

for model in "${models[@]}"; do
  path="$formal_dir/$model"
  [[ -f "$path" ]] || { echo "Missing formal model: $path" >&2; exit 2; }
  hash="$(sha256sum "$path" | awk '{print $1}')"
  base="${model%.spthy}"
  printf '%s  %s\n' "$hash" "$model" > "$evidence_dir/$base.sha256.txt"
  set +e
  tamarin-prover --prove "$path" 2>&1 | tee "$evidence_dir/$base.proof.log"
  status=${PIPESTATUS[0]}
  set -e
  printf '%s\tSHA256=%s\tEXIT=%s\n' "$model" "$hash" "$status" >> "$evidence_dir/model_run_summary.tsv"
  if [[ $status -ne 0 ]]; then
    echo "INCOMPLETE: at least one Tamarin model failed to execute/prove. Inspect proof logs." > "$evidence_dir/FORMAL_STATUS.txt"
    exit "$status"
  fi
done

echo "EXECUTED: all three commands returned exit code 0. Human review of lemma summaries and model-to-code correspondence is still required before any formal-verification claim." > "$evidence_dir/FORMAL_STATUS.txt"
echo "Tamarin evidence written to $evidence_dir"
