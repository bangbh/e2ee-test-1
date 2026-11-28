#!/usr/bin/env python3
"""Static guardrails for findings F-02..F-08 and AR-01/AR-16.

This script is intentionally conservative. It does not replace Rust tests or a
security audit; it prevents accidental regression of the exact source patterns
that triggered the pre-review findings.
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
PQ = (ROOT / "src/ratchet/general_sparse_pq.rs").read_text(encoding="utf-8")
EC = (ROOT / "src/ratchet/ec_message_ratchet.rs").read_text(encoding="utf-8")
COMBINED = (ROOT / "src/ratchet/ec_pq_epoch_ratchet.rs").read_text(encoding="utf-8")
KEM = (ROOT / "src/crypto/pq.rs").read_text(encoding="utf-8")
LIFECYCLE = (ROOT / "src/ratchet/pq_epoch_transport.rs").read_text(encoding="utf-8")
HYBRID = (ROOT / "src/session/hybrid_olm_mlkem.rs").read_text(encoding="utf-8")

errors = []

def require(condition: bool, message: str) -> None:
    if not condition:
        errors.append(message)

# F-02: the ineffective shadow-copy zeroization pattern must stay gone.
require("epoch_chain_key_to_zeroize" not in PQ, "F-02 regression: shadow-copy zeroization returned")

# F-03: skipped derivation must bind to recorded epoch start, not epoch_id * epoch_size.
require("epoch_start_message_number" in PQ, "F-03 regression: recorded epoch-start message number missing")
require("message_number_for_epoch" not in PQ, "F-03 regression: epoch_id*epoch_size message reconstruction returned")

# F-04: KEM encapsulation must not instantiate a dummy local keypair.
require("dummy_sender" not in PQ, "F-04 regression: dummy ML-KEM sender keypair returned")
require("pub fn encapsulate_to" in KEM, "F-04 regression: static ML-KEM encapsulation API missing")
require("PQKeyPair::encapsulate_to(&responder_pk)" in HYBRID,
        "F-04 regression: Olm-ML-KEM session setup still uses instance encapsulate()")
require(".encapsulate(&responder_pk)" not in HYBRID,
        "F-04 regression: production session setup calls gated instance encapsulate()")

# F-05 / AR-16: lower and top-level one-call send helpers must be gated out of strict production.
for text, signature in [
    (EC, "pub fn encrypt_next_header"),
    (PQ, "pub fn encrypt_next_header"),
    (COMBINED, "pub fn encrypt_next("),
]:
    pos = text.find(signature)
    require(pos >= 0, f"Expected compatibility helper missing: {signature}")
    if pos >= 0:
        prefix = text[max(0, pos - 300):pos]
        require('cfg(any(test, not(feature = "production")))' in prefix,
                f"F-05/AR-16 regression: {signature} is not production-gated")
require("pub fn prepare_encrypt_next(" in COMBINED, "AR-16 regression: top-level staged send preparation missing")
require("pub fn commit_prepared_send(" in COMBINED, "AR-16 regression: top-level staged send commit missing")

# F-07: active ratchet constructors/limit validation must not use assert!.
active_constructor_region = PQ[PQ.find("impl GeneralSparsePQState"):PQ.find("fn current_unix_time_secs")]
require("assert!(epoch_size" not in active_constructor_region, "F-07 regression: epoch_size assert returned")
validate_pos = COMBINED.find("fn validate_limits")
if validate_pos >= 0:
    require("assert!(" not in COMBINED[validate_pos:validate_pos + 900], "F-07 regression: limit validation panics")

# F-08: lifecycle must enforce a hard global active-key bound.
require("MAX_RETAINED_PQ_EPOCH_PRIVATE_KEYS" in LIFECYCLE, "F-08 regression: hard retention maximum missing")
require("requested_total" in LIFECYCLE and "max_active_keys" in LIFECYCLE,
        "F-08 regression: active-key retention enforcement missing")

# AR-01: strict production constructor must force repeated epoch updates.
prod_match = re.search(r"pub fn new_production\([\s\S]{0,1200}?PQEpochUpdateDeliveryPolicy::EveryMessage", PQ)
require(prod_match is not None, "AR-01 regression: production constructor does not force EveryMessage updates")

if errors:
    for error in errors:
        print(f"[FAIL] {error}")
    sys.exit(1)

print("[PASS] Pre-review remediation static guardrails")
