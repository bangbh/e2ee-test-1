#!/usr/bin/env python3
"""Release-hygiene checker for safe-e2ee-core.

This script intentionally avoids third-party dependencies so it can run on a
fresh CI image. It checks source-tree hygiene only; it does not replace cargo
fmt, cargo test, cargo audit, or an external security audit.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

FORBIDDEN_DIRS = {
    "demo_key_material",
    "store",
    "serialized_matrix_pq_demo",
    "test_key_material",
}

FORBIDDEN_FILE_SUFFIXES = (
    ".bak",
    ".bak.p1_3",
    ".tmp",
)

# Intentionally focused patterns: avoid flagging documentation words like
# "secret" while still catching common accidentally committed key material.
SENSITIVE_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----"),
    re.compile(r"-----BEGIN AGE SECRET KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)aws_secret_access_key\s*="),
]

TEXT_EXTENSIONS = {
    ".rs",
    ".toml",
    ".md",
    ".yml",
    ".yaml",
    ".json",
    ".ps1",
    ".sh",
    ".py",
    ".txt",
}

ALLOW_DIRS = {
    ".git",
    "target",
}


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT)).replace(os.sep, "/")


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    for path in ROOT.rglob("*"):
        parts = set(path.relative_to(ROOT).parts)
        if parts & ALLOW_DIRS:
            continue

        if path.is_dir() and path.name in FORBIDDEN_DIRS:
            fail(f"forbidden release directory present: {rel(path)}")

        if path.is_file():
            if path.name.endswith(FORBIDDEN_FILE_SUFFIXES):
                fail(f"forbidden backup/temp file present: {rel(path)}")

            if path.suffix in TEXT_EXTENSIONS:
                # Avoid self-matching the scanner's own pattern definitions.
                if path == Path(__file__).resolve():
                    continue
                try:
                    text = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
                for pattern in SENSITIVE_PATTERNS:
                    if pattern.search(text):
                        fail(f"possible private credential material in {rel(path)}")

    required = [
        ROOT / "Cargo.toml",
        ROOT / "README.md",
        ROOT / "SECURITY.md",
        ROOT / "docs/security/RELEASE_CHECKLIST.md",
        ROOT / "docs/audit/AUDIT_PREP.md",
        ROOT / "docs/history/phases/PHASE10_RELEASE_HYGIENE_AUDIT_PREP.md",
        ROOT / "tests" / "test_vectors" / "canonical" / "frame_v2_hybrid_envelope.json",
        ROOT / "tests" / "test_vectors" / "canonical" / "frame_v2_device_bundle_payload_stub.json",
    ]
    for path in required:
        if not path.exists():
            fail(f"required release/audit file missing: {rel(path)}")

    cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    for feature in [
        "production",
        "test-support",
        "legacy-migration",
        "kyber-legacy",
        "post-quantum-all",
        "mlkem-rustcrypto",
    ]:
        if feature not in cargo_toml:
            fail(f"Cargo.toml missing expected feature name: {feature}")

    lib_rs = (ROOT / "src" / "lib.rs").read_text(encoding="utf-8")
    if "production build must not enable test-support" not in lib_rs:
        fail("src/lib.rs missing production feature guard")

    print("release hygiene check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
