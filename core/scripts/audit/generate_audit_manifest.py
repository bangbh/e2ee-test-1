#!/usr/bin/env python3
"""Generate an audit manifest for safe-e2ee-core.

The manifest is a deterministic JSON index of source, tests, docs, scripts, and
public fixtures. It helps reviewers confirm the exact tree they reviewed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "docs/audit/AUDIT_MANIFEST.generated.json"

INCLUDE_DIRS = [
    "src",
    "tests",
    "docs/audit",
    "scripts",
]
INCLUDE_FILES = [
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "SECURITY.md",
    "docs/security/RELEASE_CHECKLIST.md",
    "docs/audit/AUDIT_PREP.md",
    "docs/history/phases/PHASE11_SECURITY_REVIEW_AUDIT_PACKAGE.md",
]
SKIP_NAMES = {
    "target",
    ".git",
    "AUDIT_MANIFEST.generated.json",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def main() -> int:
    entries = []

    for name in INCLUDE_FILES:
        path = ROOT / name
        if path.exists() and path.is_file():
            entries.append(path)

    for dirname in INCLUDE_DIRS:
        root = ROOT / dirname
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if any(part in SKIP_NAMES for part in path.relative_to(ROOT).parts):
                continue
            if path.is_file():
                entries.append(path)

    unique = sorted(set(entries), key=lambda p: rel(p))
    manifest = {
        "project": "safe-e2ee-core",
        "phase": "phase11-security-review-audit-package",
        "note": "Generated locally; commit hash should be recorded by the release process.",
        "files": [
            {
                "path": rel(path),
                "bytes": path.stat().st_size,
                "sha256": sha256(path),
            }
            for path in unique
        ],
    }
    OUTPUT.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {rel(OUTPUT)} with {len(unique)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
