#!/usr/bin/env python3
"""Generate the active SafeMeet domain-separation registry from Rust source.

Inactive files under src/legacy are excluded deliberately. Test-only literal session IDs
are excluded; the output is intended to describe active cryptographic namespace strings.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
OUT = ROOT / "docs" / "audit" / "DOMAIN_REGISTRY.generated.md"

pattern = re.compile(r'"((?:matrix-vodozemac|safe-e2ee-core|safe-e2ee|safemeet-core)[A-Za-z0-9_.:\-]*)"')
entries = {}
for path in sorted(SRC.rglob("*.rs")):
    if "legacy" in path.parts:
        continue
    text = path.read_text(encoding="utf-8", errors="ignore")
    for match in pattern.finditer(text):
        value = match.group(1)
        # Exclude non-domain example/session-id literals.
        if value.startswith("safemeet-olm-mlkem768-v2:"):
            continue
        entries.setdefault(value, set()).add(path.relative_to(ROOT).as_posix())

lines = [
    "# Active domain-separation registry",
    "",
    "Generated from active Rust source. Files under `src/legacy/` are excluded.",
    "",
    "| Domain string | Source module(s) |",
    "|---|---|",
]
for value in sorted(entries):
    modules = ", ".join(f"`{p}`" for p in sorted(entries[value]))
    lines.append(f"| `{value}` | {modules} |")
lines += ["", f"Total active namespace strings: **{len(entries)}**.", ""]
OUT.write_text("\n".join(lines), encoding="utf-8")
print(OUT)
