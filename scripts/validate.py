#!/usr/bin/env python3
"""
Validate repository JSON schemas, uniqueness, and formatting.
Exits non-zero on any violation.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"

HASH64_RE = re.compile(r"^0x[0-9A-F]{16}$")
HASH32_RE = re.compile(r"^0x[0-9A-F]{8}$")
RVA_RE = re.compile(r"^0x[0-9A-F]{8}$")
VALID_CONFIDENCE = {"named_upstream", "verified_runtime", "verified_static", "candidate", "unnamed"}
VALID_SIG_CHARS = set("abefhiv?")


def err(msg: str, errors: list[str]) -> None:
    errors.append(msg)


def validate() -> int:
    errors: list[str] = []

    natives = json.loads((DATA_DIR / "natives.json").read_text(encoding="utf-8"))
    discovered = json.loads((DATA_DIR / "discovered.json").read_text(encoding="utf-8"))
    controls = json.loads((DATA_DIR / "controls.json").read_text(encoding="utf-8"))
    items_anims = json.loads((DATA_DIR / "items_and_anims.json").read_text(encoding="utf-8"))

    seen_natives: set[str] = set()
    for i, n in enumerate(natives):
        h = n.get("hash", "")
        if not HASH64_RE.match(h):
            err(f"natives[{i}]: invalid 64-bit hash {h!r}", errors)
        if h in seen_natives:
            err(f"natives[{i}]: duplicate hash {h}", errors)
        seen_natives.add(h)
        if n.get("confidence") not in VALID_CONFIDENCE:
            err(f"natives[{i}] ({h}): invalid confidence {n.get('confidence')!r}", errors)
        if not n.get("name") or not n.get("vimp_name"):
            err(f"natives[{i}] ({h}): missing name or vimp_name", errors)
        sig = n.get("sig", "")
        if not set(sig).issubset(VALID_SIG_CHARS):
            err(f"natives[{i}] ({h}): unexpected sig chars {sig!r}", errors)
        for rk in ("wrapper_rva", "impl_rva"):
            rv = n.get(rk)
            if rv is not None and not RVA_RE.match(rv):
                err(f"natives[{i}] ({h}): invalid {rk} {rv!r}", errors)

    seen_disc: set[str] = set()
    for i, d in enumerate(discovered):
        h = d.get("hash", "")
        if not HASH64_RE.match(h):
            err(f"discovered[{i}]: invalid hash {h!r}", errors)
        if h in seen_disc:
            err(f"discovered[{i}]: duplicate hash {h}", errors)
        seen_disc.add(h)
        if h not in seen_natives:
            err(f"discovered[{i}] ({h}): missing from data/natives.json", errors)
        if d.get("confidence") not in VALID_CONFIDENCE:
            err(f"discovered[{i}] ({h}): invalid confidence {d.get('confidence')!r}", errors)
        if not d.get("evidence"):
            err(f"discovered[{i}] ({h}): evidence field required", errors)

    seen_ctrl: set[str] = set()
    for i, c in enumerate(controls):
        h = c.get("hash", "")
        if not HASH32_RE.match(h):
            err(f"controls[{i}]: invalid 32-bit hash {h!r}", errors)
        if c.get("name") in seen_ctrl:
            err(f"controls[{i}]: duplicate control name {c.get('name')!r}", errors)
        seen_ctrl.add(c.get("name", ""))

    if not items_anims.get("items") or not items_anims.get("animations"):
        err("items_and_anims.json: missing items or animations", errors)

    if errors:
        for e in errors[:30]:
            print("ERROR:", e, file=sys.stderr)
        print(f"Validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1

    print(
        f"Validation OK: {len(natives)} natives, {len(discovered)} discovered highlights, "
        f"{len(controls)} controls, {len(items_anims['items'])} curated items, "
        f"{len(items_anims['animations'])} animations. 0 errors."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(validate())
