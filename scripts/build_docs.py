#!/usr/bin/env python3
"""
Generate deterministic Markdown documentation tables from `data/*.json`.
Pure standard library — safe to run in CI without game binaries.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
DOCS_DIR = ROOT / "docs"


def load_json(name: str):
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))


def build_named_md(natives: list[dict], discovered: list[dict]) -> str:
    disc_hashes = {d["hash"] for d in discovered}
    named = [
        n
        for n in natives
        if n["confidence"] in ("named_upstream", "verified_runtime", "verified_static", "candidate")
        or n["hash"] in disc_hashes
    ]
    lines = [
        "# Named & Discovered GTA VI Natives (Build 1.0.2.1)",
        "",
        f"Total entries in this index: **{len(named)}** (out of **{len(natives)}** total natives).",
        "",
        "| Hash | Name | VI:MP Name | Ret | Sig | Wrapper RVA | Confidence | Notes |",
        "| :--- | :--- | :--- | :---: | :--- | :--- | :--- | :--- |",
    ]
    for n in sorted(named, key=lambda x: (x["name"], x["hash"])):
        rva = n["wrapper_rva"] or "—"
        sig = f"`{n['sig']}`" if n["sig"] else "`""`"
        notes = (n.get("notes") or "").replace("|", "\\|")
        lines.append(
            f"| `{n['hash']}` | `{n['name']}` | `{n['vimp_name']}` | `{n['ret']}` | {sig} | `{rva}` | `{n['confidence']}` | {notes} |"
        )
    lines.append("")
    return "\n".join(lines)


def build_rva_matched_md(natives: list[dict]) -> str:
    matched = [n for n in natives if n.get("rva_matches")]
    lines = [
        "# Natives Linked to Engine Function RVAs",
        "",
        f"Total natives whose wrapper directly calls or jumps to a known engine function RVA: **{len(matched)}**.",
        "",
        "| Hash | Native Name | VI:MP Name | Sig | Wrapper RVA | Impl RVA | Matched Engine Function(s) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for n in sorted(matched, key=lambda x: x.get("wrapper_rva") or ""):
        funcs = ", ".join(f"`{m}`" for m in n["rva_matches"])
        lines.append(
            f"| `{n['hash']}` | `{n['name']}` | `{n['vimp_name']}` | `{n['sig']}` | `{n.get('wrapper_rva') or '—'}` | `{n.get('impl_rva') or '—'}` | {funcs} |"
        )
    lines.append("")
    return "\n".join(lines)


def build_controls_md(controls: list[dict]) -> str:
    lines = [
        "# Verified Control Action Hashes (`INPUT_*`)",
        "",
        f"Extracted directly from `.rdata` control hash table (anchored around `INPUT_PHONE` `0x4CF871D0`): **{len(controls)}** verified hashes.",
        "",
        "| Control Name | Hash | Category | `.rdata` RVA | Offset vs `INPUT_PHONE` |",
        "| :--- | :--- | :--- | :--- | ---: |",
    ]
    for c in controls:
        lines.append(
            f"| `{c['name']}` | `{c['hash']}` | `{c['category']}` | `{c['rdata_rva']}` | `{c['offset_from_input_phone']:+d}` |"
        )
    lines.append("")
    return "\n".join(lines)


def build_unnamed_stats_md(natives: list[dict]) -> str:
    counts = Counter(n["confidence"] for n in natives)
    with_rva = sum(1 for n in natives if n["confidence"] == "unnamed" and n["wrapper_rva"])
    lines = [
        "# Native Discovery Progress & Unnamed Pool",
        "",
        "| Status (`confidence`) | Count |",
        "| :--- | ---: |",
    ]
    for k in ("named_upstream", "verified_runtime", "verified_static", "candidate", "unnamed"):
        lines.append(f"| `{k}` | {counts.get(k, 0)} |")
    lines.extend(
        [
            f"| **Total** | **{len(natives)}** |",
            "",
            f"- Unnamed `N_0x...` natives that already have an exact `.text` `wrapper_rva` & `impl_rva` indexed in [`data/natives.json`](../data/natives.json): **{with_rva}**.",
            "- To claim and name an unnamed native, see [`CONTRIBUTING.md`](../CONTRIBUTING.md) or submit a GitHub Issue using the **Submit Discovered Native** template.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    natives = load_json("natives.json")
    discovered = load_json("discovered.json")
    controls = load_json("controls.json")

    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    (DOCS_DIR / "NATIVES_NAMED.md").write_text(build_named_md(natives, discovered), encoding="utf-8")
    (DOCS_DIR / "NATIVES_RVA_MATCHED.md").write_text(build_rva_matched_md(natives), encoding="utf-8")
    (DOCS_DIR / "CONTROLS.md").write_text(build_controls_md(controls), encoding="utf-8")
    (DOCS_DIR / "NATIVES_UNNAMED_STATS.md").write_text(build_unnamed_stats_md(natives), encoding="utf-8")
    print(f"Built docs in {DOCS_DIR} ({len(natives)} natives processed).")


if __name__ == "__main__":
    main()
