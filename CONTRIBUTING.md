# Contributing to GTA VI Native Database

Thank you for helping document the GTA VI (`v1.0.2.1`) native table!

## Confidence Tiers

Every entry in `data/natives.json` and `data/discovered.json` carries a strict `confidence` tag:

1. `verified_runtime` — Tested live in-game (VI:MP Lua or C++ ASI) with confirmed arguments, return value, and side effects.
2. `verified_static` — Proven via disassembly / decompilation / call-graph xrefs / string or engine-RVA match in `game_scarlett_master.exe`.
3. `candidate` — Strong hypothesis from alphabetical native table ordering, shared internal helpers, or signature parity, not yet verified at runtime.
4. `named_upstream` — Already named in the upstream VI:MP native table.
5. `unnamed` — `N_0x...` awaiting identification.

## Signature Legend (`sig` & `ret`)

| Code | Meaning |
| :---: | :--- |
| `i` | `int` (32-bit signed) |
| `h` | `Hash` (32-bit unsigned JOAAT hash) |
| `f` | `float` (32-bit IEEE 754) |
| `b` | `bool` (`0` / `1`) |
| `e` | `Entity` / `Ped` / `Vehicle` / `Object` handle |
| `v` | `Vector3` (`x, y, z` packed or 3 floats) |
| `a` | `Any` / pointer (`char*`, `int*`, struct pointer) |
| `-` | `void` (no return value) |

## Workflow 1: Submit via GitHub Issue (Fastest)

If you identified a single native or a small batch without cloning the repo, open an issue using the **Submit Discovered Native** form and include:
- Exact 64-bit hash (`0x...`)
- Proposed `SCREAMING_SNAKE_CASE` name
- Evidence (`wrapper_rva`, disassembly/decompiler trace, or runtime test screenshot/log)

## Workflow 2: Pull Request

1. Fork & clone the repository.
2. Pick an unnamed native from `data/natives.json` (`confidence == "unnamed"`). Almost all of them already list `wrapper_rva` and `impl_rva` for GTA VI `1.0.2.1` (`ImageBase 0x140000000`).
3. Update the matching record in `data/natives.json` AND add a detailed highlight record to `data/discovered.json` (with `evidence` and `lua_example` if applicable).
4. Regenerate Markdown tables and validate schemas:

```bash
python scripts/build_docs.py
python scripts/validate.py
```

5. Commit both `data/*.json` and the updated `docs/*.md` files, then open a PR.

## Rules

- **Never upload** game executables, `.rpf` archives, `.asi`/`.dll` binaries, or copyrighted game assets.
- Do not guess runtime behavior from static analysis alone — mark unverified deductions as `candidate` and list unknowns in `notes`.
