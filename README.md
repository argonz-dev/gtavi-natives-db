# GTA VI Native Database (`v1.0.2.1`)

Collaborative open database of **GTA VI (Build `1.0.2.1`)** script natives, `.text` wrapper/implementation RVAs, `.rdata` `INPUT_*` control action hashes, and RP/modding research for **VI:MP** and single-player modders.

## Discovery Progress

| Confidence Tier | Count | Notes |
| :--- | ---: | :--- |
| `named_upstream` | 2,037 | Upstream named natives in VI:MP (`v0.2.6`) native table |
| `verified_static` | 134 | Newly resolved via PE64 static call-graph & engine RVA cross-referencing |
| `candidate` | 6 | Strong alphabetical/helper-call matches pending runtime confirmation |
| `verified_runtime` | 0 | Verified in-game via Lua / C++ runtime tests |
| `unnamed` | 4,655 | Remaining `N_0x...` hashes (`4,646` already have `.text` `wrapper_rva` & `impl_rva`) |
| **Total Indexed** | **6,832** | Complete native index + binary metadata |

Plus:
- **43** verified `.rdata` `INPUT_*` control hashes (`INPUT_OPEN_WHEEL_MENU`, `INPUT_PHONE`, `INPUT_SELECT_ITEM_WHEEL`, etc.)
- **106** curated consumable/tech catalog item hashes & **22** phone/gesture animations

## Repository Layout

| Path | Description |
| :--- | :--- |
| [`data/natives.json`](data/natives.json) | Complete machine-readable database (`6,832` natives, sigs, wrapper RVAs, impl RVAs, confidence) |
| [`data/discovered.json`](data/discovered.json) | Curated static-binary discoveries (`57` highlights) with evidence and VI:MP Lua snippets |
| [`data/controls.json`](data/controls.json) | Verified `.rdata` `INPUT_*` control hashes anchored around `INPUT_PHONE` |
| [`data/items_and_anims.json`](data/items_and_anims.json) | Curated Food, Drink, Alcohol, Medical, Smokes, Tech/Phone items and animations |
| [`docs/CHAR_SELECTOR_RP.md`](docs/CHAR_SELECTOR_RP.md) | Character Selector (Ped + MetaPed Wardrobe + Camera) & Core RP Natives (Police, EMS, Vehicle, Blips) |
| [`docs/RP_DATA_CATALOGS.md`](docs/RP_DATA_CATALOGS.md) | Curated Peds, Vehicles, Weapons, Props, AnimDicts & Door Tunings from [DurtyFree/gta-vi-data-dumps](https://github.com/DurtyFree/gta-vi-data-dumps) |
| [`docs/RESEARCH_HIGHLIGHTS.md`](docs/RESEARCH_HIGHLIGHTS.md) | Deep-dive static analysis: Radial Wheel Disable, Food/Object Spawning, Vanilla Phone / UIApps |
| [`docs/NATIVES_NAMED.md`](docs/NATIVES_NAMED.md) | Auto-generated table of all named & discovered natives (`2,177` entries) |
| [`docs/NATIVES_RVA_MATCHED.md`](docs/NATIVES_RVA_MATCHED.md) | `213` natives linked directly to engine function RVAs |
| [`docs/CONTROLS.md`](docs/CONTROLS.md) | Verified `INPUT_*` control hashes by category |
| [`docs/NATIVES_UNNAMED_STATS.md`](docs/NATIVES_UNNAMED_STATS.md) | Progress breakdown & unnamed pool summary |
| [`scripts/extract_from_binary.py`](scripts/extract_from_binary.py) | Reproducible PE64 extractor (`--exe`, `--vimp`, `--rvas`, `--names`) |
| [`scripts/build_docs.py`](scripts/build_docs.py) | Deterministic Markdown doc generator (`stdlib` only) |
| [`scripts/validate.py`](scripts/validate.py) | Schema & uniqueness validator (`stdlib` only, run in CI) |

## Quick VI:MP Lua Examples

> Note: Every `N_0x...` hash present in [`data/natives.json`](data/natives.json) with `vimp_name` can be invoked directly in **VI:MP v0.2.6** via `Citizen.InvokeNative(hash, ...)`.

```lua
-- 1. Suppress radial weapon/item wheel every frame while custom UI is open
DisableControlAction(0, 0xAC4BD4F1, true)               -- INPUT_OPEN_WHEEL_MENU
DisableControlAction(0, 0x1F6D95E5, true)               -- INPUT_SELECT_ITEM_WHEEL
Citizen.InvokeNative(0xDD8467BEF78551EA, 0, 0xAC4BD4F1) -- DISABLE_CONTROL_ACTION_HARD

-- 2. Spawn an object without offset adjustment (create_object_no_offset)
local obj = Citizen.InvokeNative(0x62D7F2A8EC299D67, modelHash, x, y, z, true, true, false, 0, false, 0)

-- 3. Attempt launching vanilla Phone UIApp directly (joaat("phone") = 0x515F8E76)
local launched = Citizen.InvokeNative(0xC05AC6E32BFBAC7F, 0x515F8E76)
```

## Contributing

Help name the remaining **4,655** unnamed `N_0x...` natives! Every unnamed entry in [`data/natives.json`](data/natives.json) already includes its `.text` `wrapper_rva` and `impl_rva` so you can jump straight to the handler in Ghidra/IDA/Binary Ninja.

- **Via GitHub Issue (no Git needed):** Use [Submit Discovered Native](.github/ISSUE_TEMPLATE/submit-native.yml) or [Request Native / Hash Research](.github/ISSUE_TEMPLATE/request-native.yml).
- **Via Pull Request:** Read [`CONTRIBUTING.md`](CONTRIBUTING.md), update `data/discovered.json` & `data/natives.json`, regenerate docs with `python scripts/build_docs.py`, and pass `python scripts/validate.py`.

## Attribution & Credits

- Static PE64 call-graph & signature extraction on GTA VI Xbox Series build `1.0.2.1`
- Native hash table & Lua invocation signatures derived from open-source **VI:MP** (`v0.2.6`)
- Engine RVA labels & catalog item hashes cross-referenced with open-source **Menyoo DX12** (`rvas.json` / `names.json`)

**License:** [MIT](LICENSE). No proprietary game binaries or copyrighted assets are hosted in this repository.
