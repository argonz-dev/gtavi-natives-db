# Static Binary Research Highlights (GTA VI `1.0.2.1`)

All findings below come from **static PE64 binary analysis** (`ImageBase 0x140000000`, `299,257` `.pdata` functions, `6,822` native stub wrappers extracted from `.text`) cross-referenced with the `6,829`-entry VI:MP native dispatch table and Menyoo DX12 RVA map.

> **Evidence Discipline:** Static observations come directly from binary instructions, `.pdata` function boundaries, `.rdata` tables, and call targets. Candidates inferred from alphabetical wrapper ordering or shared helpers are explicitly marked **`candidate`**. Runtime behavior requires live in-game verification.

---

## 1. Disabling the Radial / Weapon & Item Wheel

### Verified `.rdata` Control Action Hashes (Anchored around `INPUT_PHONE` at `0x06191320`)

| Control Name (`joaat`) | Hash | `.rdata` RVA | Offset vs `INPUT_PHONE` | Purpose |
| :--- | :--- | :--- | ---: | :--- |
| `INPUT_OPEN_WHEEL_MENU` | `0xAC4BD4F1` | `0x06191368` | `+72` | Primary radial/weapon wheel trigger |
| `INPUT_SELECT_ITEM_WHEEL` | `0x1F6D95E5` | `0x061912A4` | `-124` | Item wheel selector |
| `INPUT_SELECT_NEXT_WHEEL` | `0x77E56FB3` | `0x061912A0` | `-128` | Cycle radial wheel pages |
| `INPUT_CHARACTER_WHEEL` | `0x972F8D1E` | `0x061912E0` | `-64` | Character switch wheel |
| `INPUT_RADIAL_MENU_NAV_UD` | `0xBA60039F` | `0x06191274` | `-172` | Radial menu vertical navigation |
| `INPUT_RADIAL_MENU_NAV_LR` | `0x390948DC` | `0x06191278` | `-168` | Radial menu horizontal navigation |
| `INPUT_RADIAL_MENU_SLOT_NAV_NEXT` | `0xE71F89B8` | `0x0619127C` | `-164` | Radial slot next |
| `INPUT_RADIAL_MENU_SLOT_NAV_PREV` | `0x93D6723F` | `0x06191280` | `-160` | Radial slot previous |
| `INPUT_QUICK_USE_ITEM` | `0xC1989F95` | `0x06191BCC` | `+2220` | Quick consumable trigger |

### Control-Disable Natives

| Hash | VI:MP Name | Proposed / Verified Name | Sig | Wrapper RVA | Call Path & Confidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0xF863094301664992` | `DisableControlAction` | `DISABLE_CONTROL_ACTION` | `ihb` | `0x04BC94F0` | **verified_static**: `0x4BED290` → `lookup_input_action_id` (`0xB1B050`) → `ccontrol_disable_action` (`0x198C8A0`) |
| `0xDD8467BEF78551EA` | `N_0xdd8467bef78551ea` | `DISABLE_CONTROL_ACTION_HARD` | `ih` | `0x04BC9230` | **verified_static**: `0x4BED550` → `lookup_input_action_id` (`0xB1B050`) → `ccontrol_disable_action_hard` (`0x41CC940`) |
| `0x4ED9C8D299271553` | `N_0x4ed9c8d299271553` | `DISABLE_CONTROL_ACTION_EX` | `ih` | `0x04BC91E0` | **verified_static**: `0x4BED5A0` → `get_player_control` + `lookup_input_action_id` → `0xE77590` |
| `0xEF835089D65467A5` | `N_0xef835089d65467a5` | `DISABLE_ALL_CONTROL_ACTIONS` | `i` | `0x04BC9550` | **candidate**: Alphabetical position immediately after `DisableControlAction`, single `padIndex` arg (`i`) |
| `0x20C9AE54C0C7B553` | `N_0x20c9ae54c0c7b553` | `ENABLE_ALL_CONTROL_ACTIONS` | `i` | `0x04BC9AB0` | **candidate**: Alphabetical position immediately after `EnableControlAction` (`0x4BC9A60`), arg `i` |
| `0x2A060376D68F6D60` | `DisablePlayerFiring` | `DISABLE_PLAYER_FIRING` | `ab` | `0x044FE3D0` | **verified_static**: `0x451A430` disables action IDs at `player+0x2B1C` & `player+0x2CDC` via `0x198C8A0` |

---

## 2. Native Object Spawning, Food Items & Item Interaction

### Object Creation & Prop Management

| Hash | VI:MP Name | Engine Target | Sig | Wrapper RVA | Static Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0xB5D931480F975EE7` | `ViCreateObjectAsync` | `create_object` (`0x04C22070`) | `avbbabbiai` (ret `a`) | `0x04C129C0` | **verified_static**: Directly reads modelHash, vec3, net/script/dynamic flags and calls `create_object` |
| `0x62D7F2A8EC299D67` | `N_0x62d7f2a8ec299d67` | `create_object_no_offset` (`0x04C21710`) | `avbbabiai` (ret `a`) | `0x04C12A70` | **verified_static**: Directly calls `create_object_no_offset` without bounding-box offset |
| `0xC22A05A7045F73AF` | `CreatePickup` | `0x04C204A0` | `hvhibhifei` (ret `e`) | `0x04C12CA0` | **verified_static** |
| `0x78DD3D9C6CE6EBD9` | `DeleteObject` | `0x019BAF90` | `a` (ret `-`) | `0x04C12DE0` | **verified_static** |

### RDR2-Style Item Interaction System (Food / Drink / Consumables)

GTA VI reuses the RDR2 `ITEM_INTERACTION` task pipeline alongside 32-bit catalog item hashes (see [`data/items_and_anims.json`](../data/items_and_anims.json)):

| Hash | VI:MP Name | Proposed / Verified Name | Sig | Wrapper RVA | Static Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x09D93418D2E643B2` | `CanStartItemInteraction` | `CAN_START_ITEM_INTERACTION` | `ea` (ret `b`) | `0x044BCD60` | **verified_static**: Impl `0x44F7E60` calls `0x24B7390`, `0x24B8940`, `0x24AF720` |
| `0xABA16E88DDC31078` | `N_0xaba16e88ddc31078` | `START_ITEM_INTERACTION` | `ea` (ret `b`) | `0x044C40D0` | **candidate**: Impl `0x44EC7D0` calls shared helper `0x24AF720`; sits in alphabetical `S` block |
| `0x1787362C8E3DD9D5` | `N_0x1787362c8e3dd9d5` | `TASK_ITEM_INTERACTION` | `ea` (ret `-`) | `0x044C6E00` | **candidate**: Alphabetically between `TaskInvestigate` and `TaskJump2`; sig `ea` |
| `0xCAC66A344CAC8F2A` | `SetItemInteractionState` | `SET_ITEM_INTERACTION_STATE` | `ehf` | `0x044C3680` | **verified_static**: Impl `0x44EDEF0` |
| `0x0742F4121381B7F0` | `IsPedRunningTaskItemInteraction` | `IS_PED_RUNNING_TASK_ITEM_INTERACTION` | `eb` (ret `b`) | `0x044C08D0` | **verified_static**: Impl `0x20F44F0` → `0x4F3E9A0` |
| `0x58EB2497FA5FEFF1` | `GetItemInteractionEntityFromPed` | `GET_ITEM_INTERACTION_ENTITY_FROM_PED` | `eh` (ret `e`) | `0x044BEEB0` | **verified_static**: Impl `0x44F5C60` → `0x4F3E9A0` → `get_script_handle_for_entity` |
| `0x442FF77C7FBBDA3B` | `GetItemInteractionItemId` | `GET_ITEM_INTERACTION_ITEM_ID` | `eb` (ret `h`) | `0x044BEDD0` | **verified_static** |
| `0x390A1492955C235D` | `GetItemInteractionState` | `GET_ITEM_INTERACTION_STATE` | `e` (ret `h`) | `0x044BEF20` | **verified_static** |

- **Open Runtime Unknown:** Exact memory layout of the 2nd pointer argument (`'a'`) expected by `CanStartItemInteraction` and `N_0xaba16e88ddc31078`.

---

## 3. Opening the Vanilla GTA VI Phone & UIApps

### Observed Identifiers
- `INPUT_PHONE` = `0x4CF871D0` (`.rdata` `0x06191320`)
- `joaat("phone")` = `0x515F8E76` — directly referenced inside `is_ped_using_phone` (`0x00FCDF70+0x87`) and `0x19FD490`, `0x1B97DC0`, `0x1E7E330`.
- `joaat("cellphone")` = `0xC44A10D7` — referenced at `0x00D933E0` and `0x023BF890`.

### Phone & UIApp Natives

| Hash | VI:MP Name | Proposed / Verified Name | Sig | Wrapper RVA | Static Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0xC05AC6E32BFBAC7F` | `N_0xc05ac6e32bfbac7f` | `LAUNCH_UIAPP_BY_HASH` | `i` (ret `b`) | `0x044CE350` | **verified_static**: `0x44CEE30` → `launch_uiapp_direct` (`0x23098A0`) with `edx=0xA053BDA2` |
| `0xFA1DBFBD03C82A74` | `N_0xfa1dbfbd03c82a74` | `LAUNCH_UIAPP_BY_HASH_WITH_ENTRY` | `ei` (ret `b`) | `0x044CCD60` | **verified_static**: `0x44D0F90` → `launch_uiapp_deeplink_bool` (`0x2318FA0`) |
| `0x60C8B2411C930723` | `N_0x60c8b2411c930723` | `LAUNCH_UIAPP_WITH_DEEPLINK` | `eiai` (ret `a`) | `0x044CCCF0` | **verified_static**: `0x44D0FC0` → `get_uiapp_mgr` + `launch_uiapp_deeplink_ret` (`0x2319000`) |
| `0xDCF3A5ED52848F08` | `CloseAllUiapps` | `CLOSE_ALL_UIAPPS` | `""` (ret `b`) | `0x044BC860` | **verified_static**: `0x44F8570` → `close_pause_menu` (`0x235A4E0`) |
| `0x7D0DA88AD501AD08` | `IsPedRunningMobilePhoneTask` | `IS_PED_RUNNING_MOBILE_PHONE_TASK` | `eb` (ret `b`) | `0x04BD18B0` | **verified_static**: `0x2144990` → `0x52DD5F0` |
| `0x7BB997E1B75ED3F8` | `N_0x7bb997e1b75ed3f8` | `TASK_USE_MOBILE_PHONE` | `ei` (ret `-`) | `0x044C8C30` | **candidate**: Alphabetical position immediately after `TaskUseScenarioPoint` |
| `0x71D00491649F6893` | `N_0x71d00491649f6893` | `TASK_USE_MOBILE_PHONE_TIMED` | `eib` (ret `-`) | `0x044C8C90` | **candidate**: Alphabetical position after `0x7BB997E1B75ED3F8`, sig `eib` |
| `0x540105F37D54FE21` | `N_0x540105f37d54fe21` | `MOBILE_PHONE_TASK_HELPER_A` | `ea` | `0x04C128E0` | **verified_static**: Calls `0x52DD5F0` (`is_running_mobile_phone_task_core`) |
| `0x90BBF18029130F9D` | `N_0x90bbf18029130f9d` | `MOBILE_PHONE_TASK_HELPER_B` | `ebb` | `0x04C12E30` | **verified_static**: Calls `0x52DD5F0` |
| `0xC0E4642E65478112` | `N_0xc0e4642e65478112` | `MOBILE_PHONE_TASK_HELPER_C` | `ei` | `0x04C16E80` | **verified_static**: Calls `0x52DD5F0` |

- **Open Runtime Unknown:** Whether `0xC05AC6E32BFBAC7F(0x515F8E76)` accepts the fixed `0xA053BDA2` entry hash for the phone UIApp, or whether the phone app requires a different entry hash via `0xFA1DBFBD03C82A74` or `StartNewScriptWithNameHash` (`0x5ACCC56D14E3983C`).
