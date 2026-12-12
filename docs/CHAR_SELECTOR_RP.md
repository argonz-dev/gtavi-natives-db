# Character Selector & Core RP Natives (GTA VI `1.0.2.1`)

Guide for building a **Character Selector (Ped + Clothing/Outfit)** and **Core RP systems** (Police, EMS/Downed, Vehicles, Blips, Emotes) in **VI:MP** without a native MP Freemode Ped.

---

## 1. Character Selector Architecture (No MP Freemode Ped)

Since GTA VI `1.0.2.1` single-player/VI:MP does not expose a FiveM-style `mp_m_freemode_01` headblend ped, a Character Selector works best with:
1. **Ped Model Switching** from the `2,714` game ped models (Jason, Lucia, story characters, civilians, law enforcement, paramedics).
2. **MetaPed Wardrobe & Outfits** (`10,264` wearable `wardrobe_items` + `353` `outfits` + `1,458` `tattoos`).
3. **Preview Camera + Scene Staging** (`CreateCameraWithParams`, `PointCamAtPedBone`, `FreezeEntityPosition`, `IsPedReadyToRender`).

### A. Ped Switching & Preview Ped Spawning

| Native | Hash | Ret / Sig | Wrapper RVA | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `RequestModel` | `0x9DB903CF05D701C5` | `-` / `"hb"` | `0x04461060` | Stream a ped model hash (`isP2B` boolean) |
| `HasModelLoaded` | `0x622A2E49ED7C4747` | `b` / `"h"` | `0x044695E0` | Poll before `SetPlayerModel` or `ViCreatePedAsync` |
| `IsModelValid` / `IsModelAPed` | `0xF848F103C6D37271` / `0x292E82253C0F6216` | `b` / `"h"` | `0x0445F9B0` / `0x044604E0` | Validate model hashes before streaming |
| `SetPlayerModel` | `0x895CEAF912BFC7FF` | `-` / `"ihb"` | `0x044FCDC0` | Swap local player ped (`SetPlayerModel(PlayerId(), hash, false)`) |
| `ViCreatePedAsync` (`CREATE_PED`) | `0x84FAC91ED5FE7B56` | `a` / `"avfbbbaaibei"` | `0x04BC8CF0` | Spawn preview NPCs for multi-slot character lineups |
| `N_0xc66e5c39d8f38065` (`CREATE_PED_DIRECT_WRAP`) | `0xC66E5C39D8F38065` | `a` / `"eiibbbai"` | `0x04BF31A0` | Calls `create_ped_direct` (`0x3B6A750`) |
| `DeletePed` | `0x066C9A3A33F10EBF` | `-` / `"a"` | `0x04BC9280` | Clean up preview peds on spawn |
| `IsPedReadyToRender` | `0x273014C35F437051` | `b` / `"e"` | `0x04BD14F0` | Wait until MetaPed geometry/textures finish loading |
| `SetModelAsNoLongerNeeded` | `0xD742B065B5269106` | `-` / `"h"` | `0x04460770` | Release model streaming lock |

### B. MetaPed Wardrobe, Clothing Items & Outfits

Every hash below is **verified static** in `game_scarlett_master.exe` via call-graph trace into `metaped_*` / `shop_item_*` engine functions (`rvas.json`):

| Native | Hash | Ret / Sig | Wrapper RVA | Engine Target (`rvas.json`) |
| :--- | :--- | :--- | :--- | :--- |
| `STREAM_AND_APPLY_METAPED_OUTFIT` (`N_0x03660b6150cc4169`) | `0x03660B6150CC4169` | `b` / `"ebbib"` | `0x04BFA170` | `stream_and_apply_metaped_outfit` (`0x2797AE0`) |
| `APPLY_SHOP_ITEM_TO_PED` (`N_0x33e80177b03da5b6`) | `0x33E80177B03DA5B6` | `b` / `"eaib"` | `0x03E82A30` | `apply_metaped_item_direct` (`0x19E4E60`) |
| `REMOVE_SHOP_ITEM_FROM_PED_BY_CATEGORY` (`N_0xd91aa37e72b91618`) | `0xD91AA37E72B91618` | `-` / `"ei"` | `0x03E8F1D0` | `remove_shop_item_by_cat` (`0x3E99E20`) → `metaped_remove_item_by_hash` (`0x19E50C0`) |
| `REMOVE_ALL_METAPED_CATEGORIES` (`N_0x115d54f1c14fda93`) | `0x115D54F1C14FDA93` | `b` / `"e"` | `0x03E8F280` | `metaped_remove_categories` (`0x27AB720`) |
| `REQUEST_METAPED_ITEM_HANDLE_FOR_PED` (`N_0xaab1da038e5c18c0`) | `0xAAB1DA038E5C18C0` | `a` / `"eiiai"` | `0x03E8F570` | `build_metaped_item_handle_12b` + `metaped_lookup_variation` + `request_metaped_handle_stream` |
| `REQUEST_METAPED_ITEM_HANDLE_VAR` (`N_0x3917ccb414b4228d`) | `0x3917CCB414B4228D` | `a` / `"iiibai"` | `0x03E8F500` | `build_metaped_item_handle_12b` + `request_metaped_handle_stream` |
| `METAPED_SET_HANDLE_LOD_MASK` (`N_0x0d705c30d6e46f42`) | `0x0D705C30D6E46F42` | `a` / `"eiai"` | `0x03E8F640` | `metaped_set_handle_lod_mask` (`0x3997E50`) |
| `REQUEST_METAPED_HANDLE_STREAM_EX` (`N_0xac4ef8f92e5c040c`) | `0xAC4EF8F92E5C040C` | `a` / `"iibai"` | `0x03E8F6B0` | `request_metaped_handle_stream` (`0x07A0E80`) |
| `REQUEST_METAPED_HANDLE_STREAM` (`N_0x9e4f889a82485e21`) | `0x9E4F889A82485E21` | `a` / `"iai"` | `0x03E8F720` | `build_metaped_item_handle_12b` + `request_metaped_handle_stream` |
| `METAPED_COMPOSER_ADD_ITEM` (`N_0x702229c7017811f7`) | `0x702229C7017811F7` | `b` / `"ia"` | `0x03E82810` | `metaped_composer_add_item` (`0x1D8E120`) |
| `METAPED_COMPOSER_ADD_ITEM_EX` (`N_0x3e3c457f9e0d201b`) | `0x3E3C457F9E0D201B` | `b` / `"iia"` | `0x03E82870` | `metaped_composer_add_item` (`0x1D8E120`) |
| `SetPerscharOutfit` / `GetPerscharOutfit` | `0x12E2F421D207632D` / `0x8213FCAC2369AA2B` | `hh` / `h` | `0x04BDAE40` / `0x04BCDFE0` | Persistent-character outfit preset setter/getter |

### C. Character Creator Camera & Staging

| Native | Hash | Ret / Sig | Wrapper RVA | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `CreateCameraWithParams` | `0xD81D29F467466460` | `i` / `"hvvfbi"` | `0x03CCFEE0` | Spawn preview cam (`joaat("DEFAULT_SCRIPTED_CAMERA")`, pos, rot, fov, active, 2) |
| `SetCamActiveWithInterp` | `0x783E537074EA51D6` | `-` / `"iiiii"` | `0x03CD6440` | Smoothly pan between full-body, torso, and face cams |
| `PointCamAtPedBone` | `0x631C84D85C0A271F` | `-` / `"ieivb"` | `0x03CD55D0` | Focus on head/torso/feet bone during wardrobe preview |
| `SetCamCoord` / `SetCamRot` / `SetCamFov` | `0x611B6219061182BE` / `0xF52878E69C20597E` / `0x77262BD6D89991A6` | `ivb` / `ivib` / `if` | `0x03CD6540` / `0x03CD67E0` / `0x03CD6640` | Orbit/zoom adjustment |
| `RenderScriptCams` | `0x1B6BD1B0CCD7EE98` | `-` / `"bbibbi"` | `0x03CD5EE0` | Activate/deactivate scripted preview camera |
| `DestroyCam` | `0x2802AEBAB1981F49` | `-` / `"ib"` | `0x03CD00E0` | Destroy preview cam on spawn |
| `CAM_SET_WORLD_HEADING_AND_PITCH` (`N_0xe18b647351886512`) | `0xE18B647351886512` | `-` / `"fffb"` | `0x03CCDB70` | Align gameplay camera behind player after spawn |
| `SetEntityCoordsAndHeading` | `0x41ED1695DFC41002` | `-` / `"evfbbf"` | `0x03C13640` | Move ped to selector stage / apartment spawn |
| `FreezeEntityPosition` | `0x294E68AB82610485` | `-` / `"eb"` | `0x03C08A00` | Freeze ped during customization |
| `NewLoadSceneStartSphere` / `NewLoadSceneStop` | `0x40D0E830AEC0755A` / `0x63C1863CA574FEE6` | `b:"vfi"` / `-:""` | `0x04460840` / `0x044608B0` | Stream interior/world before camera fade-in |

```lua
-- Minimal VI:MP Character Selector Model + Outfit + Camera Switch
local function switchPlayerCharacter(modelHash, stageX, stageY, stageZ, stageH)
    RequestModel(modelHash, false)
    while not HasModelLoaded(modelHash) do Citizen.Wait(10) end

    SetPlayerModel(PlayerId(), modelHash, false)
    local ped = PlayerPedId()
    SetEntityCoordsAndHeading(ped, stageX, stageY, stageZ, stageH, false, false, false)
    FreezeEntityPosition(ped, true)
    while not IsPedReadyToRender(ped) do Citizen.Wait(10) end
    SetModelAsNoLongerNeeded(modelHash)

    local cam = CreateCameraWithParams(GetHashKey("DEFAULT_SCRIPTED_CAMERA"),
        stageX + 1.5, stageY + 1.5, stageZ + 0.6, 0.0, 0.0, 0.0, 42.0, true, 2)
    PointCamAtPedBone(cam, ped, 0x796E, 0.0, 0.0, 0.0, true) -- head bone look
    RenderScriptCams(true, true, 500, true, false, 0)
end
```

---

## 2. Core RP Natives (Police, EMS, Vehicles, Map, Emotes)

| Roleplay System | Native | Hash | Ret / Sig | Wrapper RVA |
| :--- | :--- | :--- | :--- | :--- |
| **Police: Cuffs** | `SetEnableHandcuffs` | `0x2A9ABD0520E5074A` | `-` / `"ebb"` | `0x04BD6B10` |
| **Police: Hands Up** | `TaskHandsUp` | `0x865806EF0D154CE6` | `-` / `"eieii"` | `0x044C6A30` |
| **Police: Wanted** | `ClearPlayerWantedLevel` / `SetMaxWantedLevel` / `ViRaisePlayerWantedLevel` | `0x6D738559B1B46693` / `0x11DC91E6D75B42D3` / `0x88C97E5E37D82C5F` | `e` / `i` / `ei` | `0x03E83400` / `0x03E90B70` / `0x03E91DB0` |
| **Police: Suppress AI Cops** | `SetPoliceIgnorePlayer` / `SetEveryoneIgnorePlayer` | `0x3CDC5451252F7504` / `0x76DA47ADCB9CF589` | `-` / `"eb"` | `0x03E90FF0` / `0x03E90490` |
| **EMS: Downed / No Die** | `SET_PED_HEALTH_CANNOT_DIE` (`N_0xea8c9c6ae5a5c392`) | `0xEA8C9C6AE5A5C392` | `-` / `"eib"` | `0x04BD9260` |
| **EMS: Min Health Clamp** | `SET_PED_HEALTH_THRESHOLD` (`N_0x07c52e35b40b2bfb`) | `0x07C52E35B40B2BFB` | `-` / `"eib"` | `0x04BD91E0` |
| **EMS: Revive / Health** | `ResurrectPed` / `ReviveInjuredPed` / `NetworkResurrectLocalPlayer` / `SetEntityHealth` | `0x74639FCA8E43717C` / `0x773266317275327C` / `0x557C530415DC3B61` / `0x742054EA53D89812` | `e` / `e` / `vfibeb` / `eiebb` | `0x04BD5550` / `0x04BD5680` / `0x04C15360` / `0x03C13BE0` |
| **EMS / Police: Armor** | `PED_REPLENISH_ARMOR` (`N_0x3a50383585bb93aa`) | `0x3A50383585BB93AA` | `-` / `"ei"` | `0x04BD7960` |
| **Vehicle: Keys / Lock** | `SetVehicleDoorsLocked` / `GetVehicleDoorLockStatus` | `0xF8A2AA2669087595` / `0xB0DB962C379802EB` | `ei` / `i:"e"` | `0x04A92FE0` / `0x04A86480` |
| **Vehicle: Trunk / Doors / Lights** | `SetVehicleDoorOpen` / `SET_VEHICLE_DOOR_SHUT` (`N_0x148d253a58f70d6a`) / `SetVehicleEngineOn` / `SET_VEHICLE_HEADLIGHTS` (`N_0x09bc1070b32d8bd9`) | `0x5B98DBEDAAF31C6D` / `0x148D253A58F70D6A` / `0x3465D18749B305EB` / `0x09BC1070B32D8BD9` | `eibb` / `eib` / `ebbb` / `eb` | `0x04A92E20` / `0x04A92CE0` / `0x04A93160` / `0x04A926F0` |
| **GPS / Job Blips** | `BlipAddForCoords` / `SetBlipSprite` / `SetBlipScale` / `SET_OBJECTIVE_BLIP_ACTIVE` / `GET_BLIP_FROM_ENTITY` / `RemoveBlip` | `0x09692FFDAAB262AC` / `0xF812ADA38B08B2CD` / `0x84D05DA82C78BBE9` / `0x08D576189DCC9F68` / `0xABBC7BD3B2060572` / `0xB8555AB50D3C3625` | `hv` / `ihb` / `if` / `ib` / `a` / `a` | `0x044BBFE0` / `0x044C29C0` / `0x044BCE30` / `0x044C3790` / `0x03E85DA0` / `0x044C2080` |
| **Emotes & Speech** | `RequestAnimDict` / `HasAnimDictLoaded` / `TaskPlayAnim` / `ClearPedTasks` / `PlayPedAmbientSpeechNative` | `0xCDE06B4B579D5D52` / `0xFF64BF35D8009017` / `0xB818030E885E113A` / `0xE9500D321E10C3ED` / `0xD72BDB9D71FB0122` | `i` / `b:"i"` / ... / `ebb` / `b:"ea"` | `0x04469DE0` / `0x04469400` / `0x044C15B0` / `0x044BD630` / `0x04BF3050` |

---

## 3. Open Runtime Unknowns & Limitations

1. **MetaPed `'a'` Pointer Arguments in Lua:** Natives like `APPLY_SHOP_ITEM_TO_PED` (`0x33E80177B03DA5B6`, `sig="eaib"`) and `REQUEST_METAPED_ITEM_HANDLE_FOR_PED` (`0xAAB1DA038E5C18C0`, `sig="eiiai"`) pass a 12-byte handle buffer via `'a'` (pointer). Runtime testing is needed to confirm whether `VI:MP` Lua supports passing a DataView/Buffer for `'a'`, whereas `STREAM_AND_APPLY_METAPED_OUTFIT` (`0x03660B6150CC4169`, `sig="ebbib"`) and `REMOVE_SHOP_ITEM_FROM_PED_BY_CATEGORY` (`0xD91AA37E72B91618`, `sig="ei"`) take pure scalar values (`e`, `i`, `b`) and can be called directly from Lua.
2. **Body Morphs / Facial Expressions (`set_ped_metaped_expr` at `0x27AB8D0`):** Static 3-hop tracing found **0** script native wrappers calling `set_ped_metaped_expr` (`0x27AB8D0`) or `apply_ped_metaped_exprs` (`0x27AB9E0`) directly — body morph customization currently requires a C++ ASI/Menyoo hook unless a script datastore path is uncovered later.
3. **Screen Fade Native Name:** `IsScreenFadedIn` (`0x0430B50DC8065BD9`) and `IsScreenFadedOut` (`0x20D007B80AB8D37F`) are named upstream, while `DoScreenFadeIn` / `DoScreenFadeOut` remain in the unnamed `N_0x...` pool and were not asserted without confirming their exact fade timer global.
