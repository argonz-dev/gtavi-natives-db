#!/usr/bin/env python3
"""
Extract GTA VI (v1.0.2.1) native table, binary wrapper RVAs, verified INPUT_*
control hashes, and curated RP items/animations into JSON datasets.

Requires `pefile` (pip install pefile) and user-supplied game/mod files.
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
import struct
from pathlib import Path
from typing import Any

import pefile


NOISE_RVA_NAMES = {"metaped_lock_acquire", "metaped_lock_release"}

INPUT_CANDIDATES: list[tuple[str, str]] = [
    # Phone
    ("phone", "INPUT_PHONE"),
    ("phone", "INPUT_CELLPHONE_UP"),
    ("phone", "INPUT_CELLPHONE_DOWN"),
    ("phone", "INPUT_CELLPHONE_LEFT"),
    ("phone", "INPUT_CELLPHONE_RIGHT"),
    ("phone", "INPUT_CELLPHONE_SELECT"),
    ("phone", "INPUT_CELLPHONE_CANCEL"),
    ("phone", "INPUT_CELLPHONE_OPTION"),
    ("phone", "INPUT_CELLPHONE_EXTRA_OPTION"),
    ("phone", "INPUT_CELLPHONE_CAMERA_FOCUS_LOCK"),
    # Wheel / Radial
    ("wheel_radial", "INPUT_OPEN_WHEEL_MENU"),
    ("wheel_radial", "INPUT_SELECT_ITEM_WHEEL"),
    ("wheel_radial", "INPUT_SELECT_NEXT_WHEEL"),
    ("wheel_radial", "INPUT_CHARACTER_WHEEL"),
    ("wheel_radial", "INPUT_RADIAL_MENU_NAV_UD"),
    ("wheel_radial", "INPUT_RADIAL_MENU_NAV_LR"),
    ("wheel_radial", "INPUT_RADIAL_MENU_SLOT_NAV_NEXT"),
    ("wheel_radial", "INPUT_RADIAL_MENU_SLOT_NAV_PREV"),
    ("wheel_radial", "INPUT_QUICK_USE_ITEM"),
    ("wheel_radial", "INPUT_SELECT_NEXT_WEAPON"),
    ("wheel_radial", "INPUT_SELECT_PREV_WEAPON"),
    ("wheel_radial", "INPUT_PREV_WEAPON"),
    ("wheel_radial", "INPUT_NEXT_WEAPON"),
    ("wheel_radial", "INPUT_SELECT_WEAPON_UNARMED"),
    ("wheel_radial", "INPUT_SELECT_WEAPON_MELEE"),
    ("wheel_radial", "INPUT_SELECT_WEAPON_HANDGUN"),
    ("wheel_radial", "INPUT_SELECT_WEAPON_SHOTGUN"),
    ("wheel_radial", "INPUT_SELECT_WEAPON_SMG"),
    ("wheel_radial", "INPUT_SELECT_WEAPON_AUTO_RIFLE"),
    ("wheel_radial", "INPUT_SELECT_WEAPON_SNIPER"),
    ("wheel_radial", "INPUT_SELECT_WEAPON_HEAVY"),
    ("wheel_radial", "INPUT_SELECT_WEAPON_SPECIAL"),
    # Combat / Interaction
    ("combat_interact", "INPUT_ATTACK"),
    ("combat_interact", "INPUT_AIM"),
    ("combat_interact", "INPUT_RELOAD"),
    ("combat_interact", "INPUT_TOGGLE_HOLSTER"),
    ("combat_interact", "INPUT_DROP_WEAPON"),
    ("combat_interact", "INPUT_DROP_AMMO"),
    ("combat_interact", "INPUT_CONTEXT"),
    ("combat_interact", "INPUT_CONTEXT_SECONDARY"),
    ("combat_interact", "INPUT_INTERACT_LOCKON"),
    ("combat_interact", "INPUT_SPECIAL_ABILITY"),
    # Vehicle
    ("vehicle", "INPUT_VEH_NEXT_RADIO"),
    ("vehicle", "INPUT_VEH_PREV_RADIO"),
    ("vehicle", "INPUT_VEH_SELECT_NEXT_WEAPON"),
    ("vehicle", "INPUT_VEH_SELECT_PREV_WEAPON"),
    # HUD / Frontend
    ("hud_frontend", "INPUT_HUD_SPECIAL"),
    ("hud_frontend", "INPUT_SELECT_RADAR_MODE"),
    ("hud_frontend", "INPUT_FRONTEND_PAUSE"),
    ("hud_frontend", "INPUT_FRONTEND_PAUSE_ALTERNATE"),
    ("hud_frontend", "INPUT_FRONTEND_SOCIAL_CLUB"),
]


CURATED_DISCOVERIES: list[dict[str, Any]] = [
    # --- Radial Menu / Controls ---
    {
        "hash": "0xF863094301664992",
        "vimp_name": "DisableControlAction",
        "discovered_name": "DISABLE_CONTROL_ACTION",
        "confidence": "verified_static",
        "category": "radial_controls",
        "ret": "-",
        "sig": "ihb",
        "wrapper_rva": "0x04BC94F0",
        "impl_rva": "0x04BED290",
        "evidence": "Wrapper 0x4BC94F0 -> impl 0x4BED290 -> lookup_input_action_id (0xB1B050) -> ccontrol_disable_action (0x198C8A0).",
        "notes": "Soft-disables a control action for the current frame. Pair with INPUT_OPEN_WHEEL_MENU (0xAC4BD4F1) and INPUT_SELECT_ITEM_WHEEL (0x1F6D95E5) to suppress the radial/weapon wheel.",
        "lua_example": "DisableControlAction(0, 0xAC4BD4F1, true) -- INPUT_OPEN_WHEEL_MENU",
    },
    {
        "hash": "0xDD8467BEF78551EA",
        "vimp_name": "N_0xdd8467bef78551ea",
        "discovered_name": "DISABLE_CONTROL_ACTION_HARD",
        "confidence": "verified_static",
        "category": "radial_controls",
        "ret": "-",
        "sig": "ih",
        "wrapper_rva": "0x04BC9230",
        "impl_rva": "0x04BED550",
        "evidence": "Wrapper 0x4BC9230 -> impl 0x4BED550 -> lookup_input_action_id (0xB1B050) -> ccontrol_disable_action_hard (0x41CC940).",
        "notes": "Hard-disables an input action (2 args: padIndex, controlHash) when soft DisableControlAction is insufficient.",
        "lua_example": "Citizen.InvokeNative(0xDD8467BEF78551EA, 0, 0xAC4BD4F1)",
    },
    {
        "hash": "0x4ED9C8D299271553",
        "vimp_name": "N_0x4ed9c8d299271553",
        "discovered_name": "DISABLE_CONTROL_ACTION_EX",
        "confidence": "verified_static",
        "category": "radial_controls",
        "ret": "-",
        "sig": "ih",
        "wrapper_rva": "0x04BC91E0",
        "impl_rva": "0x04BED5A0",
        "evidence": "Wrapper 0x4BC91E0 -> impl 0x4BED5A0 -> get_player_control (0xA335D0) + lookup_input_action_id (0xB1B050) -> 0xE77590.",
        "notes": "Adjacent to 0xDD8467BEF78551EA; modifies player control state for a given control hash.",
        "lua_example": "Citizen.InvokeNative(0x4ED9C8D299271553, 0, 0xAC4BD4F1)",
    },
    {
        "hash": "0xEF835089D65467A5",
        "vimp_name": "N_0xef835089d65467a5",
        "discovered_name": "DISABLE_ALL_CONTROL_ACTIONS",
        "confidence": "candidate",
        "category": "radial_controls",
        "ret": "-",
        "sig": "i",
        "wrapper_rva": "0x04BC9550",
        "impl_rva": "0x04BED200",
        "evidence": "Alphabetically right after DisableControlAction (0x4BC94F0), takes single padIndex ('i'), impl 0x4BED200 -> 0x37CF030.",
        "notes": "Strong alphabetical/signature match for DISABLE_ALL_CONTROL_ACTIONS(padIndex). Needs runtime check for NUI lock behavior.",
        "lua_example": "Citizen.InvokeNative(0xEF835089D65467A5, 0)",
    },
    {
        "hash": "0xA29B3EAACAEDDFDA",
        "vimp_name": "EnableControlAction",
        "discovered_name": "ENABLE_CONTROL_ACTION",
        "confidence": "verified_static",
        "category": "radial_controls",
        "ret": "-",
        "sig": "ihb",
        "wrapper_rva": "0x04BC9A60",
        "impl_rva": "0x04BED0B0",
        "evidence": "Named in vimp.asi and maps to 0x4BC9A60 in PAD/CONTROL slice.",
        "notes": "Re-enables a control action for the frame.",
        "lua_example": "EnableControlAction(0, 0xAC4BD4F1, true)",
    },
    {
        "hash": "0x20C9AE54C0C7B553",
        "vimp_name": "N_0x20c9ae54c0c7b553",
        "discovered_name": "ENABLE_ALL_CONTROL_ACTIONS",
        "confidence": "candidate",
        "category": "radial_controls",
        "ret": "-",
        "sig": "i",
        "wrapper_rva": "0x04BC9AB0",
        "impl_rva": "0x04BED050",
        "evidence": "Alphabetically right after EnableControlAction (0x4BC9A60), takes single padIndex ('i').",
        "notes": "Strong alphabetical/signature match for ENABLE_ALL_CONTROL_ACTIONS(padIndex).",
        "lua_example": "Citizen.InvokeNative(0x20C9AE54C0C7B553, 0)",
    },
    {
        "hash": "0x2A060376D68F6D60",
        "vimp_name": "DisablePlayerFiring",
        "discovered_name": "DISABLE_PLAYER_FIRING",
        "confidence": "verified_static",
        "category": "radial_controls",
        "ret": "-",
        "sig": "ab",
        "wrapper_rva": "0x044FE3D0",
        "impl_rva": "0x0451A430",
        "evidence": "Wrapper 0x44FE3D0 -> impl 0x451A430 reads two action IDs at player+0x2B1C and player+0x2CDC and calls ccontrol_disable_action (0x198C8A0) twice.",
        "notes": "Useful alongside radial disable when UIs/menus are open.",
        "lua_example": "DisablePlayerFiring(PlayerId(), true)",
    },
    # --- Object Spawning & Food / Item Interaction ---
    {
        "hash": "0xB5D931480F975EE7",
        "vimp_name": "ViCreateObjectAsync",
        "discovered_name": "CREATE_OBJECT",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "a",
        "sig": "avbbabbiai",
        "wrapper_rva": "0x04C129C0",
        "impl_rva": "0x04C22070",
        "evidence": "Wrapper 0x4C129C0 reads modelHash, vec3, network/script/dynamic flags and calls create_object (0x4C22070) directly.",
        "notes": "In VI:MP this is exposed as ViCreateObjectAsync, which is actually the engine's create_object wrapper.",
        "lua_example": "local obj = ViCreateObjectAsync(modelHash, x, y, z, true, true, true, false, 0, false, 0)",
    },
    {
        "hash": "0x62D7F2A8EC299D67",
        "vimp_name": "N_0x62d7f2a8ec299d67",
        "discovered_name": "CREATE_OBJECT_NO_OFFSET",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "a",
        "sig": "avbbabiai",
        "wrapper_rva": "0x04C12A70",
        "impl_rva": "0x04C21710",
        "evidence": "Wrapper 0x4C12A70 sits immediately after CreateObject (0x4C129C0) and calls create_object_no_offset (0x4C21710) directly.",
        "notes": "Creates an object at exact coordinates without ground/bounding offset adjustment.",
        "lua_example": "local obj = Citizen.InvokeNative(0x62D7F2A8EC299D67, modelHash, x, y, z, true, true, false, 0, false, 0)",
    },
    {
        "hash": "0xC22A05A7045F73AF",
        "vimp_name": "CreatePickup",
        "discovered_name": "CREATE_PICKUP",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "e",
        "sig": "hvhibhifei",
        "wrapper_rva": "0x04C12CA0",
        "impl_rva": "0x04C204A0",
        "evidence": "Named in vimp.asi; located in object creation block at 0x4C12CA0.",
        "notes": "Spawns a world pickup entity.",
        "lua_example": "-- CreatePickup(pickupHash, x, y, z, placementFlags, value, p6, modelHash, p8, p9)",
    },
    {
        "hash": "0x78DD3D9C6CE6EBD9",
        "vimp_name": "DeleteObject",
        "discovered_name": "DELETE_OBJECT",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "-",
        "sig": "a",
        "wrapper_rva": "0x04C12DE0",
        "impl_rva": "0x019BAF90",
        "evidence": "Named in vimp.asi; wrapper 0x4C12DE0.",
        "notes": "Deletes an object entity via entity handle pointer.",
        "lua_example": "DeleteObject(obj)",
    },
    {
        "hash": "0x09D93418D2E643B2",
        "vimp_name": "CanStartItemInteraction",
        "discovered_name": "CAN_START_ITEM_INTERACTION",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "b",
        "sig": "ea",
        "wrapper_rva": "0x044BCD60",
        "impl_rva": "0x044F7E60",
        "evidence": "Impl 0x44F7E60 calls item interaction helpers 0x24B7390, 0x24B8940, and 0x24AF720.",
        "notes": "Checks whether ped can start an RDR2-style item interaction using an item-interaction descriptor struct ('a').",
        "lua_example": "-- CanStartItemInteraction(ped, interactionStructPtr)",
    },
    {
        "hash": "0xABA16E88DDC31078",
        "vimp_name": "N_0xaba16e88ddc31078",
        "discovered_name": "START_ITEM_INTERACTION",
        "confidence": "candidate",
        "category": "object_food_items",
        "ret": "b",
        "sig": "ea",
        "wrapper_rva": "0x044C40D0",
        "impl_rva": "0x044EC7D0",
        "evidence": "Impl 0x44EC7D0 calls item_interact_h3 (0x24AF720), matching CanStartItemInteraction; wrapper sits in alphabetical 'S' block with sig='ea', ret='b'.",
        "notes": "Strong candidate for starting an item interaction on a ped. Exact 2nd-arg ('a') struct layout is currently unknown without runtime/decompiler trace.",
        "lua_example": "-- Candidate: Citizen.InvokeNative(0xABA16E88DDC31078, ped, interactionStructPtr)",
    },
    {
        "hash": "0x1787362C8E3DD9D5",
        "vimp_name": "N_0x1787362c8e3dd9d5",
        "discovered_name": "TASK_ITEM_INTERACTION",
        "confidence": "candidate",
        "category": "object_food_items",
        "ret": "-",
        "sig": "ea",
        "wrapper_rva": "0x044C6E00",
        "impl_rva": "0x044E3710",
        "evidence": "Alphabetically located directly between TaskInvestigate (0x44C6D90) and TaskJump2 (0x44C6E60); sig='ea' matches ped + item-interaction task struct.",
        "notes": "Strong alphabetical candidate for TASK_ITEM_INTERACTION(ped, argsPtr). Needs runtime verification.",
        "lua_example": "-- Candidate: Citizen.InvokeNative(0x1787362C8E3DD9D5, ped, taskStructPtr)",
    },
    {
        "hash": "0xCAC66A344CAC8F2A",
        "vimp_name": "SetItemInteractionState",
        "discovered_name": "SET_ITEM_INTERACTION_STATE",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "-",
        "sig": "ehf",
        "wrapper_rva": "0x044C3680",
        "impl_rva": "0x044EDEF0",
        "evidence": "Named in vimp.asi; impl 0x44EDEF0.",
        "notes": "Updates active item interaction state hash and normalized progress/weight.",
        "lua_example": "SetItemInteractionState(ped, stateHash, 1.0)",
    },
    {
        "hash": "0x0742F4121381B7F0",
        "vimp_name": "IsPedRunningTaskItemInteraction",
        "discovered_name": "IS_PED_RUNNING_TASK_ITEM_INTERACTION",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "b",
        "sig": "eb",
        "wrapper_rva": "0x044C08D0",
        "impl_rva": "0x020F44F0",
        "evidence": "Named in vimp.asi; impl 0x20F44F0 calls get_item_interact_task (0x4F3E9A0).",
        "notes": "Returns true while ped is running a food/item interaction task.",
        "lua_example": "local eating = IsPedRunningTaskItemInteraction(PlayerPedId(), true)",
    },
    {
        "hash": "0x58EB2497FA5FEFF1",
        "vimp_name": "GetItemInteractionEntityFromPed",
        "discovered_name": "GET_ITEM_INTERACTION_ENTITY_FROM_PED",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "e",
        "sig": "eh",
        "wrapper_rva": "0x044BEEB0",
        "impl_rva": "0x044F5C60",
        "evidence": "Named in vimp.asi; impl 0x44F5C60 calls get_item_interact_task (0x4F3E9A0) and converts entity to script handle (0x2A6520).",
        "notes": "Gets the spawned prop entity attached to the active item interaction.",
        "lua_example": "local ent = GetItemInteractionEntityFromPed(PlayerPedId(), itemHash)",
    },
    {
        "hash": "0x442FF77C7FBBDA3B",
        "vimp_name": "GetItemInteractionItemId",
        "discovered_name": "GET_ITEM_INTERACTION_ITEM_ID",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "h",
        "sig": "eb",
        "wrapper_rva": "0x044BEDD0",
        "impl_rva": "0x044F5DC0",
        "evidence": "Named in vimp.asi; wrapper 0x44BEDD0.",
        "notes": "Returns the 32-bit item hash currently in ped's item interaction task.",
        "lua_example": "local itemHash = GetItemInteractionItemId(PlayerPedId(), true)",
    },
    {
        "hash": "0x390A1492955C235D",
        "vimp_name": "GetItemInteractionState",
        "discovered_name": "GET_ITEM_INTERACTION_STATE",
        "confidence": "verified_static",
        "category": "object_food_items",
        "ret": "h",
        "sig": "e",
        "wrapper_rva": "0x044BEF20",
        "impl_rva": "0x044F5AF0",
        "evidence": "Named in vimp.asi; wrapper 0x44BEF20.",
        "notes": "Returns current interaction state hash.",
        "lua_example": "local state = GetItemInteractionState(PlayerPedId())",
    },
    # --- Phone / UIApps ---
    {
        "hash": "0xC05AC6E32BFBAC7F",
        "vimp_name": "N_0xc05ac6e32bfbac7f",
        "discovered_name": "LAUNCH_UIAPP_BY_HASH",
        "confidence": "verified_static",
        "category": "phone_uiapp",
        "ret": "b",
        "sig": "i",
        "wrapper_rva": "0x044CE350",
        "impl_rva": "0x044CEE30",
        "evidence": "Wrapper 0x44CE350 -> impl 0x44CEE30 calls launch_uiapp_direct (0x23098A0) with appHash arg + fixed entry hash 0xA053BDA2.",
        "notes": "Launches a UIApp by 32-bit hash (e.g. joaat('phone')=0x515F8E76 or joaat('cellphone')=0xC44A10D7). Fixed edx=0xA053BDA2; verify in-game if phone requires a specific entry hash.",
        "lua_example": "local ok = Citizen.InvokeNative(0xC05AC6E32BFBAC7F, 0x515F8E76) -- joaat('phone')",
    },
    {
        "hash": "0xFA1DBFBD03C82A74",
        "vimp_name": "N_0xfa1dbfbd03c82a74",
        "discovered_name": "LAUNCH_UIAPP_BY_HASH_WITH_ENTRY",
        "confidence": "verified_static",
        "category": "phone_uiapp",
        "ret": "b",
        "sig": "ei",
        "wrapper_rva": "0x044CCD60",
        "impl_rva": "0x044D0F90",
        "evidence": "Wrapper 0x44CCD60 reads 20-byte deeplink/entry params and calls launch_uiapp_deeplink_bool (0x2318FA0) via 0x44D0F90.",
        "notes": "Launches a UIApp with explicit entry/deeplink parameter; returns bool.",
        "lua_example": "local ok = Citizen.InvokeNative(0xFA1DBFBD03C82A74, 0x515F8E76, 0)",
    },
    {
        "hash": "0x60C8B2411C930723",
        "vimp_name": "N_0x60c8b2411c930723",
        "discovered_name": "LAUNCH_UIAPP_WITH_DEEPLINK",
        "confidence": "verified_static",
        "category": "phone_uiapp",
        "ret": "a",
        "sig": "eiai",
        "wrapper_rva": "0x044CCCF0",
        "impl_rva": "0x044D0FC0",
        "evidence": "Impl 0x44D0FC0 calls get_uiapp_mgr (0x4C2EF0) and launch_uiapp_deeplink_ret (0x2319000).",
        "notes": "Launches a UIApp with full deeplink struct and returns handle/status.",
        "lua_example": "-- Citizen.InvokeNative(0x60C8B2411C930723, ...)",
    },
    {
        "hash": "0xDCF3A5ED52848F08",
        "vimp_name": "CloseAllUiapps",
        "discovered_name": "CLOSE_ALL_UIAPPS",
        "confidence": "verified_static",
        "category": "phone_uiapp",
        "ret": "b",
        "sig": "",
        "wrapper_rva": "0x044BC860",
        "impl_rva": "0x044F8570",
        "evidence": "Named in vimp.asi; impl 0x44F8570 calls close_pause_menu (0x235A4E0).",
        "notes": "Closes active UIApps.",
        "lua_example": "CloseAllUiapps()",
    },
    {
        "hash": "0x7D0DA88AD501AD08",
        "vimp_name": "IsPedRunningMobilePhoneTask",
        "discovered_name": "IS_PED_RUNNING_MOBILE_PHONE_TASK",
        "confidence": "verified_static",
        "category": "phone_uiapp",
        "ret": "b",
        "sig": "eb",
        "wrapper_rva": "0x04BD18B0",
        "impl_rva": "0x02144990",
        "evidence": "Named in vimp.asi; impl 0x2144990 tail-jumps to 0x52DD5F0 (is_running_mobile_phone_task_core).",
        "notes": "Checks whether a ped is currently running the vanilla mobile phone task.",
        "lua_example": "local onPhone = IsPedRunningMobilePhoneTask(PlayerPedId(), false)",
    },
    {
        "hash": "0x7BB997E1B75ED3F8",
        "vimp_name": "N_0x7bb997e1b75ed3f8",
        "discovered_name": "TASK_USE_MOBILE_PHONE",
        "confidence": "candidate",
        "category": "phone_uiapp",
        "ret": "-",
        "sig": "ei",
        "wrapper_rva": "0x044C8C30",
        "impl_rva": "0x044DC6A0",
        "evidence": "Alphabetically located immediately after TaskUseScenarioPoint (0x44C8B70); sig='ei' matches TASK_USE_MOBILE_PHONE(ped, toggle).",
        "notes": "Candidate for starting/stopping ped mobile phone task. Compare with 0x71D00491649F6893.",
        "lua_example": "-- Candidate: Citizen.InvokeNative(0x7BB997E1B75ED3F8, PlayerPedId(), 1)",
    },
    {
        "hash": "0x71D00491649F6893",
        "vimp_name": "N_0x71d00491649f6893",
        "discovered_name": "TASK_USE_MOBILE_PHONE_TIMED",
        "confidence": "candidate",
        "category": "phone_uiapp",
        "ret": "-",
        "sig": "eib",
        "wrapper_rva": "0x044C8C90",
        "impl_rva": "0x044DC4B0",
        "evidence": "Alphabetically right after 0x7BB997E1B75ED3F8; sig='eib' matches ped, duration, flag.",
        "notes": "Candidate for TASK_USE_MOBILE_PHONE_TIMED(ped, durationMs, flag).",
        "lua_example": "-- Candidate: Citizen.InvokeNative(0x71D00491649F6893, PlayerPedId(), 5000, false)",
    },
    {
        "hash": "0x540105F37D54FE21",
        "vimp_name": "N_0x540105f37d54fe21",
        "discovered_name": "MOBILE_PHONE_TASK_HELPER_A",
        "confidence": "verified_static",
        "category": "phone_uiapp",
        "ret": "-",
        "sig": "ea",
        "wrapper_rva": "0x04C128E0",
        "impl_rva": "0x04C221A0",
        "evidence": "Impl 0x4C221A0 calls 0x52DD5F0 (is_running_mobile_phone_task_core).",
        "notes": "Touches mobile phone task core.",
        "lua_example": "-- Citizen.InvokeNative(0x540105F37D54FE21, ped, outPtr)",
    },
    {
        "hash": "0x90BBF18029130F9D",
        "vimp_name": "N_0x90bbf18029130f9d",
        "discovered_name": "MOBILE_PHONE_TASK_HELPER_B",
        "confidence": "verified_static",
        "category": "phone_uiapp",
        "ret": "-",
        "sig": "ebb",
        "wrapper_rva": "0x04C12E30",
        "impl_rva": "0x04C1A2F0",
        "evidence": "Impl 0x4C1A2F0 calls 0x52DD5F0 (is_running_mobile_phone_task_core).",
        "notes": "Sets/toggles mobile phone task state with two booleans.",
        "lua_example": "-- Citizen.InvokeNative(0x90BBF18029130F9D, ped, true, false)",
    },
    {
        "hash": "0xC0E4642E65478112",
        "vimp_name": "N_0xc0e4642e65478112",
        "discovered_name": "MOBILE_PHONE_TASK_HELPER_C",
        "confidence": "verified_static",
        "category": "phone_uiapp",
        "ret": "-",
        "sig": "ei",
        "wrapper_rva": "0x04C16E80",
        "impl_rva": "0x04C1A250",
        "evidence": "Impl 0x4C1A250 calls 0x52DD5F0 (is_running_mobile_phone_task_core).",
        "notes": "Calls mobile phone task core with ped + integer param.",
        "lua_example": "-- Citizen.InvokeNative(0xC0E4642E65478112, ped, 0)",
    },
    # --- Inventory & Script Threads ---
    {
        "hash": "0xE31904351FEC1B2A",
        "vimp_name": "N_0xe31904351fec1b2a",
        "discovered_name": "INVENTORY_GET_CHARACTER_INVENTORY_ID",
        "confidence": "verified_static",
        "category": "inventory_script",
        "ret": "i",
        "sig": "h",
        "wrapper_rva": "0x03E8A510",
        "impl_rva": "0x03EA7E60",
        "evidence": "Wrapper 0x3E8A510 calls inv_get_char_inv_id (0x3EA7E60) from rvas.json.",
        "notes": "Resolves character inventory ID from character hash.",
        "lua_example": "local invId = Citizen.InvokeNative(0xE31904351FEC1B2A, charHash)",
    },
    {
        "hash": "0xE4281958371DFEEC",
        "vimp_name": "N_0xe4281958371dfeec",
        "discovered_name": "INVENTORY_GET_VEHICLE_INVENTORY_ID",
        "confidence": "verified_static",
        "category": "inventory_script",
        "ret": "i",
        "sig": "e",
        "wrapper_rva": "0x03E8A330",
        "impl_rva": "0x020A0D30",
        "evidence": "Wrapper 0x3E8A330 calls inv_get_id_from_vehicle (0x20A0D30) from rvas.json.",
        "notes": "Resolves inventory ID for a vehicle entity.",
        "lua_example": "local invId = Citizen.InvokeNative(0xE4281958371DFEEC, veh)",
    },
    {
        "hash": "0xD682BA28A7788719",
        "vimp_name": "N_0xd682ba28a7788719",
        "discovered_name": "INVENTORY_CAN_CARRY_ITEM",
        "confidence": "verified_static",
        "category": "inventory_script",
        "ret": "b",
        "sig": "ei",
        "wrapper_rva": "0x04A83300",
        "impl_rva": "0x04AB23C0",
        "evidence": "Wrapper 0x4A83300 calls inv_can_carry_item (0x4AB23C0) from rvas.json.",
        "notes": "Checks whether a ped can carry an item ID.",
        "lua_example": "local ok = Citizen.InvokeNative(0xD682BA28A7788719, ped, itemHash)",
    },
    {
        "hash": "0xC1D326E309B1F532",
        "vimp_name": "N_0xc1d326e309b1f532",
        "discovered_name": "REQUEST_SCRIPT_WITH_NAME_HASH",
        "confidence": "verified_static",
        "category": "inventory_script",
        "ret": "a",
        "sig": "iai",
        "wrapper_rva": "0x04461230",
        "impl_rva": "0x04481650",
        "evidence": "Wrapper 0x4461230 calls req_script_hash_async_inner (0x4481650) from rvas.json.",
        "notes": "Requests script stream loading by 32-bit name hash.",
        "lua_example": "-- Citizen.InvokeNative(0xC1D326E309B1F532, scriptHash, ...)",
    },
    {
        "hash": "0xBB37C9E0E033A2A5",
        "vimp_name": "N_0xbb37c9e0e033a2a5",
        "discovered_name": "HAS_SCRIPT_WITH_NAME_HASH_LOADED",
        "confidence": "verified_static",
        "category": "inventory_script",
        "ret": "b",
        "sig": "h",
        "wrapper_rva": "0x04469840",
        "impl_rva": "0x0446C920",
        "evidence": "Wrapper 0x4469840 calls has_script_hash_loaded_inner (0x446C920) from rvas.json.",
        "notes": "Returns true once requested script hash is loaded.",
        "lua_example": "local loaded = Citizen.InvokeNative(0xBB37C9E0E033A2A5, scriptHash)",
    },
]


def joaat(s: str) -> int:
    h = 0
    for c in s.lower().encode("ascii"):
        h = (h + c) & 0xFFFFFFFF
        h = (h + ((h << 10) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (h + ((h << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h ^= h >> 11
    h = (h + ((h << 15) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return h


def fmt_hex64(v: int) -> str:
    return f"0x{v:016X}"


def fmt_rva(v: int | None) -> str | None:
    return f"0x{v:08X}" if v is not None else None


def read_vimp_table(vimp_path: Path) -> dict[int, dict[str, Any]]:
    pe = pefile.PE(str(vimp_path), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    data = vimp_path.read_bytes()

    def read_cstr(va: int) -> str | None:
        if not (base <= va < base + len(data) + 0x100000):
            return None
        off = pe.get_offset_from_rva(va - base)
        if off is None or off >= len(data):
            return None
        z = data.find(b"\x00", off, off + 128)
        if z == -1:
            return None
        try:
            s = data[off:z].decode("ascii")
            return s if all(32 <= ord(c) < 127 for c in s) else None
        except UnicodeDecodeError:
            return None

    # Locate anchor entry dynamically using CloseAllUiapps hash 0xDCF3A5ED52848F08 in .rdata
    pat = struct.pack("<Q", 0xDCF3A5ED52848F08)
    pos = 0
    anchor = None
    while True:
        idx = data.find(pat, pos)
        if idx == -1:
            break
        rva = pe.get_rva_from_offset(idx)
        sec = pe.get_section_by_rva(rva) if rva else None
        if sec and sec.Name.startswith(b".rdata"):
            cand = idx - 8
            if read_cstr(struct.unpack_from("<Q", data, cand)[0]) == "CloseAllUiapps":
                anchor = cand
                break
        pos = idx + 1

    if anchor is None:
        raise RuntimeError("Could not locate CloseAllUiapps anchor inside vimp.asi .rdata")

    start = anchor
    while start >= 32:
        nm = read_cstr(struct.unpack_from("<Q", data, start - 32)[0])
        sig = read_cstr(struct.unpack_from("<Q", data, start - 32 + 24)[0])
        if nm is None or sig is None:
            break
        start -= 32

    end = anchor
    while end + 32 <= len(data):
        nm = read_cstr(struct.unpack_from("<Q", data, end)[0])
        sig = read_cstr(struct.unpack_from("<Q", data, end + 24)[0])
        if nm is None or sig is None:
            break
        end += 32

    out: dict[int, dict[str, Any]] = {}
    for off in range(start, end, 32):
        nm_va, h, rc, sig_va = struct.unpack_from("<QQQQ", data, off)
        nm = read_cstr(nm_va) or f"N_0x{h:016x}"
        sig = read_cstr(sig_va) or ""
        ret = chr(rc) if 32 <= rc < 127 else "?"
        out[h] = {"hash": fmt_hex64(h), "hash_int": h, "vimp_name": nm, "ret": ret, "sig": sig}
    return out


def scan_game_exe(exe_path: Path, rvas_data: dict[str, Any]) -> tuple[dict[int, dict[str, Any]], bytes, pefile.PE]:
    pe = pefile.PE(str(exe_path), fast_load=True)
    data = exe_path.read_bytes()

    rva_to_name: dict[int, str] = {}
    for k, v in rvas_data.get("functions", {}).items():
        if isinstance(v, str) and v.startswith("0x"):
            rva_to_name[int(v, 16)] = k

    pdata_sec = next(s for s in pe.sections if s.Name.startswith(b".pdata"))
    funcs: list[tuple[int, int]] = []
    for off in range(pdata_sec.PointerToRawData, pdata_sec.PointerToRawData + pdata_sec.SizeOfRawData, 12):
        b, e, _ = struct.unpack_from("<III", data, off)
        if b == 0 and e == 0:
            break
        funcs.append((b, e))
    fstarts = [f[0] for f in funcs]

    def find_fn(rva: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(fstarts, rva) - 1
        return funcs[i] if (i >= 0 and funcs[i][0] <= rva < funcs[i][1]) else None

    text_sec = next(s for s in pe.sections if s.Name.startswith(b".text"))
    t_va = text_sec.VirtualAddress
    t_bytes = data[text_sec.PointerToRawData : text_sec.PointerToRawData + text_sec.SizeOfRawData]

    # Native registration wrapper pattern: mov reg, [reg]; mov reg, imm64; mov [reg], reg
    stub_rx = re.compile(rb"\x48\x8b[\x00-\x3f]\x48[\xb8-\xbf](.{8})\x48\x89[\x00-\x3f]", re.DOTALL)
    natives: dict[int, dict[str, Any]] = {}
    for m in stub_rx.finditer(t_bytes):
        h = struct.unpack("<Q", m.group(1))[0]
        fn = find_fn(t_va + m.start())
        if not fn:
            continue
        fb, fe = fn
        raw = pe.get_offset_from_rva(fb)
        code = data[raw : raw + (fe - fb)]
        calls: list[int] = []
        for i in range(len(code) - 5):
            if code[i] in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", code, i + 1)[0]
                t = fb + i + 5 + rel
                if 0x1000 <= t < text_sec.VirtualAddress + text_sec.SizeOfRawData and not (fb <= t < fe):
                    if t not in calls:
                        calls.append(t)

        # Pick primary non-VM helper call target as impl_rva
        vm_helpers = {0x4B40, 0x4D9DAB0, 0x526E340}
        non_vm = [c for c in calls if c not in vm_helpers]
        rva_matches: list[str] = []
        if fb in rva_to_name and rva_to_name[fb] not in NOISE_RVA_NAMES:
            rva_matches.append(rva_to_name[fb])
        for c in non_vm:
            nm = rva_to_name.get(c)
            if nm and nm not in NOISE_RVA_NAMES and nm not in rva_matches:
                rva_matches.append(nm)

        natives[h] = {
            "wrapper_rva": fmt_rva(fb),
            "wrapper_size": fe - fb,
            "impl_rva": fmt_rva(non_vm[0]) if non_vm else None,
            "rva_matches": rva_matches,
        }
    return natives, data, pe


def extract_controls(data: bytes, pe: pefile.PE) -> list[dict[str, Any]]:
    # Anchor via INPUT_PHONE hash 0x4CF871D0 in .rdata
    phone_hash = joaat("INPUT_PHONE")
    pat = struct.pack("<I", phone_hash)
    pos = 0
    anchor_off = None
    while True:
        idx = data.find(pat, pos)
        if idx == -1:
            break
        rva = pe.get_rva_from_offset(idx)
        sec = pe.get_section_by_rva(rva) if rva else None
        if sec and sec.Name.startswith(b".rdata"):
            window = data[max(0, idx - 0x400) : idx + 0x400]
            if struct.pack("<I", joaat("INPUT_OPEN_WHEEL_MENU")) in window:
                anchor_off = idx
                break
        pos = idx + 1

    if anchor_off is None:
        raise RuntimeError("Could not locate INPUT_PHONE table in .rdata")

    u32_map: dict[int, int] = {}
    lo = max(0, anchor_off - 0x4000)
    hi = min(len(data) - 4, anchor_off + 0x4000)
    for off in range(lo, hi, 4):
        val = struct.unpack_from("<I", data, off)[0]
        if val not in u32_map:
            u32_map[val] = off

    out: list[dict[str, Any]] = []
    for cat, name in INPUT_CANDIDATES:
        h = joaat(name)
        if h in u32_map:
            off = u32_map[h]
            rva = pe.get_rva_from_offset(off)
            out.append(
                {
                    "name": name,
                    "hash": f"0x{h:08X}",
                    "category": cat,
                    "rdata_rva": fmt_rva(rva),
                    "offset_from_input_phone": off - anchor_off,
                }
            )
    out.sort(key=lambda x: x["offset_from_input_phone"])
    return out


def extract_items_and_anims(names_data: dict[str, Any]) -> dict[str, Any]:
    keep_cats = {
        "Food & Snacks",
        "Drinks & Energy",
        "Alcohol",
        "Medical & Buffs",
        "Drugs & Smokes",
        "Valuables & Tech",
    }
    items = [it for it in names_data.get("items", []) if it.get("category") in keep_cats]
    anims = [
        a
        for a in names_data.get("animations", [])
        if re.search(r"phone|cell|eat|drink|food|smoke|cig|bottle|cup|snack|burger|text|call|selfie", json.dumps(a), re.I)
    ]
    return {
        "source": "Curated subset of GTA VI 1.0.2.1 catalog items and phone/consumable animations",
        "items_count": len(items),
        "animations_count": len(anims),
        "items": items,
        "animations": anims,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Extract GTA VI native DB from binary and VI:MP native table")
    ap.add_argument("--exe", type=Path, required=True, help="Path to game_scarlett_master.exe")
    ap.add_argument("--vimp", type=Path, required=True, help="Path to vimp.asi")
    ap.add_argument("--rvas", type=Path, required=True, help="Path to rvas.json")
    ap.add_argument("--names", type=Path, required=True, help="Path to names.json")
    ap.add_argument("--out", type=Path, default=Path("data"), help="Output data directory")
    args = ap.parse_args()

    rvas_data = json.loads(args.rvas.read_text(encoding="utf-8"))
    names_data = json.loads(args.names.read_text(encoding="utf-8"))

    vimp_map = read_vimp_table(args.vimp)
    exe_map, exe_bytes, exe_pe = scan_game_exe(args.exe, rvas_data)

    curated_by_hash = {int(d["hash"], 16): d for d in CURATED_DISCOVERIES}

    # Merge all hashes (6829 from vimp + any extra only in exe)
    all_hashes = sorted(set(vimp_map.keys()) | set(exe_map.keys()))
    natives_list: list[dict[str, Any]] = []
    for h in all_hashes:
        vm = vimp_map.get(h, {})
        ex = exe_map.get(h, {})
        cu = curated_by_hash.get(h)
        vimp_name = vm.get("vimp_name", f"N_0x{h:016x}")
        is_unnamed = vimp_name.startswith("N_0x")

        if cu:
            confidence = cu["confidence"]
            display_name = cu["discovered_name"]
            category = cu["category"]
            notes = cu["notes"]
        elif not is_unnamed:
            confidence = "named_upstream"
            display_name = vimp_name
            category = "upstream_named"
            notes = ""
        elif ex.get("rva_matches"):
            confidence = "verified_static"
            display_name = ex["rva_matches"][0].upper()
            category = "rva_matched"
            notes = f"Matched engine RVA target(s): {', '.join(ex['rva_matches'])}"
        else:
            confidence = "unnamed"
            display_name = vimp_name
            category = "unnamed"
            notes = ""

        natives_list.append(
            {
                "hash": fmt_hex64(h),
                "vimp_name": vimp_name,
                "name": display_name,
                "ret": vm.get("ret", "?"),
                "sig": vm.get("sig", ""),
                "confidence": confidence,
                "category": category,
                "wrapper_rva": ex.get("wrapper_rva"),
                "wrapper_size": ex.get("wrapper_size"),
                "impl_rva": ex.get("impl_rva"),
                "rva_matches": ex.get("rva_matches", []),
                "notes": notes,
            }
        )

    controls = extract_controls(exe_bytes, exe_pe)
    items_anims = extract_items_and_anims(names_data)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "natives.json").write_text(json.dumps(natives_list, indent=2) + "\n", encoding="utf-8")
    (args.out / "discovered.json").write_text(json.dumps(CURATED_DISCOVERIES, indent=2) + "\n", encoding="utf-8")
    (args.out / "controls.json").write_text(json.dumps(controls, indent=2) + "\n", encoding="utf-8")
    (args.out / "items_and_anims.json").write_text(json.dumps(items_anims, indent=2) + "\n", encoding="utf-8")

    print(
        f"Extracted {len(natives_list)} natives, {len(CURATED_DISCOVERIES)} curated discoveries, "
        f"{len(controls)} controls, {items_anims['items_count']} items, {items_anims['animations_count']} anims."
    )


if __name__ == "__main__":
    main()
