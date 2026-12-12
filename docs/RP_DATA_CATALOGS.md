# GTA VI RP Data Catalogs (`v1.0.2.1`)

Curated roleplay asset reference derived from [**DurtyFree/gta-vi-data-dumps**](https://github.com/DurtyFree/gta-vi-data-dumps) (GTA VI Build `1.0.2.1`).
While `gtavi-natives-db` indexes **script natives and `INPUT_*` control hashes**, DurtyFree's dumps provide the matching **ped, vehicle, weapon, prop model, animation dictionary, enum, and door tuning data** (285,693 records across 18 files).

## Dataset Overview

| Dataset | Upstream Count | Named / Curated | RP Usage |
| :--- | ---: | ---: | :--- |
| `peds.json` | 2,714 | 331 named | Character selector, NPC spawners |
| `vehicles.json` + colors + plates | 327 veh / 151 col / 14 pl | 327 named veh | Dealership, garage, fleet |
| `weapons.json` + `ammo.json` + `pickups.json` | 112 / 79 / 768 | 112 wep / 13 ammo / 14 pickup | Inventory, loadout, drops |
| `DrawableList.ini` + `FragmentList.ini` | 180,121 + 30,526 | `prop_am_*` filtered | Handheld phone, food, medical, cuffs, bags |
| `animDicts.json` | 70,119 | Curated `ambient@iteminteraction@*` & scenarios | Eat/drink, cellphone, medical, sit, emotes |
| `doorTunings.json` + `enums.json` | 21 doors / 116 enums | All presets | Doorlock presets & valid enum constants |

## Selected Ped Models (`peds.json`)

| Name | Hex Hash | Capsule | Frag Body |
| :--- | :--- | :--- | :--- |
| `player_story000_00` | `0xE472B687` | `standard_player_female` | `ambient_femalebody` |
| `player_story000_01` | `0xAE2449EF` | `standard_player_male` | `ambient_malebody` |
| `ag_beuz_f_00` | `0x9388BA6A` | `standard_female` | `ambient_femalebody` |
| `ag_beuz_m_00` | `0x56A4772D` | `standard_player_male` | `ambient_malebody` |
| `a_f_x_aa_activewear_casual_mixed_mid_00` | `0x1770671D` | `standard_female` | `ambient_femalebody` |
| `a_f_x_aa_activewear_sport_mixed_mid_00` | `0x5ACE96DE` | `standard_female` | `ambient_femalebody` |
| `a_f_x_aa_genpoppoorrural_mixed_mixed_low_00` | `0x3D6D1891` | `standard_female` | `ambient_femalebody` |
| `a_f_x_aa_trailerpark_mixed_mixed_low_00` | `0xE907EFC3` | `standard_female` | `ambient_femalebody` |
| `a_f_x_aa_urbanredneck_mixed_mixed_mid_00` | `0x49441A4B` | `standard_female` | `ambient_femalebody` |
| `a_f_x_aa_vagrant_mixed_mixed_low_00` | `0x2996333D` | `standard_female` | `ambient_femalebody` |
| `a_m_x_aa_activewear_casual_mixed_mid_00` | `0x1580CE30` | `standard_player_male` | `ambient_malebody` |
| `a_m_x_aa_activewear_sport_mixed_mid_00` | `0xDCA05C31` | `standard_player_male` | `ambient_malebody` |
| `cs_andres_deleon` | `0x5D14D52F` | `standard_player_male` | `ambient_malebody` |
| `cs_bj` | `0xE1BDCFC2` | `standard_player_male` | `ambient_malebody` |
| `cs_boobie_ike` | `0xEFEE440D` | `standard_player_male` | `ambient_malebody` |
| `cs_bret_vogel` | `0xD1164ED2` | `standard_player_male` | `ambient_malebody` |
| `cs_cal` | `0xD38424DA` | `standard_player_male` | `ambient_malebody` |
| `cs_donnie` | `0xA64DE793` | `standard_player_male` | `ambient_malebody` |
| `cs_drequan` | `0x5970D63B` | `standard_player_male` | `ambient_malebody` |
| `cs_dunk` | `0x46AC1754` | `standard_player_male` | `ambient_malebody` |
| `cs_ej_billysgang` | `0x68E38774` | `standard_player_male` | `ambient_malebody` |
| `cs_felipe` | `0xC754184F` | `standard_player_male` | `ambient_malebody` |

## Sample Emergency Vehicles (`vehicles.json` — `VC_EMERGENCY`)

| Name | Hex Hash | Year | Type |
| :--- | :--- | ---: | :--- |
| `ambulance` | `0x45D56ADA` | 1999 | `VEHICLE_TYPE_CAR` |
| `ambulance2` | `0xD09E6BCD` | 2002 | `VEHICLE_TYPE_CAR` |
| `firetruk2` | `0x65BCA221` | 2007 | `VEHICLE_TYPE_CAR` |
| `riot` | `0xB822A1AA` | 2001 | `VEHICLE_TYPE_CAR` |

## Curated RP Props (`DrawableList.ini` / `FragmentList.ini`)

Hashes computed with standard unsigned 32-bit `joaat(name)`.

| Model Name | JOAAT Hex | Category |
| :--- | :--- | :--- |
| `prop_am_cell_phone_01a` | `0xA0B34E1E` | RP Handheld Prop |
| `prop_am_smartphone_01a` | `0x2FD67485` | RP Handheld Prop |
| `prop_am_eat_burger_01a` | `0xDEEB7A2B` | RP Handheld Prop |
| `prop_am_eat_pizza_slice_01a` | `0x3567D064` | RP Handheld Prop |
| `prop_am_drink_soda_03a` | `0x98D4391D` | RP Handheld Prop |
| `prop_am_cup_coffee_01a` | `0x564382B2` | RP Handheld Prop |
| `prop_am_ped_trauma_kit_bandage_01a` | `0x36450FDE` | RP Handheld Prop |
| `prop_am_com_bag_firstaid_01a` | `0xD040E989` | RP Handheld Prop |
| `prop_am_com_bag_traumakit_01a` | `0xA8DD32BD` | RP Handheld Prop |
| `prop_am_ped_handcuffs_01a` | `0xD18FDA23` | RP Handheld Prop |
| `prop_am_com_cash_bundle_01e` | `0xE2F7D882` | RP Handheld Prop |
| `prop_am_wallet_mens_01a` | `0x027F42BA` | RP Handheld Prop |

## Key `ambient@iteminteraction@*` Animation Families (`animDicts.json`)

- `ambient@iteminteraction@cellphone@*` (113 dicts)
- `ambient@iteminteraction@drink@*` (258 dicts)
- `ambient@iteminteraction@eat@*` (208 dicts)
- `ambient@iteminteraction@smoke@*` (52 dicts)
- `ambient@iteminteraction@medkit@*`, `@inject@*`, `@apply@*`, `@policeradio@*`, `@zip_tied@*`, `@clothing@*`
- `ambient@scenarios@prop@*` (`atm`, `cashregister`, `generator`, `vendingmachine`, `djbooth`, `pillpress`, etc.)

## Door Tuning Presets (`doorTunings.json`)

| Preset | Hex Hash | AutoOpens | StartsLocked | CanBreak |
| :--- | :--- | :--- | :--- | :--- |
| `BarnDoor` | `0x093E2F5F` | `False` | `False` | `False` |
| `DefaultBarrierArm` | `0x9E9A2EFB` | `False` | `False` | `False` |
| `DefaultGarage` | `0x0C686C12` | `False` | `False` | `False` |
| `DefaultHatch` | `0x17404A56` | `False` | `False` | `False` |
| `DefaultSlidingHorizontal` | `0x95506446` | `False` | `False` | `False` |
| `DefaultSlidingVertical` | `0x66D14FD3` | `False` | `False` | `False` |
| `DefaultStandard` | `0xEF281A4A` | `False` | `False` | `False` |
| `DefaultStandardCylindrical` | `0xE1D518E6` | `False` | `False` | `False` |
| `Door_INT101_L` | `0x27F9FA21` | `False` | `False` | `False` |
| `Door_INT101_R` | `0x75891536` | `False` | `False` | `False` |
| `HeavyWoodDoor` | `0xD7322D62` | `False` | `False` | `False` |
| `LargeGate` | `0x90689FED` | `False` | `False` | `False` |
| `Mint_door_46a_1M_XX_L` | `0x18C14621` | `False` | `False` | `False` |
| `Mint_door_46a_1M_XX_R` | `0x938DBBB4` | `False` | `False` | `False` |
| `MInt_Door_Sliding_01a` | `0xAF202FDE` | `False` | `False` | `False` |
| `Prop_Am_Door_Com_Sliding_01a` | `0x349D8F9E` | `False` | `False` | `False` |
| `Prop_Am_Door_SlidingC_01a` | `0xC8116FD3` | `False` | `False` | `False` |
| `Prop_Am_Door_Turnstile_01a` | `0xD57AE3AF` | `False` | `False` | `False` |
| `Prop_Am_Turnstile_02a_door` | `0xE7A2B351` | `False` | `False` | `False` |
| `SaloonDoor` | `0x21B9B4BE` | `False` | `False` | `False` |
| `StableDoor` | `0x57E44D1A` | `False` | `False` | `False` |

## Attribution

All model, ped, vehicle, weapon, animation, enum, and door tuning records are sourced from [DurtyFree/gta-vi-data-dumps](https://github.com/DurtyFree/gta-vi-data-dumps) (Pleb Masters community dumps for GTA VI Build `1.0.2.1`).
