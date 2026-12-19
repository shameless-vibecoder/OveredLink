#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Extract a clean-room OveredLink World Mode shop_catalog.json from a legal
copy of Armored Core V (BLUS30516) PS3_GAME/USRDIR files.

Usage:
    python3 scripts/extract_acv_shop_catalog.py \
        --usrdir /path/to/BLUS30516/PS3_GAME/USRDIR \
        --patch-usrdir /path/to/dev_hdd0/game/BLUS30516/USRDIR \
        --out /var/lib/overedv/world/shop_catalog.json

When --patch-usrdir is provided (recommended for v01.03), the extractor reads
the rebalanced v01.03 regulation acvparts.bin from bind/patch.bnd ->
\\bind\\regulation.bnd -> acvparts.bin so server-minted Arm Units match the
v01.03 stats displayed in-game.

No copyrighted game data is distributed with OveredLink; server operators run
this script locally against their own disc/update files.
"""

from __future__ import annotations

import argparse
import base64
import glob
import json
import os
import re
import struct
import sys
import zlib

CATEGORY_STRIDES = {
    0: 324,   # Head
    1: 324,   # Core
    2: 328,   # Arms
    3: 372,   # Legs
    4: 328,   # FCS
    5: 324,   # Generator
    6: 336,   # Booster
    10: 416,  # ArmUnit
    11: 428,  # Back / Overed Weapon
    12: 452,  # Shoulder
    13: 308,  # Recon
}

BULLET_TYPE_STRIDES = {
    1: 56,   # bulletrigid.bin
    2: 52,   # bulletenergy.bin
    3: 156,  # bulletmissile.bin
    4: 80,   # bulletexplosion.bin
    5: 40,   # bulletblade.bin
    6: 96,   # param/enemy/bullet/bulletlaunchenemy.bin (Sentry Guns)
    7: 40,   # bulletecm.bin
    8: 56,   # bulletdecoy.bin
    9: 72,   # bulletglue.bin
    10: 84,  # bulletstatuserror.bin
    11: 68,  # bulletrecon.bin
}

EXPLODE_STRIDE = 36  # bulletarise.bin

BASE_BULLET_FILES = (
    ("bullet", "bulletrigid.bin"),
    ("bullet", "bulletenergy.bin"),
    ("bullet", "bulletmissile.bin"),
    ("bullet", "bulletexplosion.bin"),
    ("bullet", "bulletblade.bin"),
    ("param/enemy/bullet", "bulletlaunchenemy.bin"),
    ("bullet", "bulletecm.bin"),
    ("bullet", "bulletdecoy.bin"),
    ("bullet", "bulletglue.bin"),
    ("bullet", "bulletstatuserror.bin"),
    ("bullet", "bulletrecon.bin"),
)

KEYITEM_PREFIX_DECAL = 0x00020000
KEYITEM_PREFIX_WORKSHOP = 0x00030000

DEFAULT_EXPANSION_TIERS = [
    {"tier": 1, "shop_key1": 60000, "shop_key2": 1, "price": 50000, "bonus_slots": 850},
    {"tier": 2, "shop_key1": 60000, "shop_key2": 2, "price": 100000, "bonus_slots": 900},
    {"tier": 3, "shop_key1": 60000, "shop_key2": 3, "price": 150000, "bonus_slots": 950},
    {"tier": 4, "shop_key1": 60000, "shop_key2": 4, "price": 200000, "bonus_slots": 1000},
    {"tier": 5, "shop_key1": 60000, "shop_key2": 5, "price": 300000, "bonus_slots": 1075},
    {"tier": 6, "shop_key1": 60000, "shop_key2": 6, "price": 500000, "bonus_slots": 1150},
]


def parse_bnd3(buf: bytes) -> list[tuple[str, bytes]]:
    if len(buf) < 0x20 or buf[:4] != b"BND3":
        raise ValueError("not a valid BND3 archive")
    flags = buf[12]
    count = struct.unpack(">I", buf[16:20])[0]
    pos = 0x20
    entries: list[tuple[str, bytes]] = []
    for _ in range(count):
        ef, csz, doff = struct.unpack(">III", buf[pos : pos + 12])
        pos += 12
        if flags & 0x02:
            pos += 4  # file ID
        noff = 0
        if flags & 0x04:
            noff = struct.unpack(">I", buf[pos : pos + 4])[0]
            pos += 4
        if flags & 0x20:
            pos += 4  # uncompressed size
        name = ""
        if noff:
            nul = buf.find(b"\x00", noff)
            name = buf[noff:nul].decode("shift_jis", errors="replace") if nul >= 0 else ""
        raw = buf[doff : doff + csz]
        if (ef & 0x01000000) or ((flags & 0x20) and raw[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01")):
            raw = zlib.decompress(raw)
        entries.append((name, raw))
    return entries


def load_acvparts_bytes(usrdir: str, patch_usrdir: str | None) -> tuple[bytes, str]:
    if patch_usrdir:
        patch_bnd = os.path.join(patch_usrdir, "bind", "patch.bnd")
        if os.path.isfile(patch_bnd):
            for name, payload in parse_bnd3(open(patch_bnd, "rb").read()):
                if name.replace("\\", "/").lower().endswith("regulation.bnd"):
                    for rname, rpayload in parse_bnd3(payload):
                        if os.path.basename(rname.replace("\\", "/")).lower() == "acvparts.bin":
                            return rpayload, f"{patch_bnd}::regulation.bnd::acvparts.bin"
            raise FileNotFoundError(f"acvparts.bin not found inside {patch_bnd} regulation.bnd")
        raise FileNotFoundError(f"patch.bnd not found under {patch_usrdir}/bind/")
    acvparts_path = os.path.join(usrdir, "param", "acvparts.bin")
    return open(acvparts_path, "rb").read(), acvparts_path


def load_patch_bnd_member(patch_usrdir: str | None, basename_lower: str) -> bytes | None:
    if not patch_usrdir:
        return None
    patch_bnd = os.path.join(patch_usrdir, "bind", "patch.bnd")
    if not os.path.isfile(patch_bnd):
        return None
    for name, payload in parse_bnd3(open(patch_bnd, "rb").read()):
        if os.path.basename(name.replace("\\", "/")).lower() == basename_lower:
            return payload
    return None


def parse_fmg(path: str) -> dict[int, bytes]:
    data = open(path, "rb").read()
    be = data[1] != 0
    end_ch = ">" if be else "<"
    _fsz, _pad, grp_cnt, _str_cnt, off_tbl = struct.unpack(end_ch + "I4sIII", data[4:24])
    out: dict[int, bytes] = {}
    for i in range(grp_cnt):
        first_idx, first_id, last_id = struct.unpack(end_ch + "iii", data[28 + i * 12 : 28 + (i + 1) * 12])
        for k in range(last_id - first_id + 1):
            sid = first_id + k
            soff = struct.unpack(end_ch + "I", data[off_tbl + (first_idx + k) * 4 : off_tbl + (first_idx + k + 1) * 4])[0]
            if soff:
                nul = data.find(b"\x00", soff)
                out[sid] = data[soff:nul] if nul >= 0 else data[soff:]
    return out


def parse_param_bytes(data: bytes) -> list[tuple[int, int, int]]:
    _str_off, _short_off, _unk, _ver, row_cnt = struct.unpack(">IHHHH", data[:12])
    rows = []
    for i in range(row_cnt):
        rid, doff, noff = struct.unpack(">III", data[48 + i * 12 : 48 + (i + 1) * 12])
        rows.append((rid, doff, noff))
    return rows


def parse_param(path: str) -> tuple[bytes, list[tuple[int, int, int]]]:
    data = open(path, "rb").read()
    return data, parse_param_bytes(data)


def is_placeholder_name(raw: bytes | None) -> bool:
    if not raw:
        return True
    # FromSoft marks unreleased/dummy slots with Shift-JIS full-width squares (0x81 0xA1 / 0xA0).
    if b"\x81\xa1" in raw or b"\x81\xa0" in raw:
        return True
    return False


def find_partsname_fmg(usrdir: str) -> str:
    for rel in (
        "lang/en/text/partsname_en.fmg",
        "lang/jp/text/partsname_jp.fmg",
        "lang/fr/text/partsname_fr.fmg",
        "lang/ge/text/partsname_ge.fmg",
        "lang/sp/text/partsname_sp.fmg",
        "lang/it/text/partsname_it.fmg",
    ):
        p = os.path.join(usrdir, rel)
        if os.path.isfile(p):
            return p
    raise FileNotFoundError(f"could not locate partsname_*.fmg under {usrdir}/lang/")


def extract_parts(
    usrdir: str,
    patch_usrdir: str | None = None,
    include_damaged: bool = False,
) -> tuple[list[dict], dict[tuple[int, int], dict], str]:
    data, source = load_acvparts_bytes(usrdir, patch_usrdir)
    hdr = struct.unpack(">26H", data[:52])
    counts = hdr[2:16]
    names = parse_fmg(find_partsname_fmg(usrdir))

    # Load retail Team Level shop unlock requirements from patch.bnd::offlineshoplineup.bin
    # (fallback param/offlineshoplineup.bin): 8B rows (>HBBHH = req_lv, cat, pad, parts_id, pad).
    lineup_unlocks: dict[tuple[int, int], int] = {}
    lineup_bytes = load_patch_bnd_member(patch_usrdir, "offlineshoplineup.bin")
    if lineup_bytes is None:
        local_lineup = os.path.join(usrdir, "param", "offlineshoplineup.bin")
        if os.path.isfile(local_lineup):
            lineup_bytes = open(local_lineup, "rb").read()
    if lineup_bytes is not None:
        for _rid, doff, _ in parse_param_bytes(lineup_bytes):
            req_lv, lcat, _p0, lpid, _p1 = struct.unpack(">HBBHH", lineup_bytes[doff : doff + 8])
            key = (lcat, lpid)
            if key not in lineup_unlocks or req_lv < lineup_unlocks[key]:
                lineup_unlocks[key] = req_lv

    parts: list[dict] = []
    all_parts_by_key: dict[tuple[int, int], dict] = {}
    pos = 0x34
    next_lineup = 1
    for cat in range(14):
        cnt = counts[cat]
        if cnt == 0:
            continue
        stride = CATEGORY_STRIDES.get(cat)
        if stride is None:
            raise ValueError(f"unexpected non-empty part category {cat} (count={cnt})")
        for i in range(cnt):
            rec = data[pos + i * stride : pos + (i + 1) * stride]
            if len(rec) != stride:
                raise ValueError(f"truncated acvparts.bin at cat={cat} idx={i}")
            pid, mid, price, weight, en_drain = struct.unpack(">HHIHH", rec[:12])
            if pid < 9000 and (cat, pid) not in all_parts_by_key:
                all_parts_by_key[(cat, pid)] = {
                    "category": cat,
                    "parts_id": pid,
                    "model_id": mid,
                    "price": price,
                    "weight": weight,
                    "en_drain": en_drain,
                    "raw_param_b64": base64.b64encode(rec).decode("ascii"),
                }
            if pid >= 9000 or price == 0:
                continue
            raw_name = names.get(cat * 10000 + pid)
            if is_placeholder_name(raw_name):
                continue
            disp = raw_name.decode("shift_jis", errors="replace")
            if not include_damaged and disp.startswith("D/"):
                continue
            if lineup_unlocks and (cat, pid) not in lineup_unlocks:
                continue
            part_entry = {
                "shop_id": 1,
                "lineup_id": next_lineup,
                "category": cat,
                "parts_id": pid,
                "model_id": mid,
                "price": price,
                "weight": weight,
                "en_drain": en_drain,
                "raw_param_b64": base64.b64encode(rec).decode("ascii"),
            }
            if lineup_unlocks:
                part_entry["unlock_team_level"] = lineup_unlocks[(cat, pid)]
            parts.append(part_entry)
            next_lineup += 1
        pos += cnt * stride
    if pos != len(data):
        raise ValueError(f"acvparts.bin trailing bytes: parsed {pos} != {len(data)}")
    return parts, all_parts_by_key, source


def extract_key_items(usrdir: str) -> list[dict]:
    param_dir = os.path.join(usrdir, "param")
    items: list[dict] = []
    next_key2 = 1

    # 1. Buyable Emblem Pieces / Decals (init_state == 1, price > 0).
    ep_path = os.path.join(param_dir, "emblempieceparam.bin")
    if os.path.isfile(ep_path):
        data, rows = parse_param(ep_path)
        for rid, doff, _ in rows:
            cat_id, _b_exist, _piece_id, price, init_st = struct.unpack(">BBhIB", data[doff : doff + 9])
            if init_st == 1 and price > 0:
                items.append(
                    {
                        "shop_key1": 20000 + cat_id,
                        "category_id": KEYITEM_PREFIX_DECAL | cat_id,
                        "shop_key2": next_key2,
                        "param_row_id": rid,
                        "price": price,
                    }
                )
                next_key2 += 1

    # 2. Buyable Workshop Themes (customgarage.bin, init_state == 1, price > 0) -> 0x30000 | 0.
    cg_path = os.path.join(param_dir, "customgarage.bin")
    if os.path.isfile(cg_path):
        data, rows = parse_param(cg_path)
        for rid, doff, _ in rows:
            price, _name_id, _model_id, _floor, _rev, init_st = struct.unpack(">iiihhB", data[doff : doff + 17])
            if init_st == 1 and price > 0:
                items.append(
                    {
                        "shop_key1": 30000,
                        "category_id": KEYITEM_PREFIX_WORKSHOP,
                        "shop_key2": next_key2,
                        "param_row_id": rid,
                        "price": price,
                    }
                )
                next_key2 += 1

    # 3. Buyable Workshop Props/Fixtures (customgarageparts.bin, init_state == 1, price > 0) -> 0x30000 | garageID.
    cgp_path = os.path.join(param_dir, "customgarageparts.bin")
    if os.path.isfile(cgp_path):
        data, rows = parse_param(cgp_path)
        for rid, doff, _ in rows:
            price, _name_id, garage_id, _parts_idx, init_st = struct.unpack(">iiBBB", data[doff : doff + 11])
            if init_st == 1 and price > 0 and garage_id > 0:
                items.append(
                    {
                        "shop_key1": 30000 + garage_id,
                        "category_id": KEYITEM_PREFIX_WORKSHOP | garage_id,
                        "shop_key2": next_key2,
                        "param_row_id": rid,
                        "price": price,
                    }
                )
                next_key2 += 1

    return items


def extract_rewards_and_unlocks(
    usrdir: str,
    patch_usrdir: str | None,
    shop_parts: list[dict],
    all_parts_by_key: dict[tuple[int, int], dict],
) -> tuple[list[dict], list[dict], list[dict], list[dict], list[int], list[int]]:
    param_dir = os.path.join(usrdir, "param")

    # Map emblem row_id -> prefixed key_id (0x20000 | cat_id).
    emblem_key_id: dict[int, int] = {}
    ep_path = os.path.join(param_dir, "emblempieceparam.bin")
    if os.path.isfile(ep_path):
        ep_data, ep_rows = parse_param(ep_path)
        for rid, doff, _ in ep_rows:
            cat_id = ep_data[doff]
            emblem_key_id[rid] = KEYITEM_PREFIX_DECAL | cat_id

    shop_part_keys = {(p["category"], p["parts_id"]) for p in shop_parts}
    reward_parts_map: dict[tuple[int, int], dict] = {}
    meta_achievements: list[dict] = []
    mission_clear_map: dict[int, list[dict]] = {}
    subquest_item_map: dict[tuple[int, int], list[dict]] = {}

    def add_reward_part(cat: int, pid: int) -> None:
        if (cat, pid) not in shop_part_keys and (cat, pid) in all_parts_by_key:
            reward_parts_map[(cat, pid)] = all_parts_by_key[(cat, pid)]

    # 1. Parse param/achievementreward.bin (custom big-endian binary format).
    ar_path = os.path.join(param_dir, "achievementreward.bin")
    if os.path.isfile(ar_path):
        ar = open(ar_path, "rb").read()
        rule_cnt, cond_cnt, rew_cnt, _reloc = struct.unpack(">IIII", ar[:16])
        rules_off = 0x10
        conds_off = rules_off + rule_cnt * 16
        rews_off = conds_off + cond_cnt * 8

        for r_idx in range(rule_cnt):
            c_cnt, c_start, r_cnt, r_start = struct.unpack(
                ">IIII", ar[rules_off + r_idx * 16 : rules_off + (r_idx + 1) * 16]
            )
            conds = [
                struct.unpack(">HhhH", ar[conds_off + (c_start + j) * 8 : conds_off + (c_start + j + 1) * 8])[:3]
                for j in range(c_cnt)
            ]
            rews = [
                struct.unpack(">HhhH", ar[rews_off + (r_start + j) * 8 : rews_off + (r_start + j + 1) * 8])[:3]
                for j in range(r_cnt)
            ]

            meta_ids = [p1 for rt, p1, _p2 in rews if rt == 998 and p1 > 0]
            grants: list[dict] = []
            for rt, p1, p2 in rews:
                if rt == 1 and p1 >= 0 and p2 > 0:
                    add_reward_part(p1, p2)
                    grants.append({"type": "part", "category": p1, "parts_id": p2})
                elif rt == 2 and p1 > 0:
                    grants.append({"type": "money", "money": p1})
                elif rt == 100 and p1 > 0:
                    grants.append(
                        {
                            "type": "key_item",
                            "category_id": emblem_key_id.get(p1, KEYITEM_PREFIX_DECAL | 50),
                            "param_row_id": p1,
                        }
                    )
            if not grants:
                continue

            if meta_ids:
                for mid in meta_ids:
                    meta_achievements.append({"meta_id": mid, "rewards": grants})
            elif len(conds) == 1 and conds[0][0] == 100 and conds[0][1] >= 0:
                mission_id = conds[0][1]
                mission_clear_map.setdefault(mission_id, []).extend(grants)
            elif len(conds) == 1 and conds[0][0] == 1000 and conds[0][1] >= 0 and conds[0][2] > 0:
                key = (conds[0][1], conds[0][2])
                subquest_item_map.setdefault(key, []).extend(grants)

    # 2. Parse mission/*_<4-digit-missionID>.xml -> mission/submission/*.bin (debug_exclude == 0).
    subquest_rows: dict[tuple[int, int], dict] = {}
    mission_dir = os.path.join(usrdir, "mission")
    if os.path.isdir(mission_dir):
        xml_re = re.compile(r"_(\d{4})\.xml$", re.IGNORECASE)
        sub_tag_re = re.compile(rb"<Submission>\s*([^<]+?)\s*</Submission>", re.IGNORECASE)
        sub_cache: dict[str, list[tuple[int, int, int, int]]] = {}
        for xml_path in sorted(glob.glob(os.path.join(mission_dir, "*.xml"))):
            m = xml_re.search(os.path.basename(xml_path))
            if not m:
                continue
            mission_id = int(m.group(1))
            raw_xml = open(xml_path, "rb").read()
            for sub_raw in sub_tag_re.findall(raw_xml):
                sub_text = sub_raw.decode("shift_jis", errors="ignore").strip()
                sub_name = os.path.basename(sub_text.replace("\\", "/")).lower()
                if not sub_name:
                    continue
                if sub_name not in sub_cache:
                    sub_path = os.path.join(mission_dir, "submission", sub_name)
                    parsed: list[tuple[int, int, int, int]] = []
                    if os.path.isfile(sub_path):
                        sdata, srows = parse_param(sub_path)
                        for rid, doff, _ in srows:
                            if doff + 20 > len(sdata):
                                continue
                            rank, _unlock, debug_excl, _pad, rew_money, rew_tp = struct.unpack(
                                ">BBBBII", sdata[doff + 8 : doff + 20]
                            )
                            if debug_excl == 0:
                                parsed.append((rid, rank, rew_money, rew_tp))
                    sub_cache[sub_name] = parsed
                for rid, rank, rew_money, rew_tp in sub_cache[sub_name]:
                    key = (mission_id, rid)
                    entry = subquest_rows.get(key)
                    if entry is None:
                        entry = {
                            "mission_id": mission_id,
                            "subquest_id": rid,
                            "rank": rank,
                            "money": rew_money,
                            "team_points": rew_tp,
                        }
                        subquest_rows[key] = entry
                    else:
                        if rew_money > entry["money"]:
                            entry["money"] = rew_money
                        if rew_tp > entry["team_points"]:
                            entry["team_points"] = rew_tp

    # Merge achievementreward.bin single-subquest item/emblem grants into subquest_rows.
    for key, grants in sorted(subquest_item_map.items()):
        entry = subquest_rows.get(key)
        if entry is None:
            entry = {
                "mission_id": key[0],
                "subquest_id": key[1],
                "rank": 1,
                "money": 0,
                "team_points": 0,
            }
            subquest_rows[key] = entry
        entry["rewards"] = grants

    mission_clear_rewards = [
        {"mission_id": mid, "rewards": grants}
        for mid, grants in sorted(mission_clear_map.items())
    ]
    subquest_rewards = [entry for _k, entry in sorted(subquest_rows.items())]
    meta_achievements.sort(key=lambda x: x["meta_id"])
    reward_parts = [reward_parts_map[k] for k in sorted(reward_parts_map)]

    # 3. Usable Support AI NPC Mercenaries (RPC 1161) from patch.bnd::dlcaiparamset.bin (row_id > 0, max 80).
    usable_npc_mercs: list[int] = []
    dlc_ai_bytes = load_patch_bnd_member(patch_usrdir, "dlcaiparamset.bin")
    if dlc_ai_bytes is None:
        local_ai = os.path.join(param_dir, "dlcaiparamset.bin")
        if os.path.isfile(local_ai):
            dlc_ai_bytes = open(local_ai, "rb").read()
    if dlc_ai_bytes is not None:
        for rid, _doff, _ in parse_param_bytes(dlc_ai_bytes):
            if rid > 0 and len(usable_npc_mercs) < 80:
                usable_npc_mercs.append(rid)

    # 4. Available Conquest Defense Cannons (RPC 1130) from param/customlayoutenemyparam.bin (max 255).
    available_cannons: list[int] = []
    cannon_path = os.path.join(param_dir, "customlayoutenemyparam.bin")
    if os.path.isfile(cannon_path):
        _cdata, crows = parse_param(cannon_path)
        for rid, _doff, _ in crows:
            if rid > 0 and len(available_cannons) < 255:
                available_cannons.append(rid)

    # 5. Team Level EXP curve (offlineexp2teamlv.bin, 1001 rows x 4B BE uint32)
    # and base mission Team Points (missionmenudataparam.bin, col14 @ +0x38).
    team_level_exp: list[int] = []
    tlv_path = os.path.join(param_dir, "offlineexp2teamlv.bin")
    if os.path.isfile(tlv_path):
        tdata, trows = parse_param(tlv_path)
        for _rid, doff, _ in trows:
            team_level_exp.append(struct.unpack(">I", tdata[doff : doff + 4])[0])

    mission_team_points: dict[str, int] = {}
    mmd_path = os.path.join(param_dir, "missionmenudataparam.bin")
    if os.path.isfile(mmd_path):
        mdata, mrows = parse_param(mmd_path)
        for rid, doff, _ in mrows:
            if doff + 0x3C <= len(mdata):
                pts = struct.unpack(">I", mdata[doff + 0x38 : doff + 0x3C])[0]
                if 0 < pts < 0xFFFFFFFF:
                    mission_team_points[str(rid)] = pts

    return (
        reward_parts,
        meta_achievements,
        mission_clear_rewards,
        subquest_rewards,
        usable_npc_mercs,
        available_cannons,
        team_level_exp,
        mission_team_points,
    )


def find_file_case_insensitive(base_dir: str, rel_parts: tuple[str, ...]) -> str | None:
    cur = base_dir
    for part in rel_parts:
        cand = os.path.join(cur, part)
        if os.path.exists(cand):
            cur = cand
            continue
        if not os.path.isdir(cur):
            return None
        want = part.lower()
        hit = None
        for ent in os.listdir(cur):
            if ent.lower() == want:
                hit = os.path.join(cur, ent)
                break
        if hit is None:
            return None
        cur = hit
    return cur if os.path.isfile(cur) else None


def parse_param_rows_with_stride(data: bytes) -> tuple[dict[int, bytes], int]:
    str_off, _short_off, _unk, _ver, row_cnt = struct.unpack(">IHHHH", data[:12])
    rows = parse_param_bytes(data)
    if not rows:
        return {}, 0
    if len(rows) > 1:
        stride = rows[1][1] - rows[0][1]
    else:
        end_off = str_off if str_off > rows[0][1] else len(data)
        stride = end_off - rows[0][1]
    if stride <= 0:
        raise ValueError(f"invalid param table stride {stride} (rows={len(rows)}, str_off={str_off})")
    out: dict[int, bytes] = {}
    for rid, doff, _ in rows:
        if rid <= 0:
            continue
        if doff < 0 or doff + stride > len(data):
            raise ValueError(f"param row {rid} out of bounds (off={doff}, stride={stride}, size={len(data)})")
        out[rid] = data[doff : doff + stride]
    return out, stride


def extract_bullets_and_explodes(
    usrdir: str,
    patch_usrdir: str | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Extract regulation Bullet*.bin (all 11 types) and BulletArise.bin (ExplodeParam)
    rows so OveredLink populates ACVItemData.F6 (BulletItem), F7 (ExplodeData), and F10
    (bullet_type) for both OveredV and RPCS3 clients.

    v01.03 regulation.bnd tables (BulletExplosion, BulletArise, BulletMissile, BulletBlade)
    override base disc tables when --patch-usrdir is provided.
    """
    bullet_tables: dict[str, bytes] = {}
    known_bullet_names = {fname.lower() for _, fname in BASE_BULLET_FILES}
    explode_bytes: bytes | None = None

    for rel_dir, fname in BASE_BULLET_FILES:
        parts = tuple(p for p in rel_dir.replace("\\", "/").split("/") if p) + (fname,)
        fp = find_file_case_insensitive(usrdir, parts)
        if fp is not None:
            bullet_tables[fname.lower()] = open(fp, "rb").read()
    arise_path = find_file_case_insensitive(usrdir, ("bullet", "bulletarise.bin"))
    if arise_path is not None:
        explode_bytes = open(arise_path, "rb").read()

    if patch_usrdir:
        patch_bnd = find_file_case_insensitive(patch_usrdir, ("bind", "patch.bnd"))
        if patch_bnd is not None:
            for name, payload in parse_bnd3(open(patch_bnd, "rb").read()):
                if name.replace("\\", "/").lower().endswith("regulation.bnd"):
                    for rname, rpayload in parse_bnd3(payload):
                        bn = os.path.basename(rname.replace("\\", "/")).lower()
                        if bn == "bulletarise.bin":
                            explode_bytes = rpayload
                        elif bn in known_bullet_names:
                            bullet_tables[bn] = rpayload

    bullets_by_id: dict[int, bytes] = {}
    bullet_src: dict[int, str] = {}
    for fname_lower in sorted(bullet_tables):
        rows, stride = parse_param_rows_with_stride(bullet_tables[fname_lower])
        for rid, rec in rows.items():
            if len(rec) < 4:
                raise ValueError(f"{fname_lower} row {rid}: truncated record ({len(rec)} bytes)")
            btype = struct.unpack(">I", rec[:4])[0]
            want = BULLET_TYPE_STRIDES.get(btype)
            if want is None or len(rec) != want:
                raise ValueError(
                    f"{fname_lower} row {rid}: unexpected bullet_type={btype} stride={len(rec)} (want {want})"
                )
            if rid in bullets_by_id:
                raise ValueError(
                    f"duplicate bullet row ID {rid} across {bullet_src[rid]} and {fname_lower}"
                )
            bullets_by_id[rid] = rec
            bullet_src[rid] = fname_lower

    explodes_by_id: dict[int, bytes] = {}
    if explode_bytes is not None:
        rows, stride = parse_param_rows_with_stride(explode_bytes)
        if rows and stride != EXPLODE_STRIDE:
            raise ValueError(f"bulletarise.bin stride {stride} != expected {EXPLODE_STRIDE}")
        for rid, rec in rows.items():
            explodes_by_id[rid] = rec

    bullets_json = {str(rid): base64.b64encode(bullets_by_id[rid]).decode("ascii") for rid in sorted(bullets_by_id)}
    explodes_json = {str(rid): base64.b64encode(explodes_by_id[rid]).decode("ascii") for rid in sorted(explodes_by_id)}
    return bullets_json, explodes_json


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate OveredLink shop_catalog.json from local BLUS30516 files")
    ap.add_argument("--usrdir", required=True, help="Path to BLUS30516 PS3_GAME/USRDIR directory")
    ap.add_argument("--patch-usrdir", default=None, help="Optional path to v01.03 dev_hdd0/game/BLUS30516/USRDIR (loads rebalanced regulation acvparts.bin and Support AI params from bind/patch.bnd)")
    ap.add_argument("--out", required=True, help="Output path for shop_catalog.json")
    ap.add_argument("--include-damaged", action="store_true", help="Also include D/ damaged starter parts")
    args = ap.parse_args()

    parts, all_parts_by_key, parts_src = extract_parts(
        args.usrdir, patch_usrdir=args.patch_usrdir, include_damaged=args.include_damaged
    )
    key_items = extract_key_items(args.usrdir)
    (
        reward_parts,
        meta_achievements,
        mission_clear_rewards,
        subquest_rewards,
        usable_npc_mercs,
        available_cannons,
        team_level_exp,
        mission_team_points,
    ) = extract_rewards_and_unlocks(args.usrdir, args.patch_usrdir, parts, all_parts_by_key)

    bullets_map, explodes_map = extract_bullets_and_explodes(args.usrdir, patch_usrdir=args.patch_usrdir)

    catalog = {
        "version": 1,
        "parts": parts,
        "reward_parts": reward_parts,
        "key_items": key_items,
        "expansion_tiers": DEFAULT_EXPANSION_TIERS,
        "meta_achievements": meta_achievements,
        "mission_clear_rewards": mission_clear_rewards,
        "subquest_rewards": subquest_rewards,
        "usable_npc_mercenaries": usable_npc_mercs,
        "available_cannons": available_cannons,
        "team_level_exp": team_level_exp,
        "mission_team_points": mission_team_points,
        "bullets": bullets_map,
        "explodes": explodes_map,
    }

    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    tmp = args.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(catalog, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, args.out)

    cats: dict[int, int] = {}
    for p in parts:
        cats[p["category"]] = cats.get(p["category"], 0) + 1
    decal_cnt = sum(1 for k in key_items if (k["category_id"] & 0xFFFF0000) == KEYITEM_PREFIX_DECAL)
    ws_cnt = sum(1 for k in key_items if (k["category_id"] & 0xFFFF0000) == KEYITEM_PREFIX_WORKSHOP)
    print(
        f"Wrote {args.out}: {len(parts)} parts ({dict(sorted(cats.items()))}) from {parts_src}, "
        f"{len(reward_parts)} reward parts, {decal_cnt} decals, {ws_cnt} workshop items, "
        f"{len(DEFAULT_EXPANSION_TIERS)} expansion tiers, {len(meta_achievements)} meta achievements, "
        f"{len(mission_clear_rewards)} mission clear rewards, {len(subquest_rewards)} subquest rewards, "
        f"{len(usable_npc_mercs)} Support AI mercs, {len(available_cannons)} defense cannons, "
        f"{len(bullets_map)} bullet params, {len(explodes_map)} explode params"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
