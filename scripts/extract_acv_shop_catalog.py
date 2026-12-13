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
import json
import os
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


def parse_param(path: str) -> tuple[bytes, list[tuple[int, int, int]]]:
    data = open(path, "rb").read()
    _str_off, _short_off, _unk, _ver, row_cnt = struct.unpack(">IHHHH", data[:12])
    rows = []
    for i in range(row_cnt):
        rid, doff, noff = struct.unpack(">III", data[48 + i * 12 : 48 + (i + 1) * 12])
        rows.append((rid, doff, noff))
    return data, rows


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


def extract_parts(usrdir: str, patch_usrdir: str | None = None, include_damaged: bool = False) -> tuple[list[dict], str]:
    data, source = load_acvparts_bytes(usrdir, patch_usrdir)
    hdr = struct.unpack(">26H", data[:52])
    counts = hdr[2:16]
    names = parse_fmg(find_partsname_fmg(usrdir))

    parts: list[dict] = []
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
            if pid >= 9000 or price == 0:
                continue
            raw_name = names.get(cat * 10000 + pid)
            if is_placeholder_name(raw_name):
                continue
            disp = raw_name.decode("shift_jis", errors="replace")
            if not include_damaged and disp.startswith("D/"):
                continue
            parts.append(
                {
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
            )
            next_lineup += 1
        pos += cnt * stride
    if pos != len(data):
        raise ValueError(f"acvparts.bin trailing bytes: parsed {pos} != {len(data)}")
    return parts, source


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


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate OveredLink shop_catalog.json from local BLUS30516 files")
    ap.add_argument("--usrdir", required=True, help="Path to BLUS30516 PS3_GAME/USRDIR directory")
    ap.add_argument("--patch-usrdir", default=None, help="Optional path to v01.03 dev_hdd0/game/BLUS30516/USRDIR (loads rebalanced regulation acvparts.bin from bind/patch.bnd)")
    ap.add_argument("--out", required=True, help="Output path for shop_catalog.json")
    ap.add_argument("--include-damaged", action="store_true", help="Also include D/ damaged starter parts")
    args = ap.parse_args()

    parts, parts_src = extract_parts(args.usrdir, patch_usrdir=args.patch_usrdir, include_damaged=args.include_damaged)
    key_items = extract_key_items(args.usrdir)
    catalog = {
        "version": 1,
        "parts": parts,
        "key_items": key_items,
        "expansion_tiers": DEFAULT_EXPANSION_TIERS,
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
    print(f"Wrote {args.out}: {len(parts)} parts ({dict(sorted(cats.items()))}) from {parts_src}, {decal_cnt} decals, {ws_cnt} workshop items, {len(DEFAULT_EXPANSION_TIERS)} expansion tiers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
