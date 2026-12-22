#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Extract a clean-room OveredLink ACVD World Mode shop_catalog.json from a
legal copy of Armored Core: Verdict Day (BLUS31194) PS3_GAME/USRDIR files.

Usage:
    python3 scripts/extract_acvd_shop_catalog.py \
        --usrdir /path/to/BLUS31194/PS3_GAME/USRDIR \
        --regulation /var/lib/overedv/world-acvd/regulation.bnd \
        --out /var/lib/overedv/world-acvd/shop_catalog.json

No copyrighted game data is distributed with OveredLink; server operators run
this script locally against their own disc/regulation files.
"""

from __future__ import annotations

import argparse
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
    11: 428,  # Overed Weapon
    12: 452,  # Shoulder
    13: 308,  # Recon
}

KEYITEM_PREFIX_DECAL = 0x00020000
KEYITEM_PREFIX_WORKSHOP = 0x00030000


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


def load_acvparts_bytes(usrdir: str, regulation_path: str | None) -> tuple[bytes, str]:
    if regulation_path and os.path.isfile(regulation_path):
        for name, payload in parse_bnd3(open(regulation_path, "rb").read()):
            if os.path.basename(name.replace("\\", "/")).lower() == "acvparts.bin":
                return payload, f"{regulation_path}::acvparts.bin"
    acvparts_path = os.path.join(usrdir, "param", "acvparts.bin")
    return open(acvparts_path, "rb").read(), acvparts_path


def extract_parts(usrdir: str, regulation_path: str | None) -> tuple[list[dict], str]:
    data, source = load_acvparts_bytes(usrdir, regulation_path)
    hdr = struct.unpack(">26H", data[:52])
    counts = hdr[2:16]

    part_info: dict[tuple[int, int], tuple[int, int]] = {}
    pos = 0x34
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
            pid, mid, price = struct.unpack(">HHI", rec[:8])
            if (cat, pid) not in part_info:
                part_info[(cat, pid)] = (mid, price)
        pos += cnt * stride

    # Online parts shop lineup (param/partsshoplineup.bin, fallback offlineshoplineup.bin).
    lineup_path = os.path.join(usrdir, "param", "partsshoplineup.bin")
    if not os.path.isfile(lineup_path):
        lineup_path = os.path.join(usrdir, "param", "offlineshoplineup.bin")
    ldata, lrows = parse_param(lineup_path)

    parts: list[dict] = []
    seen: set[tuple[int, int]] = set()
    next_lineup = 1
    for _rid, doff, _ in lrows:
        req_lv, lcat, _p0, lpid, _p1 = struct.unpack(">HBBHH", ldata[doff : doff + 8])
        key = (lcat, lpid)
        if key in seen or key not in part_info:
            continue
        seen.add(key)
        _mid, price = part_info[key]
        if price == 0:
            continue
        parts.append(
            {
                "shop_id": 1,
                "lineup_id": next_lineup,
                "category": lcat,
                "parts_id": lpid,
                "price": price,
                "unlock_level": req_lv,
            }
        )
        next_lineup += 1

    return parts, source


def extract_key_items(usrdir: str) -> list[dict]:
    param_dir = os.path.join(usrdir, "param")
    items: list[dict] = []
    next_key2 = 1

    # 1. Buyable Emblem Pieces / Decals (emblempieceparam.bin, stride 16: >HHIIB).
    ep_path = os.path.join(param_dir, "emblempieceparam.bin")
    if os.path.isfile(ep_path):
        data, rows = parse_param(ep_path)
        for rid, doff, _ in rows:
            cat_id, _piece_id, price, _name_id, init_st = struct.unpack(">HHIIB", data[doff : doff + 13])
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

    # 2. Buyable Workshop Themes (customgarage.bin, stride 32: price at offset 0).
    cg_path = os.path.join(param_dir, "customgarage.bin")
    if os.path.isfile(cg_path):
        data, rows = parse_param(cg_path)
        for rid, doff, _ in rows:
            price = struct.unpack(">i", data[doff : doff + 4])[0]
            if price > 0:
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

    # 3. Buyable Workshop Props/Fixtures (customgarageparts.bin, stride 16: >iiBBB).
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
    ap = argparse.ArgumentParser(description="Extract ACVD shop_catalog.json for OveredLink.")
    ap.add_argument("--usrdir", required=True, help="Path to BLUS31194 PS3_GAME/USRDIR")
    ap.add_argument("--regulation", default=None, help="Optional path to ACVD regulation.bnd")
    ap.add_argument("--out", required=True, help="Output shop_catalog.json path")
    args = ap.parse_args()

    parts, source = extract_parts(args.usrdir, args.regulation)
    key_items = extract_key_items(args.usrdir)

    catalog = {
        "version": 1,
        "parts": parts,
        "key_items": key_items,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(catalog, f, indent=2)
        f.write("\n")

    print(f"Wrote {args.out}: {len(parts)} parts (from {source}), {len(key_items)} key items")
    return 0


if __name__ == "__main__":
    sys.exit(main())
