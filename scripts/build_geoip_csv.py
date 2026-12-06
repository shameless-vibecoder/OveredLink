#!/usr/bin/env python3
"""Build a privacy-preserving coarse 2-degree GeoIP CSV for overedv-server.

Reads a DB-IP City Lite CSV (.csv or .csv.gz, CC BY 4.0) and emits a compact
coalesced IPv4 range table (`start,end,region,lat,lon`) where:
  - City names are stripped (region is `CC / State` or `CC` only).
  - Coordinates are snapped to a 2-degree (~220 km) grid.
  - Adjacent IPv4 ranges with the same coarse region+grid cell are merged.

Usage:
  python3 build_geoip_csv.py dbip-city-lite-YYYY-MM.csv.gz geoip.csv
"""
import csv
import gzip
import ipaddress
import math
import sys


def snap2(val: float) -> int:
    # Match Go's math.Round(v/2)*2 (round half away from zero).
    q = val / 2.0
    r = math.floor(q + 0.5) if q >= 0 else math.ceil(q - 0.5)
    return int(r) * 2


def open_input(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace", newline="")
    return open(path, "r", encoding="utf-8", errors="replace", newline="")


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("Usage: build_geoip_csv.py <dbip-city-lite.csv[.gz]> <out.csv>\n")
        return 2

    src, dst = sys.argv[1], sys.argv[2]
    merged = []  # list of [start_int, end_int, region, lat2, lon2]

    with open_input(src) as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 8:
                continue
            s_ip, e_ip = row[0].strip(), row[1].strip()
            if ":" in s_ip or ":" in e_ip:
                continue  # IPv4 only
            try:
                si = int(ipaddress.IPv4Address(s_ip))
                ei = int(ipaddress.IPv4Address(e_ip))
                la = float(row[6].strip())
                lo = float(row[7].strip())
            except ValueError:
                continue
            if si > ei or not (-90.0 <= la <= 90.0 and -180.0 <= lo <= 180.0):
                continue
            cc = row[3].strip().upper()
            state = row[4].strip()
            if not cc or cc == "ZZ":
                continue
            # Strip city (row[5]) completely; keep coarse CC / State only.
            if state and state.upper() != cc and len(state) <= 48:
                region = f"{cc} / {state}"
            else:
                region = cc
            region = region.replace(",", " ").replace("\n", " ").replace("\r", " ")[:64]
            lat2 = snap2(la)
            lon2 = snap2(lo)

            if (
                merged
                and merged[-1][2] == region
                and merged[-1][3] == lat2
                and merged[-1][4] == lon2
                and merged[-1][1] + 1 >= si
            ):
                if ei > merged[-1][1]:
                    merged[-1][1] = ei
            else:
                merged.append([si, ei, region, lat2, lon2])

    opener = (
        (lambda p: gzip.open(p, "wt", encoding="utf-8", newline=""))
        if dst.endswith(".gz")
        else (lambda p: open(p, "w", encoding="utf-8", newline=""))
    )
    with opener(dst) as out:
        w = csv.writer(out)
        w.writerow(["start", "end", "region", "lat", "lon"])
        for si, ei, region, lat2, lon2 in merged:
            w.writerow([str(ipaddress.IPv4Address(si)), str(ipaddress.IPv4Address(ei)), region, lat2, lon2])

    print(f"Wrote {len(merged)} coarse 2-degree IPv4 blocks to {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
