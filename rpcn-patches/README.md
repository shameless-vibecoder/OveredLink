# OveredV Patches for `RipleyTom/rpcn` (AGPLv3)

This directory contains the minimal source patches applied to the `RipleyTom/rpcn`
server (upstream license: GNU AGPLv3, pinned at tag `1.12.1` / commit `7a3c3c4`)
operated at `v.overed.link:31313` in compliance with AGPLv3 Section 13.

## Included Patches

- `0001-overedv-onetime-verify-and-coarse-map.patch`:
  1. **One-time email verification & anti-enumeration order:** Verifies the Argon2
     password hash before checking the verification token, and requires the
     emailed verification token only for first-time unverified logins
     (`account_timestamp.last_login IS NULL`). Once verified, returning logins
     succeed with just username + password (while remaining 100% compatible with
     RPCS3/OveredV clients that continue sending their saved token).
  2. **Loopback-only peer snapshot for unified coarse Live Pilot Map:** Exposes
     `GET /<StatServerPath>/map_peers` strictly on the loopback `StatServerHost`
     (`127.0.0.1:31314`), returning only active connected peer IPs in RAM (no
     usernames, no user IDs, no disk writes) so `overedv-server` can fold OVERED
     pilots into the same 2° (~220 km) coarse RAM-only map view as Unranked pilots.

## Building From Source

```bash
git clone https://github.com/RipleyTom/rpcn.git
cd rpcn
git checkout 7a3c3c4
git apply /path/to/0001-overedv-onetime-verify-and-coarse-map.patch
cargo build --release
```
