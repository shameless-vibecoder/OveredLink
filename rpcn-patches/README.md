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

- `0002-overedv-web-portal-coexistence.patch`:
  - Adds loopback-only web-portal coexistence endpoints (`POST /<StatServerPath>/web/login`, `POST /<StatServerPath>/web/friends/add`, `POST /<StatServerPath>/web/friends/remove`) on `StatServer`, enforcing `peer_addr.ip().is_loopback()`.
  - Allows pilots to sign into `overed.link` and add/accept/remove friends **while actively logged into OveredV or RPCS3** without triggering `LoginAlreadyLoggedIn` (`"Account is currently signed in elsewhere"`), kicking the active game session, or flashing phantom Online/Offline status changes to friends.
  - Propagates live `FriendNew` / `FriendQuery` / `FriendLost` notifications directly to active in-game sessions when friends are updated via the web portal.

- `0003-overedv-title-allowlist.patch`:
  - Adds optional `AllowedComIds` and `AllowedServiceIds` comma-separated allowlists to `rpcn.cfg` (default empty = allow all for upstream/self-host compatibility).
  - Enforces the allowlist across matchmaking (`GetServerList`, `GetWorldList`, `Matching2` rooms, legacy GUI rooms), leaderboards (`Score*`), Title User Storage (`Tus*`), Title Small Storage (`GetTss`), Trophy sync (`SyncTrophies`, `UnlockTrophy`, `DeleteTrophies`), presence (`SetPresence`), and PSN tickets (`RequestTicket`), returning `ErrorType::Unsupported` cleanly without disconnecting or polluting server stats/DB.
  - Keeps `v.overed.link:31313` / `vd.overed.link:31313` dedicated to Armored Core titles (ACV `NPWR03050_00` + ACVD `NPWR04749_00`, easily expandable to AC4/ACFA via `rpcn.cfg` + `servers.cfg` without recompiling).

- `0004-overedv-live-signaling.patch`:
  - Refreshes existing `RoomUser.signaling_info` from live `client_infos` during `req_join_room` (preserving existing lock ordering), fixing stale NAT/UDP endpoints captured when a long-lived room (such as an ACV Team Room) was first created before the host's UDP `3657` probe landed or before a NAT rebind.
  - Updates `udp_server.rs` `need_update` to also detect changes to `local_addr_p2p` (e.g. VPN / interface switch).
  - Guards same-WAN local LAN matching symmetrically in `room_manager.rs` and `cmd_misc.rs` so unprobed `[0,0,0,0]` WAN or LAN addresses never match as same-LAN and hand out `0.0.0.0:3658`, and still sends `SignalingHelper` for valid same-WAN double-NAT peers.

- `0005-overedv-room-membership-and-udp-refresh.patch`:
  - Adds loopback-only `GET /<StatServerPath>/room_member?room_id=<u64>&npid=<online_id>[&com_id=<12-char>]` (rejecting non-loopback peers and requests carrying `X-Forwarded-For`, with O(1) `(com_id, room_id)` lookup when `com_id` is supplied) so OveredLink's OVRL relay can verify real RPCN room membership before admitting `BIND(JOIN)` / `REG(room_id)`.
  - Refreshes live `RoomUser.signaling_info` across all joined rooms from `UdpServer` using a monotonic per-user generation counter (after dropping the `client_infos` lock to preserve lock ordering), gated to initial unprobed sessions or same-WAN NAT port/LAN updates so off-path foreign IPs cannot poison active rooms.

- `0006-overedv-score-cache-no-panic.patch`:
  - Prevents panics in `ScoresCache::get_score_range`, `get_score_ids`, and `insert_score` when a cached score references a deleted/missing user ID, `start_rank == 0`, or an empty `rank_limit == 0` board, keeping leaderboard queries from dropping active client sessions.

- `0007-overedv-unified-rpcs3-password.patch`:
  - Unifies password storage across RPCS3 GUI (`PBKDF2-HMAC-SHA3-256`, 200,000 iterations, salt `"No matter where you go, everybody's connected."`, 64-char uppercase hex), OveredV, and `overed.link`: normalizes non-derived passwords during `add_user` / `update_user_password`, uses constant-time hash comparison in `check_user`, transparently upgrades legacy pre-unification plaintext account hashes in SQLite upon successful verification, and retains raw-password fallback for older `OveredV <= v0.2.6-beta` clients.

- `0008-overedv-fast-dead-peer-detection.patch`:
  - Detects vanished clients (sleep, Wi-Fi roam, NAT rebind) in about 30 s instead of upstream's 150 s: TCP keepalive `10 s idle + 4 x 5 s` and `TCP_USER_TIMEOUT = 30 s` on accepted sockets (`src/server.rs`). Until the dead session is reaped the account counts as signed in, so every reconnect from the same player was refused with `LoginAlreadyLoggedIn`.

## Building From Source

The container build in `deploy/rpcn/Dockerfile` does exactly the steps below (pinned commit, every `0*.patch` in this directory in order) and is what `scripts/full-stack.sh` uses; the patch set is also copied into the image under `/usr/local/share/rpcn-patches/`.

```bash
git clone https://github.com/RipleyTom/rpcn.git
cd rpcn
git checkout 7a3c3c4
git apply /path/to/0001-overedv-onetime-verify-and-coarse-map.patch
git apply /path/to/0002-overedv-web-portal-coexistence.patch
git apply /path/to/0003-overedv-title-allowlist.patch
git apply /path/to/0004-overedv-live-signaling.patch
git apply /path/to/0005-overedv-room-membership-and-udp-refresh.patch
git apply /path/to/0006-overedv-score-cache-no-panic.patch
git apply /path/to/0007-overedv-unified-rpcs3-password.patch
git apply /path/to/0008-overedv-fast-dead-peer-detection.patch
cargo build --release
```
