# OveredLink

Unified, self-hostable multiplayer & World Mode server stack for **[OveredV](https://github.com/shameless-vibecoder/OveredV)** (*Armored Core V* `BETA` & *Armored Core: Verdict Day* `ALPHA` native PC port), **RPCS3**, and **any protocol-compatible community recompilation or emulator** (`overed.link` / `v.overed.link` / `vd.overed.link`), with long-term room for *Armored Core 4* / *For Answer* and Xbox 360 / Xenia bridges.

**Zero external Go dependencies.** Single static binary (`overedlink`) using only the Go standard library, with an embedded web portal (`overed.link` UI), IP-private **Independent** relay, clean-room **ACVSV World Mode** (`:50017/:50018`) & **ACVD Verdict War World Mode** (`:50011/:50012` + signed Regulation CDN) servers, optional localhost **SMTP-to-Resend** mail bridge, and AGPLv3 **RPCN** patch series.

---

## Architecture at a Glance

| Component | Default Ports | Purpose |
|---|---|---|
| **Independent Relay (`psnr` + `OVRL`)** | `36100/tcp`, `36100/udp` | No-account, IP-private (`198.18.x.x`) Free Battle matchmaking & forced relay (`psnr`) for ACV & ACVD, plus ticket-authenticated `OVRL` UDP P2P relay fallback for NAT-restricted OVERED peers. |
| **ACVSV World Server (`world`)** | `50017/tcp` (Gate), `50018/udp` (Game) | Clean-room *Armored Core V* World Mode: RSA-2048 OAEP/X9.31 Gate + cryptographic RPCN ECDSA (`secp224k1` / NIST) ticket verification → AES-128-CWC + FSDP UDP Game server, Teams/Rosters/Emblems/UGC, Mercenaries, Co-op/Battle Sessions, **Phase 3 Conquest / Territory War** (8 Areas / 24 persistent territory blocks, defense layouts, battle arbitration, headlines), coalesced atomic persistence, automated Seasons & World Boss rotation. |
| **ACVD World Server (`world/acvd`)** | `50011/tcp` (Login+Auth), `50012/udp` (Game), `/regulation/*` | Clean-room *Armored Core: Verdict Day* Verdict War World Mode: multiplexed Login+Auth TCP Gate + RSA-2048 OAEP/X9.31 + RPCN ECDSA ticket verification → AES-128-CWC + 40-bit FSDP v2 UDP Game server, 3-Faction Verdict War (Sirius / Venide / Evergreen Family across 7 fronts), 8 Special Sortie Bosses, Teams & Co-op Sessions (`0x0320` typed pushes), UNAC Cloud, Mercenaries, Emblems, and on-the-fly RSA-2048 X9.31 + AES-128-CBC Regulation CDN (`/regulation/contents_101.bin`, `/regulation/regulation.bnd`). |
| **Web Portal & Live Map (`web`)** | `127.0.0.1:36101/tcp` (behind Caddy TLS) | 2-panel folder-tabbed `overed.link` console: Live Tactical Pilot Map (`PILOTS`), 8-sector ACV Conquest Territory grid + Season/Bosses/Top Teams (`WORLD WAR`), multi-title `[ACV]`/`[ACVD]` Independent Lobbies & live RPCN ACV/ACVD Leaderboards (`LOBBIES`), unified Pilot Card / Login / Friends & Shareable Friend Links (`PILOT`), ACV & ACVD Connect Guide (`HOW TO CONNECT`), and Download (`DOWNLOAD`). |
| **Dedicated RPCN (`RipleyTom/rpcn` + patch)** | `31313/tcp` (TLS), `3657/udp` | Runs the open-source RPCN server software on your own independent network (separate from the main public RPCS3 RPCN server) for persistent accounts, friends, Ranked Free Battle, ACVD Co-op & Hardcore Leaderboards, and OveredV ↔ RPCS3 crossplay (`rpcn-patches/`). |
| **Admin TUI & CLI (`overedlink admin`)** | Local Unix socket (`0600`) or `127.0.0.1:36102` (Bearer) | Zero-dependency SSH-safe interactive terminal dashboard + scriptable CLI fallback (`--json`, `--dry-run`, `--yes`) for managing Independent rooms/pilots/bans, World seasons/bosses/teams/Conquest territories, backups, logs, and optional RPCN accounts. |

---

## 1. Quickstart: Single Binary (LAN / Friend Group)

Requires Go 1.23+. Builds completely offline in ~2 seconds:

```sh
CGO_ENABLED=0 go build -trimpath -o overedlink ./cmd/overedlink

# Independent Relay + Web UI (loopback HTTP on :36101)
./overedlink serve -data-dir ./data -server-name "My Squad"

# Enable embedded ACVSV World Mode (LAN / dev without RPCN ticket verification):
./overedlink serve -data-dir ./data -world -world-gate :50017 -world-game :50018 -world-advertise 192.168.1.50 -world-allow-unverified-tickets

# Public production World Mode with real RPCN ECDSA ticket verification:
./overedlink serve -data-dir ./data -world -world-gate :50017 -world-game :50018 -world-advertise <PUBLIC_IP> \
  -world-ticket-pubkey /path/to/rpcn_ticket_public.pem -world-ticket-digest sha224
```

Startup prints the path to `data/world-keys/PublicKey.pem` (also served read-only at `GET /api/world/pubkey`; never commit `PrivateKey.pem`).
When `-world-ticket-pubkey` is configured, Gate `cmd 3` cryptographically verifies RPCN-signed ECDSA tickets (`secp224k1` or NIST `P-224`/`P-256`/`P-384`/`P-521`), service IDs (comma-separated `-world-service-id`, defaulting to ACV US/EU/JP `UP0700-BLUS30516_00,EP0700-BLES01440_00,JP0506-BLJS10150_00`, while OVRL relay accepts all 9 ACV + ACVD disc/digital service IDs), expiration/skew windows, and constant-time binding to the 16-byte Gate `cmd 1` session key cookie.

### Subcommands
- `overedlink serve [flags]` — All-in-one Relay + Web Portal + optional embedded World Server (default).
- `overedlink relay [flags]` — Independent Relay + Web Portal only.
- `overedlink world [flags]` — Standalone ACVSV World Server.
- `overedlink admin [flags] [cmd]` — Interactive SSH-safe Admin TUI (when attached to a TTY) or full scriptable CLI fallback.
- `overedlink mail-bridge` — Hardened localhost-only ESMTP-to-Resend HTTPS bridge (configured via env vars).

Backward-compatible entrypoints also build cleanly from `cmd/overedv-server`, `cmd/overedv-world`, and `cmd/overedv-mail-bridge`.

---

## 2. Quickstart: Public VPS with Docker Compose + Auto-TLS

```sh
cp .env.example .env
# Edit .env (SERVER_NAME, OVEREDLINK_DOMAIN, optional WORLD_ENABLE / WORLD_BIND_ADDR=0.0.0.0 /
# WORLD_ADVERTISE_IP / WORLD_TICKET_PUBKEY / RPCN_ADDR)
chmod 600 .env

# Launch OveredLink + automatic Let's Encrypt HTTPS via Caddy
docker compose --profile tls up -d --build
```

> **Note:** In `docker-compose.yml`, World Mode ports default to `WORLD_BIND_ADDR=127.0.0.1` for safety; set `WORLD_BIND_ADDR=0.0.0.0`, `WORLD_ADVERTISE_IP=<public-ip>`, and `WORLD_TICKET_PUBKEY=/path/to/ticket_public.pem` (mounted into the container) to expose World Mode publicly.

Open firewall ports as needed:
- `80/tcp`, `443/tcp` — HTTPS web portal (Caddy)
- `36100/tcp`, `36100/udp` — Independent Relay
- `50017/tcp`, `50018/udp` — ACVSV World Mode (only if `WORLD_ENABLE=true`)
- Keep `36101/tcp`, `31314/tcp` and `2525/tcp` loopback/private only.

### Full Stack in One Command (Relay + World Mode + RPCN Accounts)

`scripts/full-stack.sh` runs everything a complete OVERED server needs — `overedlink` (relay, World Mode, web portal), the patched RPCN account and matchmaking server (built from `RipleyTom/rpcn` at the pinned commit plus every patch in `rpcn-patches/`), and optionally the mail bridge — with Docker Compose v2.24+ (`docker compose`, or as the provider behind `podman compose`; rootless Podman works):

```sh
scripts/full-stack.sh up            # creates .env from .env.full.example if there is none, then builds and starts everything
# edit .env: set WORLD_ADVERTISE_IP to the address players connect to, then
scripts/full-stack.sh up            # again, to apply it
scripts/full-stack.sh status        # also: logs [service], admin <args>, backup, down
```

The very first `up` already starts the whole stack with `WORLD_ADVERTISE_IP=127.0.0.1`, which is only usable from the same machine; the script says so. If a relay-only `.env` already exists, the missing full-stack settings are appended to it and existing lines are left alone.

The first build compiles RPCN from source and takes several minutes. Open `31313/tcp` and `3657/udp` (RPCN) in addition to the relay and World Mode ports above; players then add `<your host>:31313` as their RPCN server.

- **What is created for you:** RPCN's config, a ticket-signing key, and a self-signed TLS certificate are generated on first start into the `rpcn_data` volume and never overwritten afterwards. Only the public half of the ticket key is shared with `overedlink` (read-only `rpcn_pub` volume), so World Mode ticket verification is on from the start (`WORLD_ALLOW_UNVERIFIED_TICKETS=false`) while the private keys and `rpcn.cfg` stay out of the internet-facing container. The account database lives in its own `rpcn_db` volume, shared for admin tools and snapshots.
- **TLS on 31313:** the generated certificate is self-signed, so clients that verify the server certificate need their "insecure TLS" / custom-server option enabled (OveredV: the custom server's insecure-TLS toggle). To use a real certificate, replace `cert.pem` and `key.pem` (PKCS#8) in the `rpcn_data` volume and restart.
- **Network layout:** the three services share one network namespace, like the single-host systemd deployment. RPCN's stats, map and web-portal endpoints and the mail bridge accept loopback peers only, and still do; only the published ports are reachable from outside. A do-nothing `net` service owns that namespace, so any one service can restart without cutting off the others.
- **E-mail verification (optional):** set `RESEND_API_KEY` (and `MAIL_FROM`) in `.env` and run `up` again. The script generates the SMTP password, starts the mail bridge and points RPCN at it; clearing the key and running `up` again turns it back off. Without a key, new accounts need no verification code.
- **Snapshots:** the scheduled snapshots described below include the RPCN account database (`RPCN_DB=/rpcn/db/rpcn.db`). `scripts/full-stack.sh backup` takes one immediately; `scripts/pull-snapshots.sh` copies them to another machine and verifies each one (pass the `backups/auto` folder inside the `overedlink_data` volume as its `remote-dir`).
- **Extras:** `scripts/full-stack.sh up --tls` adds Caddy with automatic HTTPS for the web portal (`OVEREDLINK_DOMAIN`), `--discord` adds the status bot.
- **Changing RPCN later:** the first-run `RPCN_` values in `.env` (admins, verbosity, title allowlist) only seed an empty volume. After that, edit the files in the `rpcn_data` volume. The mail URL is the exception and always follows `.env`.
- **Not pinned:** the RPCN source commit and patch set are pinned; the base images (`rust:1-bookworm`, `debian:bookworm-slim`, `golang`, `alpine`) and their packages are not, so two builds are not bit-identical.

### World Mode Shop Catalog (Clean-Room Operator Setup)

OveredLink ships **zero copyrighted game assets**. To enable the full World Mode Workshop Shop (all 342 buyable parts + 5 unlockable Overed Weapons across every category, player-sold Arm Unit Used/Junk Shop, 441 Emblem Decals, 34 Workshop Themes/Props, and 6 Exp. Workshop tiers), generate `shop_catalog.json` locally from your own legal `BLUS30516` files:

```sh
python3 scripts/extract_acv_shop_catalog.py \
  --usrdir /path/to/BLUS30516/PS3_GAME/USRDIR \
  --patch-usrdir /path/to/dev_hdd0/game/BLUS30516/USRDIR \
  --out <data-dir>/world/shop_catalog.json
```

Pass `--patch-usrdir` (recommended for v01.03) so the extractor reads the rebalanced v01.03 regulation `acvparts.bin` from `bind/patch.bnd` (`\bind\regulation.bnd`) instead of launch-day disc v1.00 stats. `overedlink serve` / `overedlink world` automatically loads `<data-dir>/world/shop_catalog.json` on startup (or specify `-world-shop-catalog` / `-shop-catalog`). If absent, World Mode starts gracefully with an empty shop catalog.

---

## 3. Whole-Server Administration (`overedlink admin`)

Every running `overedlink serve` / `overedlink world` instance exposes a local-only Admin API (Unix socket `<data-dir>/admin.sock` `0600` on Linux/macOS, or loopback TCP `127.0.0.1:36102` with a `0600` Bearer token file on Windows — non-loopback binds are refused).

```sh
# Launch the interactive 6-tab TUI over SSH (auto-discovers admin.sock):
./overedlink admin

# Scriptable CLI fallback (works identically in cron, CI, and non-TTY pipes):
./overedlink admin status --json
./overedlink admin rooms list
./overedlink admin pilots ban BadPilot --yes
./overedlink admin world status
./overedlink admin world season advance --dry-run
./overedlink admin world season advance --yes
./overedlink admin world boss set all          # auto | all | 3000..3004 | 1..5
./overedlink admin world territories list
./overedlink admin backup create                # World state JSON only
./overedlink admin backup full                  # full verified snapshot archive now
./overedlink admin backup status                # schedule, last result, next run
./overedlink admin backup verify <file.tar.gz>  # check an archive (no server needed)
./overedlink admin logs 40 world

# Optional RPCN account management (pass -rpcn-db /var/lib/rpcn/db/rpcn.db to serve):
./overedlink admin rpcn list pilot
```

Exit codes: `0` OK, `1` error, `2` usage, `3` not found, `4` confirmation required (`--yes`).

---

## 4. RPCS3 Crossplay (ACV & ACVD OVERED Free Battle / Co-op, ACV World Mode & Independent Note)

RPCS3 (`0.0.43+`) players can play directly alongside native OveredV players on **OVERED** for both **Armored Core V** (`BLUS30516 01.03` / `BLES01440` / `BLJS10150`) and **Armored Core: Verdict Day** (`BLUS31194 01.02` / `BLES01898` / `BLJM61014` / PSN digital `NPUB31245` / `NPEB01440` / `NPJB00370`):

1. **OVERED — Dedicated RPCN (ACV & ACVD Free Battle, Co-op, Hardcore Leaderboards, Friends, Invites, OveredV ↔ RPCS3 Crossplay):**
   - In RPCS3 → **Configuration → RPCN** (or **Manage → Network Services → RPCN**) → **Account** → **Hosts → Add**, add `v.overed.link:31313` (or `vd.overed.link:31313` — same dedicated RPCN cluster; RPCS3 takes host and port in the single **Host** field), and sign in with your **overed.link** callsign (separate from main public `np.rpcs3.net`). Note: OveredLink RPCN is restricted to Armored Core V + Verdict Day titles (other PS3 titles' matchmaking/trophies are rejected — switch back to `np.rpcs3.net` for other games).
   - Right-click **Armored Core V [BLUS30516]** or **Armored Core: Verdict Day [BLUS31194]** → **Create Custom Configuration From Global Settings** (or **Change Custom Configuration** if one already exists) → **Network**:
     - **Network Status:** `Connected`
     - **PSN Status:** `RPCN`
     - **Enable UPNP:** checked (required in per-game custom config for P2P NAT traversal)
     - **DNS:** `8.8.8.8` (default)
     - **IP/Hosts switches:** leave **empty** (not needed — DNS resolves `v.overed.link` / `vd.overed.link` cleanly, and RPCS3 only accepts raw IPv4 addresses on the right-hand side of `IP/Hosts switches`)
     - **Bind address:** `0.0.0.0` (default)
     - Click **Save custom configuration**.
   - **RPCS3 NAT / UPnP reality:** Unlike OveredV (which automatically falls back to OveredLink's `OVRL` UDP relay when direct hole-punching fails), stock RPCS3 has no built-in relay/TURN protocol and relies solely on direct P2P UDP (`3658/udp`, same as official `np.rpcs3.net`). If your router has UPnP disabled or you are behind double-NAT / ISP CGNAT, RPCS3 cannot hole-punch to other restricted-NAT peers unless at least one side has working UPnP or UDP `3658` port forwarding (or you play via OveredV).
2. **OVERED — World Mode (ACV & ACVD — Separate Keys per Game):**
   - **Armored Core V (`BLUS30516 v01.03`):** Download `https://v.overed.link/api/world/rpcs3-patch?title=acv` (`overedlink_acv_world_patch.yml`, `PPU-0754b81a4ba2f4d0cc1ee0f9165284846ad445d3`) and `https://v.overed.link/api/world/pubkey?title=acv`. Import the patch in RPCS3 **Manage → Game Patches**, check **OveredLink World Mode**, and replace `PS3_GAME/USRDIR/system/publickey.pem` inside your **ACV** game folder (back up original first). Connects to `v.overed.link:50017`.
   - **Armored Core: Verdict Day (`BLUS31194 v01.02`):** Download `https://vd.overed.link/api/world/rpcs3-patch?title=acvd` (`overedlink_acvd_world_patch.yml`, `PPU-546acba4dd056f495ece5908935cc84a5b1b17ae`) and `https://vd.overed.link/api/world/pubkey?title=acvd`. Import the patch in RPCS3 **Manage → Game Patches**, check **OveredLink ACVD World Mode**, and replace `PS3_GAME/USRDIR/system/publickey.pem` inside your **ACVD** game folder (back up original first). Connects to `vd.overed.link:50011` and fetches RSA-2048 signed regulations from `http://vd.overed.link/regulation/contents_101.bin`.
   - **Important:** Never mix ACV and ACVD `publickey.pem` files — each game has its own isolated RSA-2048 keypair (`world-keys/` vs `world-acvd-keys/`).
   - **Self-Hosting ACVD Regulation CDN:** OveredLink ships zero copyrighted regulation files. Copy your legally-extracted `regulation.bnd` (or retail `REGU.DAT`) to `<data-dir>/world-acvd/regulation.bnd` (or pass `-acvd-world-regulation`) and start with `-acvd-world`. OveredLink parses `serversystemparam.bin` and signs `/regulation/contents_101.bin` and `/regulation/regulation.bnd` on-the-fly with `world-acvd-keys/PrivateKey.pem`.
3. **Independent Mode (`v.overed.link:36100`):**
   - **OveredV & `psnr`-capable clients.** Stock RPCS3's `PSN Status` only supports `RPCN` (not OveredLink's no-account `psnr` forced-relay protocol; see [`PROTOCOL.md`](PROTOCOL.md)). To crossplay with RPCS3, use **OVERED** above.

---

## 5. Open Client & Emulator Interoperability (`CLIENT_INTEROP.md`)

Public `overed.link` servers (`v.overed.link` and `vd.overed.link`) are **open to any protocol-compatible client, static recompilation, or emulator** — OveredV, RPCS3, other community recompilations (such as [MechanizedRecomp](https://github.com/Dimi-Sama/MechanizedRecomp)), and future Xenia / Xbox 360 bridges — so the Gen-5 *Armored Core* community can play together on one network.

- **Full Technical Spec:** See **[`CLIENT_INTEROP.md`](CLIENT_INTEROP.md)** (and **[`PROTOCOL.md`](PROTOCOL.md)** for `psnr` / HTTP / ACVSV wire layouts).
- **Quick Compatibility Checklist for Third-Party Clients:**
  - **Develop locally first:** Test new networking implementations against a local self-hosted `./overedlink serve` / `scripts/full-stack.sh up` instance before pointing players at `v.overed.link` / `vd.overed.link`.
  - **Endpoints:** `v.overed.link:31313` (RPCN v34 TLS; `3657/udp`), `v.overed.link:50017` + `:50018/udp` (ACV World, keeping `Network.EnvironmentID = 50011`), `vd.overed.link:50011` + `:50012/udp` + plain-HTTP `http://vd.overed.link/regulation/contents_101.bin` (ACVD Verdict War), and `v.overed.link:36100` (`PSNR` Independent + `OVRL` v1 ticket-authenticated UDP relay).
  - **NP Comm & Service IDs:** `NPWR03050_00` (`UP0700-BLUS30516_00`, `EP0700-BLES01440_00`, `JP0506-BLJS10150_00`) for ACV; `NPWR04749_00` (`UP0700-BLUS31194_00`, `EP0700-BLES01898_00`, `JP0506-BLJM61014_00`, `UP0700-NPUB31245_00`, `EP0700-NPEB01440_00`, `JP0506-NPJB00370_00`) for ACVD.
  - **Regulation & FPS Fairness:** Require **ACV Update `01.03`** / **ACVD Update `01.02` + live server regulation**, lock out modified part stats or cheats online, and enforce **30 / 60 / 90 FPS** dynamic-`dt` simulation parity (`1:1` speed/cooldowns/lock-on with 30 Hz PS3/RPCS3).
  - **Xenia / Xbox 360 Bridges:** Pull requests adding Xbox 360 / Xenia protocol hooks to `OveredLink` are welcome.

---

## 6. Save Safety & Persistence

- World state persists atomically (`fsync` + rename, coalesced off the UDP game loop with monotonic generation ordering and synchronous shutdown flush) under `<data-dir>/world/` (`state.json`, `acdata/<id>.bin`, `emblems/<id>.bin`, `team_emblems/<id>.bin`, `ugc/<id>.bin`, `land/<id>.bin`) with a unique `world_epoch` per instance.
- Corrupt `state.json` fails closed at startup rather than silently serving empty profiles.
- Automated 60-day `00:00:00Z`-aligned Season rotation archives Conquest-ranked winners into `hall_of_fame` and auto-resets territories (with a pre-reset backup), while World Boss rotations run automatically (`-world-boss-hours 168`, Mon–Fri weekly featured boss + Sat–Sun UTC All-5 Surge enabled by default).

### Automatic Snapshots

`overedlink serve` writes a verified snapshot archive every 24 hours by default, with no cron job or extra tooling:

- **Location:** `<data-dir>/backups/auto/overedlink-<UTC timestamp>.tar.gz` (archives `0600`; the directory is created `0700`). Change it with `-backup-dir`; an existing directory, including a symlink to another volume, is used with its permissions unchanged.
- **Consistency:** pending World writes are flushed and World disk writes are held for the moment the World files are read, so `state.json` and its blobs always match each other.
- **Contents:** `world/state.json` and every ACV World blob (`acdata/`, `emblems/`, `team_emblems/`, `ugc/`, `land/`), `world-acvd/state.json` + `world-acvd/regulation.bnd` + every ACVD Verdict War blob (`acdata/`, `emblems/`, `team_emblems/`, `unac/`, `missions/`, `land/`, `screenshots/`), `scores.json`, `bans.json`, `announcement.json`, and — when `-rpcn-db` is set — a consistent online copy of the RPCN accounts database (`rpcn/rpcn.db`, taken with `sqlite3 .backup` and checked with `PRAGMA integrity_check`; needs the `sqlite3` CLI on `PATH`).
- **Integrity:** every archive ends with a `MANIFEST.json` listing each file's size and SHA-256. The server reads each new archive back and checks it against the manifest before publishing it; an archive that fails is discarded. Re-check any archive at any time, on any machine, with `overedlink admin backup verify <file.tar.gz>`.
- **Retention:** the newest 14 snapshots are always kept, plus the newest snapshot of each of the 8 most recent ISO weeks that have one (`-backup-keep`, `-backup-keep-weekly`). Pruning runs only after a new snapshot has been published and only touches files named `overedlink-<timestamp>.tar.gz`.
- **Schedule:** `-backup-interval 24h` (minimum `1m`, `0` disables the schedule). After a restart the next run is due one interval after the newest existing snapshot; a failed run is retried within the hour.
- **Monitoring:** `overedlink admin backup status`, the admin TUI Backups tab, `overedlink admin logs 20 backup`, and the `snapshots` object in `overedlink admin status --json` show the last good snapshot, the last error, and the next run. A snapshot that could not include the RPCN database is still published, flagged `INCOMPLETE` with the reason.
- **Not included by default:** `world-keys/` (ACV World Gate private key), `world-acvd-keys/` (ACVD Verdict War Gate & Regulation CDN signing private key), and admin credentials. Pass `-backup-include-keys` to archive both isolated key directories (`world-keys/` and `world-acvd-keys/`) — archives then contain private keys, so treat them accordingly — or keep separate offline copies. RPCN's own keys and `rpcn.cfg` live outside OveredLink and need their own backup.
- **Off-host copies:** snapshots sit on the same disk as the live data. They protect against corruption and bad changes, not against losing the disk or the host; copy `backups/auto/` elsewhere on a schedule (`rsync`, `rclone`, `scripts/pull-snapshots.sh`, or a provider volume via `-backup-dir`).
- **Full Production Ops, Disaster-Recovery & Protocol Version-Skew Runbook:** See **[`OPS_RUNBOOK.md`](OPS_RUNBOOK.md)**, **[`CLIENT_INTEROP.md`](CLIENT_INTEROP.md)** (third-party client/emulator interoperability), **[`TRUST_MODEL.md`](TRUST_MODEL.md)** (server-enforced Competitive Ruleset & open-source client trust model), and **[`SECURITY.md`](SECURITY.md)** (private vulnerability disclosure).

**Restore** (both `overedlink` and `rpcn` stopped; see [`OPS_RUNBOOK.md`](OPS_RUNBOOK.md) Section 4.3 for the full checklist):

```bash
overedlink admin backup verify overedlink-<timestamp>.tar.gz
mkdir -m 0700 /tmp/restore
tar -xzf overedlink-<timestamp>.tar.gz -C /tmp/restore
mv <data-dir>/world <data-dir>/world.before-restore               # keep old state; never merge into it
[ -d <data-dir>/world-acvd ] && mv <data-dir>/world-acvd <data-dir>/world-acvd.before-restore
mkdir -m 0700 <data-dir>/world <data-dir>/world-acvd
cp -a /tmp/restore/world/. <data-dir>/world/                      # ACV Conquest state + blobs
[ -d /tmp/restore/world-acvd ] && cp -a /tmp/restore/world-acvd/. <data-dir>/world-acvd/  # ACVD Verdict War + regulation.bnd
cp -a /tmp/restore/scores.json /tmp/restore/bans.json /tmp/restore/announcement.json <data-dir>/ 2>/dev/null || true
rm -f /var/lib/rpcn/db/rpcn.db-wal /var/lib/rpcn/db/rpcn.db-shm   # remove stale WAL/SHM before copying standalone rpcn.db
cp /tmp/restore/rpcn/rpcn.db /var/lib/rpcn/db/rpcn.db
[ -d /tmp/restore/world-keys ]      && cp -a /tmp/restore/world-keys/. <key-dir>/
[ -d /tmp/restore/world-acvd-keys ] && cp -a /tmp/restore/world-acvd-keys/. <acvd-key-dir>/
```

Restore file ownership and modes (`0600` files, `0700` directories) to match the service user before starting the server again.

---

## 7. Testing

```sh
go vet ./...
go test -v -race ./...
```

---

## Licensing & Acknowledgements

- Go server, Web UI, Mail Bridge, and Discord bot: **MIT** (`LICENSE`).
- `rpcn-patches/` against `RipleyTom/rpcn`: **AGPL-3.0** (`THIRD_PARTY_NOTICES.md`).
- Zero copyrighted game bytes, disc files, or private keys are included.
- **ACVD Protocol Research Credit:** OveredLink's clean-room Go ACVD server (`internal/world/acvd/`) was implemented independently from retail `BLUS31194 v01.02` binary analysis, with appreciation for the community protocol documentation & reverse-engineering notes shared by [RPCN-ACVD-Community-Server](https://github.com/bottleofrumster/RPCN-ACVD-Community-Server) (no third-party source code or assets were copied).
