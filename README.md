# OveredLink

Unified, self-hostable multiplayer & World Mode server stack for **[OveredV](https://github.com/shameless-vibecoder/OveredV)** (*Armored Core V* native PC port) and **RPCS3** crossplay — designed cleanly to expand long-term to *Armored Core: Verdict Day*, *Armored Core 4*, and *Armored Core: For Answer*.

**Zero external Go dependencies.** Single static binary (`overedlink`) using only the Go standard library, with an embedded web portal (`overed.link` UI), IP-private **Independent** relay, clean-room **ACVSV World Mode** server, optional localhost **SMTP-to-Resend** mail bridge, and AGPLv3 **RPCN** patch series.

---

## Architecture at a Glance

| Component | Default Ports | Purpose |
|---|---|---|
| **Independent Relay (`psnr`)** | `36100/tcp`, `36100/udp` | No-account, IP-private (`198.18.x.x`) Free Battle matchmaking & forced relay. |
| **ACVSV World Server (`world`)** | `50017/tcp` (Gate), `50018/udp` (Game) | Clean-room *Armored Core V* World Mode: RSA-2048 OAEP/X9.31 Gate + cryptographic RPCN ECDSA (`secp224k1` / NIST) ticket verification → AES-128-CWC + FSDP UDP Game server, Teams/Rosters/Emblems/UGC, Mercenaries, Co-op/Battle Sessions, **Phase 3 Conquest / Territory War** (8 Areas / 24 persistent territory blocks, defense layouts, battle arbitration, headlines), coalesced atomic persistence, automated Seasons & World Boss rotation. |
| **Web Portal & Live Map (`web`)** | `127.0.0.1:36101/tcp` (behind Caddy TLS) | 2-panel folder-tabbed `overed.link` console: Live Tactical Pilot Map (`PILOTS`), 8-sector Conquest Territory grid + Season/Bosses/Top Teams (`WORLD WAR`), Independent Lobbies & Leaderboards (`LOBBIES`), unified Pilot Card / Login / Friends & Shareable Friend Links (`PILOT`), Connect Guide (`HOW TO CONNECT`), and Download (`DOWNLOAD`). |
| **Dedicated RPCN (`RipleyTom/rpcn` + patch)** | `31313/tcp` (TLS), `3657/udp` | Runs the open-source RPCN server software on your own independent network (separate from the main public RPCS3 RPCN server) for persistent accounts, friends, Ranked Free Battle, and OveredV ↔ RPCS3 crossplay (`rpcn-patches/`). |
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
When `-world-ticket-pubkey` is configured, Gate `cmd 3` cryptographically verifies RPCN-signed ECDSA tickets (`secp224k1` or NIST `P-224`/`P-256`/`P-384`/`P-521`), service ID (`UP0700-BLUS30516_00`), expiration/skew windows, and constant-time binding to the 16-byte Gate `cmd 1` session key cookie.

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
# Edit .env (SERVER_NAME, OVEREDLINK_DOMAIN, optional WORLD_ENABLE / WORLD_ADVERTISE_IP / RPCN_ADDR)
chmod 600 .env

# Launch OveredLink + automatic Let's Encrypt HTTPS via Caddy
docker compose --profile tls up -d --build
```

Open firewall ports as needed:
- `80/tcp`, `443/tcp` — HTTPS web portal (Caddy)
- `36100/tcp`, `36100/udp` — Independent Relay
- `50017/tcp`, `50018/udp` — ACVSV World Mode (only if `WORLD_ENABLE=true`)
- Keep `36101/tcp` and `2525/tcp` loopback/private only.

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
./overedlink admin world boss set all          # auto | all | 1..6
./overedlink admin world territories list
./overedlink admin backup create
./overedlink admin logs 40 world

# Optional RPCN account management (pass -rpcn-db /var/lib/rpcn/db/rpcn.db to serve):
./overedlink admin rpcn list pilot
```

Exit codes: `0` OK, `1` error, `2` usage, `3` not found, `4` confirmation required (`--yes`).

---

## 4. RPCS3 Crossplay (OVERED Free Battle, World Mode & Independent Note)

RPCS3 (`0.0.43+`) players can play directly alongside native OveredV players on **OVERED** (`BLUS30516` v01.03):

1. **OVERED — Dedicated RPCN (Free Battle, Friends, Invites, OveredV ↔ RPCS3 Crossplay):**
   - In RPCS3 → **Configuration → RPCN** (or **Manage → Network Services → RPCN**) → **Account** → **Hosts → Add**, add `v.overed.link:31313` (RPCS3 takes host and port in the single **Host** field), and sign in with your **overed.link** callsign (separate from main public `np.rpcs3.net`). Note: `v.overed.link:31313` is restricted to Armored Core titles (other PS3 titles' matchmaking/trophies are rejected — switch back to `np.rpcs3.net` for other games).
   - Right-click **Armored Core V [BLUS30516]** → **Create Custom Configuration From Global Settings** (or **Change Custom Configuration** if one already exists) → **Network**:
     - **Network Status:** `Connected`
     - **PSN Status:** `RPCN`
     - **Enable UPNP:** checked (required in per-game custom config for P2P NAT traversal)
     - **DNS:** `8.8.8.8` (default)
     - **IP/Hosts switches:** leave **empty** (not needed — DNS resolves `v.overed.link` cleanly, and RPCS3 only accepts raw IPv4 addresses on the right-hand side of `IP/Hosts switches`)
     - **Bind address:** `0.0.0.0` (default)
     - Click **Save custom configuration**.
   - **RPCS3 NAT / UPnP reality:** Unlike OveredV (which automatically falls back to OveredLink's `OVRL` UDP relay when direct hole-punching fails), stock RPCS3 has no built-in relay/TURN protocol and relies solely on direct P2P UDP (`3658/udp`, same as official `np.rpcs3.net`). If your router has UPnP disabled or you are behind double-NAT / ISP CGNAT, RPCS3 cannot hole-punch to other restricted-NAT peers unless at least one side has working UPnP or UDP `3658` port forwarding (or you play via OveredV).
2. **OVERED — World Mode (Teams, Conquest, Mercenaries, Bosses — Optional):**
   - Requires `BLUS30516 v01.03` (`PPU-0754b81a4ba2f4d0cc1ee0f9165284846ad445d3`) with unpacked loose files (e.g. **ACV Unbound**).
   - Download [`overedlink_acv_world_patch.yml`](rpcs3/overedlink_acv_world_patch.yml) (or `https://<host>/api/world/rpcs3-patch` for self-hosted servers; configure `-world-public-host` / `-world-public-port` when behind a proxy or NAT).
   - Open RPCS3 → **Manage → Game Patches**, **drag and drop** `overedlink_acv_world_patch.yml` onto the Patch Manager window and click **Import** (do not overwrite `patches/imported_patch.yml` manually), expand **Armored Core V [BLUS30516]**, check **OveredLink World Mode**, and click **Save**.
   - Download `publickey.pem` from `https://<host>/api/world/pubkey`, back up your original `PS3_GAME/USRDIR/system/publickey.pem` in your ACV game folder, and replace it with the downloaded `publickey.pem`. (No `sys_ps3_network.properties` edit is needed — the patch bypasses the retail disc `.properties` overlay cleanly.)
   - Restart Armored Core V v01.03 in RPCS3 while signed into OveredLink RPCN (`v.overed.link:31313`) — World Mode connects directly to `<host>:50017`.
3. **Independent Mode (`v.overed.link:36100`):**
   - **OveredV-only.** RPCS3's `PSN Status` only supports `RPCN` (not OveredV's no-account `psnr` forced-relay protocol). To crossplay between RPCS3 and OveredV, use **OVERED** above.

---

## 5. Save Safety & Persistence

- World state persists atomically (`fsync` + rename, coalesced off the UDP game loop with monotonic generation ordering and synchronous shutdown flush) under `<data-dir>/world/` (`state.json`, `acdata/<id>.bin`, `emblems/<id>.bin`, `team_emblems/<id>.bin`, `ugc/<id>.bin`, `land/<id>.bin`) with a unique `world_epoch` per instance.
- Corrupt `state.json` fails closed at startup rather than silently serving empty profiles.
- Automated Season rotation records winners into `hall_of_fame`, and World Boss rotations run automatically (`-world-boss-hours 48`, Weekend All-Bosses Surge enabled by default).
- **Backup:** Back up `<data-dir>/` regularly (contains `scores.json`, `bans.json`, `world/state.json`, `world/acdata/`, `world/emblems/`, `world/team_emblems/`, `world/ugc/`, `world/land/`, and `world-keys/`).

---

## 6. Testing

```sh
go vet ./...
go test -v -race ./...
```

---

## Licensing

- Go server, Web UI, Mail Bridge, and Discord bot: **MIT** (`LICENSE`).
- `rpcn-patches/` against `RipleyTom/rpcn`: **AGPL-3.0** (`THIRD_PARTY_NOTICES.md`).
- Zero copyrighted game bytes, disc files, or private keys are included.
