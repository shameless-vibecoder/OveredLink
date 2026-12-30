# OveredLink Production Operations, Disaster Recovery & Version-Skew Runbook

Operational runbook for **`overed.link`**, **`v.overed.link`** (*Armored Core V* Conquest & Dedicated RPCN), **`vd.overed.link`** (*Armored Core: Verdict Day* Verdict War & Regulation CDN), and self-hosted `OveredLink` deployments.

---

## 1. Live Service Topology & Trust Boundaries

| Service Unit | Listeners | Persistent State & Keys | Trust Boundary |
|---|---|---|---|
| **Caddy (`caddy`)** | `80/tcp`, `443/tcp` | ACME TLS certs | Terminates public HTTPS for `overed.link`, `v.overed.link`, `vd.overed.link`; proxies plain HTTP `/regulation/*` on `vd.overed.link:80` for PS3/RPCS3 `cellHttp` compatibility; forwards `X-Forwarded-For` from `127.0.0.1/32,::1/128` only. |
| **OveredLink (`overedv-server`)** | `36100/tcp+udp` (`PSNR` + `OVRL` v1), `50017/tcp` + `50018/udp` (ACV World), `50011/tcp` + `50012/udp` (ACVD Verdict War), `127.0.0.1:36101/tcp` (HTTP Portal/API), `<data-dir>/admin.sock` (`0600`) | `<data-dir>/world/` (ACV 24-block Conquest + blobs), `<data-dir>/world-acvd/` (ACVD 7-front Verdict War + blobs + `regulation.bnd`), `<data-dir>/world-keys/` (ACV RSA-2048 Gate keypair), `<data-dir>/world-acvd-keys/` (ACVD RSA-2048 Gate + X9.31 Regulation keypair), `<data-dir>/{scores,bans,announcement}.json` | Reads RPCN `ticket_public.pem` **read-only** to verify ECDSA tickets on ACV Gate, ACVD Gate, and `OVRL` v1 relay; never holds RPCN's `ticket_private.pem` or TLS private key. |
| **Dedicated RPCN (`overedv-rpcn`)** | `31313/tcp` (TLS), `3657/udp`, loopback `127.0.0.1:31314/tcp` (stats/peers/portal) | `/var/lib/rpcn/db/rpcn.db` (WAL SQLite accounts, friends, ACV/ACVD leaderboards), `rpcn.cfg`, `ticket_private.pem`, TLS `cert.pem`/`key.pem` | Title-allowlisted to `NPWR03050_00` (ACV) and `NPWR04749_00` (ACVD). Loopback HTTP stats/peers/portal bind strictly to `127.0.0.1`. |
| **Mail Bridge (`overedv-mail-bridge`)** | `127.0.0.1:2525/tcp` | Stateless (env-configured ESMTP-to-Resend HTTPS bridge) | Accepts authenticated loopback ESMTP from `overedv-rpcn` only. |

### Key Isolation & Permanent Pinning Rule

1. **`world-keys/` (ACV)** and **`world-acvd-keys/` (ACVD)** MUST remain separate directories with distinct RSA-2048 keypairs (`backup.New` rejects overlapping key paths).
2. **Never regenerate `world-keys/PrivateKey.pem` or `world-acvd-keys/PrivateKey.pem` on an established server** except in response to a confirmed private-key compromise:
   - RPCS3 World Mode players copy the corresponding `PublicKey.pem` into `PS3_GAME/USRDIR/system/publickey.pem`.
   - OveredV custom server bookmarks pin each profile's `PublicKey.pem` locally to prevent MITM key substitution.
   - Rotating either keypair invalidates every existing RPCS3 installation and custom bookmark until players re-download `/api/world/pubkey?title=acv` or `/api/world/pubkey?title=acvd`.

---

## 2. Zero-Match-Drop Atomic Deployment & Rollback

1. **Pre-deploy live traffic check** (defer restart if an active Free Battle match, Conquest arbitration, or Verdict War sortie is in progress):
   ```sh
   overedlink admin status --json
   curl -fsS http://127.0.0.1:36101/api/status
   curl -fsS "http://127.0.0.1:36101/api/world/status?title=acv"
   curl -fsS "http://127.0.0.1:36101/api/world/status?title=acvd"
   ```
   Confirm `active_matches == 0` and World `active_sessions == 0` (or schedule a brief maintenance banner first via `overedlink admin announce set`).
2. **Pre-deploy full snapshot & offline verification**:
   ```sh
   overedlink admin backup full --json
   overedlink admin backup verify <backup-dir>/overedlink-<timestamp>.tar.gz
   ```
3. **Atomic binary swap & service restart**:
   ```sh
   cp -p /opt/overedv/overedlink /opt/overedv/overedlink.bak-$(date -u +%Y%m%dT%H%M%SZ)
   install -m 0755 /tmp/overedlink.new /opt/overedv/overedlink.stage
   mv -f /opt/overedv/overedlink.stage /opt/overedv/overedlink
   sudo systemctl restart overedv-server
   systemctl is-active caddy overedv-mail-bridge overedv-rpcn overedv-server
   ```
4. **Post-deploy health verification**:
   - `GET /api/status`, `GET /api/world/status?title=acv`, `GET /api/world/status?title=acvd`
   - `GET /api/world/pubkey?title=acv`, `GET /api/world/pubkey?title=acvd`
   - `HEAD http://vd.overed.link/regulation/contents_101.bin` (`200 OK`)
5. **Immediate rollback** (if any health check fails):
   ```sh
   mv -f /opt/overedv/overedlink.bak-<timestamp> /opt/overedv/overedlink
   sudo systemctl restart overedv-server
   ```

---

## 3. Protocol Version-Skew Policy (`OveredV` ↔ `OveredLink` ↔ `RPCS3` ↔ Third-Party Clients)

`OveredLink` coordinates three independent client populations on a single network:
1. **OveredV** native PC releases (auto-updated via GitHub Releases, plus manual zip/AppImage installs).
2. **RPCS3 `0.0.43+`** running unmodified retail **ACV `01.03`** (`BLUS30516` / `BLES01440` / `BLJS10150`) and **ACVD `01.02`** (`BLUS31194` / `BLES01898` / `BLJM61014` / `NPUB31245` / `NPEB01440` / `NPJB00370`) with the OveredLink World Mode PPU YAML patch.
3. **Open third-party community clients & recompilations** implementing [`CLIENT_INTEROP.md`](CLIENT_INTEROP.md).

### 3.1 Rolling Compatibility Window

| Client Class | Supported Skew Window on `overed.link` | Enforcement / Notes |
|---|---|---|
| **RPCS3 (`0.0.43+`)** | Permanent retail wire compatibility (`ACV 01.03`, `ACVD 01.02`) | Retail PS3 binaries never change; all `OveredLink` server upgrades MUST preserve unmodified retail Gate, FSDP v1/v2, Regulation CDN, and RPCN `v34` compatibility. |
| **OveredV native PC** | Current release **`N`** and immediate prior release **`N-1`** guaranteed; older `0.9.x` releases accepted best-effort unless a security or online simulation-parity fix requires a minimum floor | In-app self-updater notifies users on `N-1` and older at launch without bricking active offline saves. |
| **Third-party open clients** | Any build conforming to [`CLIENT_INTEROP.md`](CLIENT_INTEROP.md) & retail regulation digests | Verified via ACVD `RequestCheckRegulationData` SHA-1 digest check, RPCN ECDSA service-ID ticket verification, and `30/60/90 FPS` packet-cadence ceilings. |

### 3.2 Frozen Wire Contracts & Additive Evolution Rules

1. **RPCN Account & Matchmaking (`:31313/tcp`, `:3657/udp`)**:
   - Locked to RPCN protocol **`v34`** (`RipleyTom/rpcn` + `rpcn-patches/`).
   - **Room-Pool Invariant (`0x4F = 50011`)**: `sceNpMatching2` searchable integer attribute `0x4F` (`Network.EnvironmentID`) MUST remain `50011` across all clients even when ACV World Gate listens on `:50017`, so OveredV, RPCS3, and third-party clients always discover the same lobbies.
2. **Independent Relay (`PSNR` `:36100`) & Ticket-Authenticated P2P Relay (`OVRL` v1 `:36100/udp`)**:
   - `PSNR` binary control framing and `198.18.x.x` synthetic IP-private endpoints remain backward-compatible within `v1`.
   - `OVRL` v1 UDP relay requires RPCN ECDSA tickets bound to the `OVRL1` cookie domain prefix (preventing cross-protocol replay against ACV/ACVD World Gates). During a planned migration only, `-ovrl-allow-legacy-cookie` provides a temporary grace window.
   - Server UDP per-session rate budgets (`-udp-per-second` / `maxUDPPacketsPerSecSess`) accommodate **`30 / 60 / 90 FPS`** online simulation parity (`120 FPS` is restricted to offline single-player).
3. **ACV World Mode (`:50017/tcp`, `:50018/udp`) & ACVD Verdict War (`:50011/tcp`, `:50012/udp`, `/regulation/*`)**:
   - Wire protobuf and FSDP v1 (ACV) / 40-bit FSDP v2 (ACVD) framing follow retail `01.03` / `01.02` schemas strictly.
   - On-disk `world/state.json` and `world-acvd/state.json` evolve **additively only** (new optional JSON fields with safe zero defaults and automatic startup migration; corrupt JSON fails closed rather than overwriting player state).
   - ACVD Regulation CDN (`/regulation/contents_101.bin`, `/regulation/regulation.bnd`) MUST remain reachable over plain `http://vd.overed.link/regulation/...` in addition to `https://`, because PS3/RPCS3 `cellHttp` fetches regulation manifests over plain HTTP and verifies integrity via RSA-2048 X9.31 + AES-128-CBC + HMAC-SHA1.
4. **HTTP Portal & Launcher Discovery APIs (`/api/*`)**:
   - `/api/status`, `/api/map`, `/api/world/status?title=acv|acvd`, `/api/world/territories?title=acv|acvd`, `/api/world/pubkey?title=acv|acvd`, and `/api/world/rpcs3-patch?title=acv|acvd` evolve additively; existing JSON keys and query defaults (`title=acv` when omitted) are never removed without a major version bump.

### 3.3 Rollout Order & Deprecation Notice Procedure

1. **Server-first rollout**: Additive `OveredLink` server changes deploy and bake on `overed.link` **before** tagging an `OveredV` client release that consumes them.
2. **Client-first capability guards**: New `OveredV` client features must degrade gracefully when talking to older self-hosted community `OveredLink` servers (for example via custom server bookmarks).
3. **Deprecation notice**: Any future security or fairness change that narrows wire acceptance requires:
   - An in-game World `@Welcome` + web portal MOTD notice (`overedlink admin announce set`) and a GitHub Release note at least **one release cycle (minimum 14 days)** in advance, except for active zero-day vulnerability mitigation (see [`SECURITY.md`](SECURITY.md)).

---

## 4. Backup & Clean Disaster-Recovery Restore Runbook

### 4.1 What a Full Verified Snapshot Contains

When `overedlink serve` runs with `-world`, `-acvd-world`, `-rpcn-db`, and `-backup-include-keys`, each `overedlink-<UTC timestamp>.tar.gz` archive (`0600` permissions) includes:

| Archive Prefix | Contents | Consistency Mechanism |
|---|---|---|
| `rpcn/rpcn.db` | Complete standalone SQLite copy of RPCN accounts, friends, and ACV/ACVD leaderboards | Online `sqlite3 .backup` (WAL-safe) + `PRAGMA integrity_check == ok` before archiving |
| `world/state.json`, `world/shop_catalog.json`, `world/{acdata,emblems,team_emblems,ugc,land}/*.bin` | ACV Season, Hall of Fame, players, teams, mercenaries, 24 Conquest territory blocks, custom defense layouts, and Workshop blobs | Pending writes flushed and store quiesced (`ws.QuiesceStore`) during fast hardlink/copy staging; streamed JSON syntax validation |
| `world-acvd/state.json`, `world-acvd/shop_catalog.json`, `world-acvd/regulation.bnd`, `world-acvd/{acdata,emblems,team_emblems,unac,missions,land,screenshots}/*.bin` | ACVD Verdict War 7-front / 3-faction season state, teams, UNAC chips, mercenaries, screenshots, and operator `regulation.bnd` source | Pending writes flushed and store quiesced (`acvdWS.QuiesceStore`) during fast staging; streamed JSON syntax validation |
| `world-keys/{PrivateKey.pem,PublicKey.pem}` | ACV World Gate RSA-2048 keypair (`-backup-include-keys`) | Regular-file read + SHA-256 manifest entry (`keys: true`) |
| `world-acvd-keys/{PrivateKey.pem,PublicKey.pem}` | ACVD Verdict War Gate & X9.31 Regulation CDN RSA-2048 keypair (`-backup-include-keys`) | Isolated from `world-keys/`; regular-file read + SHA-256 manifest entry (`keys: true`) |
| `scores.json`, `bans.json`, `announcement.json` | Relay leaderboards, ban table, and active MOTD banner | Regular-file read + JSON check |
| `MANIFEST.json` | Schema v1 manifest recording every member's exact byte size, SHA-256 digest, flags (`world`, `extra_worlds.acvd`, `rpcn_db`, `keys`), and any warnings | Self-verified end-to-end by `backup.Verify()` before atomic rename into `<backup-dir>/` |

> **Security Note:** Snapshots created with `-backup-include-keys` contain `world-keys/PrivateKey.pem` and `world-acvd-keys/PrivateKey.pem`. Store `<backup-dir>` and off-host replicas encrypted or `0700`/`0600` under a dedicated service account, and back up RPCN's own `/var/lib/rpcn/rpcn.cfg`, `ticket_private.pem`, and TLS `key.pem` separately during initial host provisioning.

### 4.2 Triggering & Replicating Live Backups

```sh
# 1. Trigger an immediate verified full snapshot while OveredLink & RPCN are live:
overedlink admin backup full --json

# 2. Check schedule health, retention count, and warnings:
overedlink admin backup status --json

# 3. Pull and re-verify snapshots onto an off-host backup machine over SSH:
scripts/pull-snapshots.sh <user>@<host>:<data-dir>/backups/auto ./offsite-backups
```

Degraded snapshots (for example if a disk-full error prevented flushing or `sqlite3` failed) record warnings in `MANIFEST.json` and **automatically skip retention pruning** so older complete backups are never deleted.

### 4.3 Clean-Slate Disaster-Recovery Restore Procedure

Never merge a backup archive on top of a partially populated or corrupt live directory. Always stop both `overedv-server` and `overedv-rpcn`, move any damaged directories aside, and restore into clean `0700` directories:

```sh
ARCHIVE=/path/to/overedlink-<timestamp>.tar.gz
DATA_DIR=/var/lib/overedlink/data
RPCN_DB_DIR=/var/lib/rpcn/db

# 1. Cryptographically verify every member against MANIFEST.json BEFORE stopping or moving anything
/opt/overedv/overedlink admin backup verify "$ARCHIVE"

# 2. Stop OveredLink and RPCN cleanly
sudo systemctl stop overedv-server overedv-rpcn

# 3. Preserve any pre-restore directories for forensics (never overwrite in-place)
TS=$(date -u +%Y%m%dT%H%M%SZ)
[ -d "$DATA_DIR" ] && mv "$DATA_DIR" "${DATA_DIR}.before-restore-${TS}"
[ -d "$RPCN_DB_DIR" ] && mv "$RPCN_DB_DIR" "${RPCN_DB_DIR}.before-restore-${TS}"

# 4. Extract into an isolated 0700 staging directory
STAGE=$(mktemp -d /tmp/overedlink-restore.XXXXXX)
chmod 0700 "$STAGE"
tar -xzf "$ARCHIVE" -C "$STAGE"

# 5. Recreate clean 0700 directories and restore ACV World, ACVD Verdict War, keys, relay files, and RPCN DB
mkdir -p -m 0700 \
  "$DATA_DIR" \
  "$DATA_DIR/world" \
  "$DATA_DIR/world-acvd" \
  "$DATA_DIR/world-keys" \
  "$DATA_DIR/world-acvd-keys" \
  "$RPCN_DB_DIR"

cp -a "$STAGE/world/." "$DATA_DIR/world/"
[ -d "$STAGE/world-acvd" ]      && cp -a "$STAGE/world-acvd/." "$DATA_DIR/world-acvd/"
[ -d "$STAGE/world-keys" ]      && cp -a "$STAGE/world-keys/." "$DATA_DIR/world-keys/"
[ -d "$STAGE/world-acvd-keys" ] && cp -a "$STAGE/world-acvd-keys/." "$DATA_DIR/world-acvd-keys/"
for f in scores.json bans.json announcement.json; do
  [ -f "$STAGE/$f" ] && cp -a "$STAGE/$f" "$DATA_DIR/$f"
done

# Important: ensure NO stale WAL/SHM files exist alongside the restored standalone rpcn.db
rm -f "$RPCN_DB_DIR/rpcn.db-wal" "$RPCN_DB_DIR/rpcn.db-shm" "$RPCN_DB_DIR/rpcn.db-journal"
cp "$STAGE/rpcn/rpcn.db" "$RPCN_DB_DIR/rpcn.db"

# 6. Enforce strict permissions & service ownership, check SQLite integrity, and clean staging
find "$DATA_DIR" "$RPCN_DB_DIR" -type d -exec chmod 0700 {} +
find "$DATA_DIR" "$RPCN_DB_DIR" -type f -exec chmod 0600 {} +
sqlite3 -readonly "$RPCN_DB_DIR/rpcn.db" "PRAGMA integrity_check;"   # must print: ok
rm -rf "$STAGE"
# chown -R <service-user>:<service-group> "$DATA_DIR" "$RPCN_DB_DIR"

# 7. Start RPCN and OveredLink, then verify all four live pillars
sudo systemctl start overedv-rpcn overedv-server
curl -fsS "http://127.0.0.1:36101/api/world/status?title=acv"
curl -fsS "http://127.0.0.1:36101/api/world/status?title=acvd"
curl -fsS "http://127.0.0.1:36101/api/world/pubkey?title=acv"  | sha256sum
curl -fsS "http://127.0.0.1:36101/api/world/pubkey?title=acvd" | sha256sum
curl -fsSI "http://127.0.0.1:36101/regulation/contents_101.bin"
```

---

## 5. Verified Non-Production Container Backup & Clean Restore Drill (`2026-12-30`)

Executed end-to-end inside an isolated `--network none` Linux container (`sqlite3 3.48.0`, static `overedlink` binary) running all four stateful pillars simultaneously (`rpcn.db` in WAL mode, ACV 24-block Conquest Season 2 + custom land defense & Workshop blobs, ACVD 7-front Verdict War Season 4 across Sirius/Venide/Evergreen + UNAC chip blob + clean-room `BND30.00` `regulation.bnd` v107, and isolated `world-keys/` + `world-acvd-keys/` RSA-2048 keypairs):

1. **Live Snapshot & Self-Verification**:
   - Command: `overedlink admin --socket /tmp/drill/data/admin.sock backup full --json`
   - Result: `overedlink-20261230T015526Z.tar.gz` (`7,038` bytes, `13` files, `world: true`, `extra_worlds: {"acvd": true}`, `rpcn_db: true`, `keys: true`, archive SHA-256 `7719564da26cdeed68409972159d1c8087737c166f3f80a221496010904faec4`).
   - Offline check: `overedlink admin backup verify overedlink-20261230T015526Z.tar.gz` -> `OK (13 files, world=true rpcn_db=true keys=true)`.
2. **Catastrophic Wipe & Clean-Slate Restore**:
   - Stopped `overedlink serve`, executed `rm -rf /tmp/drill/data /tmp/drill/rpcn`, confirmed both trees absent, restored exclusively from `overedlink-20261230T015526Z.tar.gz` following Section 4.3, verified `sqlite3 -readonly rpcn.db "PRAGMA integrity_check;" == ok`, and booted a fresh `overedlink serve`.
3. **Pre-Wipe vs. Post-Restore SHA-256 Parity Results (`12/12 PASS`)**:
   - `RPCN SQLite accounts + scores`: `1519930175c1781cc431b8c342a401e7b56392ef55261bca5a676e6d832ca205` (`PASS`)
   - `ACV Gate PublicKey.pem (/api/world/pubkey?title=acv)`: `4d1142a625447441f9ffe289d66a8e607e00667064234bb52ac2775fad000e0b` (`PASS`)
   - `ACV Gate PrivateKey.pem`: `9829ab3cad3642669b45a42ef977ca9d817712362fcbe7df624ce5cd438c07dc` (`PASS`)
   - `ACVD Gate+Regulation PublicKey.pem (/api/world/pubkey?title=acvd)`: `2ec0e54599b8210efefa8d28eb320d796ce7254fb5690947e6ab5e5af1db6640` (`PASS`)
   - `ACVD Gate+Regulation PrivateKey.pem`: `d34ac3b766a7b240eb4428b18995da30430b994191793af82b869f5be7498291` (`PASS`)
   - `ACV Conquest 24-block live territories JSON`: `a09b9665c003a615ec8ef5de793d398e07929825e32eeac4c388b39aab734c7c` (`PASS`)
   - `ACVD Verdict War 7-front live territories JSON`: `f2a86580facc047b7e58f59ea77251b2303d5046de648644aafe4af7674ff170` (`PASS`)
   - `ACV Workshop & Land defense binary blobs`: `630b8c636b9ad97ae878a1548ac3f7d9730ce62ac1918def7a8d99375577e06f` / `4b58459b32304659e21f92dd2e705e546afa03e2c285a25a3d95eea380853d96` (`PASS`)
   - `ACVD UNAC chip binary blob`: `79ca2fc278bc641abf67e3fcf8fb439e6d9d8ea06b0472f46ff507bc701fd843` (`PASS`)
   - `ACVD source regulation.bnd BND30.00`: `ab42abdc1eef96c698a96400bac981396faf4a9df34ae0128df45e02f79ca946` (`PASS`)
   - `ACVD live X9.31 signed /regulation/contents_101.bin`: `512` bytes HTTP `200 OK` (`PASS`)
   - `ACVD live X9.31 signed /regulation/regulation.bnd`: `448` bytes HTTP `200 OK` (`PASS`)
