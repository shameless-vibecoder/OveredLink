# Third-Party Client & Emulator Interoperability Specification

**OveredLink** (`https://overed.link/`, `v.overed.link`, `vd.overed.link`) is an **open multiplayer network** for Gen-5 *Armored Core* (*Armored Core V* and *Armored Core: Verdict Day*).

Any protocol-compatible client, clean-room static recompilation, or emulator — including **[OveredV](https://github.com/shameless-vibecoder/OveredV)**, **[RPCS3](https://rpcs3.net/)**, other community recompilations (such as **[MechanizedRecomp](https://github.com/Dimi-Sama/MechanizedRecomp)**), and future **Xenia / Xbox 360** bridges — is welcome to connect to the public `v.overed.link` and `vd.overed.link` servers so the community stays united on a single network rather than split across incompatible silos.

---

## 1. Open Access Policy & Bring-Up Etiquette

1. **Test Locally First During Bring-Up:**
   - While developing or debugging networking, matchmaking, or World Mode RPCs in a new client, run a local self-hosted `OveredLink` instance (`./overedlink serve` or `scripts/full-stack.sh up`; see [`README.md`](README.md)).
   - Once login, room signaling, P2P match state, and World Mode RPCs run cleanly without malformed-packet loops against your local instance, point your client at `v.overed.link` / `vd.overed.link`.
2. **No Proprietary Client Lock-In:**
   - OveredLink performs **zero** User-Agent gatekeeping or client-specific DRM checks. Authentication relies strictly on standard open-source RPCN v34 TLS (`:31313`) and cryptographic ECDSA NP tickets (`cmd 28`).
3. **Xbox 360 / Xenia & Cross-Platform Contributions Welcome:**
   - Pull requests to [`shameless-vibecoder/OveredLink`](https://github.com/shameless-vibecoder/OveredLink) adding Xbox 360 / Xenia Live/XLSP shims, transport bridges, or cross-SKU test vectors are welcome.
4. **Zero Copyrighted Assets:**
   - Never include copyrighted disc files, `EBOOT.BIN`, `regulation.bnd`, firmware `.sprx`/`.prx`, or private keys in issues or pull requests.

---

## 2. Public Server Endpoints, Ports & Cryptographic Keys

| Service | Public Endpoint / URL | Transport | Purpose & Notes |
|---|---|---|---|
| **OVERED Dedicated RPCN** | `v.overed.link:31313` *(or `vd.overed.link:31313`)* | `31313/tcp` (TLS 1.2+), `3657/udp` | Persistent OVERED accounts, friends, presence, `sceNpMatching2` rooms, `sceNpScore` leaderboards, `sceNpTus`/`sceNpTss`, and ECDSA NP ticket issuance (`RPCN_CMD_REQUEST_TICKET = 28`). Isolated from `np.rpcs3.net`. |
| **ACV World Mode Gate & Game** | `v.overed.link:50017` (Gate)<br>`v.overed.link:50018` (Game) | `50017/tcp`<br>`50018/udp` | *Armored Core V* Conquest / Territory War (8 Areas / 24 blocks), Teams, Mercenaries, World Shop, and Extra Mission World Bosses. RSA-2048 OAEP/X9.31 Gate → AES-128-CWC + 12-bit FSDP UDP Game (see [`PROTOCOL.md`](PROTOCOL.md)). |
| **ACV World RSA-2048 Public Key** | `https://v.overed.link/api/world/pubkey?title=acv` | HTTPS `GET` | PKCS#1 `BEGIN RSA PUBLIC KEY` (`publickey.pem`) replacing retail `PS3_GAME/USRDIR/system/publickey.pem` for *Armored Core V*. |
| **ACVD Verdict War Gate & Game** | `vd.overed.link:50011` (Login+Auth)<br>`vd.overed.link:50012` (Game) | `50011/tcp`<br>`50012/udp` | *Armored Core: Verdict Day* 3-Faction Verdict War (7 fronts), 8 Special Sortie Bosses, Teams, Co-op Sessions, UNAC Cloud, Mercenaries, and Emblems. Multiplexed TCP Login+Auth Gate (`msg_type 5→6→2→1→3`) → AES-128-CWC + 40-bit FSDP v2 UDP Game. |
| **ACVD World RSA-2048 Public Key** | `https://vd.overed.link/api/world/pubkey?title=acvd` | HTTPS `GET` | Isolated PKCS#1 `BEGIN RSA PUBLIC KEY` (`publickey.pem`) for *Armored Core: Verdict Day*. **Never mix ACV and ACVD `publickey.pem` files.** |
| **ACVD Signed Regulation CDN** | `http://vd.overed.link/regulation/contents_101.bin`<br>`http://vd.overed.link/regulation/regulation.bnd` | **Plain HTTP (`80/tcp`)** | Served over plain HTTP **without** `301` HTTPS redirect (retail `BLUS31194` `cellHttp` regulation client requires plain HTTP), signed with ACVD's RSA-2048 key (X9.31 + AES-128-CBC + HMAC-SHA1). |
| **Independent Relay (`PSNR`) & OVERED Relay (`OVRL`)** | `v.overed.link:36100` | `36100/tcp`<br>`36100/udp` | Multiplexes `PSNR` (zero-account IP-masked `198.18.x.x` Free Battle relay; [`PROTOCOL.md`](PROTOCOL.md)) and `OVRL` v1 (RPCN ECDSA ticket-authenticated UDP P2P relay fallback using an `OVRL1` domain-separated ticket cookie for NAT-restricted OVERED peers). Direct P2P UDP (`3658/udp`) remains supported for crossplay with stock RPCS3. |

### Critical `Network.EnvironmentID` Crossplay Detail (ACV)

In retail *Armored Core V* (`01.03`), all three `sceNpMatching2` room builders populate searchable integer room attribute `0x4F` from `Network.EnvironmentID`, which retail PS3 sets to **`50011`** (`0x0000C35B`). Even though `v.overed.link` hosts ACV's World TCP Gate on `:50017` (so `:50011` can serve ACVD Verdict War on the same IP), clients **must keep `Network.EnvironmentID = 50011` (`0x4F = 50011`)** so Team Session and Sortie `SearchRoom` queries match across OveredV, RPCS3 (Patch v1.3), and third-party clients.

---

## 3. NP Communication IDs, Service IDs & Multi-Region Disc Compatibility

OveredLink's dedicated RPCN server allowlists only Gen-5 *Armored Core* Communication IDs and Service IDs (rejecting non-Armored Core PS3 titles with `ErrorType::Unsupported`).

Because US, European, and Japanese PS3 releases of each title share a single Sony `SceNpCommunicationId`, **US, EU, and JP discs/digital editions crossplay in the same rooms, World wars, and leaderboards** as long as they run the matching update and regulation version:

| Title | `SceNpCommunicationId` | Allowlisted `SceNpServiceId` Values (RPCN, World Gate & `OVRL` Relay) |
|---|---|---|
| **Armored Core V** | `NPWR03050_00` | • `UP0700-BLUS30516_00` (US Disc)<br>• `EP0700-BLES01440_00` (EU Disc)<br>• `JP0506-BLJS10150_00` (JP Disc) |
| **Armored Core: Verdict Day** | `NPWR04749_00` | • `UP0700-BLUS31194_00` (US Disc)<br>• `EP0700-BLES01898_00` (EU Disc)<br>• `JP0506-BLJM61014_00` (JP Disc)<br>• `UP0700-NPUB31245_00` (US PSN Digital)<br>• `EP0700-NPEB01440_00` (EU PSN Digital)<br>• `JP0506-NPJB00370_00` (JP PSN Digital) |

### Ticket Verification Rules (World Gate & `OVRL` Relay)

- **ACV World Gate (`:50017` `cmd 3`) & ACVD Auth Gate (`:50011` `msg_type=3`):**
  - Request an RPCN ticket (`RPCN_CMD_REQUEST_TICKET = 28`) using the title's `SceNpServiceId` above and pass the 16-byte AES-128-CWC `sessionKey` negotiated in `cmd 1` as the first 16 bytes of the ticket `cookie` (`cookie[0:16]`).
  - OveredLink cryptographically verifies the `secp224k1` (SHA-224) / NIST ECDSA DER signature over the raw `0x3000` ticket section, checks expiry/skew bounds and allowlisted service ID, and compares `cookie[0:16]` in constant time.
- **`OVRL` v1 UDP P2P Relay (`:36100/udp`, Optional NAT Fallback for OVERED Mode):**
  - Clients behind strict/CGNAT routers that cannot hole-punch direct UDP `3658` may request an RPCN ticket whose `cookie` uses the `OVRL1` domain-separated binding (`internal/psnr/ovrl_relay.go`) to relay encrypted P2P packets through `:36100/udp` once active RPCN room membership is verified.

---

## 4. Game Version, Regulation Parity & Frame-Rate Fairness Rules

To prevent desyncs, stat mismatches, or unfair simulation advantages in shared lobbies and World Mode:

1. **Required Official Title Updates & Regulations:**
   - **Armored Core V:** Must run **Update `01.03`** (with `patch.bnd -> \bind\regulation.bnd` v01.03 `acvparts.bin` balance tables, where 498/675 parts differ from disc `01.00`).
   - **Armored Core: Verdict Day:** Must run **Update `01.02`** and accept the server's signed regulation (`http://vd.overed.link/regulation/contents_101.bin` / `regulation.bnd`, `regulation_version: 103`).
   - Clients running modified part stats, unsigned offline regulation mods, memory cheats, or lock-box/camera cheats must lock out public `OVERED` connections and restrict modded play to `OFFLINE` or private self-hosted `OveredLink` servers.
2. **Frame-Rate & Dynamic-`dt` Simulation Parity (`30 / 60 / 90 FPS`):**
   - Retail PS3 simulation runs at fixed **30 Hz** (`dt = 1/30 s`).
   - Clients running at **60 FPS** or **90 FPS** online **must** decouple frame `dt` across Havok physics stepping, AC turn/movement velocities, Boost Charge, FCS lock-on accumulation, weapon reload/cooldown timers, damage-delay windows, and P2P network state-packet pacing so combat timing matches 30 Hz RPCS3 peers 1:1.
   - Public `overed.link` online modes support **`30 / 60 / 90 FPS`** (OveredLink's `PSNR` and `OVRL` relays size per-peer UDP token buckets for up to 90–120 Hz bursts without dropping packets). Uncapped or `> 90 FPS` modes (e.g. experimental 120 FPS) should remain restricted to offline play until full cross-rate netcode parity is qualified.
3. **Client Identification & Optional Competitive Room Ruleset:**
   - No custom wire header is required for standard rooms. Standard `sceNpBasic` / RPCN presence strings (e.g., `"Armored Core: Verdict Day"`) and standard `sceNpMatching2` room/member binary attributes ensure full UI compatibility with RPCS3 and OveredV room lists.
   - Rooms opting into OveredLink's **Competitive Ruleset** (`room.flags & 0x20000000` / `0x4F56` `OVCP` v1 ruleset + `0x4F57` `OVCA` v1 member attestation, discoverable via `GET /api/competitive/ruleset`) wire-lock agreed framerate tier (`30 / 60 / 90 FPS`), vanilla `0°` FOV, vanilla Scan Mode filter, hidden external aim reticle, and signed regulation SHA-1 parity. See **[`TRUST_MODEL.md`](TRUST_MODEL.md)** for the full binary specification and open-source trust boundary.

---

## 5. `Armored Core V` → `Verdict Day` Save Transfer Implementation Notes

For recompilation authors implementing ACVD's built-in ACV save-data carryover (`NEW GAME` import of pilot emblems, paint sets, AC schematics, and carryover progression):

1. **Read-Only Fallback Savedata Root (Load-Only):**
   - During ACV data import, ACVD calls `cellSaveData` load APIs (`cellSaveDataListLoad2` / `cellSaveDataFixedLoad2` / `cellSaveDataAutoLoad2`) looking for region-matching ACV save directories:
     - **US (`BLUS31194`):** `BLUS30516GAMEDAT0C8` (`GPROG.DAT`), `BLUS30516ASSMBLY064` (`DESDOC.DAT`), and `BLUS30516PAINT014` (`PAINT.DAT`).
     - **EU (`BLES01898`):** `BLES01440*` equivalents (`BLES01440GAMEDAT0C8`, `BLES01440ASSMBLY064`, `BLES01440PAINT014`).
     - **JP (`BLJM61014` / `NPJB00370`):** `BLJS10150*` equivalents.
   - Expose the ACV savedata directory strictly as a **read-only fallback when `is_save == false`** and the requested `BLUS30516*` / `BLES01440*` directory is absent from ACVD's writable savedata root — never route write/save calls to the ACV directory.
2. **Required `PARAM.SFO` & `CellSaveDataCBResult` Semantics:**
   - Each imported ACV slot directory **must** contain a `PARAM.SFO` file alongside its `.DAT` payload (`TITLE=ARMORED CORE V`, `SUB_TITLE=Play Data` / `AC Data` / `Paint & Emblem Data`) so your `cellSaveData` stat layer treats it as an existing save (`statGet.isNewData = 0`) rather than uninitialized data (`isNewData = 1`), populates `statGet.fileList` (`st_size`, `sizeKB > 0`), and echoes `cbResult->userdata` back unchanged to the guest `funcStat` and `funcFile` OPD callbacks.
   - If the guest `funcStat` callback sets a negative `cbResult->result` (for example `CELL_SAVEDATA_CBRESULT_ERR_NODATA = -4` when an optional schematic folder like `*ASSMBLY064` does not exist), `cellSaveData*` **must** return `CELL_SAVEDATA_ERROR_CBRESULT` (`0x8002B401`) rather than `CELL_OK`; returning `CELL_OK` causes Dantelion2 to treat an unpopulated staging buffer as valid imported data.
3. **Startup `cellGameDataCheck` Probe:**
   - At boot, ACVD also probes `cellGameDataCheck(CELL_GAME_GAMETYPE_GAMEDATA /* = 3 */, "BLUS30516", &size)` (or the matching regional ACV title ID) and `cellGameContentPermit()`. Returning `CELL_GAME_RET_NONE` (when ACV game-install data is absent) or `CELL_OK` with big-endian `hddFreeSizeKB` populated works cleanly; actual save transfer reads solely through `cellSaveData`.
