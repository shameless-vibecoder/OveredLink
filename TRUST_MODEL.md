# Competitive Ruleset & Open-Source Client Trust Model

**OveredLink** (`https://overed.link/`, `v.overed.link`, `vd.overed.link`) is an open, self-hostable multiplayer and World Mode stack built for open-source static recompilations (**[OveredV](https://github.com/shameless-vibecoder/OveredV)**, **[MechanizedRecomp](https://github.com/Dimi-Sama/MechanizedRecomp)**), emulators (**[RPCS3](https://rpcs3.net/)**), and future **Xenia / Xbox 360** bridges (see [`CLIENT_INTEROP.md`](CLIENT_INTEROP.md)).

Because open-source native ports and emulators intentionally reject kernel-mode DRM, binary obfuscation, and invasive anti-cheat drivers, OveredLink defines a **transparent three-tier trust boundary** separating:
1. **What the server cryptographically and authoritatively enforces** (impossible for even a modified binary to spoof),
2. **What the server wire-validates on opt-in Competitive / Ranked rooms** (preventing accidental setting mismatches, regulation drift, and lobby bait-and-switch across unmodified clients), and
3. **What remains client-enforced / peer-audited honor rules** during P2P combat simulation.

---

## 1. Three-Tier Verification Matrix

| Layer | Feature / Invariant | Enforcement Mechanism | Resistant to Recompiled Malicious Binary? |
|---|---|---|---|
| **Tier 1 — Cryptographic & Server-Authoritative** | Account identity & login password protection | RPCN v34 TLS 1.2+ (`:31313`) + client-salted `PBKDF2-HMAC-SHA256` (`rpcn_kdf.go`) + Argon2id server storage | **Yes** (server cryptographic proof) |
| **Tier 1 — Cryptographic & Server-Authoritative** | World Gate (`:50017` / `:50011`) & `OVRL` UDP relay (`:36100/udp`) session authentication | `secp224k1` (SHA-224) / NIST ECDSA NP ticket signature check + constant-time 16-byte AES-128-CWC `sessionKey` / `OVRL1` cookie binding + 4,096-window UDP nonce replay filter | **Yes** (cannot forge tickets or hijack sessions) |
| **Tier 1 — Cryptographic & Server-Authoritative** | Peer IP privacy on `PSNR` & `OVRL` relays | Synthetic `198.18.0.0/15` RFC 2544 endpoint masking + verified active room-membership gating before forwarding relay datagrams | **Yes** (real peer IP never crosses the relay wire) |
| **Tier 1 — Cryptographic & Server-Authoritative** | World Mode economy, shop prices, Conquest durability & Verdict War 7-front campaign state | Authoritative server validation of `shop_catalog.json` prices, `maxPlayerMoney` bounds, territory arbitration locks, battle settlement, and 60-day `00:00:00Z` season rollover backups | **Yes** (server owns persistent `state.json` & blobs) |
| **Tier 1 — Cryptographic & Server-Authoritative** | ACVD Regulation CDN integrity (`/regulation/contents_101.bin`, `/regulation/regulation.bnd`) | RSA-2048 X9.31 signature + AES-128-CBC + HMAC-SHA1 container + `RequestCheckRegulationData` SHA-1 verification | **Yes** (hosts cannot inject unsigned CDN containers) |
| **Tier 2 — Server Wire-Enforced (`0x20000000` Competitive Rooms)** | Agreed framerate tier (`30`, `60`, or `90 FPS`; `120+ FPS` always rejected) | `0x4F56` (`OVCP` v1) room ruleset bitmask vs. `0x4F57` (`OVCA` v1) member attestation checked on `CreateRoom`, `JoinRoom`, `SetMemberData`, and `SetRoomData` | **Protects unmodified clients** (deliberately patched fork could spoof `0x4F57` bytes) |
| **Tier 2 — Server Wire-Enforced (`0x20000000` Competitive Rooms)** | Camera & HUD fairness (`FOVOffset == 0°`, vanilla Scan Mode `ScanTint == 0`, external mouse chase reticle hidden `ReticleVisible == false`, `ModdedOrDevTools == false`) | Server rejects `CreateRoom` / `JoinRoom` / `SetMemberData` (`ERefused`) on any non-zero violation; `OveredV` (`is_competitive_online`) locks these overrides to `0` automatically | **Protects unmodified clients** (deliberately patched fork could spoof `0x4F57` bytes) |
| **Tier 2 — Server Wire-Enforced (`0x20000000` Competitive Rooms)** | Regulation binary parity (`RegulationSHA1`) & host bait-and-switch lock | Constant-time 20-byte SHA-1 comparison against room `0x4F56` AND server's live signed regulation digests; ruleset becomes immutable once `>1` pilot is in the lobby or a match starts | **Yes against host bait-and-switch / unsigned room hashes**; client `0x4F57` digest is wire-attested |
| **Tier 3 — Client Honor & Peer Audit** | P2P in-match Havok physics, hit registration, AP/EN/ammo memory integrity, and dynamic-`dt` pacing | Gen-5 *Armored Core* combat runs peer-to-peer over UDP `3658` / `OVRL` rather than a server-hosted headless Dantelion2 physics instance | **No** (inherent P2P boundary; governed by tournament replay/video review, `KickMember`, and operator bans) |

---

## 2. Competitive Room Wire Specification (`OVCP` / `OVCA` v1)

Competitive rooms use standard `sceNpMatching2` room flags and binary TLV attributes (`attr_id:u16 | kind:u8 (1=blob) | len:u16 (28) | payload[28]`) so existing room search and signaling parsers remain 100% wire-compatible.

### 2.1 Room Flag & `0x4F56` Ruleset Attribute (`OVCP` v1, 28 Bytes)

A room opts into server-enforced competitive rules when `room.flags` includes **`CompetitiveRoomFlag = 0x20000000`** or when external/internal room attributes include **`AttrCompetitiveRuleset = 0x4F56`**. OveredLink normalizes both on `CreateRoom` so `SearchRooms` (`0x91`) and `RoomJoined` (`0x90`) always advertise `0x20000000` and `0x4F56`.

| Byte Offset | Size | Field | Values & Server Validation |
|---|---|---|---|
| `0..3` | `4 B` | `magic` | ASCII `"OVCP"` (`0x4F 0x56 0x43 0x50`) |
| `4` | `1 B` | `version` | `0x01` |
| `5` | `1 B` | `allowed_fps_tiers` | Bitmask: `0x01` = `30 FPS`, `0x02` = `60 FPS`, `0x04` = `90 FPS`. Must be non-zero and subset of `0x07` (`120+ FPS` bits are rejected). Allows single-tier locks (e.g. `0x01` strict 30 Hz, `0x02` strict 60 Hz) or multi-tier online dynamic-`dt` parity (`0x07`). |
| `6` | `1 B` | `rule_flags` | Bitmask:<br>• `0x01` (`RuleLockVanillaFOV`): require `fov_offset == 0`<br>• `0x02` (`RuleLockVanillaScan`): require `scan_tint == 0` (disables clean/monochrome UAV scan filters)<br>• `0x04` (`RuleLockReticleOff`): require `reticle_visible == false` (hides custom mouse chase reticle)<br>• `0x08` (`RuleRequireRegHash`): require constant-time 20-byte `regulation_sha1` match<br>• `0x10` (`RuleAllowStockRPCS3`): optional crossplay bit allowing unmodified stock RPCS3 peers (which emit no `0x4F57`) as implicit `30 FPS` vanilla peers when `0x01` (`30 FPS`) is allowed and `0x08` is unset.<br>Default preset: `0x0F` (`0x01 | 0x02 | 0x04 | 0x08`). |
| `7` | `1 B` | `reserved` | Must be `0x00` |
| `8..27` | `20 B` | `regulation_sha1` | Raw 20-byte SHA-1 of the active `regulation.bnd` payload. When the server has an active signed regulation for the title (e.g. ACVD `RegulationService`), an all-zero digest is auto-filled with the server's primary signed digest, and any non-matching digest is rejected with `ERefused`. |

### 2.2 Member `0x4F57` Attestation Attribute (`OVCA` v1, 28 Bytes)

Every client creating (`CreateRoom`), joining (`JoinRoom`), or updating member attributes (`SetMemberData`) in a Competitive room must include **`AttrCompetitiveAttest = 0x4F57`** in its member attribute list (unless `RuleAllowStockRPCS3` applies above):

| Byte Offset | Size | Field | Values & Server Validation |
|---|---|---|---|
| `0..3` | `4 B` | `magic` | ASCII `"OVCA"` (`0x4F 0x56 0x43 0x41`) |
| `4` | `1 B` | `version` | `0x01` |
| `5` | `1 B` | `active_fps` | `30`, `60`, or `90` (must match an enabled bit in the room's `allowed_fps_tiers`; `120` or other values are rejected) |
| `6` | `1 B` | `fov_offset` | Signed `int8` degrees (`-10..+25`); must be `0` when `RuleLockVanillaFOV` is set |
| `7` | `1 B` | `visual_flags` | • Bits `0..3`: `scan_tint` (`0..3`; must be `0` when `RuleLockVanillaScan` is set)<br>• Bit `4` (`0x10`): `reticle_visible` (must be `0` when `RuleLockReticleOff` is set)<br>• Bit `5` (`0x20`): `modded_vfs_or_devtools` (always rejected when `1`) |
| `8..27` | `20 B` | `regulation_sha1` | Client's loaded 20-byte regulation SHA-1; verified in constant time against room `regulation_sha1` and server-pinned signed digests when `RuleRequireRegHash` is set |

### 2.3 Mid-Lobby Tamper & Host Bait-and-Switch Protections

1. **Creator Self-Enforcement:** `CreateRoom` validates the host's own `0x4F57` member blob before allocating the room. A host with non-vanilla FOV, UAV Scan tint, visible chase reticle, wrong FPS tier, or unsigned regulation hash cannot open a Competitive room.
2. **Mid-Lobby `SetMemberData` Re-Validation:** `SetMemberData` (`0x19`) merges incoming member attributes and re-runs `ValidateMemberForCompetitiveRoom` before committing `r.data[mid]`. Attempts to re-enable visual assists or change FPS tiers after joining are rejected (`ERefused`).
3. **Immutable Ruleset Once Peers Join (`SetRoomData`):** Once more than one member is in a Competitive room (or `MatchFlag` is active), `SetRoomData` (`0x14`) rejects any attempt to clear `CompetitiveRoomFlag` (`0x20000000`) or alter `0x4F56` bytes, while still allowing the host to toggle `MatchFlag` (`0x40000001`) for match start/end.

---

## 3. Public Policy Discovery Endpoint

Clients and tournament tools can query the server's live competitive policy and active signed regulation SHA-1 digests over HTTP(S):

- `GET /api/competitive/ruleset` (defaults to ACV on `overed.link` / `v.overed.link`, or ACVD on `vd.overed.link`)
- `GET /api/competitive/ruleset?title=acv`
- `GET /api/competitive/ruleset?title=acvd`

Active rooms in `GET /api/stats` also include `"competitive": true` and `"competitive_tier": "60fps"` (or `"30fps"`, `"90fps"`, `"30/60/90fps"`) when `CompetitiveRoomFlag` is set.

---

## 4. Guidance for Tournament Organizers & Self-Hosters

For organized brackets or league matches where P2P honor rules require additional assurance:
- Run a dedicated tournament `OveredLink` node (`scripts/full-stack.sh up`) or use a single-tier `CompetitiveRuleset` (`FPSTier30 = 0x01` or `FPSTier60 = 0x02`, `RuleFlags = 0x0F`).
- Require match recordings / VODs from finalists (standard practice in Gen-4 / Gen-5 *Armored Core* community tournaments), where non-vanilla FOV, monochrome Scan Mode filters, chase reticles, or altered reload/EN rates are immediately visible.
- Use `overedlink admin` (`bans`, `kick`, `logs`) to moderate abusive callsigns on your node.
