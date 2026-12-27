# psnr wire contract

All integers are big-endian. `blob` means `length:u16 | bytes[length]`;
`fixed[N]` is N bytes padded with zeroes. IDs and counters are unsigned unless
specified. This document describes the implementation and the inspected C
client/callers, including the relay's separate sockets.

TCP frame: `type:u8 | length:u16 | payload[length]`. Length excludes the three
header bytes. Requests and replies begin their payload with `req:u32`; pushes
`0xA0..0xAF` have **no request ID**. Reply request IDs echo the request unchanged.
The layouts below exclude request IDs. Maximum frame payload is 65,535 bytes.
Unknown/malformed operations return ERROR. Unauthenticated regular requests
return NO_HELLO. All room and board access is scoped to the HELLO title ID.

| Request | Body | Reply and body |
|---|---|---|
| HELLO `01` | comm_id:fixed[12], online_id:fixed[16], p2p_port:u16, optionally session:blob | HELLO_ACK `81`: user:u32, public_ip:bytes[4], token:u32, flags:u8 (bit0 = relay available) |
| HEARTBEAT `02` | empty | OK `93`: empty |
| CREATE_ROOM `10` | max:u8, flags:u32, external:blob, internal:blob, member_data:blob | ROOM_JOINED `90` (below) |
| SEARCH_ROOMS `11` | offset:u16 (zero-based), limit:u16 | ROOM_LIST `91`: total:u16, count:u16, entries[count] |
| JOIN_ROOM `12` | room:u64, member_data:blob | ROOM_JOINED `90` |
| LEAVE_ROOM `13` | room:u64 | OK `93` |
| SET_ROOM_DATA `14` | room:u64, which:u8, data:blob | OK `93` |
| ROOM_MESSAGE `15` | room:u64, target_member:u16 (0=broadcast), message:blob | OK `93` |
| KICK_MEMBER `16` | room:u64, target_member:u16 | OK `93` |
| QUERY_PRESENCE `17` | count:u8 (<=64), names:fixed[16][count] | PRESENCE_LIST `97`: count:u8, entries[count] (`name:fixed[16], status:u8 (0=offline,1=online,2=in_room,3=in_match), room:u64, cur:u8, max:u8`) |
| SEND_INVITE `18` | target_name:fixed[16], room:u64, payload:blob (<=256) | OK `93` (pushes INVITE_RECEIVED `A8` to target if online) |
| SET_MEMBER_DATA `19` | room:u64, member_data:blob (or extended member metadata + member_data:blob) | OK `93` (merges member attrs & broadcasts MEMBER_DATA `A9` to room members) |
| RECORD_SCORE `20` | board:u32, order:u8 (0=higher, 1=lower), score:s64, comment:blob | SCORE_RECORDED `B0`: current_rank:u32 |
| GET_RANKING `21` | board:u32, start:u32 (one-based), count:u16 | RANKING `B1` (below) |
| GET_RANKING_BY_ID `22` | board:u32, count:u16, names:fixed[16][count] | RANKING `B1`, in requested-name order; missing entries have rank=0 |
| STREAM_CONNECT `30` | from_user:u32, token:u32, to_user:u32, vport:u16 | STREAM_READY `96`: empty, after acceptance |
| STREAM_ACCEPT `31` | user:u32, token:u32, stream:u32 | STREAM_READY `96`: empty |

ROOM_JOINED: `room:u64 | me:u16 | owner_member:u16 | max:u8 | flags:u32 |
external:blob | internal:blob | member_count:u8 | members[member_count]`.

Member: `member:u16 | user:u32 | name:fixed[16] | ip:bytes[4] | port:u16 |
is_owner:u8 | member_data:blob`.

Room list entry: `room:u64 | owner_name:fixed[16] | current:u8 | max:u8 |
flags:u32 | external:blob`. A nonempty ROOM_LIST ends with two zero padding
bytes: the inspected C on_search parser checks for 34 available bytes before
reading an entry whose fixed size is 32. It ignores these trailing bytes; they
ensure the final room is visible even with an empty external blob.

Attribute blobs contain concatenated `id:u16 | kind:u8 | value` entries; kind 0
has `value:u32`, kind 1 has `value:blob`. External/internal updates carry the
complete replacement blob (the C caller merges attributes before sending).
SET_ROOM_DATA which 0=external, 1=internal, 2=flags (exactly four data bytes).
Only the owner may update room data or kick another member. On departure, the
lowest remaining member ID becomes owner. Empty rooms are removed. A connection
may occupy up to eight rooms. Room member IDs are local to each room.

RANKING: `total_records:u32 | count:u16 | entries[count]`.
Entry: `rank:u32 | name:fixed[16] | score:s64 | comment:blob | unix_seconds:u64`.
Comments are at most 63 bytes. Queries return at most 100 entries. Scores retain
the best value. Equal values preserve the earlier record; ties across players
sort by timestamp then name. A board's initial order is fixed until its stored
data is reset by the operator. In Independent (unranked, `Unranked=true`, default)
mode, `RECORD_SCORE` / `GET_RANKING` / `GET_RANKING_BY_ID` are disabled and return
empty rankings without persisting scores.

| Push | Body |
|---|---|
| MEMBER_JOINED `A1` | room:u64, member (layout above) |
| MEMBER_LEFT `A2` | room:u64, departed_member:u16, new_owner_member:u16 |
| ROOM_DATA `A3` | room:u64, which:u8, data:blob |
| ROOM_MSG `A4` | room:u64, from_member:u16, to_member:u16, message:blob |
| KICKED `A5` | room:u64 |
| STREAM_OFFER `A6` | stream:u32, from_user:u32, vport:u16 |
| ROUTE `A7` | room:u64, peer_user:u32, flags:u8 (bit0 stream relay, bit1 UDP relay) |
| INVITE_RECEIVED `A8` | from_user:u32, from_name:fixed[16], room:u64, cur:u8, max:u8, payload:blob |
| MEMBER_DATA `A9` | room:u64, member:u16, team:u8, prev_team:u8, group_id:u8, flag_attr:u32, prev_flag_attr:u32, member_data:blob |

ROOM_DATA goes to other room members; ROOM_MSG goes to all members for broadcast,
including the sender, or only the target for unicast. On joins ROUTE flags are
`03`, including for direct endpoint mode because relay remains available.
In relay-only mode all serialized member addresses and HELLO public IPs are
`198.18.((uid>>8)&255).(uid&255)` (RFC 2544 non-Internet benchmark block) and all
serialized endpoint ports are 3658. ROUTE pushes precede ROOM_JOINED and
MEMBER_JOINED so clients configure relay routing before signaling fires.

ERROR `8F`: `code:u32`. Values match psnr.h:

| Code | Name |
|---|---|
| 1 | BAD_REQUEST |
| 2 | NOT_FOUND |
| 3 | ROOM_FULL |
| 4 | NOT_OWNER |
| 5 | NOT_IN_ROOM |
| 6 | LIMIT |
| 7 | NO_HELLO |
| 8 | NAME_TAKEN |
| 9 | NO_RELAY |
| 10 | SIGN_IN (reserved; anonymous server does not issue it) |
| 11 | NOT_YOUR_NAME (reserved) |
| 12 | REFUSED (including plaintext control when TLS required) |
| 13 | NOT_INVITED (reserved) |

UDP uses the same numeric port as TCP and multiplexes two 4-byte ASCII prefixes:

1. **`PSNR`** (Independent relay):
   * PROBE client→server: `PSNR | 01 | user:u32 | token:u32 | local_ip:bytes[4]`
     (exactly 17 bytes). Local IP is ignored and never reflected.
   * PROBE_REPLY server→client: `PSNR | 81 | public_ip:bytes[4] | port:u16`
     (exactly 11 bytes). Relay-only mode returns the synthetic endpoint.
   * PUNCH `02` is peer-to-peer control, not forwarded by the server.
   * RELAY client→server: `PSNR | 03 | from_user:u32 | token:u32 | to_user:u32 |
     opaque_payload`. The **whole input datagram**, including the 17-byte header,
     must be at most 1,500 bytes. Source must match its probed endpoint and both
     users must share a room.
   * Forwarded RELAY: `PSNR | 03 | from_user:u32 | opaque_payload`. No token or
     destination ID is forwarded. Invalid/unauthorized packets are silently dropped.
2. **`OVRL`** (authenticated OVERED RPCN P2P UDP relay fallback, `internal/psnr/ovrl_relay.go`):
   * Authenticates with an RPCN ECDSA-signed ticket (`OVRL1` domain-separated cookie)
     and verifies active room membership against loopback RPCN before relaying
     encrypted P2P game datagrams for NAT-restricted OVERED peers (zero amplification;
     unauthorized packets are silently dropped).

STREAM_CONNECT/ACCEPT are the **first frames of fresh TCP connections**, not
requests on the main control socket. Both authenticate against a live HELLO
user/token. CONNECT sends STREAM_OFFER to the recipient's main connection. Once
ACCEPT arrives, each leg receives a framed STREAM_READY with its own request ID;
subsequent bytes are raw bidirectional data with no psnr framing. Unaccepted
offers expire after 10 seconds with NO_RELAY. The C implementation uses plaintext
relay legs even when the main control socket uses TLS; port 36100 accepts those
without permitting a plaintext main HELLO when TLS is configured.

---

# Web Portal & Telemetry HTTP API

All HTTP endpoints disable access logging, enforce per-IP rate limiting (with trusted reverse-proxy CIDR parsing using rightmost untrusted `X-Forwarded-For`), and set strict security headers (`Content-Security-Policy: script-src 'self'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `X-Content-Type-Options: nosniff`).

| Endpoint | Method | Purpose |
|---|---|---|
| `GET /` | GET | Embedded 2-panel folder-tabbed `overed.link` tactical console, Pilot Card / Login, shareable friend links (`?add=<PilotName>`), World War Conquest grid, and Connect/Download tabs. |
| `GET /api/stats` | GET | Server uptime, Independent relay pilot/room counts, optional loopback RPCN online count, and optional embedded World Mode summary. |
| `GET /api/map` | GET | **Strict v1 schema** (for shipped OveredV launchers): coarse 2-degree merged pilot counts (`total_pilots`, `open_rooms`, `in_match`, `regions`). Never add extra top-level keys to v1. |
| `GET /api/map?v=2` | GET | **Strict v2 schema** (for shipped `v0.2.1-beta` launchers): adds `overed_pilots` and `unranked_pilots`. |
| `GET /api/map?v=3` | GET | Extended map feed for `overed.link` adding `independent_pilots` alongside `overed_pilots` and `unranked_pilots`. |
| `GET /api/world/status` | GET | ACVSV World Mode live status (`enabled`, `world_epoch`, `online_pilots`, `registered_pilots`, `teams`, `active_mercenaries`, `active_sessions`, `season`, `hall_of_fame`, `active_bosses`, `upcoming_bosses`, `boss_schedule_mode`, `top_teams`, `conquest`, `announcement`). |
| `GET /api/world/territories` | GET | Live Phase 3 Conquest snapshot (8 retail ACV areas × 3 districts = 24 territory blocks, ownership, durability, contested locks, and recent headlines). |
| `GET /api/world/pubkey` | GET | Read-only PKCS#1 RSA-2048 public key (`BEGIN RSA PUBLIC KEY`, downloaded as `publickey.pem`) for the embedded World Mode Gate (`404` when World Mode is disabled). |
| `GET /api/world/rpcs3-patch` | GET | Clean-room RPCS3 v1.3 Game Patch YAML targeting `BLUS30516 v01.03` with the server's configured `-world-public-host` / `-world-public-port` (`404` when unavailable). |
| `GET /api/client-release` | GET | Cached latest OveredV GitHub release tag & URL (`tag`, `url`; 15m TTL with fallback). |
| `GET /api/pilot?name=<callsign>` | GET | Read-only Pilot Card lookup for shareable friend links (`3..16` `[A-Za-z0-9_-]`, must start with a letter). |
| `GET /api/leaderboards` | GET | Top 20 PSNR leaderboard entries when ranked mode is enabled (`enabled: false` in Independent mode). |
| `/api/rpcn/*` | GET / POST | Optional cookie-authenticated web portal bridging loopback/TLS RPCN accounts (`me`, `login`, `logout`, `register`, `resend-token`, `send-reset`, `reset-password`, `delete`, `friends/add`, `friends/remove`, and password-authenticated `POST /api/rpcn/world/reset-save` to wipe server-side World Mode save state). |

---

# ACVSV World Mode Protocol (`internal/world`)

ACVSV implements Armored Core V (`BLUS30516` v01.03) World Mode in two stages:

1. **TCP Gate (default `:50017`):**
   - Record framing: `[BE16 len]` + 12-byte ACV fragment header + 16-byte Gate envelope (`cmd`, `corrID`, `param`) + body. Server replies use `cmd = 0` with a 16-byte status prefix (`result`, `detail`, `rel_sec`, `ext_len`) outside RSA.
   - `cmd 2`: Client sends RSA-2048 OAEP (SHA-1) `GetServiceStatus` → Server replies RSA-2048 X9.31 `GetServiceStatusResponse{F1: 2}`.
   - `cmd 1`: Client sends OAEP `hdr(8B) || client_challenge(8B)` → Server replies X9.31 `client_challenge(8B) || server_half(8B)` (16-byte AES-128-CWC session key).
   - `cmd 3`: Client sends RPCN-signed ECDSA ticket (`RPCN_CMD_REQUEST_TICKET = 28`, verified via `Config.TicketVerifierWithSession` checking `secp224k1`/NIST DER signature over raw `0x3000` bytes, `UP0700-BLUS30516_00` service ID, expiry/skew bounds, and constant-time 16-byte `sessionKey` cookie binding in `cookie[0:16]`) → Server replies 48-byte UDP Game Server handoff (`sessionID`, `ipv4`, `udp_port`, FSDP window params). Non-loopback listeners refuse to start without cryptographic verification unless `-world-allow-unverified-tickets` is explicitly passed for private LAN/dev use.
2. **UDP Game Server (default `:50018`):**
   - Encrypted with constant-time **AES-128-CWC** ($p = 2^{127}-1$ non-canonical field arithmetic, 12-byte word-reversed CWC-HASH blocks).
   - Inside CWC plaintext: 7-byte FSDP reliable transport header (12-bit mod-4096 inclusive ACK) → 12-byte ACV fragment header → 8-byte RPC envelope (`rpcID`, `corrID`) → compression byte (`0x00` raw or `0x01` zlib, including ACV's `Z_SYNC_FLUSH` quirk on `>= 3072B` uploads) → Protobuf 2.3.0 payload.
   - Supported RPC domains: Core session/profile/ACData/World/Bosses (Phase 1, `1000..1006, 1044, 1131`), Phase 2 Teams/Rosters/Join/Kick/Vote/PBKDF2-protected Passwords/Comments/Emblems/UGC (`1007..1009, 1014..1025, 1036..1042, 1053..1066, 1092, 1104..1105, 1125`), Mercenary Registration/Search/ACData/Messages/Rankings/NPC Mercs (`1099, 1108, 1115..1116, 1121..1122, 1133..1135, 1143, 1161`), Game/Battle/Co-op Matching Sessions (`1011..1013, 1100..1102, 1123..1124, 1132, 1160`) bridged onto OVERED RPCN P2P rooms, Phase 3 Conquest / Territory War (`1010, 1058..1059, 1083..1090, 1096, 1113..1114, 1119..1120, 1128..1130, 1137..1139`), World Mode Shop/Inventory/Used Junk Shop/Garage Themes/Sync/Trade & Weapon Growth (`1026..1035, 1045..1052, 1067..1082, 1094..1095, 1103, 1106..1107, 1117..1118, 1126..1127, 1136, 1140..1142, 1144..1146, 1152..1159, 1162`), and In-Game Server Notices / `@Welcome` Mail & Sub-Quest Rewards (`1091, 1093, 1109..1112`).
3. **Persistence & Automation:**
   - Coalesced background atomic fsync+rename state storage under `<DataDir>/state.json` (with monotonic generation guard and synchronous flush on shutdown) plus binary blobs (`acdata/<id>.bin`, `emblems/<id>.bin`, `team_emblems/<id>.bin`, `ugc/<id>.bin`, `land/<id>.bin`) with `0700`/`0600` permissions and fail-closed startup on corrupt state files.
   - Automated 60-day `00:00:00Z`-aligned seasonal rollover (`SeasonDays`, `AutoResetTerritories` with pre-reset backup, Conquest-ranked `HallOfFame` archive), 4-day Season Finale, and live retail Extra Mission / World Boss schedule (`RPC 1131`, IDs `3000..3004`: Raijin, St. Elmo, Type D No. 5, L.L.L., Exusia — Mon–Fri featured boss aligned to Monday `00:00Z`, all 5 unlocked Sat–Sun UTC and during the 4-day Finale).
