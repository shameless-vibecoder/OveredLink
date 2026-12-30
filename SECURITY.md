# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub Issues or Discussions for suspected security vulnerabilities.

Use **GitHub Private Vulnerability Reporting** to submit an encrypted, private report directly to the maintainers:

- **OveredLink (Server, Relay, World Mode, Regulation CDN, Web Portal, RPCN Patches):**
  <https://github.com/shameless-vibecoder/OveredLink/security/advisories/new>
- **OveredV (Native PC Client, Recompiled Runtime, Self-Updater):**
  <https://github.com/shameless-vibecoder/OveredV/security/advisories/new>

Include in your report:
1. Affected component(s) and commit SHA or release version.
2. Minimal, reproducible proof-of-concept steps or packet capture (verified against a local `./overedlink serve` or `scripts/full-stack.sh up` instance).
3. Impact assessment (authentication bypass, remote crash/DoS, path traversal, arbitrary file access, cross-site scripting, or key exposure).

## Live Service Testing Rules (`overed.link` / `v.overed.link` / `vd.overed.link`)

- **Do not** run fuzzers, load floods, exploit payloads, or denial-of-service tests against the public `overed.link`, `v.overed.link`, or `vd.overed.link` services where live players and persistent season state reside.
- Because `OveredLink` is 100% open source with zero external Go dependencies, spin up an isolated local instance (`./overedlink serve` or `scripts/full-stack.sh up`) to validate any finding end-to-end.

## Supported Versions

| Component | Supported Version | Status |
|---|---|---|
| `OveredLink` server & web portal | Latest `main` / deployed `overed.link` build | Supported |
| `OveredLink` `rpcn-patches/` | Pinned `RipleyTom/rpcn` commit + patch set on `main` | Supported |
| `OveredV` crossplay client protocol | Latest release (`N`) and immediate predecessor (`N-1`) | Supported |
| Older snapshots / unpatched forks | `< N-1` | Unsupported |

## Scope

### In Scope
- `psnr` Independent Relay & `OVRL` v1 ticket-authenticated UDP relay (`:36100/tcp`, `:36100/udp`)
- ACV World Server (`:50017/tcp` Gate, `:50018/udp` FSDP v1 Game) & RPCN ECDSA ticket verification
- ACVD Verdict War World Server (`:50011/tcp` Login+Auth, `:50012/udp` 40-bit FSDP v2 Game) & RSA-2048 X9.31 / AES-128-CBC / HMAC-SHA1 Regulation CDN (`/regulation/*`)
- Web Portal & HTTP JSON APIs (`web/`, `internal/psnr/http.go`)
- Local Admin API (`admin.sock` / loopback Bearer token) & `backup` archive verification (`internal/backup/`)
- `mailbridge` localhost ESMTP-to-Resend bridge & `rpcn-patches/`

### Out of Scope
- Known architectural limitations of retail *Armored Core V* (`01.03`) / *Verdict Day* (`01.02`) peer-to-peer Free Battle packets between consenting room peers where no server trust boundary is crossed
- Stock RPCS3 direct P2P IP visibility inherent to standard PSN/RPCN UDP `3658` hole-punching (use OveredV Independent Relay or `OVRL` relay mode when IP privacy is required)
- Third-party community servers running modified or outdated builds

## Coordinated Disclosure Timeline

- **Initial acknowledgement:** Target within **72 hours** of private advisory submission.
- **Triage & fix:** Critical server-side authentication, RCE, path-traversal, or crash issues are prioritized for immediate hotfix deployment to `overed.link` and `main`.
- **Advisory publication:** Published via GitHub Security Advisories once the fix is live on `overed.link` (and, when client changes are required, after a patched `OveredV` release is published).
