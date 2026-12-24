# Changelog

All notable changes to the published CLI are recorded here.

## 0.5.0 — 2026-12-24

- Added Personal Sealed Inbox management (`sealdrop inbox create|list|download|pause|resume|burn`) with X-Wing encryption, pause/resume/burn controls, and DNS TXT `_sealdrop.<domain>` setup hints.
- Added `sealdrop to <inbox-url|@domain>` for sending files directly into any Personal Sealed Inbox or custom-domain `@domain` address with full 32-byte SHA-256 base64url (43-char) public-key fingerprint verification.

## 0.4.3 — 2026-12-23

- Fixed a Direct P2P outbound signaling race where concurrent async ICE candidate encryptions could transmit out of sequence and trigger `replayed signaling message` errors on the peer.

## 0.4.2 — 2026-12-23

- Added Direct P2P network-handoff resilience across Wi-Fi / 5G and IP changes: keeps the signaling WebSocket alive with 25s ping/pong and authenticated reconnect (`reconnect_token` / `host_token`), attempts ICE restart first, and falls back to chunk-level resume (`pc_reset` with generation guard, fresh `baseIv`, epoch control sequences, and zero double-hashing) while preserving the Windows flush-before-ack fix.
- Updated bundled `@sealdrop/shared` `zod` dependency to `^4.6.7` to address the constrained-collection memory exhaustion advisory.

## 0.4.1 — 2026-12-23

- Fixed a Direct P2P shutdown race on Windows where the sender closing the DataChannel immediately upon `ack` could beat the receiver's final file flush/rename (`downloadP2PFile` now durably flushes and atomically renames before sending `ack`).
- Guarded POSIX `0600` file-mode test assertion for Windows compatibility so standalone Windows x64/arm64 SEA releases build cleanly.

## 0.4.0 — 2026-12-23

- Added Direct P2P transfers (`sealdrop send <file> --p2p [--qr] [--handoff]` and `sealdrop download '<p2p-url>' --yes`) using pure-TypeScript WebRTC (`werift`, zero native addons) for CLI ↔ Browser and CLI ↔ CLI transfers with 48 KiB double-encrypted chunks, ephemeral Cloudflare Realtime TURN / STUN support, mandatory IP-disclosure consent gate, path-traversal protection, and streaming chained SHA-256 verification.
- Added accountless SealDrop Plus token support (`sealdrop plus activate|status|clear`, `SEALDROP_PLUS_TOKEN`, `0600` config storage) forwarding `X-SealDrop-Plus-Token` on Relay and Direct P2P requests.
- Added zero-knowledge burn confirmation details to `sealdrop status`.
- Fixed 64-bit `deriveChunkIv` interoperability with Apple CryptoKit (big-endian `BigInt` with single-retry legacy fallback).

## 0.3.0 — 2026-12-23

- Added `sealdrop limits [--server URL] [--json]` to inspect active server upload limits (falls back cleanly to the 200 GiB protocol maximum on older servers).
- `sealdrop send` now fails fast against `/api/cli/config` (`max_file_size_bytes`) before opening the browser or hashing oversized files.
- Parsed structured Worker `413` (`file_too_large_free_tier`), `429` (`rate_limit_exceeded` with `Retry-After` wait time), and `503` (`storage_capacity_reached`) errors with actionable messages, and stopped retrying quota-exhausted `429` responses.
- Documented `sealdrop.io` free limits (2 GiB/file, 10 GiB/day, 25/hr), SealDrop Plus (25 GiB/file, 100 GiB/day), and self-hosted 200 GiB limits in README.

## 0.2.0 — 2026-12-19

- Added headless-friendly upload authorization flags: `--no-browser`, `--auth-timeout`, and `--auth-url-file`.
- With `--json`, authorization requirements emit a structured `authorization_required` event on stderr.
- Added structured JSON errors on stdout and distinct exit codes for usage, authorization, network/API, and integrity failures.
- Added `sealdrop upgrade [--check] [--force]` to self-update standalone binaries (hybrid-signature verified) and globally installed npm packages.
- Release manifests are hybrid-signed with ECDSA + ML-DSA-65.
- Removed runtime npm dependencies: replaced `qrcode` with zero-dependency `uqr`, `prompts` with a built-in TTY picker, and bundle everything into `dist/`.

## 0.1.2 — 2026-06-21

- Published the MIT-licensed CLI source repository.
- Added canonical repository and issue-tracker metadata to the npm package.
- Added verified CI and trusted npm publishing configuration for future releases.
