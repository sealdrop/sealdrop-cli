# Changelog

All notable changes to the published CLI are recorded here.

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
