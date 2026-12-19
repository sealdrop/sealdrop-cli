# Changelog

All notable changes to the published CLI are recorded here.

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
