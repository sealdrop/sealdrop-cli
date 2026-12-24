# SealDrop CLI

End-to-end encrypted file transfer from the terminal, fully compatible with [sealdrop.io](https://sealdrop.io). Files and metadata are encrypted locally; the encryption key stays in the URL fragment and is never sent to the server.

Requires Node.js 22 or newer. The published npm package has no runtime dependencies (everything is bundled into `dist/`).

Source code is available at [github.com/sealdrop/sealdrop-cli](https://github.com/sealdrop/sealdrop-cli) under the MIT license.

## Install

```bash
npm install --global @sealdrop/cli
sealdrop --version
```

You can also run it without installing:

```bash
npx --package @sealdrop/cli sealdrop --help
```

### Install without Node.js

Standalone binaries are also published with every release — no Node.js or npm required. Standalone macOS binaries require Apple Silicon; Intel Mac users should install with npm (Node.js 22+).

macOS (Apple Silicon) / Linux:

```bash
curl -fsSL https://sealdrop.io/install-cli.sh | bash
```

Windows (PowerShell 7+):

```powershell
irm https://sealdrop.io/install-cli.ps1 | iex
```

Both scripts download a release binary and a hybrid-signed `cli-manifest.json`, verify the ECDSA and ML-DSA-65 signatures against pinned public keys (also published at [sealdrop.io/cli-manifest-public.pem](https://sealdrop.io/cli-manifest-public.pem) and [sealdrop.io/cli-manifest-pq-public.pem](https://sealdrop.io/cli-manifest-pq-public.pem)), then verify the binary's checksum — and only install if the checks pass. ML-DSA-65 verification uses OpenSSL 3.5+; on older toolchains the installer verifies the classical signature and warns, and `SEALDROP_REQUIRE_PQ=1` makes it fail closed. Neither script uses `sudo`/admin elevation or edits shell config files. Don't want to pipe a script straight into your shell? Fetch and read it first:

```bash
curl -fsSL https://sealdrop.io/install-cli.sh
```

Or skip the script entirely: download a binary and `cli-manifest.json` directly from the [GitHub releases page](https://github.com/sealdrop/sealdrop-cli/releases), verify with `openssl` and `sha256sum`/`shasum`, and place the binary on your `PATH` yourself.

The Windows installer requires PowerShell 7+ (`winget install Microsoft.PowerShell` if you're on the PowerShell 5.1 that ships by default) — it relies on .NET crypto APIs that aren't available in 5.1.

## Send

```bash
sealdrop send ./document.pdf
sealdrop send ./document.pdf --expires 3d --qr
sealdrop send ./document.pdf --access-code --handoff
```

Running `sealdrop send` with no file argument opens an interactive file picker for the current directory (skips `.git`, `node_modules`, and dotfiles). Type to fuzzy-filter, use the arrow keys to move the selection, Enter on a folder to open it or on a file to select it, the `../` entry to go back up, Ctrl+C to cancel. Requires an interactive terminal — scripts and CI should keep passing an explicit path.

Send links use open-once expiry, standard size padding, and include a deletion credential by default. Available expiry values are `open-once`, `1h`, `today`, `3d`, and `7d`; padding levels are `standard`, `enhanced`, and `maximum`.

For passphrase protection, use a hidden prompt or read the secret from a file/stdin instead of placing it in shell history:

```bash
sealdrop send ./document.pdf --passphrase
printf '%s' "$SEALDROP_PASSPHRASE" |
  sealdrop send ./document.pdf --passphrase --passphrase-file -
```

When sealdrop.io has bot protection enabled, the CLI opens a browser for a one-time Turnstile authorization. No persistent API credential is stored. For headless/SSH use, pass `--no-browser` to skip the browser launch, optionally write the URL with `--auth-url-file path`, and make sure a human opens that URL on another device within 5 minutes. `--auth-timeout seconds` changes the wait timeout.

### Direct P2P (WebRTC, no cloud storage)

Send files of any size directly peer-to-peer (CLI ↔ Browser or CLI ↔ CLI) with zero bytes stored in R2:

```bash
sealdrop send ./archive.tar.zst --p2p
sealdrop send ./archive.tar.zst --p2p --qr --handoff
sealdrop download 'https://sealdrop.io/p/<roomId>#key=...' --yes
```

Direct P2P double-encrypts SDP/ICE signaling and 48 KiB DataChannel chunks with AES-256-GCM derived from the `#key=` fragment. Because WebRTC connects peers directly (or through ephemeral 30-minute Cloudflare Realtime TURN relays when configured for strict NATs), it may reveal peer IP addresses—use standard Relay mode if you need IP privacy. Receiving requires `--yes` in non-interactive shells or confirming the IP notice interactively.

## Download and open

Always quote links so the shell preserves the `#key=` fragment:

```bash
sealdrop download 'https://sealdrop.io/s/...#key=...'
sealdrop download 'https://sealdrop.io/p/...#key=...' --yes
sealdrop download 'https://sealdrop.io/s/...#key=...' --output ./received.pdf
sealdrop download 'A7KP2M 482 913 774' --output ./received.pdf
sealdrop open A7KP2M 482 913 774
sealdrop open A7KP2M 482 913 774 --url-only
```

Downloads are streamed to a temporary file, decrypted locally, and renamed only after the encrypted metadata and integrity digest verify successfully. If the sender included an encrypted note, it is printed after download (and included as `note` in `--json` output). `sealdrop open` resolves a 10-minute one-time handoff code and downloads send links automatically, or prints drop/owner/delete links (pass `--url-only` to print a send link without downloading).

## Personal Sealed Inbox

Create a reusable zero-account inbox anyone can upload X-Wing encrypted files to, verify the sender-facing `#fp=` public-key fingerprint, and manage pending files from the terminal:

```bash
# Create an inbox (prints public /to/...#fp=... URL and private owner URL)
sealdrop inbox create --name "Alex"
sealdrop inbox create --name "Team" --pin-file ./pin.txt

# Send a file to someone's inbox (aborts if #fp= or _sealdrop.<domain> DNS TXT mismatches)
sealdrop to 'https://sealdrop.io/to/<id>#fp=...' ./report.pdf --from "Sam" --note "Q4"
sealdrop to @example.com ./report.pdf --from "Sam"
sealdrop to 'https://sealdrop.io/to/<id>#fp=...' ./report.pdf --pin

# Manage as owner (always quote owner URLs so #sk= and #ot= stay intact)
sealdrop inbox list 'https://sealdrop.io/to/<id>/owner#sk=...&ot=...'
sealdrop inbox download 'https://sealdrop.io/to/<id>/owner#sk=...&ot=...' <fileId> --output ./report.pdf
sealdrop inbox pause 'https://sealdrop.io/to/<id>/owner#sk=...&ot=...'
sealdrop inbox resume 'https://sealdrop.io/to/<id>/owner#sk=...&ot=...'
sealdrop inbox burn 'https://sealdrop.io/to/<id>/owner#sk=...&ot=...'
```

`sealdrop to` enforces the same upload authorization flow as `sealdrop send` on production deployments and accepts `--pin` (hidden prompt) or `--pin-file path|-` for PIN-protected inboxes.

## Handoff, status, and deletion

```bash
sealdrop handoff 'SEALDROP_URL' --qr
sealdrop status 'DELETE_URL'
sealdrop delete 'DELETE_URL'
```

`sealdrop status` checks whether a sent file is still active, downloaded, revoked, or expired (and whether encrypted storage has been purged), using only the delete token header. `sealdrop handoff` accepts send (`/s/<id>`), delete (`/s/<id>/delete`), drop (`/r/<dropId>`), owner (`/r/<dropId>/owner`), and Personal Sealed Inbox (`/to/<inboxId>` and `/to/<inboxId>/owner`) URLs. Handoff codes expire after ten minutes and can be consumed once. Delete tokens are read from the URL fragment and sent to the API only in a request header.

## Upgrade

Update the CLI in place:

```bash
sealdrop upgrade
sealdrop upgrade --check
sealdrop upgrade --force
```

Standalone binaries download the matching release asset after verifying the hybrid ECDSA + ML-DSA-65 manifest signature and SHA-256 checksum, then atomically replace themselves. Global npm installs run `npm install --global @sealdrop/cli@<latest>`. `npx` invocations and source checkouts are not self-upgraded; they print the appropriate command instead. `--check` only compares the current version with the latest GitHub release, and `--force` reinstalls even when already current.

## Limits

Inspect active server limits anytime with:

```bash
sealdrop limits
sealdrop limits --server https://drop.example.com --json
```

- On **sealdrop.io** (free tier, no account required): **2 GiB per file**, **10 GiB per day**, **25 uploads per hour**, and **1 Personal Sealed Inbox** (**50 pending files**, **5 GiB** pending storage, **14-day** per-file TTL, auto-pauses after **90 days** inactive). Oversized files fail fast before opening the browser or hashing.
- Need larger transfers on **sealdrop.io**? **SealDrop Plus** on iPhone, iPad, and Mac supports up to **25 GiB per file**, **100 GiB per day**, and **5 Personal Sealed Inboxes** (**250 pending files/inbox**, **50 GiB** pending storage, **30-day** per-file TTL, **180-day** inactivity auto-pause) ([sealdrop.io/apps](https://sealdrop.io/apps)).
- **Self-hosted** deployments support up to the **200 GiB** protocol maximum via `--server` or `SEALDROP_SERVER`.

## SealDrop Plus tokens (accountless CLI)

Activate an Ed25519-signed offline entitlement token (`sdp_v1.<payload>.<sig>`) without creating an account:

```bash
sealdrop plus activate 'sdp_v1.<payload>.<sig>'
sealdrop plus status
sealdrop plus clear
```

Tokens are saved with `0600` permissions at `$XDG_CONFIG_HOME/sealdrop/plus.json` (or `~/.config/sealdrop/plus.json`), or passed ephemerally via `SEALDROP_PLUS_TOKEN`. They are sent only in the `X-SealDrop-Plus-Token` header (or URL fragment `#plus=` during browser authorization).

## Custom servers and automation

Use `--server` or `SEALDROP_SERVER` to target another compatible deployment. `--json` keeps stdout machine-readable; progress and authorization instructions use stderr.

```bash
SEALDROP_SERVER=https://drop.example.com sealdrop send ./archive.tar --json
```

### Headless and CI behavior

- `send <path>` with an explicit path, `download`, `delete`, and `handoff` never require a terminal. Progress bars no-op when stderr is not a TTY.
- Secrets can be supplied with `--passphrase-file path|-` and `--access-code-file path|-`.
- On production deployments with Turnstile enabled, **sending still requires a human to approve the printed URL in a browser**; self-hosted deployments without Turnstile can upload fully unattended. `--no-browser` skips the local browser attempt and auto-detects CI/SSH/headless environments.
- With `--json`, a required authorization emits a single JSON event on stderr:
  `{"event":"authorization_required","url":"...","expiresAt":"...","browserOpened":false}`
- With `--json`, failures emit a JSON error object on stdout instead of human text:
  `{"error":{"code":"integrity_error","message":"...","exitCode":5}}`

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | General runtime error |
| `2` | Usage / invalid arguments |
| `3` | Upload authorization timeout/cancel |
| `4` | Network or API error |
| `5` | Integrity verification failure |

Run `sealdrop help` for the complete command reference.
