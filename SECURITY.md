# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| Latest published `@sealdrop/cli` (npm & standalone release binaries) | Yes |
| Older versions | No |

## Reporting a Vulnerability

**Do not open a public issue or pull request for a suspected security vulnerability.**

Please report vulnerabilities confidentially using either:

1. **GitHub Private Vulnerability Reporting (preferred):** [Submit a private advisory](https://github.com/sealdrop/sealdrop-cli/security/advisories/new)
2. **Email:** [security@sealdrop.io](mailto:security@sealdrop.io) (see [`security.txt`](https://sealdrop.io/.well-known/security.txt))

### What to Include

- Affected command, `@sealdrop/cli` version, Node.js version (or standalone binary platform), and OS
- Clear reproduction steps or a minimal proof of concept
- Expected security impact and any suggested mitigation

**Secret hygiene:** Never include real encryption keys, live URL fragments (`#key=`, `#sk=`, `#ot=`, `#fp=`), active drop or inbox owner links, `sdp_v1` Plus tokens, or files belonging to another person. Reproduce with dummy test data.

## Response & Disclosure

- We aim to acknowledge complete reports within **3 business days** and coordinate a fix and disclosure timeline once confirmed.
- SealDrop does not currently operate a paid bug bounty program.
- Good-faith security research following this policy and respecting user data will not face legal action from SealDrop.

## Scope

- **In scope:** Local cryptography (`packages/crypto`, AES-256-GCM `stream-v1`, hybrid `X-Wing` / legacy `P-256`), Direct P2P WebRTC (`--p2p`) encryption and consent gates, path-traversal or unsafe file handling on download, self-upgrade (`sealdrop upgrade`) signature verification against hybrid ECDSA + ML-DSA-65 `cli-manifest.json`, and shell/argument injection.
- **Out of scope:** Volumetric DoS/DDoS against `sealdrop.io`, social engineering, physical access, and vulnerabilities in third-party services outside SealDrop's control.

## Security Model

See the full protocol, trust assumptions, and release signature verification keys at [sealdrop.io/security](https://sealdrop.io/security).
