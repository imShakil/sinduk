# Overview & Quick Start

**sinduk** (*সিন্দুক*, Bengali for a treasure chest) is a local-first secrets manager for solo developers and engineering teams. Passwords, API tokens, 2FA TOTP seeds, SSH credentials, and notes stay encrypted on your machine—and when shared with a team, storage never holds keys or plaintext.

## Why Sinduk?

- **Local-first by default:** Personal secrets live in `~/.config/sinduk/sqlite3.db`, protected by an **Argon2id** master key.
- **Cryptographic team vaults:** Shared vaults use **ChaCha20-Poly1305 AEAD** records, **Ed25519** signed membership logs, and **X25519** per-member key wrapping (`Bundle v2`).
- **Four ways to work:** CLI (`sinduk`), Local Web UI (`sinduk web`), MV3 Browser Extension (`extension/` via `sinduk-nm`), and Python SDK (`sinduk.sdk`).
- **Bring your own transport:** Sync encrypted vaults via a self-hosted Relay v2 server (`sinduk server`), a shared folder (NAS/Dropbox/Git), or an S3-compatible bucket.

## 3-Step Quick Start

```sh
# 1. Install CLI + Local Web UI
pipx install "sinduk[web]"

# 2. Initialize master password & save your Personal Recovery Key
sinduk init

# 3. Store & retrieve secrets
sinduk add github alice --generate --totp JBSWY3DPEHPK3PXP
sinduk get github --clip
sinduk get github --totp
```

::: tip Avoid shell history leaks
Omit the secret value when adding (`sinduk add stripe-key --type token`) and `sinduk` prompts securely without echo.
:::

## Next Steps

- [Installation & Optional Extras](./installation.md)
- [Secrets, TOTP & Vault Health](./secrets-and-totp.md)
- [Projects, EnvOps & CI/CD](./environments-and-ci.md)
- [Team Vaults & Roles](./team-vaults.md)
- [Setup & Self-Hosted Relay Guide](../setup-and-hosting.md)
