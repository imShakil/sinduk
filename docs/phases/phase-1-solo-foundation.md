# Phase 1: Solo foundation

> **Release:** v2.3 · **Size:** M · **Depends on:** [Phase 0](phase-0-security-fixes.md) · **Can run alongside:** [Phase 2](phase-2-signed-protocol.md) · **Progress:** 0 · [← Overview](README.md)

**Goal:** the best single-user experience, independent of the team protocol.

## Design notes

### Key derivation: Argon2id

- Use Argon2id from `cryptography` (≥44) for the master key.
- Store the KDF name and parameters next to the salt, so parameters can be raised later without a format change.
- Migrate automatically: at the next successful PBKDF2 unlock, derive the Argon2id key and re-encrypt the store in one transaction.

### Keychain unlock cache

`--remember <duration>` stores the derived master key in the OS keychain (macOS Keychain, Windows Credential Manager, Secret Service on Linux) for a limited time. Off by default. `sinduk lock` clears it.

### Clipboard auto-clear

`get --clip` clears the clipboard after N seconds (default 30) if it still holds the copied secret.

### Import

| Source | Format |
|---|---|
| `.env` files | `KEY=value`, with quotes and `export` prefixes |
| 1Password | CSV export |
| Bitwarden | CSV and unencrypted JSON export |
| Infisical / Doppler | JSON export |
| HashiCorp Vault | KV JSON (`vault kv get -format=json`) |

Dry run by default: show new, changed and skipped entries, then `--apply`. Imports into a chosen vault (and environment, once [Phase 4](phase-4-environments.md) lands).

### Export

| Target | Notes |
|---|---|
| `.env` | Quoting safe for shells |
| JSON, CSV | Existing formats kept |
| Kubernetes Secret YAML | Values base64-encoded as Kubernetes expects |

Plaintext export rules:

- Ask for confirmation.
- Write files with mode `0600`.
- Refuse to write to stdout when it isn't a terminal, unless `--force`.

### Personal backups

Password-based `backup export/import` stays, with a salt per bundle, clearly separated from team sync. `--password` is not used for team sync.

## Deliverables

- [ ] Argon2id with stored parameters and automatic migration from PBKDF2.
- [ ] Optional OS keychain unlock cache (`--remember`, `sinduk lock`).
- [ ] Clipboard auto-clear for `get --clip`.
- [ ] Import: `.env`, 1Password CSV, Bitwarden CSV/JSON, Infisical/Doppler JSON, Vault KV JSON, with dry run.
- [ ] Export: `.env`, JSON, CSV, Kubernetes Secret YAML, with the plaintext rules above.
- [ ] Personal backup keeps a salt per bundle, separate from team sync.

## Exit criteria

- Round-trip tests for every import and export format.
- An existing v2.1 store unlocks after upgrade and is migrated to Argon2id with no data loss.
- An interrupted migration leaves the store readable with the old password.
