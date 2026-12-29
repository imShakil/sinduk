# <img src="docs/logo.svg" alt="Sinduk logo" width="32" height="32" align="absmiddle" /> sinduk

[![Tests](https://github.com/imShakil/sinduk/actions/workflows/python-app.yml/badge.svg?branch=main)](https://github.com/imShakil/sinduk/actions/workflows/python-app.yml)
[![PyPI version](https://img.shields.io/pypi/v/sinduk.svg)](https://pypi.org/project/sinduk/)
[![PyPI Downloads](https://img.shields.io/pepy/dt/sinduk?style=flat)](https://pepy.tech/projects/sinduk)
[![License](https://img.shields.io/github/license/imShakil/sinduk)](LICENSE)

**sinduk** (*সিন্দুক*, the Bengali word for a treasure chest) keeps passwords, API tokens and SSH logins encrypted on your
own computer, and lets a team share them without trusting the server in between.

- **For yourself:** an encrypted store with a CLI and a local web UI. No account, no server.
- **For a team:** shared vaults with roles. Secrets are encrypted before they leave your computer, and every change is
  signed.
- **For CI and apps:** `sinduk run` hands secrets to a command as environment variables, without writing them to disk.

> [!NOTE]
> **Independent cryptography review pending.** Version 3's cryptographic design has not been independently audited yet,
> so keep a separate copy of anything you cannot afford to lose. See the [changelog](CHANGELOG.md) and the
> [security policy](SECURITY.md).

**Contents:** [Install](#install) · [Quick start](#quick-start) · [Browser extension](#browser-extension) · [Web UI](#web-ui) · [Share with a team](#share-with-a-team) ·
[Run a relay](#run-a-relay) · [Environments, SDK & CI](#environments-sdk--ci) · [Backups and recovery](#backups-and-recovery) ·
[Command reference](#command-reference) · [How it protects your secrets](#how-it-protects-your-secrets) ·
[Upgrading from version 2](#upgrading-from-version-2)

## Install

You need macOS or Linux with Python 3.10 or newer:

```sh
pipx install "sinduk[web]"
sinduk --version
```

`pip install` works the same way (`pip install sinduk` gives the core CLI without web/server extras).

| Extra | Adds |
|---|---|
| `web` | The local web UI, `sinduk web` |
| `server` | The relay and its admin console, `sinduk server` |
| `s3` | Syncing through an S3 bucket |
| `keychain` | `sinduk unlock`, which remembers your master password's key in the OS keychain |
| `all` | Everything above |

## Quick start

```sh
sinduk init                                   # choose a master password (and save your Personal Recovery Key)
sinduk add github alice --generate            # generate a strong password automatically
sinduk add stripe-key sk_test_12345           # a token: label, value
sinduk list --tag prod
sinduk get github --clip                      # copy it; the clipboard is cleared after 30 seconds
sinduk get github --totp                      # compute live RFC 6238 2FA code
sinduk doctor                                 # audit weak, reused, expired, or stale secrets
```

Leave the secret out, as in `sinduk add stripe-key --type token`, and sinduk asks for it, so it stays out of your shell
history. You can also store `note`, `ssh`, and rich metadata (`--folder`, `--tag`, `--uri`, `--expires-in`, `--totp`).

Bring secrets from somewhere else. This only shows what would change until you add `--apply`:

```sh
sinduk import .env
sinduk import export.json --format bitwarden-json --apply
```

It reads `.env` files and exports from 1Password, Bitwarden (JSON/CSV including TOTP & folders), Infisical, Doppler and HashiCorp Vault.

To avoid typing the master password for a while, cache its key in the OS keychain (needs the `keychain` extra):

```sh
sinduk unlock --remember 1h
sinduk lock                                   # forget it again
```

## Browser extension

The [MV3 browser extension](extension/) works on **Chrome, Edge, Brave, and Firefox** through a local Native Messaging host (`sinduk-nm`) so master keys and decrypted secrets stay outside browser storage.

1. Load `extension/` unpacked in Chrome (`chrome://extensions` → Developer mode → Load unpacked) or package a Store zip via `python3 scripts/package_extension.py --target chrome` (see [the Chrome Web Store guide](docs/chrome-web-store.md)).
2. Register the local Native Messaging host:

```sh
sinduk browser install-host --chrome --extension-id <your_extension_id>
# Or for Firefox:
sinduk browser install-host --firefox
```

- **Zero browser key storage:** Keys live strictly in `sinduk-nm` process memory with auto-lock timeout or optional OS keychain cache (`https://mhosen.com/sinduk/privacy.html` / [privacy policy](docs/privacy.html)).
- **Strict domain matching & autofill:** eTLD+1 & exact hostname matching, `https://` → `http://` downgrade protection, `Ctrl/Cmd+Shift+L` shortcut, and optional TOTP auto-copy.
- **Full item CRUD & save detection:** Add/edit/trash passwords, tokens, SSH entries, and notes; opt-in token detection, login submit save prompts (or auto-save with Undo), password/passphrase generator, and automatic background Web UI launch when clicking **Web UI**.

## Web UI

```sh
sinduk web            # opens http://127.0.0.1:58371
sinduk web start      # or keep it running in the background
sinduk web stop
```

It binds strictly to loopback (`127.0.0.1:58371`), locks after inactivity, and supports optional **FIDO2/WebAuthn Passkey** quick-unlock. You can manage passwords (with live 30s TOTP countdowns), API tokens, SSH sessions (with in-browser terminal), secure notes, revision history & soft trash, **Vault Health** checks, **one-time ephemeral Share links** (`sinduk send`), teammates, sync, and **Personal Recovery Key** resets.

## Share with a team

You can do all of this in the web UI too.

**1. Everyone creates an identity** and sends their Sinduk ID to whoever runs the vault. It contains only public keys, so
any channel is fine.

```sh
sinduk team init
sinduk team id --copy
```

**2. One person creates the vault and adds the others.** Compare the safety code it shows with the other person, over a
call for example. If it matches, nobody swapped their ID on the way.

```sh
sinduk team create-vault team-infra
sinduk team add-member team-infra --id sinduk_id_... --role editor
sinduk add --vault team-infra stripe-key sk_test_12345
```

| Role | Can |
|---|---|
| `viewer` | Read secrets |
| `editor` | Also add, change and delete secrets |
| `admin` | Also manage members and rotate the vault's key |

**3. Sync it**, in one of three ways:

| Through | Send | Receive |
|---|---|---|
| A [relay](#run-a-relay) you host | `sinduk sync push team-infra` | `sinduk sync pull team-infra` |
| A shared folder (Dropbox, NAS, Git) | `sinduk sync push team-infra --to ~/Shared` | `sinduk sync pull team-infra --from ~/Shared` |
| An S3 bucket | `sinduk sync push team-infra --s3 s3://bucket` | `sinduk sync pull team-infra --s3 s3://bucket` |

With a relay set up, changes are sent as you make them, and new ones are fetched when you read a vault.

**When someone leaves,** `sinduk team remove-member` rotates the vault's key and lists the secrets they could read. Change
those at their source: nobody can make a person forget what they already saw.

## Run a relay

A relay stores your team's encrypted vaults and decides who may sync them. It cannot read them.

```sh
pip install "sinduk[server]"
sinduk org bootstrap --name "Alice"           # prints the owner's access token once
sinduk server start --daemon                  # listens on 127.0.0.1:58380
```

Put an HTTPS proxy in front so others can reach it; clients refuse plain `http://` to another machine. The
[hosting guide](docs/setup-and-hosting.md) has ready-made setups for systemd, Docker, Caddy and Tailscale, plus backups,
upgrades, and [environment variables](.env.example).

Then open `https://relay.example.com/admin` and sign in with **Sign in with Google** (invite-only OIDC), **Email + Password** (`sinduk login`), or a bearer **Token**. Add teammates and create a setup command or scoped token:

```sh
sinduk sync config set --server https://relay.example.com --token sinduk_tok_...
sinduk login --sso                             # OIDC browser or device-code login
sinduk org token create <principal_id> --ttl 30d --allowed-cidr 10.0.0.0/8
```

Access to the relay and membership of a vault are separate on purpose. The relay admin decides who may *sync* a vault (and can export CSV/JSON audit logs or configure metadata-only webhooks), while only a vault admin can let someone *read* it.

## Environments, SDK & CI

Group vaults by project and environment, resolve `${VAR}` references with `--base-vault` inheritance, scan for leaked secrets, and run commands or Kubernetes sync with secrets in memory:

```sh
sinduk project create app --envs dev,staging,prod
sinduk add --project app --env dev DB_URL postgres://localhost/app
sinduk env diff app dev prod                  # compare environments (or --file .env)
sinduk env template --project app --env dev > .env.example
sinduk run --project app --env dev -- npm start
sinduk run --project app --env dev --watch -- python app.py
sinduk k8s sync --name app-secrets --namespace prod --project app --env prod
sinduk send create --secret api-key --ttl 1h  # one-time encrypted URL (#fragment key)
sinduk scan --staged                          # guard against committing secret values
```

You can also load decrypted secrets in Python apps with the Flask-free SDK (`from sinduk.sdk import load_env`) or export Terraform variables (`sinduk export --format tfvars`).

For CI, create a machine identity that can read a single environment:

```sh
sinduk identity create --machine ci-prod --project app --env prod
sinduk sync push app/prod
```

Store the printed `SINDUK_IDENTITY` as a secret in your CI system. With a relay, also add a **Machine** in the admin
console and store its token. In GitHub Actions:

```yaml
- uses: imShakil/sinduk@v3.2.0
  with:
    identity: ${{ secrets.SINDUK_IDENTITY }}
    server: https://relay.example.com
    token: ${{ secrets.SINDUK_SYNC_TOKEN }}
    project: app
    env: prod
    command: ./deploy.sh
```

## Backups and recovery

```sh
sinduk backup export --output personal.sinduk
sinduk backup export --vault team-infra --output team-infra.sinduk
sinduk backup import --input team-infra.sinduk --vault team-infra
```

Sinduk provides three independent zero-knowledge recovery layers:
- **Personal Store:** Print or back up your offline recovery key (`sinduk recovery personal`) so you can recover and re-key with `sinduk recover` (or **Forgot master password?** in `sinduk web`).
- **Team Vaults:** Add a second admin, or back up offline admin recovery keys with `sinduk recovery create --all` / `sinduk recovery restore --vault team-infra`.
- **Relay Host:** Recover owner access with `sinduk org recover-owner` or reset relay login credentials with `sinduk org set-password`.

Undo a change with `sinduk history LABEL [--vault NAME]`, `sinduk rollback`, or `sinduk trash list|restore|purge`.

## Command reference

Add `--help` to any command for its options. Most secret commands take `--vault NAME`, or `--project NAME --env NAME`.

| Command | What it does |
|---|---|
| `add`, `get`, `list`, `update`, `delete` | Manage passwords (`--totp`), tokens, SSH credentials, and notes |
| `generate`, `doctor`, `scan` | Generate passwords/passphrases, audit vault health, and scan git diffs/files |
| `trash`, `history`, `rollback`, `compact` | Soft-delete recovery and earlier secret revisions |
| `ssh` | Connect with a saved SSH login |
| `import`, `export` | Import/export JSON, CSV, `.env`, `tfvars`, Bitwarden, 1Password, Doppler, or K8s YAML |
| `cc` | Copy piped input to the clipboard |
| `init`, `passwd`, `recover` | Set, change, or recover the local master password |
| `unlock`, `lock` | Cache or clear the master key in the OS keychain |
| `backup` | Encrypted backups |
| `web`, `browser` | Local Web UI (`127.0.0.1:58371`) and browser extension Native Messaging host setup |
| `send` | Zero-knowledge one-time encrypted sharing links (`#fragment` key) |
| `team`, `device`, `recovery` | Identities, vaults, members, key rotation, multi-device linking, and vault recovery |
| `project`, `env`, `run`, `k8s` | Environment inheritance, `diff`/`template`/`clone`, process runner (`--watch`), and K8s sync |
| `identity` | Machine identities for CI |
| `login`, `logout`, `sync`, `server`, `org` | Relay auth (password/`--sso`), sync, self-hosted server, tokens, webhooks, and audit |

## How it protects your secrets

- Your master password never leaves your computer. It is stretched with **Argon2id** to encrypt your personal store (`Fernet`) and device keys (`Ed25519` / `X25519`).
- Each team vault uses **ChaCha20-Poly1305 AEAD** with per-member wrapped keys and Ed25519-signed membership/record bundles. A relay, folder, or S3 bucket only ever stores ciphertext.
- `sinduk send` encrypts locally with **AES-256-GCM** and keeps the key strictly in the URL `#fragment`—never sent to the relay.
- See the [crypto review](docs/CRYPTO_REVIEW.md) and [threat model](docs/phases/README.md#threat-model) for exact guarantees and non-goals. Please report security problems [privately](SECURITY.md).

## Upgrading from version 2

- **Team vaults from 2.1.0 or older cannot be opened.** Before upgrading, run `sinduk backup export --vault NAME` for each
  one. Afterwards run `sinduk team delete-vault NAME`, import the backup, and add the members again.
- Personal secrets carry over.
- Upgrade the relay and all clients together. The [changelog](CHANGELOG.md) lists every breaking change.

sinduk used to be called `pacli`, and the `pacli` command still works.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [developer guide](docs/developer-guidelines.md).

## License

[MIT](LICENSE). Built with ❤️ by [imShakil](https://github.com/imShakil).
