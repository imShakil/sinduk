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

**Contents:** [Install](#install) · [Quick start](#quick-start) · [Web UI](#web-ui) · [Share with a team](#share-with-a-team) ·
[Run a relay](#run-a-relay) · [Environments and CI](#environments-and-ci) · [Backups and recovery](#backups-and-recovery) ·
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
sinduk init                                   # choose a master password
sinduk add github alice my-password           # a password: label, username, password
sinduk add stripe-key sk_test_12345           # a token: label, value
sinduk list
sinduk get github --clip                      # copy it; the clipboard is cleared after 30 seconds
```

Leave the secret out, as in `sinduk add stripe-key --type token`, and sinduk asks for it, so it stays out of your shell
history.

Bring secrets from somewhere else. This only shows what would change until you add `--apply`:

```sh
sinduk import .env
sinduk import export.csv --format bitwarden-csv --apply
```

It reads `.env` files and exports from 1Password, Bitwarden, Infisical, Doppler and HashiCorp Vault.

To avoid typing the master password for a while, cache its key in the OS keychain (needs the `keychain` extra):

```sh
sinduk unlock --remember 1h
sinduk lock                                   # forget it again
```

## Web UI

```sh
sinduk web            # opens http://127.0.0.1:58371
sinduk web start      # or keep it running in the background
sinduk web stop
```

It only listens on your own computer, and locks itself after 15 minutes without use. You can manage secrets and vaults,
add teammates, sync, make backups and open SSH sessions. A checklist on the home screen walks you through sharing your
first vault.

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

Then open `https://relay.example.com/admin`, sign in with the owner's token and choose **Add**. Enter a person's name and
the vaults they may sync, and the console gives you a command to send them:

```sh
sinduk sync config set --server https://relay.example.com --token sinduk_tok_...
```

Access to the relay and membership of a vault are separate on purpose. The relay admin decides who may *sync* a vault, and
only a vault admin can let someone *read* it.

## Environments and CI

Group vaults by project and environment, and run a command with one environment's secrets:

```sh
sinduk project create app --envs dev,staging,prod
sinduk add --project app --env dev DB_URL postgres://localhost/app
sinduk env diff app dev prod                  # which labels are missing where
sinduk run --project app --env dev -- npm start
```

For CI, create a machine identity that can read a single environment:

```sh
sinduk identity create --machine ci-prod --project app --env prod
sinduk sync push app/prod
```

Store the printed `SINDUK_IDENTITY` as a secret in your CI system. With a relay, also add a **Machine** in the admin
console and store its token. In GitHub Actions:

```yaml
- uses: imShakil/sinduk@v3.0.1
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

> [!WARNING]
> Nobody can reset your master password, and a vault with a single admin is lost along with that admin. Add a second admin,
> or create a recovery key and keep it offline: `sinduk recovery create --vault team-infra`.

Undo a change to a vault secret with `sinduk history LABEL --vault NAME` and `sinduk rollback LABEL --vault NAME --rev N`.

## Command reference

Add `--help` to any command for its options. Most secret commands take `--vault NAME`, or `--project NAME --env NAME`.

| Command | What it does |
|---|---|
| `add`, `get`, `list`, `update`, `delete` | Manage secrets |
| `ssh` | Connect with a saved SSH login |
| `import`, `export` | Move secrets in, or out as JSON, CSV, `.env` or a Kubernetes Secret. Exports are not encrypted. |
| `cc` | Copy piped input to the clipboard |
| `init`, `passwd` | Set or change the master password |
| `unlock`, `lock` | Remember the master password's key in the OS keychain, or forget it |
| `backup` | Encrypted backups |
| `web` | The local web UI |
| `team` | Your identity, vaults, members, invites, key rotation and the audit log |
| `project`, `env` | Vaults per environment, and the differences between them |
| `run` | Run a command with secrets in its environment |
| `identity` | Machine identities for CI |
| `history`, `rollback`, `compact` | A vault secret's earlier versions |
| `device` | Link another computer to your account, or revoke a lost one |
| `recovery` | Offline recovery keys |
| `sync` | Push, pull and check vaults; set the relay |
| `server`, `org` | Run a relay, and manage its people and access |

## How it protects your secrets

- Your master password never leaves your computer. It is stretched with Argon2id to encrypt your personal secrets.
- Each vault has its own key, wrapped separately for every member's public key. A relay, folder or bucket only ever holds
  encrypted data.
- Every change is signed, and every client checks the signatures. A server cannot add a member, change a role, forge a
  secret or bring back an old version unnoticed.

A relay can still see vault names, sizes and who synced when. The [threat model](docs/phases/README.md#threat-model) says
exactly what is and is not protected. Please report security problems [privately](SECURITY.md).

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
