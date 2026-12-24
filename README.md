# 🔐 sinduk - Secrets Management CLI & Team Vaults

___

[![Build Status](https://github.com/imshakil/sinduk/actions/workflows/release.yml/badge.svg)](https://github.com/imshakil/sinduk/actions)
[![PyPI version](https://img.shields.io/pypi/v/sinduk.svg)](https://pypi.org/project/sinduk/)
[![PyPI Downloads](https://img.shields.io/pepy/dt/sinduk?style=flat)](https://pepy.tech/projects/sinduk)
[![Python Versions](https://img.shields.io/pypi/pyversions/sinduk.svg)](https://pypi.org/project/sinduk/)
[![License](https://img.shields.io/github/license/imshakil/sinduk)](LICENSE)
[![security:bandit](https://img.shields.io/badge/security-bandit-yellow.svg)](https://github.com/imShakil/sinduk)

**sinduk** (*সিন্দুক* — the traditional Bengali word for a secure treasure chest or heirloom vault) is a secure, local-first secrets manager and team vault system designed for developers and DevOps teams. Store, retrieve, sync, and share passwords, API tokens, and SSH credentials with strong cryptography, master password verification, and role-based permissions.

> [!IMPORTANT]
> **Version 3 is in beta.** Its cryptographic design has not been independently reviewed yet, so keep a separate copy of anything you cannot afford to lose. See the [changelog](CHANGELOG.md) and the [security policy](SECURITY.md).

> [!NOTE]
> Formerly known as `pacli` (`pacli-tool`). The `pacli` command remains supported as an alias for seamless backward compatibility with existing workflows and automations.

> [!WARNING]
> **Vaults from v2.1.0 or earlier are not supported.** This version reads only signed, end-to-end encrypted v2 vaults, and the relay serves only `/api/v2`. To keep the secrets of an old team vault, run `sinduk backup export` with the old version, delete the vault, then `sinduk backup import` with this one and add its members again. Personal secrets are not affected.

---

## 🌟 Key Features

- 🔒 **Local-First Encryption**: Your master password is stretched with Argon2id, and secrets are encrypted at rest before they are stored.
- 👥 **Team Vaults & RBAC**: Create isolated team vaults (`dev-infra`, `prod-keys`) with granular roles (`viewer`, `editor`, `admin`) enforced by signatures that every client checks.
- 🔄 **Multi-Target Vault Sync**: Push and pull encrypted vault bundles across team members using a shared directory (Dropbox, Google Drive, NAS, Git) or via the built-in self-hosted server.
- 🖥️ **Self-Hosted Relay Server**: Run your own team sync server (`sinduk server start`) with an admin console, per-person access and an audit log. It cannot read your secrets (see the [threat model](docs/phases/README.md#threat-model)).
- 📦 **Encrypted Backups**: Export and import full encrypted vault backups with master password protection.
- 💻 **Modern Web UI**: Interactive browser dashboard (`sinduk web`) featuring a Vault Switcher, Secrets CRUD, Team Member Management, Audit Log Viewer, and an in-browser SSH Terminal.
- 🔑 **SSH Key Management**: Store and auto-connect to SSH servers using credentials or key files.
- 📋 **Clipboard & Pipeline Integration**: Copy secrets directly to clipboard (`--clip`) or pipe command outputs (`sinduk cc`).
- 🔗 **LinklyHQ URL Shortening**: Built-in shortlink generator with click tracking.

---

## 🚀 Installation

### Recommended: pipx (isolated environment)
```sh
pip install pipx
pipx ensurepath
pipx install "sinduk[web]"
```

This installs the latest stable release. To try the version 3 beta: `pipx install "sinduk[web]==3.0.0b1"`. macOS and Linux with Python 3.10 or newer are supported.

| Extra | Adds |
|---|---|
| `web` | The local web UI, `sinduk web` |
| `server` | The relay and its admin console, `sinduk server` |
| `s3` | Sync through S3 |
| `keychain` | `--remember`, which keeps vaults unlocked through the OS keychain |

### Standard pip
```sh
pip install "sinduk[web]"
```

### Install from source
```sh
git clone https://github.com/imshakil/sinduk.git
cd sinduk
pip install -e ".[all]"
```

Verify installation:
```sh
sinduk version
sinduk --help
```

> 📖 **Full Setup & Hosting Guide:** See [docs/setup-and-hosting.md](docs/setup-and-hosting.md) for VPS/cloud deployment, Relay Admin Console (`/admin`), team onboarding, Local Web UI (`sinduk web`), offboarding runbooks, and CI/CD setup.

---

## 📖 Command Reference

| Command / Group | Description |
|---|---|
| `init` | (Optional) Explicitly set or reset the master password |
| `add` | Add a secret (auto-detects token/password/ssh, or `--type`) with optional `--vault` |
| `get` | Retrieve secrets by label or ID (`--clip` to copy) |
| `list` | List all saved secrets (supports `--vault`) |
| `update` | Update a secret by label or ID |
| `delete` | Delete a secret by label or ID (`-y` to skip confirmation prompt) |
| `passwd` | Change the master password without losing secrets (re-encrypts store) |
| `team` | 👥 Team vault management (create vaults, add members, audit log) |
| `sync` | 🔄 Sync encrypted vaults with a team relay server or shared directory |
| `server` | 🖥️ Start, stop, and manage the self-hosted zero-knowledge sync server |
| `backup` | 📦 Encrypted backup — export and import secrets across devices |
| `web` | 🌐 Launch and manage the local Web UI dashboard |
| `ssh` | 🔑 Connect to SSH server using saved credentials |
| `export` | Export secrets to JSON or CSV format |
| `short` | Shorten URLs via LinklyHQ |
| `cc` | 📋 Copy stdin / pipeline output to clipboard |
| `version` | Show sinduk version and project details |

---

## 👥 Team Vaults & Collaboration

### 1. Initialize Your Team Identity
Each team member initializes their identity once:
```sh
sinduk team init
# Enter display name: Alice
# ✅ Identity set!
```

To share your public identity with a vault admin:
```sh
sinduk team id --copy
# sinduk_id_...
```

### 2. Create a Team Vault
```sh
sinduk team create-vault dev-infra -d "Backend infrastructure & database credentials"
```

### 3. Add Teammates to the Vault
Add members using the `sinduk_id_...` they share with you, and compare the safety code it prints with them:
```sh
# Add Bob as an editor
sinduk team add-member dev-infra --id <bob_sinduk_id> --role editor

# Add Charlie as a read-only viewer
sinduk team add-member dev-infra --id <charlie_sinduk_id> --role viewer
```

Available roles:
- `viewer`: Read secrets in the vault
- `editor`: Read, add, update, and delete secrets
- `admin`: Full control (manage members, roles, audit log, delete vault)

### 4. Working with Secrets in Team Vaults
Simply pass `--vault <name>` or `-v <name>` to any secret command:
```sh
# Add a secret to the team vault (using --type or auto-detection)
sinduk add --vault dev-infra --type password postgres_db postgres db_pass_secret
sinduk add --vault dev-infra --type token stripe_key sk_test_12345

# List secrets in the team vault
sinduk list --vault dev-infra

# Retrieve a secret from the vault
sinduk get --vault dev-infra postgres_db --clip

# View immutable audit log of actions taken in the vault
sinduk team audit-log dev-infra
```

---

## 🔄 Syncing Vaults Across the Team

Sinduk offers seamless zero-knowledge synchronization across team members with **automatic background push**, live server verification, and offline directory fallback.

### Option A: Self-Hosted Zero-Knowledge Relay Server (Recommended)

#### 1. Start the Sync Server (DevOps / Admin)
Run it on any Linux server. It listens on `127.0.0.1` only; put an HTTPS proxy in front so others can reach it
(a [five-minute setup](docs/setup-and-hosting.md) covers systemd, Docker, Caddy and Tailscale).
```sh
pip install "sinduk[server]"

# Create the org owner (prints their access token once)
sinduk org bootstrap --name "Alice"
sinduk server start --daemon
```
Then open `https://relay.example.com/admin`, connect with that token and choose **Add**. Enter the person's name and the
vaults they may sync, and you get a command to send them.

#### 2. Configure Team Members
Each person runs the command they were sent. Sinduk checks the server and the token before saving:
```sh
sinduk sync config set --server https://relay.example.com --token sinduk_tok_...
```
To read the secrets, they also need to be a member of the vault: see [Add Teammates](#3-add-teammates-to-the-vault).

*(Tip: Use `--force` to save configuration offline without live network checks).*

#### 3. Automatic Background Sync ⚡
Once configured, **all team vault changes are pushed automatically** whenever you modify secrets or membership:
- `sinduk add --vault dev-infra ...` ➡️ *Auto-pushed to server*
- `sinduk update --vault dev-infra ...` ➡️ *Auto-pushed to server*
- `sinduk delete --vault dev-infra ...` ➡️ *Auto-pushed to server*
- `sinduk team add-member dev-infra ...` ➡️ *Auto-pushed to server*

#### 4. Manual Push, Pull, and Status
You can also manually synchronize or check remote vault versions at any time. Sync moves only
signed **Bundle v2** files, whose secrets are encrypted under the vault key: the relay (and anyone
holding a token) cannot read them.
```sh
# Push local vault updates to the server
sinduk sync push dev-infra

# Check status of remote vault vs local vault
sinduk sync status dev-infra

# Pull and merge latest changes from the server
sinduk sync pull dev-infra
```

#### 5. Web UI Sync Controls 🌐
When using the browser dashboard (`sinduk web`):
- Follow the checklist on the home screen, or choose **Sync** in the top bar to set the server and token.
- Open a vault and choose **Sync** to get your team's changes and send yours.

---

### Option B: Offline / Shared Directory or S3 Sync (No Server)

Sync the same signed bundles (`<vault>.sinduk2`) through **Dropbox, Google Drive, NAS, Git, or S3**:
```sh
# Push the signed bundle to a shared directory (or --s3 s3://bucket/prefix, needs the [s3] extra)
sinduk sync push dev-infra --to ~/Dropbox/TeamSecrets/

# Pull, verify and merge from the shared directory
sinduk sync pull dev-infra --from ~/Dropbox/TeamSecrets/
```

---

## 📦 Encrypted Backups

Export and import encrypted backup archives of personal or team vaults:
```sh
# Backup personal store
sinduk backup export --output ~/sinduk_backup.sinduk

# Backup a specific team vault
sinduk backup export --vault dev-infra --output ~/dev_infra_backup.sinduk

# Restore backup
sinduk backup import --input ~/dev_infra_backup.sinduk --vault dev-infra
```

---

## 🌐 Web UI

Launch the modern browser-based UI:
```sh
# Start and open in default browser
sinduk web

# Start in background mode (daemon)
sinduk web start

# Check status / Stop
sinduk web status
sinduk web stop
```

---

## 💡 Pro Tips

### Session-based Master Password
Avoid typing your master password repeatedly by exporting it in your current terminal session:
```sh
export SINDUK_MASTER_PASSWORD="your-master-password"
```

### Pipeline & Clipboard Tools
```sh
# Copy SSH public key to clipboard
cat ~/.ssh/id_rsa.pub | sinduk cc

# Copy command output
terraform output -json | sinduk cc
```

---

## 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as described in [SECURITY.md](SECURITY.md).

---

## 📄 License

Distributed under the [MIT License](LICENSE). Built with ❤️ by [imShakil](https://github.com/imShakil).
