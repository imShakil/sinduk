# CLI Command Reference

Run `sinduk <command> --help` for full option details. Most secret commands accept `--vault NAME` or `--project NAME --env NAME`. Pass `--remember 1h` before any command to cache the master key in the OS keychain (`sinduk[keychain]`).

## Personal Secrets & Health

| Command | Purpose |
|---|---|
| `sinduk init` | Initialize local store, master password, and Personal Recovery Key |
| `sinduk passwd` | Change master password and atomically re-key stored data |
| `sinduk recover` | Reset forgotten master password offline with `sinduk_prec_...` |
| `sinduk unlock` / `sinduk lock` | Cache or clear derived master key in OS keychain |
| `sinduk add [LABEL]` | Store `password`, `token`, `ssh`, or `note` (`--generate`, `--totp`, `--folder`, `--tag`, `--uri`, `--expires-in`) |
| `sinduk get [LABEL]` | Retrieve secret (`--clip`, `--totp`, `--id`) |
| `sinduk list` | List secrets (`--vault`, `--project/--env`, `--folder`, `--tag`) |
| `sinduk update [LABEL]` | Update secret value or metadata |
| `sinduk delete [LABEL]` | Soft-delete in Personal Store or tombstone in Team Vault |
| `sinduk generate` | Generate strong random passwords or `--passphrase` Diceware phrases |
| `sinduk doctor` | Audit weak, reused, expired, or stale secrets (`--hibp`, `--json`) |
| `sinduk trash list\|restore\|purge` | Manage soft-deleted Personal Store items |
| `sinduk history` / `rollback` | View and restore previous revisions |
| `sinduk scan` | Scan files or `--staged` git diff for leaked secrets |
| `sinduk ssh [LABEL]` | Open SSH session using stored credentials |
| `sinduk import` / `export` | Multi-format import (`.env`, Bitwarden, 1Password, Infisical, Doppler, Vault) and export (`json`, `csv`, `env`, `k8s-yaml`, `tfvars`) |
| `sinduk backup export\|import` | Create or restore encrypted `.sinduk` backup archives |
| `sinduk cc` | Copy stdin text to clipboard |

## Projects, EnvOps & CI/CD

| Command | Purpose |
|---|---|
| `sinduk project create\|list` | Create and list isolated `<project>/<env>` vault groups |
| `sinduk env list\|diff\|template\|clone` | List envs, compare keys safely, write `.env.example`, or clone across envs |
| `sinduk run [FLAGS] -- CMD` | Inject layered secrets in memory (`--base-vault`, `--fallback-env`, `--clean-env`, `--watch`) |
| `sinduk k8s sync` | Sync vault secrets directly to Kubernetes `Secret` over stdin |
| `sinduk identity create` | Generate CI machine identity (`SINDUK_IDENTITY`) scoped to a vault |
| `sinduk send create\|receive\|delete` | Ephemeral AES-256-GCM share links with `#fragment` key |

## Teams, Devices & Recovery

| Command | Purpose |
|---|---|
| `sinduk team init\|whoami\|id` | Create or inspect local Ed25519/X25519 identity & safety code |
| `sinduk team create-vault\|list-vaults\|vault-info\|delete-vault` | Manage local team vault lifecycle |
| `sinduk team add-member\|remove-member\|set-role\|rotate-key` | Signed membership & epoch rotation |
| `sinduk team audit-log\|requests\|approve` | Inspect signed audit events and approve inbox requests |
| `sinduk device link\|list\|revoke` | Multi-device pairing codes and revocation |
| `sinduk recovery personal\|create\|restore` | Offline personal and vault admin recovery keys |

## Web UI, Browser Extension & Relay Server

| Command | Purpose |
|---|---|
| `sinduk web [start\|stop\|status\|serve]` | Run or manage the Local Web UI (`127.0.0.1:58371`) |
| `sinduk browser install-host\|uninstall-host\|status` | Configure Chrome/Firefox Native Messaging host (`sinduk-nm`) |
| `sinduk join "<invite link>"` | Accept an invite: set up this computer, connect it, and request your vaults |
| `sinduk login [--sso]` / `logout` | Authenticate to Relay v2 via password or OIDC SSO |
| `sinduk sync config\|push\|pull\|status` | Sync encrypted Bundle v2 with Relay, Shared Folder, or `--s3` |
| `sinduk server start\|stop\|status\|token` | Run self-hosted Relay v2 (`sinduk-server`) |
| `sinduk org ...` | Manage relay principals, passwords, emails, roles, ACLs, tokens, GitHub Actions sign-in, webhooks, audit export, and offboarding |
