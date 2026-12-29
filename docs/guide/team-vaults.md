# Team Vaults, Roles & Sync Transports

Sinduk team vaults let teams collaborate without trusting storage servers, shared folders, or S3 buckets.

## 1. Initialize Identity & Create a Vault

```sh
sinduk team init
sinduk team id --copy     # share public sinduk_id_... with vault admin
```

Create a vault and inspect members / safety codes:

```sh
sinduk team create-vault eng/prod
sinduk team add-member eng/prod --id sinduk_id_... --role editor
sinduk team vault-info eng/prod
```

## 2. Vault Roles (Client-Enforced by Ed25519 Signatures)

| Role | Read & Decrypt | Create / Update / Delete Records | Push Bundles | Manage Members, Devices & Rotate Keys |
|---|---|---|---|---|
| `viewer` | Yes | No | No | No |
| `editor` | Yes | Yes | Yes | No |
| `admin` | Yes | Yes | Yes | Yes |

## 3. Sync Transports

All transports exchange the exact same signed, encrypted **Bundle v2** (`SINDUK\x02`):

```sh
# Self-hosted Relay v2
sinduk login --server https://relay.example.com --sso
sinduk sync push eng/prod
sinduk sync pull eng/prod

# Shared Folder (Dropbox / Syncthing / NAS / Git)
sinduk sync push eng/prod --to ~/Shared/sinduk
sinduk sync pull eng/prod --from ~/Shared/sinduk

# S3 / R2 / MinIO (requires sinduk[s3])
sinduk sync push eng/prod --s3 s3://my-vault-bucket/
sinduk sync pull eng/prod --s3 s3://my-vault-bucket/
```

## 4. Rotating Keys & Request Inbox

When removing a member (`sinduk team remove-member eng/prod <user_id>`) or rotating manually (`sinduk team rotate-key eng/prod`), Sinduk generates a fresh 256-bit ChaCha20-Poly1305 vault key (`key_epoch + 1`) and re-wraps it only for remaining active devices.

In the Local Web UI (`sinduk web`), org requests show up inside the vault **Request Inbox** so a vault admin can verify the safety code and click **Approve & Sign**.

See the [Setup & Hosting Guide](../setup-and-hosting.md) and [Signed Protocol Design](../phases/phase-2-signed-protocol.md) for deeper architecture details.
