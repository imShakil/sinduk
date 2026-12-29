# Import, Export & Encrypted Backups

Bring secrets from other managers safely or back up vaults as encrypted `.sinduk` archives.

## Importing Secrets (`sinduk import`)

All imports default to **dry-run** so you can inspect New, Changed, and Skipped counts before writing (`--apply`):

```sh
sinduk import .env
sinduk import bitwarden-export.json --format bitwarden-json --apply
sinduk import secrets.csv --vault app/prod --apply
```

Supported formats (`--format`):
- `auto` (detects `.env`, JSON, or CSV structure)
- `.env`
- **Bitwarden** JSON & CSV (preserves usernames, URIs, TOTP seeds, folders, and notes)
- **1Password** CSV / JSON exports
- **Infisical** / **Doppler** JSON exports
- **HashiCorp Vault** KV JSON exports

## Exporting Secrets (`sinduk export`)

```sh
sinduk export --format json -o secrets.json
sinduk export --format csv --vault app/prod -o prod.csv
sinduk export --format env --project app --env dev -o .env
sinduk export --format k8s-yaml --name app-secrets --project app --env prod -o k8s-secret.yaml
sinduk export --format tfvars --project app --env prod -o terraform.tfvars --yes
```

All exported plaintext files are written with restrictive permissions (`0600`).

## Encrypted `.sinduk` Backups

Create portable password-encrypted archives with self-contained 16-byte PBKDF2 salts (`SINDUK1`):

```sh
# Personal Store
sinduk backup export -o personal.sinduk
sinduk backup import personal.sinduk

# Team Vault
sinduk backup export --vault team-infra -o team-infra.sinduk
sinduk backup import team-infra.sinduk --vault team-infra
```
