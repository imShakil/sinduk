# Secrets, TOTP, Generator & Vault Health

Sinduk stores four secret types encrypted locally: **password**, **token**, **ssh**, and **note**.

## Secret Types & Metadata

```sh
# Password with automatic generation + 2FA TOTP seed + folder/tags
sinduk add github alice --generate --totp JBSWY3DPEHPK3PXP --folder Work/Code --tag prod

# API Token (interactive prompt keeps secret out of shell history)
sinduk add stripe-live --type token --vault app/prod

# SSH server entry
sinduk add --ssh prod-vm ubuntu:203.0.113.10 --key ~/.ssh/id_ed25519

# Secure note
sinduk add recovery-codes --type note --expires-in 90d
```

Filter secrets in the Personal Store or any vault:

```sh
sinduk list --folder Work/Code --tag prod
sinduk get github --clip
sinduk get github --totp --clip
```

## Password & Diceware Generator

```sh
sinduk generate                         # strong random password
sinduk generate --passphrase --words 6  # Diceware passphrase
```

## Vault Health Audit (`sinduk doctor`)

Audit weak, reused, expired, expiring-soon, or flagged-for-rotation secrets locally across Personal Store and Team Vaults:

```sh
sinduk doctor
sinduk doctor --vault app/prod --hibp   # opt-in HIBP k-anonymity check (5-char SHA-1 prefix only)
sinduk doctor --json
```

## Soft-Delete Trash & Revision History

Deleted secrets in your Personal Store move to Trash first so mistakes are reversible:

```sh
sinduk trash list
sinduk trash restore github
sinduk trash purge --all
```

Roll back edits in either Personal Store or Team Vaults:

```sh
sinduk history github
sinduk rollback github --version 2
```
