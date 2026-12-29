# 3-Layer Recovery & Multi-Device Linking

Sinduk never escrows keys on any server. Instead, it gives you offline recovery tools across Personal Store, Team Vaults, and Relay Host administration.

## 1. Personal Store Recovery (`sinduk_prec_...`)

During `sinduk init` (or Web UI setup), Sinduk generates a Personal Recovery Key wrapped locally in `~/.config/sinduk/recovery_wrap.bin` via X25519 sealing.

```sh
# Generate or inspect status
sinduk recovery personal

# Reset forgotten master password offline (re-keys DB + identity keys atomically)
sinduk recover --rotate
```

In `sinduk web`, download your **Emergency Recovery Kit** under **Backup -> Recovery Key** or click **Forgot master password? Use recovery key** on the lock screen.

## 2. Team Vault Admin Recovery (`sinduk_recovery_...`)

Keep at least two admins per vault, or store an offline recovery admin key:

```sh
# Add offline recovery key across all vaults
sinduk recovery create --all

# Recover access on a new machine & remove the lost user
sinduk recovery restore --vault app/prod --pull --remove-user <old_sdk_id> --rotate-recovery --push
```

## 3. Relay Host Owner / Account Recovery

On the relay host (direct `--db` access without needing an active token):

```sh
sinduk org recover-owner --db /data/server.db
sinduk org set-password <principal_id> --db /data/server.db
sinduk org bind-email <principal_id> new@example.com --clear-idp --db /data/server.db
```

## 4. Multi-Device Pairing & Revocation

Link a new laptop securely with Signal-style safety code verification:

```sh
# 1. On the new device:
sinduk device link --name work-laptop

# 2. On an existing trusted device (verify matching safety code):
sinduk device link --pair <sinduk_pair_...> --all
sinduk sync push app/prod

# 3. On the new device:
sinduk device link --owner <sdk_user_id>
sinduk sync pull app/prod
```

Revoke a lost or stolen device across all vaults and cut off its relay access:

```sh
sinduk device revoke <device_id> --all --server https://relay.example.com --token <admin_tok>
```
