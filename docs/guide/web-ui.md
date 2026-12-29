# Local Web UI (`sinduk web`)

Launch the local browser dashboard (bound strictly to `127.0.0.1:58371`):

```sh
sinduk web          # starts foreground server & opens browser
sinduk web start    # starts background daemon
sinduk web status   # check running status & port
sinduk web stop     # stop background server
```

## Key Features

- **Loopback Security & Passkeys:** Binds only to `127.0.0.1`, verifies `Host` header, and supports **FIDO2/WebAuthn Passkey** quick-unlock (`Backup -> Passkey`) alongside master password unlock and offline Personal Recovery Key resets.
- **Vault Explorer:** Browse `Personal Store` and team vaults in folder view, switch between **Grid** and **List** modes, and filter by type, folder, or tag.
- **Live 2FA TOTP & Rich Items:** Create and edit `password`, `token`, `ssh`, and `note` items with live 30-second RFC 6238 TOTP countdown timers and 1-click copy.
- **Vault Health & Ephemeral Share:** Run local health audits (`Health`) with optional HIBP k-anonymity checks, or create one-time zero-knowledge `sinduk send` links directly from any secret's detail modal.
- **Team Inbox & Sync:** Manage vault members, inspect audit logs, review pending **Request Inbox** approvals (`Approve & Sign`), and push/pull against your configured relay.
- **Interactive SSH Terminal:** Connect directly from saved SSH secrets inside the browser modal.

::: tip Extension Integration
Clicking **Web UI** inside the Sinduk Browser Extension automatically starts `sinduk web` in the background via `sinduk-nm` if it isn't running yet.
:::
