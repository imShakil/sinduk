# Phase 5: Identity lifecycle and administration

> **Release:** v3.3 · **Size:** L · **Depends on:** [Phase 3](phase-3-transports.md), [Phase 4](phase-4-environments.md) · **Progress:** 0 · [← Overview](README.md)

**Goal:** teams survive new laptops, lost devices and people leaving.

## Design

### Devices and recovery

| Need | Design |
|---|---|
| **Multiple devices** | `sinduk device link` shows a pairing code on the new device. An existing device of the same user signs an `add_device` for the new device's keys; vault admins re-wrap vault keys for it on their next sync. |
| **Lost device** | `sinduk device revoke <id>` (from another device of the same user, or by a vault admin) → `revoke_device` op + key rotation in every affected vault. An org admin can also cut the device's relay access immediately. |
| **Forgotten master password / last admin gone** | The CLI warns when a vault has fewer than 2 admins. Optional **recovery key**: an offline Ed25519/X25519 keypair, printed once, added as an admin member named `recovery`. |

Org owners do **not** automatically become admins of every vault; it is opt-in per vault, with the fewer-than-2-admins warning. (Open question 6.)

### Request, then sign

The org layer can **start** a vault change; only a vault admin can **complete** it.

```
Org admin (console/CLI)             Relay                        Vault admin's client
  "add Bob to app/prod as editor" → pending request ──────────→ inbox: shows Bob + safety code
  "offboard Alice"                → revoke tokens now,           signs add_member / remove_member
                                    flag Alice in every vault     + rotate_key, pushes
```

- Offboarding revokes relay access **immediately** (an org-layer action). Cryptographic removal and key rotation follow when a vault admin's client next syncs. The console shows **"offboarding pending"** until every affected vault has a signed `remove_member`.
- A relay or org-admin compromise can create bogus *requests* but cannot grant decryption. Requests are only suggestions until a vault admin signs them.

### Where each part is managed

| Surface | Where it runs | Manages |
|---|---|---|
| `sinduk org …` CLI | Any client, talking to the relay | Org roles, people, devices' relay access, ACLs, requests |
| **Relay admin console** | Web page served by `sinduk-server` (`[server]` extra) | Same as `sinduk org`; server audit; offboarding status; later SSO setup |
| **Local web UI** (`sinduk web`) | `127.0.0.1` on the vault admin's device | Vault members & roles, request inbox, rotation, exposure reports |

The local web UI becomes an admin surface here, so the [Phase 0 web hardening](phase-0-security-fixes.md#d12-local-web-ui) is a hard prerequisite.

## Deliverables

- [ ] `sinduk device link` / `sinduk device revoke` with rotation.
- [ ] Recovery key member, printed once.
- [ ] Warning when a vault has fewer than 2 admins.
- [ ] Relay admin console: people, devices, ACLs, audit, offboarding status.
- [ ] Request inbox in the local web UI; approve by signing.
- [ ] Offboarding: immediate relay cut-off; vault admins prompted to sign removal and rotation.

## Exit criteria

- Offboarding from the console ends with every affected vault rotated.
- "Lost device" and "person leaves the team" runbooks tested end to end.
