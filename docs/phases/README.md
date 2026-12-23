# Sinduk Plan: Overview

> **Status:** Draft for review · **Last updated:** 2026-12-17 · **Current release:** v2.1.0

> [!NOTE]
> This plan turns **sinduk** from a single-user local CLI into a local-first secrets tool for solo users and teams, where nobody can read secrets without the right keys, including the server operator. It keeps backward compatibility (`pacli` / `sinduk` CLI aliases).
>
> **Core idea:** fixing the plumbing is not enough. The team protocol must be **signed, versioned, and mergeable**. Without signatures, roles cannot be enforced (every member holds the same vault key), and neither a shared folder nor the relay can be trusted to report who wrote what.

This folder holds one file per phase. Each file has the phase's goal, its design, its deliverables checklist and its exit criteria. This overview holds what applies to every phase.

## Contents

- [Product goals](#product-goals)
- [Phases](#phases)
- [Principles](#principles)
- [Where we are today (defects)](#where-we-are-today)
- [Threat model](#threat-model)
- [Target architecture](#target-architecture)
- [Later, only when needed](#later-only-when-needed)
- [Non-goals](#non-goals)
- [Open questions](#open-questions)

---

## Product goals

| Goal | Delivered in |
|---|---|
| Solo use on a workstation | [Phase 0](phase-0-security-fixes.md), [Phase 1](phase-1-solo-foundation.md) |
| Teams on a local server or VPS | [Phase 2](phase-2-signed-protocol.md), [Phase 3](phase-3-transports.md) |
| Cloud backup on S3 or an S3-compatible bucket | [Phase 3](phase-3-transports.md) |
| Remote database | [Phase 3](phase-3-transports.md) (`MetaStore` interface); Postgres only when needed ([Later](#later-only-when-needed)) |
| Import / export | [Phase 1](phase-1-solo-foundation.md) |
| Credentials per environment (dev, staging, prod) | [Phase 4](phase-4-environments.md) |
| RBAC | [Phase 2](phase-2-signed-protocol.md) (vault roles, signed), [Phase 3](phase-3-transports.md) (org roles on the relay) |
| SSO (OIDC / SAML) | [Phase 6](phase-6-sso.md) |

## Phases

| Phase | Release | Goal | Size | Progress |
|---|---|---|---|---|
| [0. Security fixes](phase-0-security-fixes.md) | v2.2 | No known way to read a user's secrets; honest docs | M | 1 / 10 |
| [1. Solo foundation](phase-1-solo-foundation.md) | v2.3 | Best single-user experience; import/export | M | 0 |
| [2. Signed team protocol](phase-2-signed-protocol.md) | v3.0 (breaking) | Multi-user sync that is correct on hostile storage; sets the wire format | XL | 0 |
| [3. Transports](phase-3-transports.md) | v3.1 | Relay v2 and S3 on the Phase 2 format | L | ~0 |
| [4. Environments & CI](phase-4-environments.md) | v3.2 | Per-environment credentials, `sinduk run`, machine identities | M | 0 |
| [5. Lifecycle & admin](phase-5-lifecycle-admin.md) | v3.3 | Devices, recovery, console, offboarding | L | 0 |
| [6. SSO](phase-6-sso.md) | v3.4+ | OIDC then SAML; the IdP never holds keys | L | 0 |

Sizes are relative (S < M < L < XL), not dates.

```mermaid
flowchart LR
    P0["Phase 0<br/>Security fixes<br/>v2.2"] --> P1["Phase 1<br/>Solo foundation<br/>v2.3"]
    P0 --> P2["Phase 2<br/>Signed team protocol<br/>v3.0"]
    P2 --> P3["Phase 3<br/>Transports: relay v2 + S3<br/>v3.1"]
    P2 --> P4["Phase 4<br/>Environments & CI<br/>v3.2"]
    P3 --> P5["Phase 5<br/>Lifecycle & admin<br/>v3.3"]
    P4 --> P5
    P5 --> P6["Phase 6<br/>SSO<br/>v3.4+"]
```

Phase 1 and Phase 2 can run at the same time; Phase 1 doesn't touch the team protocol.

**The order is deliberate:** Phase 2 sets the wire format. Shipping server hardening, environments, or invite UX on top of the v1 format would mean a second breaking change.

## Principles

1. **Security fixes come first.** Nothing ships on top of a known way to read secrets.
2. **Phase 2 sets the wire format once.** Features that sync data (relay, S3, environments, invites) wait for it, so there's only one breaking change.
3. **Storage is untrusted.** Folder, relay and S3 are all transports for the same signed bundle; clients do every check themselves.
4. **Remote databases never hold client vaults.** A remote DB may back the relay's metadata, never a client's secrets.
5. **Anyone who can grant access to a vault's secrets can read them**, because granting means wrapping the vault key, which requires having it. A server-side panel therefore can't manage vault membership, and there is no "can manage members but can't read secrets" role.
6. **Every phase ends with tests for its exit criteria**, not just green CI.

---

## Where we are today

These defects were checked against the code and shape the plan.

| # | Defect | Location | Impact | Fixed in |
|---|---|---|---|---|
| D1 | Sync bundles are re-encrypted with a key derived from the **server bearer token** | `export_vault_backup` / `import_vault_backup`, called from `sync_client.py`, `commands/sync.py` | The server admin sees every raw token when creating it, so **the operator can decrypt every vault**. Per-user tokens can't decrypt each other's pushes, so teams end up sharing one token, which makes revoking a single person impossible. | Phase 2 |
| D2 | Pull with `merge=True` (the default) **skips every secret ID that already exists** | `vault.py` `import_vault_backup` | **Edits never propagate.** Deletions never propagate. | Phase 2 |
| D3 | First pull of an unknown vault calls `create_vault()` | `vault.py` `import_vault_backup` | The puller gets a **fresh vault key and the admin role**. The bundle's `members` list is ignored. | Phase 2 |
| D4 | The bundle carries **plaintext** secrets inside one envelope | `export_vault_backup` | Whoever can open the envelope sees everything. No per-record integrity. | Phase 2 |
| D5 | Key rotation skips records it can't decrypt and members without a `public_key` | `vault.py` `rotate_vault_key` | Records are silently lost; members silently lose access. Not atomic. | Phase 0 |
| D6 | `unlock_vault` writes a key re-wrapped with the local master key back into the **synced** `members` table | `vault.py` `unlock_vault` | Once members sync, a device-only key cache overwrites the portable X25519 wrap. | Phase 2 |
| D7 | The invite token contains the vault key **and** the key that decrypts it; `role` is an unsigned field | `create_vault_invite` / `accept_vault_invite` | Anyone who sees the token in chat has the vault key and can pick their own role. | Phase 0 (warn), Phase 2 (remove), Phase 3 (join requests) |
| D8 | Server: `vault_name` is a global primary key; any valid token can pull or overwrite any vault; read-then-write version bump; no upload limit; leaked connections | `server.py` | Collisions between teams, overwrites across vaults, lost concurrent writes, easy DoS. | ✅ Partly (race, upload limit, connections, WAL) · rest Phase 3 |
| D9 | Roles are checked only against a local SQLite row | `_check_permission` | Any member can edit their local DB. With a shared symmetric key, viewer and editor are cryptographically the same. | Phase 2 |
| D10 | Runtime dependencies include `twine`, `build`, `pip-audit`, `cyclonedx-python-lib`, `readme-renderer`, etc. | `pyproject.toml` | Supply-chain attack surface that a secrets tool doesn't need. | Phase 0 |
| D11 | The master password is also stored as an **unsalted single SHA-256** in `password_hash.bin` | `store.py` `setup_first_run` / `verify_master_password` | Offline brute force skips the 390k PBKDF2 rounds entirely, so a stolen laptop is far weaker than the threat model assumes. | Phase 0 |
| D12 | Web UI falls back to a **hard-coded session secret**; login is a signed `authenticated` flag while the decryption key stays in process memory; no `Host` check | `web/app.py` `create_app` | Once unlocked, a forged cookie gives full access to secrets and the SSH terminal: from other local users, the LAN with `--host 0.0.0.0`, or any website through DNS rebinding. | Phase 0 |

> [!WARNING]
> Until Phase 2 ships, the README's "zero-knowledge relay" claim is **not true** for server sync (D1). Phase 0 corrects the docs.

---

## Threat model

Every design decision is checked against this table. Phase 2 tests are written from it.

| Adversary | Capability | Must be prevented | Accepted / out of scope |
|---|---|---|---|
| **Malicious or compromised relay operator** | Reads/modifies stored blobs, sees tokens, replays old bundles, drops pushes | Reading secrets; forging writes; changing membership or roles; **rolling back** to an older bundle without detection | Withholding updates (freeze); learning metadata (vault IDs, sizes, timing, who pushes) |
| **Compromised org admin account** (relay console/CLI) | Creates requests, edits relay ACLs, revokes tokens | Granting anyone decryption; changing vault roles | Denial of service (revoking tokens, removing relay access) |
| **Shared-folder or S3 bucket participant** (anyone with write access) | Writes arbitrary bundle files | Same as the relay operator | Deleting the folder or bucket (availability) |
| **Current viewer acting in bad faith** | Holds the vault key; can edit their local DB; can craft bundles | Writes that other clients accept; changing their own role; adding members | Reading every secret in the vault (that is what viewer means) |
| **Removed member** | Kept old bundles and old keys | Reading secrets written **after** removal and key rotation | Secrets they could already read. **These must be rotated at the source** ([Phase 2](phase-2-signed-protocol.md#removing-a-member)). |
| **Stolen or unlocked laptop** | Local files; maybe the master password | Use without the master password (offline brute force kept costly with a strong KDF) | Full compromise once the password is known: revoke the device ([Phase 5](phase-5-lifecycle-admin.md)) |
| **Local web attacker** (other local users, LAN, malicious website via DNS rebinding) | Sends HTTP requests to the local web UI | Any access to secrets through the web UI | n/a |
| **Chat / email eavesdropper** | Sees invite codes and pasted public keys | Getting a vault key from an invite; swapping in their own public key unnoticed | n/a |

**Design rules that follow:**

1. The relay, shared folders and S3 buckets are **untrusted storage**. Correctness and authorization are checked **by clients**, using signatures.
2. Server-side ACLs and org roles are **defence in depth** and DoS protection, never the only enforcement.
3. Reads cannot be audited by anyone else (decryption is local and offline). We do **not** claim read auditing.

---

## Target architecture

```mermaid
flowchart LR
    subgraph DevA["Developer A (device)"]
        CLI_A["sinduk CLI"]
        UI_A["Local Web UI (127.0.0.1)<br/>vault members · request inbox"]
        CORE_A["sinduk.core<br/>identity · crypto · membership log · merge"]
        CLI_A --> CORE_A
        UI_A --> CORE_A
    end

    subgraph Relay["sinduk-server (untrusted storage)"]
        API["REST API v2<br/>auth · org roles · per-vault ACL · CAS"]
        CONSOLE["Admin console<br/>people · devices · ACLs · audit"]
        DB["MetaStore + BlobStore<br/>signed bundles · principals · ACL · requests"]
        API --> DB
        CONSOLE --> API
    end

    subgraph DevB["Developer B / CI runner"]
        CLI_B["sinduk CLI / sinduk run"]
        CORE_B["sinduk.core<br/>verify signatures → unwrap → merge"]
        CLI_B --> CORE_B
    end

    subgraph Other["Serverless transports"]
        FS["Shared folder<br/>(NAS / Syncthing / Dropbox / Git)"]
        S3["S3-compatible bucket<br/>(AWS / R2 / B2 / MinIO)"]
    end

    CORE_A -- "HTTPS + Bearer<br/>signed Bundle v2 + If-Match" --> API
    API -- "HTTPS + Bearer<br/>signed Bundle v2 + ETag" --> CORE_B
    CORE_A -. "same signed Bundle v2" .-> FS
    FS -. "same signed Bundle v2" .-> CORE_B
    CORE_A -. "same signed Bundle v2 + If-Match" .-> S3
    S3 -. "same signed Bundle v2" .-> CORE_B
```

All transports use the **same Bundle v2 format and the same client-side checks**. The relay only adds access control, onboarding requests, and administration of people and devices. It never holds keys.

### Package layout

One monorepo. `core` is extracted first (Phase 0 starts it, Phase 2 fills it).

```text
sinduk/
├── core/                  # Pure: no Click, Flask, or network
│   ├── identity.py        # Ed25519/X25519 device + user keys, fingerprints, safety codes
│   ├── crypto.py          # KDF, AEAD records, X25519 wrap/unwrap
│   ├── membership.py      # Signed op log: append, verify, replay, fork detection
│   ├── records.py         # Signed records, revisions, tombstones, merge rules
│   ├── bundle.py          # Bundle v2 encode/decode/verify, rollback state
│   ├── store.py           # Personal store + master key
│   └── vault.py           # Local materialized state + device-local key cache
├── transport/             # Folder, relay client (requests), S3            → extra [s3]
├── cli/                   # Click commands (incl. `sinduk org`)
├── web/                   # Local-only Flask UI + request inbox            → extra [web]
└── server/                # Relay API + admin console (waitress)           → extra [server], entry point sinduk-server
```

---

## Later, only when needed

| Item | Trigger |
|---|---|
| Postgres `MetaStore` (remote DB for the relay) | Running several relay instances or hosting many teams |
| Bundles in filesystem or S3 behind the relay | Relay DB over a few hundred MB, or slow backups |
| Delta sync: the client sends "I have up to `bundle_seq` N", the relay returns only ops and records changed since then. Each signed record can be verified on its own, so a partial download stays verifiable. Full bundles remain the fallback and the shared-folder format. | Vaults regularly above ~5,000 secrets (see [Phase 4 sizing](phase-4-environments.md#vault-size-and-sync-cost)) |
| Write-only role (CI pushes a rotated credential without reading the vault). Needs submissions sealed to a vault public key and accepted by an admin; doesn't fit the shared-key model. | Concrete user demand |

## Non-goals

- **Large multi-tenant SaaS hosting.** The design targets self-hosted relays for teams of 1–50.
- **Rust rewrite of the relay.** The relay is a small blob store; a rewrite buys nothing until there's a measured bottleneck. Revisit only for single-binary distribution.
- **Auditing reads** or SOC2-style claims about secret access.
- **Real-time collaborative editing.** Sync is pull → merge → push.
- **Server-side key escrow or recovery** of any kind.
- **Client vaults stored in a shared remote database.** It skips signatures and merge, and makes the database admin a trusted party.
- **Permissions per secret** and **custom role builders.** A permission boundary needs its own key, so use one vault per environment or project. Three vault roles and five org roles cover teams of 1–50.

## Open questions

Resolved questions are recorded in the phase that decided them.

| # | Question | Proposal | Decided in |
|---|---|---|---|
| 1 | Revision ordering: is `rev = max+1` with a deterministic tie-break enough, or do we need vector clocks? | `max+1` is enough at 1–50 users | Phase 2 ✅ |
| 2 | Concurrent admin ops: refuse on fork, or merge non-conflicting forks (e.g. two different `add_member`s) automatically? | Refuse on fork for v3.0; revisit if it hurts | Phase 2 |
| 3 | Can viewers push bundles? | No: editors and above only | Phase 2 ✅ |
| 4 | How does a device offline longer than the tombstone window (90 days) rejoin? | Force a full resync from a trusted bundle | Phase 2 |
| 5 | Keep `ssh` (and the web SSH terminal), `short`, and `ai` in the core package? | Move to extras or remove | Phase 0 |
| 6 | Should org owners automatically become admins of every vault? | Opt-in, with a warning when a vault has fewer than 2 admins | Phase 5 |
| 7 | OIDC or SAML first? | OIDC first, SAML through the same auth layer | Phase 6 |
