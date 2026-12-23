# Phase 4: Environments and developer workflow

> **Release:** v3.2 · **Size:** M · **Depends on:** [Phase 2](phase-2-signed-protocol.md) · **Progress:** 0 · [← Overview](README.md)

**Goal:** per-environment credentials (dev, staging, prod) that are easy to use locally and in CI.

## Design

### Environments are separate vaults

Environments are separate vaults grouped by project: `app/dev`, `app/staging`, `app/prod`. Each has its own vault key, membership log, and ACL. Someone can be an `editor` on `app/dev` with **no key** for `app/prod`. Reusing the vault primitive means no extra crypto, and it is the only way to get real read separation ([vault roles](phase-2-signed-protocol.md#vault-roles) only separate writes).

A **project** is a local grouping of those vaults, so commands can take `--project app --env prod` instead of a vault name.

### Commands

- `sinduk env diff app dev prod`: labels only, shows keys missing in an environment. Values are never printed.
- `sinduk run --project app --env prod -- <cmd>`: decrypts in memory, injects into the child process environment, writes no `.env` file. With a machine identity it works in CI without prompts.
- `sinduk history <label>` / `sinduk rollback <label> --rev N`: built on [record revisions](phase-2-signed-protocol.md#merge-rules-deterministic-identical-on-every-client). A rollback is a new revision.

### Machine identities for CI

`sinduk identity create --machine ci-prod` creates a keypair exported as one secret (`SINDUK_IDENTITY`). It is added as a **viewer** of exactly one vault/env (editor only if explicitly granted), and `sinduk run` uses it without a master password. This replaces `SINDUK_MASTER_PASSWORD` in CI. On the relay it is a `machine` principal ([org roles](phase-3-transports.md#organization-roles-enforced-by-the-relay)).

### GitHub Action

A small action that installs sinduk, loads `SINDUK_IDENTITY` from a repository secret, and runs a step under `sinduk run`.

### Vault size and sync cost

Every push or pull moves the whole vault bundle, so syncing costs **O(vault size), not O(change size)**. At about 1.5 KB per signed record with history:

| Vault | Bundle | Verdict |
|---|---|---|
| 500 secrets | ~0.75 MB | Fine |
| 5,000 secrets | ~7.5 MB | Noticeable with background auto-push |
| 50,000 secrets | ~75 MB | Not viable |

Mitigations, in order:

1. **Split by environment/project** (this phase), which keeps typical vaults in the first row.
2. **Compaction:** cap history at `N` revisions per record and drop tombstones older than 90 days.
3. **Delta sync**, [later](README.md#later-only-when-needed), with no format break.

## Deliverables

- [ ] Projects that group one vault per environment.
- [ ] `sinduk env diff` (labels only).
- [ ] `sinduk run` with in-memory injection.
- [ ] Machine identities (`sinduk identity create --machine`, `SINDUK_IDENTITY`).
- [ ] `sinduk history` and `sinduk rollback`.
- [ ] History and tombstone compaction.
- [ ] GitHub Action using a machine identity.

## Exit criteria

- This repository's own CI uses `sinduk run` with a machine identity.
- A member of `app/dev` only can't decrypt `app/prod`, tested at the crypto level, not only by the relay ACL.
