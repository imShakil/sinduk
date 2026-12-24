# Phase 2: Signed team protocol

> **Release:** v3.0 (breaking) · **Size:** XL · **Depends on:** [Phase 0](phase-0-security-fixes.md) · **Progress:** 0 · [← Overview](README.md)

**Goal:** multi-user sync that is correct when the storage is hostile. This phase **sets the wire format**; everything that syncs data builds on it.

Fixes D1, D2, D3, D4, D6, D9 and removes the old invite (D7). See [defects](README.md#where-we-are-today).

## Design

### Identity: signing keys, not random UUIDs

Each **device** has two keypairs, stored encrypted under the master key:

- **Ed25519** signing key: signs membership operations, records, and bundle manifests.
- **X25519** encryption key: receives wrapped vault keys.

`user_id` becomes a fingerprint of the user's root signing key (e.g. `sdk_7f3a…`). A user is a root identity plus one or more **device keys signed by that root**. The format allows several devices per user from the start; **this phase ships one device per user** ([Phase 5](phase-5-lifecycle-admin.md) adds more).

Public identity is shared as one string: `sinduk team id --copy` → `sinduk_id_<base64(ed25519_pk || x25519_pk || name)>`. The CLI shows a short **safety code** (like Signal's safety numbers) so people can confirm key exchanges over a second channel. Identities and ops leave room for an optional, device-signed `idp_binding` claim used by SSO later ([Phase 6](phase-6-sso.md)).

### Membership log (signed, hash-chained)

Membership is not a mutable table. It is an **append-only log of signed operations**:

```
op = {
  seq, prev_hash, vault_id,
  type: genesis | add_member | remove_member | set_role | add_device | revoke_device | rotate_key,
  subject, role?, public_keys?, key_epoch?,
  author, timestamp,
  sig  # Ed25519 by author over canonical encoding
}
```

- Clients **replay** the log to compute current members, roles, and devices.
- An op is valid only if its author was an **admin at that point in the log** (the genesis author is the first admin).
- A **fork** (two ops with the same `prev_hash`) is a conflict: the client refuses to apply either and asks an admin to resolve it. Compare-and-swap writes on the relay and S3 ([Phase 3](phase-3-transports.md)) make forks rare.
- The local `members` table becomes a **materialized view** of the log and is never synced directly.

### Vault roles

Keep the existing three: **viewer / editor / admin**. Changes need an op signed by a vault admin's device, so they happen only in the CLI or the **local** web UI, never in the relay console.

| Role | Read | Create / update / delete records | Push bundles | Membership & rotation |
|---|---|---|---|---|
| viewer | ✅ | — | — | — |
| editor | ✅ | ✅ | ✅ | — |
| admin | ✅ | ✅ | ✅ | ✅ |

Viewer, editor and admin differ only in what they can **write**. Separation of **reads** comes from splitting secrets into separate vaults ([Phase 4](phase-4-environments.md)).

### Keys and record encryption

- **Vault key per epoch.** `rotate_key` ops carry `key_epoch` and a `wraps` map `{device_id: X25519-wrapped key}`, signed by the rotating admin. Clients accept a vault key only from a signed log entry.
- **Record encryption moves from Fernet to AEAD** (ChaCha20-Poly1305 or AES-256-GCM via `cryptography`), with **associated data** = `vault_id || record_id || rev || key_epoch`. Ciphertexts then cannot be swapped between records or vaults.
- **Labels and types are encrypted** inside the ciphertext. Storage sees record IDs, sizes and timing only.
- **Device-local key cache** (vault keys wrapped with the master key, for fast unlock) lives in a separate **local-only** table. Fixes D6.

### Records, revisions, and tombstones

```
record = {
  id,
  ciphertext, nonce, key_epoch,   # ciphertext holds label, type and value
  rev,                  # per-record counter: new_rev = max(rev seen) + 1
  author_device, updated_at,
  deleted: bool,        # tombstone when true (ciphertext empty)
  sig                   # Ed25519 by author_device over canonical encoding
}
```

A record is **accepted** only if, under the **current** membership state, its author is an editor or admin **and** its `key_epoch` equals the current epoch. This enforces write permissions without trusting storage (fixes D9). Admins keep every stored record valid:

- `remove-member` re-signs **all** records, tombstones included, at the new epoch (`rev + 1`, admin as author);
- demoting a writer to viewer (`change_role`) re-signs that member's records in the same step;
- `encode_bundle_v2` refuses to sign a bundle containing a record the log no longer accepts.

On merge, remote records must all be valid (otherwise the pull fails). Local records that became invalid, for example offline edits made before a remote rotation, are set aside in `rejected_records` with a warning instead of being dropped.

Environments are separate vaults ([Phase 4](phase-4-environments.md)), so records have no `env` field.

### Merge rules (deterministic, identical on every client)

For each record `id`, among valid versions:

1. Higher `rev` wins.
2. Equal `rev` but different content → **conflict**. The winner is decided deterministically (lowest `sig` hash), the loser is kept in history, and `sinduk sync status` reports the conflict.
3. Edit against delete with equal `rev` → the **tombstone wins**, and the edit is kept in history.
4. Tombstones are kept for at least `N` days (default 90) before compaction. A device offline longer than that must do a full resync from a trusted bundle.

History: the last `N` revisions per record are kept locally. A rollback is simply a new revision (commands in [Phase 4](phase-4-environments.md)).

This replaces the skip-existing import (fixes D2) and removes the create-vault-on-pull path (fixes D3). A pull for an unknown vault requires a valid membership log that includes this device.

### Bundle v2 and rollback protection

```
SINDUK\x02 | header(json) | body
header = {
  format: 2, vault_id, bundle_seq, prev_bundle_hash,
  membership_head, key_epoch, record_digest,
  author_device, sig
}
body   = { membership_log: [...], records: [...] }   # records already encrypted
```

- `bundle_seq` only increases. Each client stores the **highest `bundle_seq` and `membership_head` it has seen** per vault and **rejects anything older** (rollback protection).

### Trust pinning

Each client keeps a `TrustState` per vault: `genesis_hash`, `membership_head`, `membership_len`, `key_epoch`, `bundle_seq`, `bundle_hash`. It lives in `v2_state.json` for local vaults and in `~/.config/sinduk/trust/<vault>.json` for vaults read only from the relay (e.g. `sinduk run`).

- **First contact** (no pin yet): the log must contain this client's own identity as a member. For an invite, the `add_member` must also come from the expected inviter. Anyone who controls storage can still make up a whole new vault, but not one that already lists you.
- **Later pulls**, refused unless all of these hold:
  - same genesis;
  - the new log **extends** the pinned one (`log[membership_len-1]` hashes to `membership_head`), so a removed member can't replay the pre-removal log;
  - `key_epoch` doesn't go down;
  - `bundle_seq` doesn't go down;
  - the same `bundle_seq` with a different hash counts as equivocation.
- **CI and fresh runners** have nothing pinned. Set `SINDUK_TRUST_GENESIS=<hash>` (shown by `sinduk team vault-info`) to pin the genesis on the first pull.
- `add_member` and `genesis` ops are bound to their key: `subject` must equal `derive_user_id(ed25519)`. `rotate_key` must increment `key_epoch` by exactly one.
- Verification without a pin or identity is refused unless the caller passes `allow_untrusted=True`, which is meant for inspection only.
- The header is signed by the pushing device, which must be an **editor or admin**. Each record and op is still checked against its own author.
- No plaintext is ever re-encrypted for transport (fixes D4). The token is never used as key material (fixes D1).
- **Known limit:** storage can *freeze* a vault (serve the last valid bundle forever). Clients show "last updated by X at T" so staleness is visible.

### Removing a member

`sinduk team remove-member <vault> <user>`:

1. Appends `remove_member` + `rotate_key` ops **in one atomic step**. Rotation is not optional (`--no-rotate-key` is gone). The new key is wrapped for every remaining member and each of their linked devices.
2. Re-encrypts **all** records under the new epoch. If any record fails, the whole operation aborts.
3. Prints an **exposure report** listing every secret the removed user could read. Those records get a `needs_rotation` flag until someone updates them, because a new vault key doesn't protect secrets they already saw.
4. Tells the admin to revoke the user's relay access ([Phase 3](phase-3-transports.md); automatic with offboarding in [Phase 5](phase-5-lifecycle-admin.md)).

### Onboarding

Direct public-key flow, works with every transport:

1. Bob: `sinduk team id --copy` → sends `sinduk_id_…` to Alice.
2. Alice: `sinduk team add-member prod --id sinduk_id_… --role editor`. The CLI shows Bob's safety code; Alice confirms it with Bob over a second channel (recommended).
3. Alice pushes; Bob pulls.

The old invite token (D7) is removed. The relay-based invite flow comes in [Phase 3](phase-3-transports.md#invite-flow-join-requests).

### Folder sync on v2

`--to` / `--from` use Bundle v2. Folder sync is **single writer, best effort**: there is no compare-and-swap, so concurrent writers are detected through forks in `prev_bundle_hash`, reported, and resolved with the merge rules.

### Local storage of a migrated vault

`v2_state.json` (signed log and records) is the source of truth. SQLite is a local view of it:

- Every change appends a signed op or record under a per-vault file lock and saves the state atomically. Changes include add, update, delete and roll back a secret, import, add and remove a member, set a role, rotate the key, and link and revoke a device.
- Then the `members`, `secrets` and `secret_revisions` tables are rebuilt from that state. `members` always equals the replayed log.
- The view is encrypted with `HKDF(vault_key, "sinduk local view v1")` and records the digest of the state it was built from. A crash between the two steps is repaired on the next unlock. So is a pull, which also rebuilds the view.
- After a rotation, local history is re-encrypted to the new view key.
- A pull that shows this user was removed clears the local view.
- A pull refuses a **membership fork**: membership changes here that aren't pushed yet, while the shared copy changed too. Record-only changes merge as usual.
- Removing a member, or revoking a device, flags every secret they could read as `needs_rotation` (shown in `sinduk team vault-info`) until it is updated. A plain `rotate-key` flags nothing.
- `team init` creates the v2 device identity (`sinduk_id`) right away. Migration keeps an earlier random `user_id` in `legacy_user_ids`, so vaults not migrated yet stay accessible.

v1 vaults are migrated only by `sinduk migrate`, never automatically. Until then, the first unlock in each run prints a one-line reminder (set `SINDUK_NO_MIGRATE_HINT=1` to hide it).

### Migration from v2.x

| Concern | Plan |
|---|---|
| **Existing local vaults** (members wrapped with the master key, random `user_id`) | `sinduk migrate`, per vault: create the device's signing keys and write a `genesis` op by the local admin containing the current members. Members **with** an X25519 key are re-wrapped. Members **without** one, or whose stored signing key doesn't match their `user_id`, are listed as `pending_rekey` and must share a `sinduk_id`. Members added by `sinduk_id` keep their real Ed25519 key, so they migrate as signed members. Migration rotates to epoch 1 under AEAD and pins the resulting trust state. |
| **Existing server blobs** (token-encrypted v1) | Not migrated on the server. An admin re-pushes after `sinduk migrate` (see [Phase 3](phase-3-transports.md#migration-on-the-relay)). |
| **CLI aliases** | `pacli` stays as an alias. |

### Decisions

- Revision ordering: `rev = max+1` with a deterministic tie-break; no vector clocks. (Open question 1.)
- Only editors and admins push bundles. (Open question 3.)
- Membership forks are refused and resolved by an admin for v3.0. (Open question 2; revisit if it hurts in practice.)
- Devices offline past the tombstone window do a full resync. (Open question 4.)

## Deliverables

- [ ] Device identity (Ed25519 + X25519), `sinduk_id_…` string, safety codes. One device per user.
- [ ] Signed, hash-chained membership log; `members` table as a view of it.
- [ ] AEAD records with associated data; labels and types encrypted.
- [ ] Signed records, revisions, tombstones and merge rules; local history.
- [ ] Bundle v2 with `bundle_seq` rollback protection, genesis pinning and membership-head checks (#148, #149).
- [ ] `remove-member` always rotates and prints an exposure report.
- [ ] Direct public-key onboarding; old invite removed.
- [ ] Separate local-only key cache table.
- [ ] `sinduk migrate` for existing vaults.
- [ ] Folder sync on v2 with fork detection.
- [ ] **External cryptography review** of the protocol and `core/` before tagging v3.0.

## Exit criteria

Adversarial tests pass for every row of the [threat model](README.md#threat-model):

- a viewer's forged write is rejected;
- a swapped member list is rejected;
- a replayed old bundle is rejected;
- a forged genesis for a pinned vault is rejected, and so is a first pull of a vault that doesn't list this client;
- a removed member replaying the pre-removal membership log is rejected;
- a demoted or removed member's old records don't make the vault unreadable;
- swapped ciphertexts fail to decrypt;
- a removed member can't read anything written after rotation;
- three simulated clients editing at the same time converge to the same state.
