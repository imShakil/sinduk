# Phase 3: Transports, relay v2 and S3

> **Release:** v3.1 · **Size:** L · **Depends on:** [Phase 2](phase-2-signed-protocol.md) · **Progress:** ~0 (relay hardening from [Phase 0](phase-0-security-fixes.md#relay-hardening-already-done) carries over) · [← Overview](README.md)

**Goal:** safe shared servers and serverless cloud sync, both on the Phase 2 format.

Fixes the rest of D8 and adds join-request invites (D7). See [defects](README.md#where-we-are-today).

## Design

### One transport interface

Folder, relay and S3 implement the same `Transport` interface: read the current bundle with its version tag, write a new bundle conditionally. All carry the same signed Bundle v2; clients do every check. Compare-and-swap is used wherever the backend supports it (relay, S3).

### Relay v2

The relay stores bundles and enforces coarse access. It is **not** trusted for correctness.

| Area | Change |
|---|---|
| **Namespacing** | Key vaults by `vault_id` (UUID), not name. Names are display-only metadata inside the signed bundle. Fixes D8 collisions. |
| **Org model** | Tables `principals(id, kind: person or machine, name, org_role)`, `tokens(principal_id, …)`, `devices(principal_id, fingerprint, status)`, `requests(id, vault_id, type, subject, role, status)`. Org roles below. |
| **ACL** | Table `vault_acl(vault_id, principal_id, perm)` with `perm ∈ {read, write, owner}`. The principal that registers a vault is its owner; owners and org admins grant/revoke access for other principals. Unknown vault or no ACL → `404` (don't reveal that it exists). Principals with only `read` get `403` on push. |
| **Auth** | Pluggable layer: static bearer tokens now, OIDC/SAML later ([Phase 6](phase-6-sso.md)). Constant-time token comparison. |
| **Concurrency** | `PUT /api/v2/vaults/{id}/bundle` requires `If-Match: <etag>` (or `If-None-Match: *` on create). Implemented as one atomic `UPDATE … WHERE version = ?`. Mismatch → `409` with the current ETag. Replaces the `BEGIN IMMEDIATE` bump. |
| **Format check** | Reject payloads without the `SINDUK\x02` magic, and reject `bundle_seq` ≤ the stored value (a cheap check that helps honest clients; the real rollback protection is on the client). |
| **Limits** | Upload limit (✅ done, default 10 MiB); per-principal rate limits. |
| **Ops** | Serve with `waitress` (no Flask dev server); official Dockerfile; Caddy/TLS + Tailscale guides; `/api/v2/health`. SQLite WAL mode ✅ done. |
| **Audit** | Logs principal, vault, action, IP, and result for push/pull/acl/join/org changes. Documented as *who accessed the ciphertext*, not who read secrets. |

**Client behaviour on `409`:** pull → merge → re-sign → retry with the new ETag, up to 3 times. Then report a conflict. Background auto-push must **surface** this failure (in `sinduk sync status` and the web UI), never swallow it.

On the relay, a `vault_id` exists once its genesis bundle is pushed.

### Organization roles (enforced by the relay)

There are two separate role layers. The relay can enforce who may **reach** the ciphertext; only key holders can decide who may **decrypt** it ([vault roles](phase-2-signed-protocol.md#vault-roles)).

| Role | Can do | Cannot do |
|---|---|---|
| **Owner** | Everything below, plus relay settings, SSO configuration, promoting and demoting org admins. **At least 2 owners required.** | Read secrets; change vault membership or roles |
| **Org admin** | Invite/remove people, approve devices for relay access or cut it, register vaults (`vault_id`), set relay ACLs, view the server audit, run offboarding | Same as above |
| **Member** | Log in, create vaults (becoming their first vault admin), request to join vaults | Change org settings or other people's access |
| **Auditor** | Read-only server audit and membership overview | Read secrets; change anything |
| **Machine** | Pull one vault/env with a machine identity ([Phase 4](phase-4-environments.md#machine-identities-for-ci)); push only if that identity is a vault editor | Anything interactive |

Tokens belong to an org **principal** (person or machine). ACLs and audit entries refer to the principal, so a token can be rotated without losing history. `sinduk org …` manages all of this from the CLI; the web console comes in [Phase 5](phase-5-lifecycle-admin.md).

### Invite flow (join requests)

Replaces the old invite token (D7):

1. Alice: `sinduk team invite prod --role editor` → `sinduk_inv_<server, vault_id, invite_id, one-time secret, alice_fingerprint>`. **No vault key in the invite.**
2. Bob: `sinduk team join <invite>` → posts his public identity to `POST /api/v2/vaults/{id}/join-requests`, authenticated by the one-time secret (single use, expires in 24h by default).
3. Alice: `sinduk team requests prod` → shows Bob's name + safety code → `approve` signs `add_member`. **The role comes from Alice's signed op, not from the invite.**

### S3 transport

- Any S3-compatible bucket: AWS S3, Cloudflare R2, Backblaze B2, MinIO.
- Object key per vault: `<prefix>/<vault_id>/bundle`. Compare-and-swap with conditional writes (`If-Match` on the ETag, `If-None-Match: *` on create); a precondition failure is handled like a relay `409`.
- Use cases: **solo cloud backup**, and **small teams without a relay**. Bucket IAM is the only access control, so there are no org roles, join requests or audit; everything else (signatures, rollback protection, merge) works the same.
- Bucket credentials come from the standard AWS config, environment or instance role, never from the vault.
- Behind the `[s3]` extra, so `boto3` stays out of the base install.

### Relay storage

| Item | When |
|---|---|
| Storage behind interfaces: `MetaStore` (principals, tokens, ACL, versions, requests, audit) and `BlobStore` (bundles). SQLite stays the default. | This phase |
| Bundles outside the DB (filesystem / S3), metadata in SQLite | [Later](README.md#later-only-when-needed) |
| Postgres `MetaStore` (remote DB) | [Later](README.md#later-only-when-needed) |

### Packaging

- Extras: `[web]` (`flask`, `flask-socketio`), `[server]` (`flask`, `waitress`), `[s3]` (`boto3`).
- `sinduk-server` entry point.
- Carry out the [Phase 0 scope decision](phase-0-security-fixes.md#scope-decision).

### Migration on the relay

| Concern | Plan |
|---|---|
| **Existing server blobs** (token-encrypted v1) | Not migrated on the server. An admin re-pushes after `sinduk migrate`. During the transition the server accepts v1 at `/api/v1` and only v2 at `/api/v2`. |
| **Old clients auto-pushing v1** | Once a `vault_id` has a v2 bundle, the server refuses v1 writes for it. The flag `--disable-v1` returns `410 Gone` for `/api/v1/sync/*`. |
| **Existing server tokens** | Each becomes a `person` principal with org role `member`; the first owner is set with `sinduk-server org bootstrap`. |
| **Deprecation window** | v1 stays read-only for 2 minor releases, then is removed. |

## Deliverables

- [ ] `Transport` interface: folder, relay, S3.
- [ ] Relay `/api/v2` with `vault_id` namespacing.
- [ ] Org principals and roles, `sinduk org` CLI.
- [ ] Per-vault ACL, pluggable auth, constant-time token checks.
- [ ] `If-Match` / `409` and the client retry loop; failures shown in CLI and web UI.
- [ ] Format and `bundle_seq` checks, per-principal rate limits.
- [ ] Join-request invites.
- [ ] Audit of ciphertext access.
- [ ] `MetaStore` / `BlobStore` interfaces (SQLite default).
- [ ] waitress, Dockerfile, Caddy/TLS and Tailscale guides, `/api/v2/health`.
- [ ] S3 transport with conditional writes.
- [ ] `[web]`, `[server]`, `[s3]` extras; `sinduk-server` entry point.
- [ ] `/api/v1` read-only window and `--disable-v1`.

## Exit criteria

- Load test with concurrent pushers: no lost updates on the relay or on S3.
- ACL and org-role tests: an auditor can't push or change ACLs; an org admin can't produce a valid `add_member`.
- An old v2.x client can't overwrite a v3 vault.
- `pipx install sinduk` pulls no Flask and no `boto3`.
