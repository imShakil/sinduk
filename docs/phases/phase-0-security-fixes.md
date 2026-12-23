# Phase 0: Security fixes and hygiene

> **Release:** v2.2 · **Size:** M · **Depends on:** nothing · **Progress:** 1 / 10 · [← Overview](README.md)

**Goal:** no known way to read a user's secrets, a smaller attack surface, and honest claims in the docs.

## Design notes

### D11: master password hash

`store.py` writes `sha256(password)` to `~/.config/sinduk/password_hash.bin`: unsalted, one round, next to the database. Brute-forcing it skips the 390k PBKDF2 rounds entirely.

- Remove the file. Verify the master password by decrypting a known **check value** with the derived key (a fixed plaintext encrypted at setup).
- On the next successful unlock of an existing store, write the check value and delete `password_hash.bin`.
- Compare in constant time wherever a comparison remains.

### D12: local web UI

`web/app.py` falls back to the hard-coded secret `"sinduk-dev-secret-key-change-in-production"`. Login is `session["authenticated"] = True` in a cookie signed with it, while `store.fernet` (the decryption key) stays in process memory. The CSRF check compares `Origin` to `Host`, which DNS rebinding passes.

- Random session secret generated at each launch (`os.urandom(32)`); never read a default from code.
- `Host` header allowlist: `127.0.0.1:<port>` and `localhost:<port>`. Anything else → `403`.
- Refuse `--host 0.0.0.0` (or any non-loopback address) without an explicit `--i-know-this-is-exposed` flag, and print a warning when used.
- Lock after inactivity: drop `store.fernet` after N minutes without a request (default 15).
- Shorten the session lifetime (currently 7 days) to the browser session.

### D5: atomic key rotation

`rotate_vault_key` currently `continue`s past records it can't decrypt and members it can't re-wrap. Change to: do everything inside one transaction; if any record or member fails, roll back and report which ones failed. Members without a `public_key` block rotation until they share one (or are removed explicitly).

### D7: invite warning

`team invite` prints a clear warning that the token contains the vault key, should only be sent over a private channel, and will be removed in v3.0. Full replacement in [Phase 2](phase-2-signed-protocol.md#onboarding) and [Phase 3](phase-3-transports.md#invite-flow-join-requests).

### D10: dependency hygiene

- Move `twine`, `build`, `pip-audit`, `cyclonedx-python-lib`, `readme-renderer`, `docutils` etc. into a `dev` dependency group.
- Base install: `cryptography`, `click`, `requests`, `pyperclip` (+ `paramiko` only if `ssh` stays in core).
- Use version ranges in package metadata; pin with the lock file for releases.

### Extract `core` with test vectors

Move the existing KDF, Fernet wrapping, X25519 wrap/unwrap and bundle encode/decode into `core/crypto.py` and `core/bundle.py`, with no Click, Flask or network imports. Add **fixed test vectors** (known inputs → known bytes) so later changes can't silently alter formats.

### Scope decision

The LinklyHQ shortener, the placeholder `ai` command and the browser SSH terminal don't fit a minimal, auditable secrets tool. The SSH terminal also runs in the same process that holds the decryption key (D12). **Decision:**

- **`ai` command:** Deprecated in `v2.2`; remove in `v3.0`.
- **`short` (LinklyHQ URL shortener):** Deprecated in `v2.2` (prints deprecation notice); remove from core in `v3.0`.
- **Web SSH terminal (`web/ssh_handler.py`):** Move behind the `[web]` / `[ssh]` extra in `v3.1` (Phase 3) so the core secrets CLI does not carry `paramiko` or run shell sockets alongside decryption keys by default; keep CLI `sinduk ssh` in core or `[ssh]`.

### Relay hardening already done

| Item | Status |
|---|---|
| Short-lived connections that are **always closed** (`sqlite3`'s context manager only commits) | ✅ Done |
| `journal_mode=WAL` so reads aren't blocked by a push; `busy_timeout=5000` instead of instant `database is locked` | ✅ Done |
| Version bump under `BEGIN IMMEDIATE`, so concurrent pushes can't lose an update | ✅ Done. [Phase 3](phase-3-transports.md) replaces it with `If-Match` compare-and-swap |
| Upload limit (`SINDUK_SERVER_MAX_UPLOAD_MB`, default 10 MiB → HTTP 413) | ✅ Done |

## Deliverables

- [x] **D11** Remove `password_hash.bin`; verify with a check value; migrate existing stores on unlock.
- [x] **D12** Random session secret, `Host` allowlist, refuse non-loopback bind without the flag, inactivity lock.
- [x] **D5** Atomic key rotation with rollback.
- [x] **D7** Warning on `team invite`.
- [x] **D10** Dev tools out of runtime dependencies; ranges in metadata, lock file for releases.
- [x] README: remove the "zero-knowledge" claim for server sync (D1) until v3.0.
- [x] Commit the [threat model](README.md#threat-model).
- [x] Extract `core/crypto.py` and `core/bundle.py` with fixed test vectors.
- [x] Scope decision for `short`, `ai` and the web SSH terminal.
- [x] Relay upload limit, WAL, closed connections, locked version bump.

## Exit criteria

- A test proves no file under `~/.config/sinduk` allows a password check cheaper than the key derivation.
- Web tests: a forged cookie, a request with a foreign `Host` header and a cross-origin POST are all rejected.
- Rotation tests cover partial failure and roll back cleanly.
- `pip install sinduk` pulls no build or publishing tools.
- CI green.
