# Cryptography Architecture & External Review Checklist (`sinduk/core/`)

This document summarizes Sinduk's zero-knowledge cryptographic boundaries, primitives, key derivation, domain separation, and hardening invariants prepared for independent external review (`#191`).

---

## 1. Threat Model & Scope

- **Zero-Knowledge Relay & Storage:** Sync targets (`sinduk-server`, shared folders, S3 buckets) store only encrypted Bundle v2 blobs (`SINDUK\x02`), encrypted ephemeral Send blobs, and server authorization/audit metadata. They never hold user private keys, vault AEAD keys, or master passwords.
- **Endpoints:** User devices running CLI, `sinduk web`, or `sinduk-nm` decrypt secrets strictly in local memory.
- **Non-Goals:** Compromised endpoint OS memory, hidden per-secret read ACLs within a shared symmetric vault key, or server-side escrow.

---

## 2. Cryptographic Primitives & Key Hierarchy

| Layer | Module | Primitive / Parameters | Notes & Domain Separation |
|---|---|---|---|
| **Master Key Derivation** | `sinduk/core/crypto.py`, `sinduk/store.py` | **Argon2id** (`t=3, p=4, m=65536 KiB`) -> 32-byte key; legacy PBKDF2-HMAC-SHA256 (`390,000` iter) auto-upgraded on unlock | Unique 16-byte random salt (`salt.bin`) |
| **Personal Store Records** | `sinduk/store.py` | **Fernet** (AES-128-CBC + PKCS7 + HMAC-SHA256) | Encrypts individual SQLite values & `user_identity.json` private keys |
| **Offline Backup (`SINDUK1`)** | `sinduk/core/bundle.py` | PBKDF2-HMAC-SHA256 (`390,000` iter) + Fernet | Self-contained 16-byte header salt |
| **Personal Recovery Key (`sinduk_prec_`)** | `sinduk/store.py` | **X25519** ephemeral ECDH + HKDF-SHA256 + AEAD wrap | Sealed locally in `recovery_wrap.bin`; unwrapped offline for atomic re-key (`master_rekey.py`) |
| **Device Identity Keys** | `sinduk/core/identity.py` | **Ed25519** signing + **X25519** encryption | `user_id = sdk_<sha256(ed25519_pk)[:16]>`, `device_id = dev_<sha256(dev_pk)[:16]>`, Signal-style 30-digit safety code (`sinduk-safety-v1`) |
| **Vault Key Wrapping** | `sinduk/core/crypto.py` | Ephemeral **X25519** ECDH -> **HKDF-SHA256** (`info="sinduk-vault-wrap"`) -> Fernet | Prefix `X25519:` + 32B ephemeral PK + Fernet CT |
| **Team Vault Records (`SINDUK\x02`)** | `sinduk/core/crypto.py`, `records.py` | **ChaCha20-Poly1305** (256-bit key, 96-bit random nonce) | AAD: `"{vault_id}\|{record_id}\|{rev}\|{key_epoch}"` |
| **Membership & Record Signatures** | `sinduk/core/membership.py`, `records.py`, `bundle.py` | **Ed25519** over deterministic canonical JSON (`sort_keys=True, separators=(",",":")`) | Hash-chained log (`seq`, `prev_hash`, `key_epoch`, `record_digest`, `vault_id`) |
| **Ephemeral Send (`sinduk send`)** | `sinduk/send.py`, `send_view.js` | **AES-256-GCM** (256-bit random key in URL `#fragment`, 96-bit random nonce) | AAD: `b"sinduk-send-v1"`; relay stores ciphertext + `nonce` + `expires_at` + `max_views` only |
| **Web UI Passkey Unlock** | `sinduk/webauthn.py` | **W3C WebAuthn ES256 (P-256 / SHA-256)** assertion + **HKDF-SHA256** / **AES-256-GCM** wrap | Single-use challenge (120s TTL), `rpIdHash`, origin, UP flag, and monotonic `sign_count` check |

---

## 3. Verified Invariants & Audit Findings

1. **Trust-on-First-Use & Rollback Protection (`sinduk/core/trust.py`, `bundle.py`):**
   - Clients pin `genesis_hash`, `membership_head`, `membership_len`, `key_epoch`, `bundle_seq`, and `bundle_hash`.
   - Any bundle rewinding `bundle_seq`, changing history without extending `membership_log`, or reusing `bundle_seq` with a differing hash triggers `RollbackError` / `ForkError` / `GenesisMismatchError`.
2. **Member Removal & Device Revocation (`sinduk/core/rotation.py`, `offboarding.py`):**
   - `remove_member_and_rotate` / `revoke_device_and_rotate` generate a fresh 256-bit ChaCha20-Poly1305 vault key (`key_epoch + 1`), re-encrypt every active record cleanly (aborting atomically if any record fails to decrypt), re-wrap for remaining active devices only, and re-sign all records under the current admin key.
3. **Header `vault_id` Binding Hardening (`#191`):**
   - Explicitly enforced `header.get("vault_id") == state.vault_id` inside `_verify_bundle_header_and_records()` in `sinduk/core/bundle.py` alongside `membership_head` and `key_epoch` verification.
4. **Canonical Signing Discipline:**
   - Every Ed25519 signature across membership operations, records, and Bundle v2 headers serializes fields with `canonical_json()` after stripping `"sig"`.
5. **Known Items for Independent External Auditor Focus:**
   - Formalize HKDF salt binding vs ephemeral-only key randomness in `wrap_vault_key_for_public_key`.
   - Review Fernet AES-128-CBC + HMAC-SHA256 vs uniform ChaCha20-Poly1305 migration path for personal store records.
   - Verify offboarding audit verification (`offboarding.py`) timing and multi-admin concurrent fork recovery edge cases.
