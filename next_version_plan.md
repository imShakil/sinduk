# Sinduk Next Version Plan & Architecture Review

> **Current baseline:** `v3.0.1` (`e1aa308`, Phases 0–5 built; uncommitted local `/health` proxy change in [nginx/sinduk.mhosen.com.conf](file:///Users/imshakil/GitHub/imshakil/pacli/nginx/sinduk.mhosen.com.conf#L21-L29)).

---

## 1. Gmail & Password Admin/Owner Login on `sinduk-server` (Core)

### Short Answer
**Yes — add both password login and Google/Gmail OIDC login to `sinduk-server` (the core relay and `/admin` console).**
Crucially, keep them strictly scoped to **relay & org authentication** (issuing short-lived relay access tokens/sessions), **never** vault encryption or master-password replacement.

### Why This Fits the Zero-Knowledge Architecture
- In [sinduk/server_v2.py](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/server_v2.py#L64-L108), relay authentication already goes through the `AuthProvider` protocol (`BearerTokenAuthProvider`), while all vault blobs stored in `SQLiteBlobStore` are client-encrypted Bundle v2 payloads.
- Adding **Password** and **Gmail (Google OIDC)** as `AuthProvider` / login flows in `sinduk-server`:
  - Replaces copying raw one-time `sinduk_tok_…` tokens after SSHing into the VPS to run `sinduk org bootstrap` / `sinduk org recover-owner`.
  - Aligns directly with [Phase 6 (`docs/phases/phase-6-sso.md`)](file:///Users/imshakil/GitHub/imshakil/pacli/docs/phases/phase-6-sso.md#L1-L45) and open issues `#78`, `#118`, and `#120` (*"OIDC first (simpler; covers Google, GitHub, Okta, Entra ID)"*).
  - **Preserves zero-knowledge:** As stated in `phase-6-sso.md`, the IdP/relay never holds or derives vault keys or master passwords; decryption still requires the user's local master password and Ed25519/X25519 identity keys.

> [!WARNING]
> **Keep `sinduk-server` auth separate from `sinduk-web` vault decryption.**
> In [docker-compose.vps.yml](file:///Users/imshakil/GitHub/imshakil/pacli/docker-compose.vps.yml#L34-L57), `sinduk-web` is a single-tenant client Web UI backed by one `SecretStore` master password (`sinduk_client_data`). Logging in with Gmail on `sinduk-server` should authenticate you to `/admin` and `sinduk sync` / `sinduk org` — it must **not** unlock `SecretStore` or store/derive master passwords on the server.

### Recommended Auth Design for `sinduk-server`

1. **Token Schema Upgrade (`tokens` table in [sinduk/server_storage.py](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/server_storage.py#L254-L320)):**
   - Add nullable `expires_at INTEGER` and `auth_method TEXT` (`static`, `password`, `oidc`) columns so login flows issue **short-lived** `sinduk_tok_…` tokens (TTL configurable, e.g. 1h–8h for sessions / CLI) while existing static CI/bootstrap tokens continue working.
   - Keep `BearerTokenAuthProvider` validating both `active = 1` and `(expires_at IS NULL OR expires_at > now)`.

2. **Admin/Owner & Principal Password Login:**
   - Store Argon2id password hashes (reusing `cryptography` Argon2id parameters from `sinduk/core/crypto.py`) in a new `principal_credentials` table (`principal_id`, `email`, `password_hash`, `updated_at`), with `LoginThrottle` (matching [sinduk/web/app.py](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/web/app.py#L283-L306)) per IP/account.
   - Bootstrap options:
     - **CLI:** `sinduk org bootstrap --name "Owner" --email you@gmail.com --password` (or prompt) and `sinduk org set-password`.
     - **Headless Docker / Env:** `SINDUK_OWNER_EMAIL` + `SINDUK_OWNER_PASSWORD` (applied on startup only if no active owner exists yet).
     - **First-run `/admin` UI:** Optional setup state if no owner exists and `SINDUK_ALLOW_WEB_BOOTSTRAP=1` (off by default for safety on public VPS).
   - Endpoints: `POST /api/v2/auth/login` (email/username + password → short-lived bearer token + principal info) and `POST /api/v2/auth/logout` (revokes the session token).

3. **Gmail / Google OIDC Login (Generic OIDC with Google Preset):**
   - Implement standard **OIDC Authorization Code + PKCE** (`accounts.google.com` discovery, `openid email profile`) rather than custom Google-only APIs, so Gmail works out of the box and Okta/GitHub/Entra ID follow cleanly in `#118`.
   - **Strict Invite-Only Owner/Admin & Member Matching (confirmed policy):**
     - **Invite-only only:** Never auto-provision unknown Google accounts or open domains.
     - Require `email_verified == true` from Google's verified ID token, and allow sign-in **only** if the email matches `SINDUK_OWNER_EMAIL` (role `owner`), `SINDUK_ADMIN_EMAILS` (role `org_admin`), or an active pre-created/invited principal's `email` in `principals`.
     - Bind the **immutable OIDC `(iss, sub)`** (`idp_issuer`, `idp_subject`) to `principals` on first login and authenticate subsequent logins by `(iss, sub)` rather than mutable email.
   - **Surfaces:**
     - `/admin` console ([relay_admin.html](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/web/templates/relay_admin.html#L43-L48) & [relay_admin.js](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/web/static/relay_admin.js)): unified sign-in view with **Sign in with Google**, **Email + Password**, and **Bearer Token (`sinduk_tok_…`)** fallback.
     - CLI (`sinduk login --sso` + `sinduk login`): opens browser callback on `127.0.0.1` (or device-code flow) against `/api/v2/auth/oidc/...`, saves the short-lived token in `~/.config/sinduk/sync_config.json`, and optionally attaches the signed `idp_binding` claim already supported by [`generate_device_identity`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/core/identity.py#L140-L143).

---

## 2. Missing Environment Variables & Config Audit

### What Is Missing Today

1. **No `.env.example` or `.env.vps.example` exists in the repository**, even though [docker-compose.yml](file:///Users/imshakil/GitHub/imshakil/pacli/docker-compose.yml#L23-L44) uses `${SINDUK_BIND_ADDR}` / `${SINDUK_DOMAIN}` and [docker-compose.vps.yml](file:///Users/imshakil/GitHub/imshakil/pacli/docker-compose.vps.yml#L53-L54) uses `${SINDUK_DOMAIN}`.
2. **Upload size mismatch in VPS deployment:**
   - [nginx/sinduk.mhosen.com.conf](file:///Users/imshakil/GitHub/imshakil/pacli/nginx/sinduk.mhosen.com.conf#L19) sets `client_max_body_size 32m`, while [`DEFAULT_MAX_UPLOAD_MB`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/server.py#L22-L117) defaults to `10` MB and `SINDUK_SERVER_MAX_UPLOAD_MB` is not set in `docker-compose.yml` or `docker-compose.vps.yml`.
3. **Web UI proxy/cookie & inactivity gaps in `docker-compose.vps.yml`:**
   - [sinduk/web/app.py](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/web/app.py#L76) hardcodes `app.config["SESSION_COOKIE_SECURE"] = False` (no env toggle such as `SINDUK_WEB_SESSION_COOKIE_SECURE` when served over HTTPS behind Nginx).
   - `SINDUK_WEB_INACTIVITY_MINUTES` (read at [app.py:80](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/web/app.py#L80)) is missing from `docker-compose.vps.yml`.
   - `SINDUK_WEB_ALLOWED_HOSTS` in `docker-compose.vps.yml` only sets `${SINDUK_DOMAIN:-sinduk.mhosen.com}` (local loopback health checks or `localhost` access without that Host header get `403`).
4. **Hardcoded paths & limits in `sinduk-server` / core:**
   - No `SINDUK_CONFIG_DIR` / `SINDUK_DATA_DIR` / `SINDUK_SERVER_DB` env var exists (`store.py`, `vault.py`, `server.py`, `commands/org.py`, and `commands/server.py` all expand `~/.config/sinduk` directly).
   - No `SINDUK_SERVER_TRUST_PROXY` (`ProxyFix`) exists on `sinduk-server` (needed behind Nginx/Caddy to build `https://` OAuth redirect URIs and capture real client IPs — `log_audit` in [server_storage.py:422](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/server_storage.py#L422) currently writes `""` for `ip`).
   - `PrincipalRateLimiter` ([server_v2.py:114](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/server_v2.py#L114)) hardcodes `120` requests / `60` seconds with no env override.

### Complete Proposed `.env` Contract

| Category | Variable | Status | Purpose |
|---|---|---|---|
| **Compose / Proxy** | `SINDUK_DOMAIN` | Exists in compose | Public domain for Caddy/Nginx & `SINDUK_WEB_ALLOWED_HOSTS` |
| **Compose / Proxy** | `SINDUK_BIND_ADDR` | Exists in compose | Relay host bind address (`127.0.0.1:8742`) |
| **Paths** | `SINDUK_CONFIG_DIR`, `SINDUK_SERVER_DB` | **Missing** | Override `~/.config/sinduk` and `server.db` path cleanly |
| **Relay Core** | `SINDUK_SERVER_MAX_UPLOAD_MB` | Exists in `server.py` | Align to `32` in VPS compose to match Nginx |
| **Relay Core** | `SINDUK_SERVER_TRUST_PROXY` | **Missing** | Trust `X-Forwarded-*` headers behind Nginx/Caddy |
| **Relay Core** | `SINDUK_PUBLIC_URL` | **Missing** | Canonical base URL (e.g. `https://sinduk.mhosen.com`) for OIDC callbacks |
| **Relay Core** | `SINDUK_RATE_LIMIT_MAX`, `SINDUK_RATE_LIMIT_WINDOW` | **Missing** | Configure per-principal rate limiting |
| **Owner / Password Auth** | `SINDUK_AUTH_MODES` | **Missing** | Enabled relay login methods (e.g. `token,password,oidc`) |
| **Owner / Password Auth** | `SINDUK_OWNER_EMAIL`, `SINDUK_OWNER_PASSWORD` | **Missing** | Optional first-boot owner bootstrap / Gmail owner pin |
| **Owner / Password Auth** | `SINDUK_ADMIN_EMAILS` | **Missing** | Pre-authorized admin Gmail addresses (invite-only policy) |
| **Owner / Password Auth** | `SINDUK_TOKEN_TTL_SECONDS`, `SINDUK_SESSION_SECRET` | **Missing** | Short-lived session token lifetime & OIDC state signing key |
| **Google / OIDC** | `SINDUK_OIDC_ISSUER` | **Missing** | OIDC issuer URL (e.g. `https://accounts.google.com`) |
| **Google / OIDC** | `SINDUK_OIDC_CLIENT_ID`, `SINDUK_OIDC_CLIENT_SECRET` | **Missing** | Google OAuth2 / OIDC app credentials |
| **Google / OIDC** | `SINDUK_OIDC_REDIRECT_URI` | **Missing** | Callback URL (defaults to `${SINDUK_PUBLIC_URL}/api/v2/auth/oidc/callback`) |
| **Client Web UI** | `SINDUK_WEB_ALLOWED_HOSTS`, `SINDUK_WEB_TRUST_PROXY`, `SINDUK_WEB_INACTIVITY_MINUTES` | Exists in `web/app.py` | Document & expose in `.env.example` / `docker-compose.vps.yml` |
| **Client Web UI** | `SINDUK_WEB_SESSION_COOKIE_SECURE` | **Missing** | Set `Secure` cookie flag when running behind HTTPS |

---

## 3. Review of Existing GitHub Issues & PRs

### Open Issues (8)

| # | Type | Title | Findings & Action |
|---|---|---|---|
| **#11** | `bug` | `bug: ssh key doesn't add while updating ssh credentials` | **Confirmed real bug in [sinduk/commands/secrets.py](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/commands/secrets.py#L194-L212).** `_prompt_updated_ssh_secret` appends `f"|{new_key}"` instead of `f"|key:{new_key}"`, so `parse_secret_payload` ignores the key path. It also splits on `"|"` instead of using `parse_secret_payload(..., "ssh")` (breaking JSON-formatted SSH secrets from Web UI) and silently drops `port`, `opts`, and `password`. Note [tests/test_command_helpers.py](file:///Users/imshakil/GitHub/imshakil/pacli/tests/test_command_helpers.py#L59-L66) masked this by passing `"key:/tmp/id_rsa"` manually. **Fix in next patch.** |
| **#12** | `enhancement` | `chore: add pipeline for issue recognize` | `.github/` has 6 CI/publish workflows and `dependabot.yml`, but no `.github/ISSUE_TEMPLATE/` forms and no automated issue triage/labeling workflow (`actions/labeler` or issue-triage workflow). **Include in next patch/minor.** |
| **#78** | `enhancement` | `Phase 6: SSO and enterprise identity (v3.4+)` | Epic for OIDC, SAML, `idp_subject ↔ sinduk_id`, SCIM/webhook offboarding, CI workload OIDC (`docs/phases/phase-6-sso.md`). **Split across `v3.1.0` (Google/OIDC + Password) and `v3.2.0` (SAML/SCIM/CI OIDC).** |
| **#118** | `enhancement` | `OIDC login (sinduk login --sso) with device-code/browser flow and short-lived tokens` | Directly implements Gmail/Google + OIDC login for CLI and `/admin`. **Primary deliverable for `v3.1.0`.** |
| **#119** | `enhancement` | `SAML login through pluggable relay auth layer` | Enterprise SAML on the same `AuthProvider` layer. **Defer to `v3.2.0`.** |
| **#120** | `enhancement` | `idp_subject ↔ sinduk_id binding, group ACL mapping, and SCIM/webhook deprovisioning` | Split: `idp_subject` binding & verified email display in `v3.1.0`; group ACL mapping & SCIM/webhook auto-deprovisioning in `v3.2.0`. |
| **#121** | `enhancement` | `CI workload identity (GitHub Actions OIDC federation)` | Token exchange for GitHub Actions OIDC JWTs so CI needs no long-lived `SINDUK_SYNC_TOKEN`. **Target `v3.2.0`.** |
| **#122** | `docs, enhancement` | `Vision: sinduk v3 — local-first secrets for solo users and teams` | Checklist still has `- [ ] #72`–`#77` unchecked despite all of `#72`–`#77` being closed and `v3.0.1` shipped. **Sync checkboxes & close completed milestones `#2`–`#7`.** |

### Open PRs & Repo Drift
- **PR #164** (`chore(deps): bump the actions group with 13 updates`): Review/merge in `v3.0.2`.
- **PR #70** (`Sinduk v3.0`, branch `sinduk-v3.0`, updated `2026-09-15`): Stale/superseded by `v3.0.0`/`v3.0.1` merges — close cleanly.
- **Docs & legacy cleanup drift:**
  - [README.md](file:///Users/imshakil/GitHub/imshakil/pacli/README.md#L33-L179) still tells users to install `sinduk[web]==3.0.0b0` and use `imShakil/sinduk@v3.0.0-beta`.
  - [CHANGELOG.md](file:///Users/imshakil/GitHub/imshakil/pacli/CHANGELOG.md#L5) still says `3.0.0-beta.1 (unreleased)` (missing `v3.0.0` and `v3.0.1` notes).
  - [sinduk/commands/utils.py](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/commands/utils.py#L181) (`short`) and [sinduk/commands/ai.py](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/commands/ai.py#L9) (`ai`) are still registered despite `"to be removed in v3.0"` deprecation notices.

---

## 4. Proposed Roadmap for Next Versions

### Release A — `v3.0.2` (Bugfix, Missing Env & Repo Hygiene)
1. **Fix `#11`:** Refactor `_prompt_updated_ssh_secret` to parse via `parse_secret_payload`, preserve `port`/`opts`/`password`, write `serialize_ssh_secret` (or `key:`-prefixed legacy), and add non-prefixed regression tests.
2. **Fix missing env & VPS deployment config:**
   - Commit the `/health` proxy fix in [nginx/sinduk.mhosen.com.conf](file:///Users/imshakil/GitHub/imshakil/pacli/nginx/sinduk.mhosen.com.conf).
   - Add `.env.example` and `.env.vps.example` covering all compose, server, and web variables.
   - Align `SINDUK_SERVER_MAX_UPLOAD_MB=32` in `docker-compose.vps.yml`, expose `SINDUK_WEB_INACTIVITY_MINUTES`, and add `SINDUK_WEB_SESSION_COOKIE_SECURE` in `sinduk/web/app.py`.
   - Support `SINDUK_CONFIG_DIR` / `SINDUK_SERVER_DB` and `SINDUK_SERVER_TRUST_PROXY` (`ProxyFix` + real client IP in `server_audit`).
3. **CI & Issue Hygiene (`#12`, `#122`, `#164`, `#70`):**
   - Add `.github/ISSUE_TEMPLATE/` (bug/feature) + `.github/workflows/issue-triage.yml` (`#12`).
   - Merge `#164`, close stale PR `#70`, update `README.md` / `CHANGELOG.md` for `v3.0.1`/`v3.0.2`, check off `#72`–`#77` in `#122`, and close milestones `#2`–`#7`.

### Release B — `v3.1.0` (Server Core Auth + Zero-Knowledge Recovery)
1. **Relay Core Password Auth:**
   - Add `principal_credentials` table + `expires_at` / `auth_method` on `tokens` in `server_storage.py`.
   - Add `POST /api/v2/auth/login` + `POST /api/v2/auth/logout` with Argon2id verification and `LoginThrottle`.
   - Add `SINDUK_OWNER_EMAIL` / `SINDUK_OWNER_PASSWORD` bootstrap support + `sinduk org bootstrap --email --password` & `sinduk org set-password`.
2. **Gmail / Google OIDC Login — Invite-Only (`#118`, `#120` part 1):**
   - Implement OIDC Auth Code + PKCE (`/api/v2/auth/oidc/start`, `/api/v2/auth/oidc/callback`, and device/loopback flow for `sinduk login --sso`).
   - Enforce `email_verified`, invite-only principal email check, `SINDUK_OWNER_EMAIL`, and `SINDUK_ADMIN_EMAILS`; bind immutable `(idp_issuer, idp_subject)` on `principals`.
   - Surface verified email + `idp_subject ↔ sinduk_id` binding in `/admin` and Request Inbox (`sinduk web`).
3. **Complete 3-Layer Zero-Knowledge Recovery System:**
   - **Personal Store & Device Identity Recovery (New — `SecretStore` + `sinduk web`):**
     - Currently, forgetting the local master password permanently locks `sqlite3.db` and `user_identity.json`.
     - Add an offline **Personal Recovery Key** (`sinduk_prec_…`, 256-bit CSPRNG, shown/downloadable once at `sinduk init` / Web UI setup or generated via `sinduk recovery personal`). It wraps the raw master key locally in `~/.config/sinduk/recovery_wrap.bin` (zero server key escrow).
     - Add `sinduk recover` CLI + **"Forgot master password? Use recovery key"** flow on the [`sinduk/web/app.py`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/web/app.py) login screen to unwrap the master key, set a new master password, atomically re-key everything via [`sinduk/master_rekey.py`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/master_rekey.py), and optionally rotate the recovery key.
   - **Team Vault Recovery UX Upgrade (`sinduk recovery`):**
     - Build on existing `SINDUK_RECOVERY_KEY` in [`sinduk/commands/device.py`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/commands/device.py#L281-L334): add `sinduk recovery create --all`, `sinduk recovery restore --vault ...` (guided replacement of a lost admin device), and a Web UI prompt when creating vaults with fewer than 2 admins.
   - **Relay Admin/Owner Recovery (`sinduk-server`):**
     - Keep `sinduk org recover-owner` ([`sinduk/commands/org.py`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/commands/org.py#L65-L84)), plus add `sinduk org set-password` / `sinduk org bind-email` to reset forgotten relay passwords or re-bind Google `idp_subject` from the server host, alongside Gmail owner sign-in fallback (`SINDUK_OWNER_EMAIL`).
4. **Admin Console & CLI UX:**
   - Update `/admin` (`relay_admin.html` / `relay_admin.js`) with **Sign in with Google**, **Password Login**, **Invite by Email**, and **Token** tabs.
   - Add `sinduk login` (password or `--sso`) and `sinduk logout` CLI commands storing short-lived relay tokens in `sync_config.json`.

### Release C — `v3.2.0` (Developer / EnvOps Parity + Enterprise SSO Part 2)
1. **Bitwarden & Infisical Parity — High-ROI Local/Client Features (Zero Breaking Wire Changes):**
   - **TOTP / 2FA codes (`--totp`):** Pure-Python RFC 6238 TOTP inside `password` records (`otpauth://` import from Bitwarden JSON/CSV, `sinduk get <label> --totp`, live 30s countdown + copy in Web UI).
   - **CLI Generator & Vault Health Audit:** Expose [`sinduk/helpers.py`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/helpers.py#L87-L99) and [`sinduk/strength.py`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/strength.py) via `sinduk generate` (passwords + Diceware passphrases, `sinduk add --generate`) and `sinduk doctor` / Web UI **Vault Health** (weak, reused, stale/`needs_rotation` secrets, plus opt-in HIBP k-anonymity prefix check).
   - **Rich Item Types & Organization:** Add `note` secret type, optional `notes`, `tags`, `folder` path, `expires_at` TTL, and multi-URI fields inside the existing AEAD JSON payload (`sinduk list --tag`, collapsible folders in Web UI, lossless Bitwarden import).
   - **Personal Store History & Soft Trash:** Local `secret_revisions` + soft-delete (`deleted_at` with restore/purge) in `SecretStore` to match team vault `history`/`rollback`.
   - **Infisical-style EnvOps (`sinduk run` & `env`):**
     - Client-side `${VAR}` secret interpolation + layered `--base-vault` / `--fallback-env` inheritance in `sinduk run`.
     - `sinduk env diff --file .env` (compare vault against local `.env` / `.env.example`), `sinduk env template` (export keys-only `.env.example`), and `sinduk env clone` (promote keys between environments).
     - `sinduk scan` (check staged git diff / workspace `.env` against local/vault secret values to prevent accidental commits).
2. **Enterprise SSO & Relay Controls (`#119`, `#120` part 2, `#121`):**
   - **Relay Token Lifecycle & IP Allowlisting:** `expires_at`, optional `allowed_cidrs`, and a **Tokens** tab in `/admin` (inspect active/expired tokens, revoke individual tokens without offboarding the principal).
   - **Audit Export & Metadata Webhooks:** Capture real client IP when `SINDUK_SERVER_TRUST_PROXY=1`, add CSV/JSON audit export (`GET /api/v2/org/audit/export`, `sinduk org audit --export`), and metadata-only webhooks (Slack/Discord/HTTP on bundle push, offboarding, or join request — zero plaintext).
   - **#120 part 2:** IdP group → org role / vault ACL mapping, auto-suggested vault requests, and SCIM / webhook deprovisioning triggering immediate token revocation + pending offboarding.
   - **#119:** SAML 2.0 support on the same `AuthProvider` interface.
   - **#121:** GitHub Actions OIDC workload identity federation for CI `sinduk run` without static `SINDUK_SYNC_TOKEN`.

### Release D — `v3.3.0` (Browser Extension, Zero-Knowledge Sharing & Runtime Agent)
1. **Sinduk Browser Extension (Chrome / Edge / Firefox MV3 + Native Messaging Host):**
   - **Architecture (`sinduk browser` + `extension/`):**
     - **Phase 1 (Desktop Native Messaging — Recommended first):** A lightweight Python native messaging host (`sinduk-nm` / `sinduk browser-host`, registered via `sinduk browser install-host --chrome|--firefox`) communicating over `stdio` with an MV3 extension (`extension/`).
     - **Why Native Messaging over local HTTP (`127.0.0.1:58371`):** Chrome/Firefox strictly pin `allowed_origins` / `allowed_extensions` to the extension's ID, eliminating website CSRF/DNS-rebinding surfaces, works on-demand without keeping `sinduk web` running, reuses Python `sinduk.core` + `SecretStore` + `VaultManager` + OS keychain (`sinduk/keychain.py`) with **zero crypto re-implementation in JS**, and syncs new/updated logins back through Bundle v2 (`auto_push_vault`).
     - **Phase 2 (Optional Standalone Relay Mode):** Direct browser decryption of `sinduk-server` Bundle v2 vaults via WebCrypto/WASM for Chromebook/CLI-less users (deferred until desktop Native Messaging is solid).
   - **Core Extension UX & Security Rules:**
     - **Exact/eTLD+1 Domain Matching:** Match current tab origin against `domain` / `uris` across **Personal Store** and **Team Vaults** (using existing payload fields in [`sinduk/helpers.py`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/helpers.py#L180-L189)); never autofill across `https://` → `http://` downgrades, hidden inputs, or cross-origin frames, and fill only on explicit user click / shortcut (`Cmd/Ctrl+Shift+L`).
     - **1-Click Fill + TOTP Auto-Copy:** Fill username/password and auto-copy active 6-digit TOTP code (with clipboard auto-clear) + badge showing matching entry count.
     - **Save / Update Prompt:** Detect login form submission / password change and prompt to save into Personal Store or a writable Team Vault (`editor`/`admin`).
     - **Built-in Generator & Auto-Lock:** Generate strong passwords/passphrases in the popup; keep master key only in `sinduk-nm` memory (inactivity timeout + OS keychain option, never stored in `chrome.storage`).
2. **Ephemeral One-Time Secret Sharing (`sinduk send` — Bitwarden Send parity):**
   - Client encrypts payload with a random key placed in the URL `#fragment`; relay stores only ciphertext + `expires_at` + `max_views` (`/api/v2/sends`) and deletes on first read or expiry.
3. **Secret Watcher / Runtime Agent & Infra Bridges (Infisical Agent parity):**
   - `sinduk run --watch` (restart/signal a process on vault updates) and `sinduk k8s sync` (apply decrypted secrets directly into a Kubernetes `Secret` via API/pipe without writing YAML to disk).
   - `sinduk export --format tfvars` (Terraform variable output), minimal Python SDK (`sinduk.sdk.load_env()`), and opt-in WebAuthn/Passkey unlock for `sinduk web`.
4. **v3 Hardening & Audit:**
   - Remove deprecated `short` / `ai` commands and complete the external cryptography review of `sinduk/core/`.

---

## 5. Bitwarden & Infisical Gap Matrix (Feasible & OSS-Aligned)

To stay aligned with [docs/phases/README.md](file:///Users/imshakil/GitHub/imshakil/pacli/docs/phases/README.md#L168-L176) non-goals, this excludes hosted SaaS, server-side key escrow, per-secret ACLs inside a shared key, and read-auditing claims.

| Competitor | Gap in `sinduk` Today | Proposed Feature | Why It Fits Without Breaking Zero-Knowledge | Target |
|---|---|---|---|---|
| **Bitwarden** | No 2FA codes | `totp` (`otpauth://`) + `get --totp` + Web UI timer | Stored inside existing encrypted secret JSON | `v3.2.0` |
| **Bitwarden** | No CLI generator; [`strength.py`](file:///Users/imshakil/GitHub/imshakil/pacli/sinduk/strength.py) unused in CLI | `sinduk generate` (password + passphrase) + `sinduk doctor` (weak/reused/HIBP k-anonymity) | 100% local evaluation; HIBP sends only 5-char SHA-1 prefix | `v3.2.0` |
| **Bitwarden** | No `note`, `tags`, `folder`, or multi-URI; personal store lacks history/trash | `note` type, encrypted `tags`/`folder`/`uris`/`expires_at`, personal `secret_revisions` + soft trash | All metadata stays inside AEAD record payload / local SQLite | `v3.2.0` |
| **Bitwarden** | No browser autofill or save-on-submit | MV3 Browser Extension (`extension/`) + `sinduk-nm` Native Messaging host | Keys stay in local Python host (`sinduk.core`); extension ID pinned | `v3.3.0` |
| **Bitwarden** | No ephemeral external sharing | `sinduk send` (URL `#fragment` key, TTL + burn-after-read on relay) | Relay holds only opaque ciphertext; key never hits server | `v3.3.0` |
| **Bitwarden** | Password-only Web UI unlock | Optional WebAuthn/Passkey unlock for `sinduk web` | Local-only key unwrap; zero server involvement | `v3.3.0` |
| **Infisical** | No `${VAR}` refs or base-env inheritance | Client-side interpolation + `--base-vault` layering in `sinduk run` | Resolved strictly in client memory before `subprocess.run` | `v3.2.0` |
| **Infisical** | `env diff` only compares two vaults | `env diff --file .env`, `env template`, `env clone`, `sinduk scan` (git leak guard) | Pure local CLI checks against decrypted labels/values | `v3.2.0` |
| **Infisical** | Relay tokens lack TTL, IP allowlists, and per-token UI management | `expires_at`, `allowed_cidrs`, `/admin` **Tokens** panel, CSV/JSON audit export, metadata webhooks | Enforced on relay auth layer without touching vault crypto | `v3.2.0` |
| **Infisical** | No secret watcher, live K8s sync, or app SDK | `sinduk run --watch`, `sinduk k8s sync`, `tfvars` export, `sinduk.sdk` | Decryption remains local in runtime memory | `v3.3.0` |

---

## 6. Confirmed Decisions & GitHub Issues Index

**Confirmed Decisions:**
- **Monorepo:** The MV3 browser extension (`extension/`) and Native Messaging host (`sinduk-nm`) live inside `imShakil/sinduk`.
- **Invite-only Gmail OIDC:** Only `SINDUK_OWNER_EMAIL`, `SINDUK_ADMIN_EMAILS`, and principals explicitly pre-created/invited by an admin can sign in.
- **Local master password kept separate:** `SecretStore` and `v2` device keys remain encrypted locally with the master password (`sinduk web` and CLI), never unlocked by Google/server auth.
- **Zero-knowledge recovery included in `v3.1.0`:** Personal offline recovery key (`recovery_wrap.bin` + `sinduk recover` + Web UI reset via `master_rekey.py`), team `sinduk recovery create --all` / `restore`, and relay `org set-password` / `recover-owner`.

**Created & Linked GitHub Roadmap (Epics → Native Sub-Issues):**

| Milestone / Phase | Epic | Sub-Issues |
|---|---|---|
| **`v3.0.2`: Bugfixes, Env Config & CI Hygiene** | `#168` | `#11` (SSH key update bug), `#12` (issue recognition pipeline), `#169` (`.env.example`, proxy/path/cookie env vars, `32m` alignment), `#170` (`README`/`CHANGELOG`/`#122`/PR `#70` cleanup) |
| **Phase 6: SSO & enterprise identity (`v3.1.0` / `v3.2.0`)** | `#78` | `#171` (relay password login), `#172` (invite-only Gmail/Google OIDC), `#118` (OIDC CLI/flows), `#120` (`idp_subject` binding, groups, SCIM), `#119` (SAML), `#121` (GitHub Actions OIDC) |
| **Phase 7: Zero-Knowledge Recovery (`v3.1.0`)** | `#173` | `#174` (Personal offline recovery key + `sinduk recover`), `#175` (Web UI recovery reset), `#176` (Team `recovery create --all`/`restore` + Relay `org set-password`/`bind-email`) |
| **Phase 8: Bitwarden & Infisical Parity (`v3.2.0`)** | `#177` | `#178` (TOTP), `#179` (`generate` & `doctor`), `#180` (`note`/tags/folders/multi-URI/`expires_at`), `#181` (personal history & trash), `#182` (`${VAR}`/`--base-vault`/`env diff --file`/template/clone), `#183` (`sinduk scan`), `#184` (token TTL/CIDR allowlist, audit export, webhooks) |
| **Phase 9: Browser Extension, Send & Agent (`v3.3.0`)** | `#185` | `#186` (`sinduk-nm` + `install-host`), `#187` (MV3 `extension/` core & autofill), `#188` (save prompt, TOTP copy, generator, auto-lock), `#189` (`sinduk send`), `#190` (`run --watch`, `k8s sync`, `tfvars`, Python SDK), `#191` (WebAuthn unlock, remove `short`/`ai`, crypto review) |

**Ready to Execute:**
Should I begin implementing **`#168` (`v3.0.2`)** now (`#11`, `#169`, `#12`, `#170`)?
