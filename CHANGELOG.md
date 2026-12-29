# Changelog

Versions follow [Semantic Versioning](https://semver.org).

## 3.4.0 (unreleased)

### Added

- Releases include the browser extension: Chrome, Firefox and Edge packages are attached to the GitHub release, and the
  new version is submitted to the Chrome Web Store, Firefox Add-ons and Edge Add-ons once each store has credentials. The
  extension's version now comes from the release tag. See `docs/extension-releases.md`.

- GitHub Actions can sign in to the relay with the workflow's own identity, so no relay token is stored in GitHub. Allow a
  repository, branch or environment under **GitHub Actions** in `/admin`, or with `sinduk org github` (`#121`).
- Join requests show the email of the requester's relay account, and whether SSO confirmed it, next to the safety code in
  the Request Inbox and `sinduk team requests` (`#120`).

### Changed

- On a relay with SSO, `sinduk join` connects people invited by email for one SSO session instead of 30 days, and
  `sinduk login --sso` renews it. Someone disabled at the identity provider no longer keeps access for weeks (`#120`).

### Fixed

- An email changed by an admin no longer counts as verified until its owner signs in with SSO again.
- In Edge, the extension popup shows the `install-host --edge` command instead of the one for Chrome.

## 3.3.0 (unreleased)

### Added

- **Brand Identity & Logo Redesign:**
  - Redesigned the Sinduk treasure-chest mark (`sinduk/web/static/logo.svg`, `docs/logo.svg`, `extension/logo.svg`),
    added a multi-size `sinduk/web/static/favicon.ico`, added `sinduk` SVG icon across `sinduk web` and Relay `/admin`,
    and updated extension icons (`16x16`, `48x48`, `128x128`), `docs/index.html`, and `README.md`.
- **MV3 Browser Extension & Native Messaging Host (`#186`–`#188`):**
  - Added `sinduk/browser_host.py` (`sinduk-nm` stdio Native Messaging bridge) and `sinduk browser install-host` /
    `uninstall-host` / `status` CLI commands with pinned extension IDs and inactivity auto-lock in host memory (`#186`).
  - Added Chrome/Edge/Firefox MV3 extension under `extension/` with strict `eTLD+1`/exact domain matching,
    `https://` → `http://` downgrade protection, top-frame-only autofill (`Cmd/Ctrl+Shift+L`), and 1-click fill (`#187`).
  - Added manual `password`/`token`/`ssh`/`note` item creation, lightweight vault CRUD (search, copy, edit, trash),
    login submit & opt-in token detection prompts, opt-in auto-save mode with Undo toast, live TOTP copy, and built-in
    password/passphrase generator (`#188`).
- **Ephemeral Secret Sharing (`#189`), Runtime Watcher & Infra Bridges (`#190`), WebAuthn & Cleanup (`#191`):**
  - Zero-knowledge `sinduk send` (`create`, `receive`, `delete`), Relay `/api/v2/sends` burn-after-read endpoints,
    `/send/<id>` browser WebCrypto decryptor, and Web UI **Share** button (decryption key stored only in URL `#fragment`).
  - Runtime secret watcher (`sinduk run --watch`), in-memory Kubernetes secret sync (`sinduk k8s sync`), Terraform
    `sinduk export --format tfvars`, and Flask-free Python SDK (`sinduk.sdk.load_env()` / `SindukClient`).
  - Optional FIDO2/WebAuthn ES256 passkey quick-unlock for local `sinduk web` (`sinduk/webauthn.py`,
    `Backup → Passkey` + lock screen button), removed deprecated `short` (`linklyhq.py`) & `ai` commands, added header
    `vault_id` check in `sinduk/core/bundle.py`, and documented crypto readiness in `docs/CRYPTO_REVIEW.md`.
- **Invite links (`#238`, `#239`):** one expiring, single-use link connects a new member. The relay creates the account with
  its role and vault access (`/api/v2/org/invites`), the link opens a page with the steps, and `sinduk join "<link>"` sets up
  the computer, connects it and requests the vaults. A vault admin still compares the safety code and signs.
- Relay `/admin`: **Invite person** creates a link and the People list shows each person's progress, with **New link** and
  **Cancel invite** (`#240`). **Add machine** is a separate form with token expiry and allowed IP ranges (`#241`).
- Relay `/admin`: sortable tables, and search, status filter and confirmation for requests (`#242`).

### Fixed

- Audit exports from the relay contain every matching entry instead of stopping at 1,000, the sidebar shows the real
  total, and a person's Sinduk user ID can be cleared (`#242`).
- Relay `/admin` shows only a sign-in card while signed out, reloads only what an action changed, and keeps the session
  and data when a reload fails (such as on the rate limit). A revoked or expired token now clears the console.
- Relay `/admin` offers "Complete without proof" only when a signed removal is missing, not after any error.
- Relay `/admin` no longer offers **Approve** on join requests: it added nobody and used up the invite. A vault admin
  approves them with `sinduk team approve`. For add/remove member requests the button is now **Mark done**.
- `sinduk web` shows the relay's join and add/remove member requests in the **Request Inbox**. **Approve & Sign** checks
  the identity locally, signs the change, syncs it, and only then marks the request approved (`#237`).
- `sinduk team invite`, `requests` and `approve` use the vault's name on the relay, like sync and vault access do, instead
  of an internal ID that had no access rules. Invites created by an older version need to be made again.
- Vault invites and join requests work for vault names containing a slash, such as `app/prod`.

## 3.2.0 (unreleased)

### Added

- **Vault UX & Bitwarden/Infisical Parity (`#178`–`#181`):**
  - Built-in RFC 6238 TOTP 2FA authenticator (`#178`, zero new runtime dependencies): base32 & `otpauth://` support,
    Bitwarden JSON/CSV TOTP import, `sinduk get <label> --totp [--clip]`, and live 30s countdown + copy button in the
    Local Web UI.
  - Password/passphrase generator & Vault Health audit (`#179`): `sinduk generate [--passphrase]`, `sinduk add --generate` /
    `--passphrase`, `sinduk doctor` CLI + Web UI Health Audit (weak, reused, expiring, rotation flags) with opt-in HIBP
    k-anonymity breach check (sending only the 5-char SHA-1 prefix).
  - Rich items & organization (`#180`): `note` secret type, encrypted JSON metadata (`folder`, `tags`, `uris`, `notes`,
    `expires_at`), lossless Bitwarden JSON/CSV import, `--tag`/`--folder` filtering in `sinduk list` & Web UI sidebar.
  - Personal Store revision history & soft-delete trash (`#181`): local `secret_revisions` + `deleted_at` with atomic
    master re-key support (`master_rekey.py`), `sinduk history`/`sinduk rollback` Personal Store support, `sinduk trash`
    (`list`, `restore`, `purge`), and Web UI History + Trash views.
- **Infisical-style EnvOps, Secret Leak Scanner & Relay Token/Webhook Controls (`#182`–`#184`):**
  - Client-side `${VAR}` / `${VAR:-default}` interpolation with cycle detection and `--base-vault` / `--fallback-env`
    layering in `sinduk run`, plus `sinduk env diff --file`, `sinduk env template`, and `sinduk env clone` (`#182`).
  - Client-side secret leak scanner (`#183`): `sinduk scan [PATHS...]` and `sinduk scan --staged` (plus
    `--hook-config`) to catch leaked Personal Store, Team Vault, or Sinduk token values without printing plaintext.
  - Relay token lifecycle, CIDR allowlists, audit export, & metadata-only webhooks (`#184`): token listing/revocation,
    TTL + per-token IP CIDR enforcement, `/admin` **Tokens** & **Webhooks** tabs + audit CSV/JSON export (with CSV
    formula neutralization), `sinduk org token` / `sinduk org webhook` / `sinduk org audit --export`, and SSRF-validated
    metadata-only webhooks (`bundle.pushed`, `request.created`, `principal.offboarded`).

## 3.1.0 (unreleased)

### Added

- Relay v2 password authentication (`#171`): Argon2id password hashing for owner/admin and person principals,
  `RelayLoginThrottle` exponential backoff, expiring session tokens (`SINDUK_TOKEN_TTL_SECONDS`), headless env
  bootstrap (`SINDUK_OWNER_EMAIL` / `SINDUK_OWNER_PASSWORD`), `/api/v2/auth/login` + `/logout`, `/admin` login &
  password management UI, and `sinduk org bootstrap --email --password` / `set-password`.
- Invite-only Google/OIDC SSO (`#172`): Authorization Code + PKCE, JWKS ID token verification, strict invite-only policy
  (`SINDUK_OWNER_EMAIL`, `SINDUK_ADMIN_EMAILS`, pre-invited principals in `principals`), immutable `(idp_issuer, idp_subject)`
  binding (`#120` prep), and `/admin` Sign in with Google + Invite by Email dialog.
- Relay CLI authentication (`#118`): `sinduk login` (password, `--sso` browser loopback callback, and `--sso --device`
  device-code flow) and `sinduk logout`.
- Zero-knowledge recovery across personal, team, and relay layers (`#173`–`#176`):
  - Personal Store offline Personal Recovery Key (`sinduk_prec_…`) wrapped locally in `recovery_wrap.bin` via X25519
    sealing on `sinduk init` / `sinduk recovery personal`, and atomic `sinduk recover` re-keying (`sqlite3.db`,
    `user_identity.json`, and vault caches) surviving normal `sinduk passwd` changes.
  - Web UI Emergency Kit banner & download, **Backup → Recovery Key** tab, **Forgot master password?** lock-screen
    recovery flow (`/api/auth/recover`), and low-admin (`< 2 admins`) recovery key prompt inside the Team modal.
  - `sinduk recovery create --all`, guided `sinduk recovery restore --vault …` (with `--pull`, `--remove-user`,
    `--rotate-recovery`, `--push`), and relay host `--db`/`--local` modes for `sinduk org set-password` & `bind-email`.

## 3.0.2 (unreleased)

### Added

- `.env.example` documenting all Compose, Relay server, Web UI, CLI, and CI environment variables.
- Config & deployment environment overrides: `SINDUK_CONFIG_DIR`, `SINDUK_SERVER_DIR`, `SINDUK_SERVER_DB`,
  `SINDUK_SERVER_TRUST_PROXY` (`ProxyFix` + real client IP in server audit entries), `SINDUK_RATE_LIMIT_MAX`,
  `SINDUK_RATE_LIMIT_WINDOW`, and `SINDUK_WEB_SESSION_COOKIE_SECURE`.
- Issue templates (`.github/ISSUE_TEMPLATE/`) and automated issue triage workflow (`.github/workflows/issue-triage.yml`).

### Fixed

- `sinduk update` on SSH credentials now parses existing JSON/legacy payloads, writes the `key:` prefix properly,
  and preserves `port`, `opts`, and `password` (`#11`).
- Aligned `SINDUK_SERVER_MAX_UPLOAD_MB=32` in `docker-compose.vps.yml` with Nginx `client_max_body_size 32m` and routed
  `/health` in `nginx/sinduk.mhosen.com.conf`.

## 3.0.1

### Added

- VPS compose stack (`docker-compose.vps.yml`) running `sinduk-server` and `sinduk-web` behind Nginx HTTPS
  (`nginx/sinduk.mhosen.com.conf`), with `SINDUK_WEB_ALLOWED_HOSTS` and `SINDUK_WEB_TRUST_PROXY` (`#167`).

## 3.0.0

First stable v3 release. The cryptographic design has not been independently audited yet — keep a separate copy of
critical secrets.

### Breaking

- **Team vaults from 2.1.0 or older cannot be opened.** Export them with `sinduk backup export` using the old version,
  delete them, then import the backup with this one and add the members again. Personal secrets are not affected.
- The relay's `/api/v1`, `sinduk server token create` and `--disable-v1` are gone. Create access tokens with
  `sinduk org bootstrap` and `sinduk org add-principal`, or in the admin console.
- `sinduk team add-member` needs the person's Sinduk ID: `--id sinduk_id_…`.
- `sinduk device link --pair` needs `--vault`, `--project` with `--env`, or `--all`. It used to link every vault if you
  chose none.
- `sinduk sync pull` no longer imports `.sinduk` files or takes `--password`. Use `sinduk backup import`.
- Clients refuse a relay on plain `http://`, except on the same machine. Set `SINDUK_ALLOW_HTTP=1` for an encrypted
  private network.
- `sinduk server start` listens on `127.0.0.1` unless you pass `--host`.
- The Docker image runs as an ordinary user and stores its data in `/data`. Compose adopts an
  existing volume by itself; see the [hosting guide](docs/setup-and-hosting.md#backing-up-and-upgrading-the-relay) otherwise.

### Added

- Signed, end-to-end encrypted team vaults: the relay cannot read secrets, forge changes or alter membership.
- Sync through a relay, a shared folder or S3; project environments; `sinduk run`; machine identities for CI; linked
  devices; recovery keys; secret history and rollback.
- Admin console: add a person, grant vault access and copy a ready-to-run connect command in one step.
- `sinduk sync push --replace-older` puts a newer vault back after the relay was restored from a backup.
- Web UI: create a vault, get one shared with you, or remove one from this computer, all from the home screen. Removing
  warns you when a vault holds something that was never synced.
- Web UI: getting-started checklist, your Sinduk ID, two-way sync, light and dark themes shared with the admin console.

### Security

- Text from a synced vault could run as script in the web UI. It is now escaped, and both consoles only run their own
  scripts.
- An org admin could remove the relay owner, and the only owner could lock everyone out.
- Files holding tokens and secrets are readable only by their owner.
- Repeated wrong passwords in the web UI are slowed down.
- The GitHub Action no longer pastes its inputs into a shell script.
- Dependencies with known vulnerabilities are updated.

### Fixed

- Editing a secret in the web UI opened it blank and dropped its username and domain.
- Machine and recovery identities could not open a vault stored on the same machine.
- A running web UI could overwrite vaults created from the terminal.
- `sinduk web stop` did not work on macOS.
