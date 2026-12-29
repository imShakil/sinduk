# Sinduk Setup & Hosting Guide

Complete guide to setting up the **Sinduk Relay Server** on a VPS/cloud host, managing your org via the **Relay Admin Console**, connecting **CLI clients**, using the **Local Web UI**, and running **CI/CD** with machine identities.

---

## Architecture Overview

| Component | Where it runs | Purpose |
|---|---|---|
| **Relay Server (`sinduk-server`)** | VPS / Cloud / Tailnet | Stores **encrypted** Bundle v2 blobs, org principals, ACLs, and server audit log. Never sees plaintext secrets. |
| **Relay Admin Console (`/admin`)** | Served by `sinduk-server` | Web UI for org admins to manage people, devices, vault ACLs, audit logs, and offboarding status. |
| **CLI Client (`sinduk`)** | Developer laptops & CI | Encrypts/decrypts secrets locally, signs membership changes, runs `sinduk run` in memory. |
| **Local Web UI (`sinduk web`)** | `127.0.0.1` on user's laptop | Browser UI with Vault Folder Explorer, Grid/List secret views, SSH terminal, and **Request Inbox**. |

---

## 1. Hosting the Relay Server on a VPS / Cloud

### Option A: Python + `systemd` + Caddy (Recommended for VPS)

1. **Install `sinduk[server]` on the VPS** (Ubuntu/Debian example):
   ```bash
   python3 -m venv /opt/sinduk-venv
   /opt/sinduk-venv/bin/pip install --upgrade pip
   /opt/sinduk-venv/bin/pip install "sinduk[server]"
   ```

2. **Create the service user and the organization owner** (run once, as the user the service runs as):
   ```bash
   sudo useradd --system --create-home --home-dir /var/lib/sinduk sinduk
   sudo -u sinduk HOME=/var/lib/sinduk /opt/sinduk-venv/bin/sinduk org bootstrap --name "Alice Owner"
   ```
   Save the printed access token (`sinduk_tok_...`): you need it for the **Relay Admin Console** and `sinduk org ...`.

3. **Create a `systemd` service** (`/etc/systemd/system/sinduk-relay.service`):
   ```ini
   [Unit]
   Description=Sinduk Relay
   After=network.target

   [Service]
   Type=simple
   User=sinduk
   Group=sinduk
   WorkingDirectory=/var/lib/sinduk
   Environment="HOME=/var/lib/sinduk"
   ExecStart=/opt/sinduk-venv/bin/sinduk-server start --host 127.0.0.1 --port 58380
   Restart=on-failure
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```

   Start it:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now sinduk-relay
   ```

4. **Terminate HTTPS with Caddy** (`/etc/caddy/Caddyfile`):
   ```caddyfile
   relay.example.com {
       reverse_proxy 127.0.0.1:58380 {
           header_up X-Real-IP {remote_host}
       }
   }
   ```
   Reload Caddy (`sudo systemctl reload caddy`) and verify:
   ```bash
   curl -fsS https://relay.example.com/api/v2/health
   ```

   *(Using Nginx instead? Proxy `https://relay.example.com` to `http://127.0.0.1:58380` with Let's Encrypt / Certbot TLS.)*

### Option B: Docker & Docker Compose

#### Using Docker Compose (Recommended)

```bash
# Optional: copy and customize environment defaults (domain, upload limits, proxy trust)
cp .env.example .env

# Start using Docker Hub image (or build locally)
docker compose up -d
docker compose up -d --build

# Expose on all interfaces (default binds 127.0.0.1:8742)
SINDUK_BIND_ADDR=0.0.0.0:8742 docker compose up -d

# Start with built-in Caddy HTTPS reverse proxy profile
docker compose --profile tls up -d

# Or run both Relay + Client Web UI behind Nginx HTTPS on a VPS
docker compose -f docker-compose.vps.yml up -d

# View logs, check status, or stop (keeps sinduk_server_data volume)
docker compose logs -f sinduk-server
docker compose ps
docker compose down
```

#### Using `docker run` directly

```bash
docker pull imshakil/sinduk-server:latest

docker run -d \
  --name sinduk-relay \
  -p 127.0.0.1:8742:8742 \
  -v sinduk_server_data:/data \
  imshakil/sinduk-server:latest
```

#### Container Admin & Health Commands

```bash
# First-time org owner bootstrap (supports optional --email / --prompt-password)
docker compose exec sinduk-server sinduk org bootstrap --name "Alice Owner" --email alice@example.com --prompt-password

# Recover a new bearer token if lost (without losing org data)
docker compose exec sinduk-server sinduk org recover-owner

# Add/invite a team member (by email for password/Google SSO, or with bearer token)
docker compose exec sinduk-server sinduk org add-principal --name "Bob" --email bob@example.com --kind person --role member

# Check server status & health
docker compose exec sinduk-server sinduk-server status
curl -fsS http://127.0.0.1:8742/api/v2/health
```

> **Zero-setup headless bootstrap & Invite-Only Google SSO:**
> On first startup with an empty DB, setting `SINDUK_OWNER_EMAIL` (plus `SINDUK_OWNER_PASSWORD` if using password login) in `.env` automatically creates the owner principal.
> To enable invite-only Google login, create an OAuth Web Client in Google Cloud Console with authorized redirect URI `https://relay.example.com/api/v2/auth/oidc/callback`, set `SINDUK_PUBLIC_URL`, `SINDUK_OIDC_CLIENT_ID`, and `SINDUK_OIDC_CLIENT_SECRET` in `.env`, and optionally list `SINDUK_ADMIN_EMAILS`. Unknown Google accounts are always rejected unless pre-invited by an admin.
>
> **Letting the identity provider decide who has access:** also set `SINDUK_AUTH_MODES=token,oidc`. Relay passwords and tokens issued by an admin keep working after someone is disabled at the provider; SSO sessions run out within 8 hours. Offboard the person in `/admin` to end everything at once and to ask vault admins to remove them. Nothing can take back secrets already synced to their computer.

### Option C: Private Tailscale Mesh (Zero Public Ports)

```bash
sinduk server start --host 127.0.0.1 --port 58380 --daemon
tailscale serve --bg 58380
```
Clients use `https://<machine>.<tailnet>.ts.net` as their sync server URL.

---

### Backing up and upgrading the relay

Everything the relay keeps is in one SQLite file, `server.db`: in `/data/` with Docker, and in
`.config/sinduk/server/` under the service's home directory otherwise. It holds encrypted vaults, names, access rules
and token hashes, but nothing that can decrypt a secret.

```bash
# Back up while it runs (copying the file directly can miss recent writes)
sqlite3 server.db ".backup 'sinduk-relay-backup.db'"
```

To restore, stop the relay, replace `server.db` with the backup, remove `server.db-wal` and `server.db-shm`, and start it.
Clients that synced after the backup was taken refuse the older copy, because it looks like a rollback attack. For each
such vault, someone with write access and the newest copy puts it back:

```bash
sinduk sync push app/prod --replace-older
```

To upgrade, back up first, then install the new version and restart the service, or pull the new image and run
`docker compose up -d`.

**From a Docker image before version 3:** the relay no longer runs as root, so the old volume's files need a new owner.
Compose does this on start. With plain `docker run`, do it once, and mount the volume at `/data`:

```bash
docker run --rm --user 0 -v sinduk_server_data:/data imshakil/sinduk-server chown -R sinduk:sinduk /data
```

---

## 2. Using the Relay Admin Console (`/admin`)

Once the relay is running behind HTTPS (or locally at `http://127.0.0.1:58380/admin`):

1. Open **`https://relay.example.com/admin`** in your browser.
2. Sign in using your relay email + password, click **Sign in with Google** (if OIDC is configured), or paste an org owner/admin bearer token (`sinduk_tok_...`) under **or use an admin token** and click **Connect**.
3. From the sidebar tabs you can manage:
   - **People:** Add/invite human (`person`, optionally by email/password without static tokens) or CI (`machine`) principals, update relay passwords, or click **Offboard** to immediately revoke a user's relay tokens.
   - **Offboarding:** Track `offboarding pending` status until vault admins have signed `remove_member` + key rotation in all affected vaults.
   - **Devices:** Register or immediately revoke a lost laptop's relay access.
   - **Vault access:** Grant or revoke `read` / `write` / `owner` access per vault (`app/dev`, `app/prod`).
   - **Audit Log:** Filter and inspect server ciphertext access and admin events.

> **Security note:** Org admins on the Relay Admin Console control *who can talk to the relay*, **not** who can decrypt secrets. Only a **vault admin** on their local client can cryptographically add/remove vault members or rotate vault keys.

---

## 3. Setting Up Clients & Connecting Your Team

### Admin / First User Setup

1. **Install `sinduk` locally:**
   ```bash
   pipx install sinduk
   ```
2. **Initialize your master password and team identity:**
   ```bash
   sinduk init
   sinduk team init
   ```
3. **Point your client at the Relay Server (via token or login session):**
   ```bash
   # Option A: short-lived login session (password or Google SSO)
   sinduk login --server https://relay.example.com --sso
   # (On headless machines: sinduk login --server https://relay.example.com --sso --device)
   # Or password login:
   sinduk login --server https://relay.example.com --email owner@example.com

   # Option B: static bearer token
   sinduk sync config set --server https://relay.example.com --token <your-sinduk_tok>
   ```
4. **Create per-environment project vaults:**
   ```bash
   sinduk project create app --envs dev,staging,prod
   ```
   *(Recommended: add a second admin or create an offline recovery key so you never lose access if an admin loses their master password:)*
   ```bash
   sinduk recovery create --project app --env prod
   ```
5. **Add secrets and push:**
   ```bash
   sinduk add --project app --env prod DB_URL "postgres://..."
   sinduk sync push app/prod
   ```

### Onboarding a Teammate (Bob)

1. **Org Admin** opens `/admin`, clicks **Invite person**, enters Bob's name, role and vaults, and sends him the link. It works once and expires after 7 days unless you choose otherwise. With an email address Bob can also sign in with SSO. Set `SINDUK_PUBLIC_URL` on the relay so links use its public address.
   The **People** list then shows how far Bob is: *Invited*, *Waiting for vault approval* or *Ready*. **New link** replaces a lost or expired link, and **Cancel invite** withdraws one he has not used.
2. **Bob** opens the link, installs Sinduk, and runs the command it shows:
   ```bash
   sinduk join "https://relay.example.com/join/inv_...#..."
   ```
   This sets up Sinduk if needed, connects him for 30 days (a relay password renews that), asks for his vaults, and shows his **safety code**.
   If the relay has SSO and Bob was invited by email, the connection lasts only as long as an SSO session (8 hours, or `SINDUK_TOKEN_TTL_SECONDS`). He renews it with `sinduk login --sso`, so disabling him at the identity provider also ends his relay access.
3. **Vault Admin** opens `sinduk web`, then the vault's **Team → Request Inbox**, compares the safety code with Bob in person or on a call, and clicks **Approve & Sign**.
   The request also shows the email of Bob's relay account and whether SSO confirmed it. That is only a hint: whoever opened the invite link first has their key on that account, so always compare the safety code.
4. **Bob** pulls and uses the vault:
   ```bash
   sinduk sync pull app/prod
   sinduk run --project app --env prod -- pytest
   ```

Without an invite, Bob can send his ID (`sinduk team id --copy`) to the vault admin, who runs `sinduk team add-member app/prod --id <bob_sinduk_id> --role editor` and `sinduk sync push app/prod`. He then connects with a token from `/admin` or `sinduk login`.

---

## 4. Using the Local Web UI (`sinduk web`)

Launch the local dashboard (bound strictly to `127.0.0.1:58371`):

```bash
sinduk web
```

Features in the Local Web UI:
- **Vault Folder Explorer:** Main view displays `Personal Store` and all team vaults as folders.
- **Grid & Multi-Column List View:** Inside any vault, toggle between **Grid** cards and **List** rows (Name, Type, Last Updated, Added, Actions: View / Copy / Edit / Delete / SSH).
- **Rich Items, 2FA & Organization:** Store **Note** items alongside Password/Token/SSH, attach folders, tags, multiple URIs, expiration dates, and TOTP seeds (live 30s countdown & copy in View modal; CLI: `sinduk get <label> --totp`, `sinduk list --folder ... --tag ...`).
- **Vault Health & Passphrase Generator:** Run `sinduk generate --passphrase`, `sinduk doctor [--hibp]`, or click **Health** in the Local Web UI (HIBP breach checks are opt-in and transmit only the 5-character SHA-1 prefix).
- **Revision History & Soft-Delete Trash:** Roll back Personal Store or team vault secrets (`sinduk history` / `sinduk rollback` or **History** in the View modal), and restore or purge soft-deleted Personal Store items (`sinduk trash list|restore|purge` or **Trash** in the sidebar).
- **📥 Request Inbox:** Inside a team vault, open the Team modal to review pending join, `add_member` and `remove_member` requests (including those waiting on the relay), compare safety codes, and click **Approve & Sign** (which wraps keys or removes members + rotates the vault key).

---

## 5. Multi-Device Linking & Offboarding Runbooks

### Adding a New Laptop
- On the **new laptop**: `sinduk device link --name work-macbook` (prints `sinduk_pair_...` + safety code).
- On your **existing laptop**: `sinduk device link --pair <sinduk_pair_...> --all`.

### Lost Device
```bash
sinduk device revoke <device_id> --all --server https://relay.example.com --token <admin_tok>
```
This revokes the device, rotates keys in every affected vault, and cuts off its relay access immediately.

### Zero-Knowledge Recovery (Master Password, Vault & Relay)
- **Forgotten local master password (`sinduk_prec_…`):** Generated automatically on `sinduk init` / Web UI setup (or via `sinduk recovery personal`) and wrapped locally in `~/.config/sinduk/recovery_wrap.bin`. Reset offline with `sinduk recover` or click **Forgot master password? Use recovery key** on the Web UI lock screen, or download the Emergency Recovery Kit under **Backup → Recovery Key**.
- **Lost vault admin device (`sinduk_recovery_…`):** Create an offline recovery admin across all your vaults with `sinduk recovery create --all` (or in the Web UI Team modal when `< 2 admins`). To recover on a new device:
  ```bash
  sinduk recovery restore --vault app/prod --pull --remove-user <old_sdk_id> --rotate-recovery --push
  ```
- **Relay host account recovery:** Run directly on the relay host (`--db`) or via API:
  ```bash
  sinduk org recover-owner
  sinduk org set-password <principal_id> --db /data/server.db
  sinduk org bind-email <principal_id> new@example.com --clear-idp --db /data/server.db
  ```

### Offboarding a Person Leaving the Team
1. **Immediate relay cut-off (Org Admin):**
   In `/admin` click **Offboard**, or via CLI:
   ```bash
   sinduk org offboard <bob_principal_id> --vaults app/dev,app/prod --user-id <bob_sdk_user_id>
   ```
   Bob's relay tokens are revoked immediately (`HTTP 401`), and offboarding status becomes `offboarding pending`.
   `--user-id` is Bob's vault identity (`sdk_…`, shown by `sinduk team vault-info <vault>`); the relay needs it to check the removal.
2. **Cryptographic removal & rotation (Vault Admin):**
   In `sinduk web`, open the vault's **Team → Request Inbox**, check which member the removal is for and click **Approve & Sign**. This removes them, rotates the vault key and syncs. Seeing the relay's requests needs relay **Owner** access to that vault, or an org admin account.
   Or from a terminal: `sinduk team remove-member <vault> <user_id>`, then `sinduk sync push <vault>`.
   The relay marks a vault done only when the pushed Bundle v2 carries a signed `remove_member` for Bob followed by `rotate_key`, in the same vault (same genesis) it held when offboarding started. Approving or rejecting relay requests proves nothing. When every vault is proven, the status becomes `completed`.
   For vaults that cannot carry that proof (for example a vault that was never pushed), an org admin can force completion; it is then recorded as `completed_unverified`.

---

## 6. CI/CD with Machine Identities (`sinduk run`)

1. Create a machine identity scoped to one environment:
   ```bash
   sinduk identity create --machine ci-prod --project app --env prod
   ```
2. Store `SINDUK_IDENTITY` (and `SINDUK_SYNC_TOKEN`) as GitHub Actions Secrets, and `SINDUK_SYNC_SERVER` as a GitHub Actions Variable.
3. Use [`imShakil/sinduk-action`](https://github.com/imShakil/sinduk-action) in your workflow:
   ```yaml
   - uses: imShakil/sinduk-action@v1
     with:
       identity: ${{ secrets.SINDUK_IDENTITY }}
       server: ${{ vars.SINDUK_SYNC_SERVER }}
       token: ${{ secrets.SINDUK_SYNC_TOKEN }}
       project: app
       env: prod
       command: pytest
   ```
   Secrets are fetched from the Relay API, decrypted **in memory**, and injected into the child process with zero `.env` files written to disk.

   **Layering & Client-Side Interpolation:**
   - `--base-vault`: load shared defaults before the target vault (`sinduk run --base-vault app/base --project app --env prod -- uvicorn app:app`).
   - `--fallback-env`: load lowest-priority defaults from a `.env` file or environment name in `--project`.
   - `${VAR}` / `${VAR:-default}` references inside secret values are resolved strictly client-side in memory (use `--no-interpolate` to pass literally or `--strict-interpolate` to fail on missing references).

   **Environment Utilities & Leak Prevention:**
   ```bash
   sinduk env diff app prod --file .env.example --json
   sinduk env template app prod -o .env.example
   sinduk env clone app dev staging --overwrite
   sinduk scan --staged
   sinduk scan --hook-config > .pre-commit-config.yaml
   ```

   **Relay Token Lifecycle, CIDR Allowlists, Audit Export & Webhooks:**
   ```bash
   sinduk org token create <principal_id> --label ci-deploy --ttl 30d --allowed-cidr 10.0.0.0/8
   sinduk org token list
   sinduk org token revoke <token_id>
   sinduk org github add <principal_id> acme/app --ref main   # GitHub Actions signs in without a token
   sinduk org github list
   sinduk org audit --export csv -o relay-audit.csv
   sinduk org webhook create https://hooks.example.com/sinduk --events bundle.pushed,request.created,principal.offboarded
   ```
   Webhooks deliver metadata-only JSON events (never secret values) with optional HMAC-SHA256 `X-Sinduk-Signature` verification.

---

## 7. Browser Extension (`extension/` + `sinduk-nm`)

1. Install from the Chrome Web Store / unpacked `extension/` in Chrome/Edge (`chrome://extensions` → Developer mode → Load unpacked), or package a clean upload zip via `python3 scripts/package_extension.py --target chrome` (`dist/sinduk-chrome-*.zip`).
2. Register the local Native Messaging host manifest:
   ```bash
   sinduk browser install-host --chrome --extension-id <your_extension_id>
   # Or for Firefox:
   sinduk browser install-host --firefox
   ```
3. Unlock in the extension popup with your master password (optionally cached in the OS keychain). Keys stay strictly inside `sinduk-nm` memory and auto-lock on inactivity. See [docs/privacy.html](privacy.html) and [docs/chrome-web-store.md](chrome-web-store.md) for privacy and Chrome Web Store submission details.

---

## 8. Ephemeral Sharing, Watcher, Kubernetes Sync & Python SDK (`#189`–`#191`)

- **One-time secret sharing (`sinduk send`):** Encrypts locally with AES-256-GCM and keeps the key exclusively in the URL `#fragment`:
  ```bash
  sinduk send create --secret STRIPE_KEY --ttl 1h --max-views 1 --clip
  sinduk send receive "https://relay.example.com/send/<id>#<key>"
  ```
- **Runtime watcher & infra bridges:**
  ```bash
  sinduk run --watch --project app --env prod -- uvicorn app:app
  sinduk k8s sync --name app-secrets --namespace prod --project app --env prod
  sinduk export --format tfvars --project app --env prod -o terraform.tfvars --yes
  ```
- **Python SDK (`sinduk.sdk`):** Call `from sinduk.sdk import load_env; load_env(project="app", env="prod")` to load secrets strictly in memory.
- **Cryptography audit specification:** See [CRYPTO_REVIEW.md](CRYPTO_REVIEW.md).
