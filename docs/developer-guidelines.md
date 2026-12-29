# Developer Guidelines for sinduk

**sinduk** is a secure, local-first secrets manager with CLI and Web UI interfaces. Built with Python, Click, Flask, and Fernet encryption.

## Quick Start

```bash
git clone https://github.com/imShakil/sinduk.git && cd sinduk
pip install -e ".[all]" pytest pre-commit && pre-commit install
sinduk --help
```

## Project Structure

| Path | Contents |
|---|---|
| `sinduk/core/` | The signed vault format: identities, membership log, records, bundles, trust, transports |
| `sinduk/v2_vault.py`, `v2_sync.py` | A vault's live state on disk, and syncing it |
| `sinduk/vault.py` | Team vaults for the CLI and web UI; the local SQLite view of the state |
| `sinduk/store.py` | Personal secrets and the master password |
| `sinduk/server*.py` | The relay: `/api/v2`, storage and the admin console |
| `sinduk/commands/` | One module per CLI command group |
| `sinduk/web/` | The local web UI, plus `ui.css`, `ui.js` and `icons.js`, which the admin console shares |
| `tests/` | Python tests; `tests/browser/` drives both consoles in Chrome |

## Coding Standards

- **Python**: PEP 8 with Black (120 char), Flake8, MyPy, Bandit (via pre-commit)
- **Naming**: Classes=PascalCase, functions=snake_case, constants=UPPER_SNAKE_CASE
- **Docs**: Docstrings with Args, Returns, Raises
- **Types**: Add type hints to functions

Run: `pre-commit run --all-files`

## Architecture

### Core Components

- **SecretStore** ([`sinduk/store.py`](../sinduk/store.py)): Personal master password, encryption/decryption, CRUD operations
- **VaultManager** ([`sinduk/vault.py`](../sinduk/vault.py)): Per-vault database creation, RBAC (viewer, editor, admin), the signed state and its local view
- **SyncServerDB & App** ([`sinduk/server.py`](../sinduk/server.py)): Self-hosted zero-knowledge relay server for token auth, encrypted blob storage, and audit trails
- **SyncClient** ([`sinduk/sync_client.py`](../sinduk/sync_client.py)): Client-side push/pull HTTP handler for syncing encrypted vault blobs
- **CLI Commands** ([`sinduk/commands/`](../sinduk/commands/)): Click-based command handlers (`team`, `sync`, `server`, `secrets`, `backup`, `ssh`, `web`)
- **Web API** ([`sinduk/web/app.py`](../sinduk/web/app.py)): Flask REST API with session auth, vault switching, team management, and audit log endpoints
- **Utilities**: Helpers, logging, SSH config parsing, password strength meter, URL shortening

### Data Flow

Personal: input → command or route → `SecretStore` (master password) → encryption → SQLite.
Team: input → `VaultManager` → signed change in `v2_state.json` → local SQLite view → bundle → relay, folder or S3.

### Key Points

- Both CLI and Web UI share the same SQLite database (`~/.config/sinduk/sqlite3.db`)
- The master key is derived with Argon2id. Team vaults use AEAD records and Ed25519 signatures
- Master password is never stored, derived on-demand
- Web endpoints require `@require_auth` decorator

## Adding Features

### New CLI Command

1. Create file in [`sinduk/commands/`](../sinduk/commands/) or add to existing
2. Use Click decorators and `@master_password_required` if needed
3. Register in [`sinduk/cli.py`](../sinduk/cli.py)

### New Web Endpoint

1. Add route to [`sinduk/web/app.py`](../sinduk/web/app.py)
2. Use `@require_auth` decorator
3. Return JSON responses
4. In markup use `data-click="fn(...)"`, never `onclick`: the page policy blocks inline scripts

### New Secret Type

1. Update [`sinduk/store.py`](../sinduk/store.py)
2. Add CLI options in [`sinduk/commands/secrets.py`](../sinduk/commands/secrets.py)
3. Update web UI in [`sinduk/web/templates/index.html`](../sinduk/web/templates/index.html) and [`sinduk/web/static/app.js`](../sinduk/web/static/app.js)

## Testing

```bash
pytest                          # Run all tests
pytest --cov=sinduk              # With coverage
pytest tests/test_store.py      # Specific file
npm ci --prefix tests/browser && tests/browser/run.sh   # Web UI and admin console, needs Chrome
```

Focus on: encryption/decryption, database ops, master password verification, API endpoints.

## Security Checklist

- [ ] Master password verification required?
- [ ] Secrets properly encrypted?
- [ ] User input validated?
- [ ] No secrets in logs?
- [ ] Database operations safe (parameterized queries)?
- [ ] Web endpoints authenticated?
- [ ] Error messages don't leak information?

## Build & Release

```bash
python -m build && pip install dist/sinduk-*.whl  # Build & test
git tag v3.0.0-beta.1 && git push origin v3.0.0-beta.1  # tests, then PyPI, Docker Hub and a GitHub release
```

Tags without a suffix (`v3.4.0`) also submit the browser extension to its stores: see [Browser Extension Releases](extension-releases.md).

## Git Workflow

**Branches**: `feature/`, `fix/`, `docs/`, `refactor/` | **Commits**: `type(scope): description`

## Common Tasks

```bash
sinduk web --no-browser          # Run web UI (http://127.0.0.1:58371)
mypy sinduk/                     # Type checking
sqlite3 ~/.config/sinduk/sqlite3.db ".schema"  # View DB schema
```

## Troubleshooting

**Pre-commit failing**: `black sinduk/ && pre-commit run --all-files`

**Import errors**: `pip install -e .`

**SQLite threading error in Web UI**: Add `check_same_thread=False` to sqlite3.connect() or use thread-local connections.

## Resources

- [Click Docs](https://click.palletsprojects.com/)
- [Flask Docs](https://flask.palletsprojects.com/)
- [Cryptography Lib](https://cryptography.io/)
- [PEP 8](https://pep8.org/)
- [GitHub Repo](https://github.com/imshakil/sinduk)

---

**Last Updated**: 2026-12-24 | **Maintainer**: Mobarak Hosen Shakil
