# Installation & Optional Extras

Sinduk requires **Python 3.10+** and runs on macOS and Linux. (`pacli` remains available as a backward-compatible CLI alias.)

## Recommended Install (`pipx`)

```sh
pip install pipx
pipx ensurepath
pipx install "sinduk[web]"
sinduk --version
```

## Standard `pip` Install

```sh
pip install "sinduk[web]"
```

## Package Extras

Choose only the components you need:

| Extra | Install Command | What It Adds |
|---|---|---|
| Core CLI | `pip install sinduk` | Local encrypted store, team crypto (`sinduk.core`), `sinduk run`, SSH CLI, import/export |
| `web` | `pip install "sinduk[web]"` | Local Web UI (`sinduk web`), WebAuthn Passkeys, and interactive in-browser SSH terminal |
| `server` | `pip install "sinduk[server]"` | Self-hosted Relay v2 (`sinduk-server` / `sinduk server`) with Waitress & `/admin` console |
| `s3` | `pip install "sinduk[s3]"` | S3 / R2 / MinIO vault sync transport (`boto3`) |
| `keychain` | `pip install "sinduk[keychain]"` | OS keychain master key caching via `sinduk unlock --remember 1h` |
| `all` | `pip install "sinduk[all]"` | All features above |

## From Source (Development)

```sh
git clone https://github.com/imShakil/sinduk.git
cd sinduk
pip install -e ".[all]" pytest pre-commit
sinduk --help
```

See [Developer Guidelines](../developer-guidelines.md) for running tests and browser checks.
