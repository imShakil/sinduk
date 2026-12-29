# Projects, EnvOps & CI/CD (`sinduk run`)

Sinduk supports project/environment isolation (`<project>/<env>`), layered secret injection in memory, live process restarts, Kubernetes sync, and a Flask-free Python SDK.

## 1. Projects & Environment Directories

Projects are collections of isolated encrypted vaults named `<project>/<env>` (stored on disk under `~/.config/sinduk/vaults/<project>/<env>`). Each environment keeps its own encryption key and membership log so `app/dev` access never grants `app/prod` decryption.

```sh
sinduk project create app --envs dev,staging,prod
sinduk project list
sinduk env list app
```

Compare keys without ever printing secret values, generate `.env.example` templates, or clone across environments:

```sh
sinduk env diff app dev prod
sinduk env diff app prod --file .env.example --json
sinduk env template app prod -o .env.example
sinduk env clone app dev staging --overwrite --dry-run
```

## 2. Layering Order & Interpolation (`sinduk run`)

`sinduk run` merges layers in memory from **lowest to highest priority**:

1. **Parent shell environment** (`os.environ`, or `PATH` only with `--clean-env`)
2. **`--fallback-env`** (local `.env` file path or environment/vault name)
3. **`--base-vault`** (repeatable or comma-separated base vaults loaded in order)
4. **Target vault** (`--project <p> --env <e>`, `--vault <name>`, or Personal Store)

After merging, `${VAR}` and `${VAR:-default}` references are resolved client-side in memory (use `--no-interpolate` to keep literals or `--strict-interpolate` to fail on missing references).

```sh
sinduk run --base-vault app/base --project app --env prod -- uvicorn app:app
sinduk run --project app --env dev --watch -- python app.py
```

## 3. Kubernetes Sync & Leak Scanning

Pipe Kubernetes `Secret` YAML directly into `kubectl apply` without writing secrets to disk:

```sh
sinduk k8s sync --name app-secrets --namespace prod --project app --env prod
```

Scan working trees or staged git diffs before committing:

```sh
sinduk scan --staged
sinduk scan --hook-config > .pre-commit-config.yaml
```

## 4. Python SDK (`sinduk.sdk`)

Use decrypted secrets directly in Python apps without installing `[web]` extras:

```python
from sinduk.sdk import SindukClient, load_env

env = load_env(project="app", env="prod", base_vaults=["app/base"])
```

## 5. GitHub Actions (`SINDUK_IDENTITY`)

Create a machine identity scoped to one environment:

```sh
sinduk identity create --machine ci-prod --project app --env prod
sinduk sync push app/prod
```

The `identity` holds the key that decrypts the vault, so it has to be a GitHub secret: the relay never has it. The relay login does not need one.

**Sign in to the relay without a token**

1. Set `SINDUK_PUBLIC_URL` on the relay to the address your workflows use.
2. In `/admin`, click **Add machine**, choose its vaults and **GitHub Actions, without a token**, then enter the repository and, ideally, a branch or GitHub environment. For a machine that already exists, use **GitHub Actions → Allow a repository**, or:

   ```sh
   sinduk org github add <principal_id> acme/app --ref main
   ```

3. Let the job ask GitHub for its identity, and leave out `token`:

   ```yaml
   permissions:
     contents: read
     id-token: write
   steps:
     - uses: imShakil/sinduk@v3.4.0
       with:
         identity: ${{ secrets.SINDUK_IDENTITY }}
         server: https://relay.example.com # exactly SINDUK_PUBLIC_URL
         project: app
         env: prod
         command: pytest
   ```

Each run gets its own relay session for 15 minutes. `sinduk run --vault`, `sinduk scan --vault` and the Python SDK also sign in this way without the action, when `SINDUK_SYNC_SERVER` is set and no token is.

- Without a branch or environment, anyone who can push to the repository can use the rule. `--ref` takes a branch, or a full ref with wildcards such as `refs/tags/v*`.
- If several rules match, the most specific wins: environment, then branch or tag, then repository.
- The rule remembers GitHub's ID for the repository on first use. If you rename or recreate the repository, remove the rule and add it again.

**With a stored token** (other CI systems, or a relay GitHub can't be used with):

```yaml
- uses: imShakil/sinduk@v3.2.0
  with:
    identity: ${{ secrets.SINDUK_IDENTITY }}
    server: ${{ vars.SINDUK_SYNC_SERVER }}
    token: ${{ secrets.SINDUK_SYNC_TOKEN }}
    project: app
    env: prod
    command: pytest
```
