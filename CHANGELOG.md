# Changelog

Versions follow [Semantic Versioning](https://semver.org).

## 3.0.0-beta.1 (unreleased)

First beta of version 3. Try it with test data first: the cryptographic design has not been independently reviewed yet.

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
