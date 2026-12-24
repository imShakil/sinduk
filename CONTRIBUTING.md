# Contributing

Thanks for helping. For security problems, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

1. For anything larger than a small fix, open an issue first so we can agree on the approach.
2. Set up the project as described in the [developer guide](docs/developer-guidelines.md).
3. Add a test that fails without your change.
4. Run `pre-commit run --all-files` and `pytest`. If you touched the web UI or the admin console, also run
   `tests/browser/run.sh`.
5. Open a pull request against `main` and describe what changes for users.

Changes to `sinduk/core/` affect the signed vault format. They need tests for the matching rows of the
[threat model](docs/phases/README.md#threat-model).
