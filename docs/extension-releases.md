# Browser Extension Releases

Pushing a release tag (`v3.4.0`) releases the extension together with the CLI:

- **GitHub release:** `sinduk-chrome-<version>.zip`, `sinduk-firefox-<version>.zip` and `sinduk-edge-<version>.zip` are attached to it.
- **Stores:** the *Publish browser extension* workflow submits the new version to the Chrome Web Store, Firefox Add-ons and Edge Add-ons. Each store then reviews it before users get it.

The extension takes its version from the tag, so `extension/manifest.json` needs no edit. Tags with a suffix (`v3.4.0-rc1`) are not sent to the stores.

| Browser | Installs from |
|---|---|
| Chrome, Brave, Chromium, Opera, Vivaldi | Chrome Web Store |
| Edge | Edge Add-ons, or the Chrome Web Store |
| Firefox | Firefox Add-ons |

Safari is not supported: it needs a separate macOS app and an Apple Developer account.

## Set up a store

A store without credentials is skipped with a warning, so stores can be added one at a time. Add the secrets under **Settings → Environments → `browser-stores`** and limit that environment to `v*` tags.

The first version has to be submitted by hand in each store's dashboard. The [Chrome Web Store guide](chrome-web-store.md) has listing text that also suits the others. Build the packages to upload with `python3 scripts/package_extension.py --target all`; they are written to `dist/`.

### Chrome Web Store

1. In Google Cloud, enable the **Chrome Web Store API**, create a [service account](https://developer.chrome.com/docs/webstore/service-accounts) and download a JSON key for it. It needs no Google Cloud roles.
2. In the [Developer Dashboard](https://chrome.google.com/webstore/devconsole/), add the service account's email under **Account**.

| Secret | Value |
|---|---|
| `CHROME_PUBLISHER_ID` | Publisher ID, from the dashboard's **Publisher → Settings** |
| `CHROME_EXTENSION_ID` | The item's 32-letter ID |
| `CHROME_SERVICE_ACCOUNT_KEY` | The whole JSON key file |

### Firefox Add-ons

Create a key at [Manage API Keys](https://addons.mozilla.org/developers/addon/api/key/), signed in as an author of the add-on (`sinduk@sinduk.dev`).

| Secret | Value |
|---|---|
| `AMO_JWT_ISSUER` | JWT issuer |
| `AMO_JWT_SECRET` | JWT secret |

### Edge Add-ons

In [Partner Center](https://partner.microsoft.com/dashboard/microsoftedge/), open **Publish API** and create an API key. The key expires, so note its date.

| Secret | Value |
|---|---|
| `EDGE_PRODUCT_ID` | Product ID, from the extension's overview page |
| `EDGE_CLIENT_ID` | Client ID |
| `EDGE_API_KEY` | API key |

## When a store fails

The stores are independent, and none of them holds back PyPI, Docker or the GitHub release. The error is shown on the workflow run.

- **Temporary failure:** use **Re-run failed jobs**.
- **Store set up after the release:** submit an existing tag to that store only:

  ```sh
  gh workflow run extension-publish.yml --ref v3.4.0 -f store=edge
  ```

- **An earlier version is still in review:** Edge refuses a new one until that review ends. Run the command above afterwards.
- **The version already exists:** stores never accept the same version twice. Release a new one.
