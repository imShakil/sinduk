# Browser Extension (MV3 + `sinduk-nm`)

The Sinduk browser extension bridges **Chrome, Edge, Brave, and Firefox** directly to your local vault over Native Messaging (`sinduk-nm`). Master passwords, encryption keys, and plaintext secrets remain strictly in local host memory—never in browser storage.

## 1. Install & Register the Native Messaging Host

1. Install Sinduk (`pipx install "sinduk[web]"` or `"sinduk[all]"`).
2. Install the extension from the Chrome Web Store or load `extension/` unpacked in `chrome://extensions`.
3. Register the local Native Messaging manifest (`com.sinduk.host`):

```sh
# Chrome (use --edge for Edge, --brave for Brave)
sinduk browser install-host --chrome --extension-id <EXTENSION_ID>

# Firefox
sinduk browser install-host --firefox

# Verify status
sinduk browser status
```

## 2. Security Guarantees

- **Zero Browser Key Storage:** Only non-secret UI preferences (`auto-lock`, `auto-copy TOTP`, `save behavior`, `default vault`, `ignored domains`, and local Web UI URL) live in `chrome.storage.local`.
- **Host Inactivity Auto-Lock:** Vault decryption keys stay in `sinduk-nm` memory and clear automatically after your configured timeout (with optional OS keychain caching via `sinduk unlock`).
- **Strict Origin Matching:** Exact & `eTLD+1` matching with `https://` -> `http://` downgrade protection and top-frame-only (`all_frames: false`) injection.

See the [Extension Privacy Policy](https://mhosen.com/sinduk/privacy.html) and [Chrome Web Store Release Guide](../chrome-web-store.md).

## 3. Daily Usage

- **Autofill:** Click an entry in **This site** or press `Ctrl+Shift+L` (`Cmd+Shift+L` on macOS). Enable **Auto-copy TOTP code on autofill** to copy live 2FA codes automatically during login.
- **Full Item CRUD:** Add, edit, copy, or trash `password`, `token`, `ssh`, and `note` entries from the **Vault** tab across Personal Store or writable team vaults.
- **Save & Update Detection:** Prompt on form submit (or opt in to automatic saving with Undo notification), right-click **"Save selection as Sinduk Token"**, or enable clipboard/page API token detection.
- **Password & Passphrase Generator:** Customize length and character sets (uppercase, lowercase, digits, symbols) or Diceware passphrases right in the **Generator** tab.
- **1-Click Web UI Launch:** Click **Web UI** in the extension header to open `sinduk web` (starting it in the background automatically if stopped).
