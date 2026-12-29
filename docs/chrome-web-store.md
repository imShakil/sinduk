# Chrome Web Store Release Guide (`Sinduk` MV3 Extension)

This guide contains everything needed to package, submit, and publish the Sinduk MV3 extension (`extension/`) on the Chrome Web Store.

Only the first version is submitted by hand. After that, release tags submit updates automatically: see [Browser Extension Releases](extension-releases.md).

---

## 1. Build the Clean Upload Zip

Run the packager from the repository root:

```bash
python3 scripts/package_extension.py --target chrome
```

This validates `manifest.json`, verifies `16x16` / `48x48` / `128x128` icon PNG dimensions, strips Gecko-only keys (`browser_specific_settings`), excludes dotfiles/`logo.svg`, and writes:

- `dist/sinduk-chrome-<version>.zip`

*(Use `--target firefox`, `--target edge` or `--target all` for the other stores.)*

---

## 2. Chrome Web Store Dashboard — Store Listing Copy

- **Title:** `Sinduk`
- **Summary (78 / 132 chars):**
  `Local-first zero-knowledge password, token, and SSH manager powered by Sinduk.`
- **Detailed Description:**
  ```text
  Sinduk connects Chrome directly to your local `sinduk` secrets manager over Chrome Native Messaging (`sinduk-nm`)—keeping master passwords, encryption keys, and plaintext secrets completely out of browser storage and away from cloud servers.

  Features:
  • Strict eTLD+1 & exact domain matching with HTTPS downgrade protection and top-frame-only autofill (Ctrl/Cmd+Shift+L or 1-click popup fill).
  • Built-in RFC 6238 TOTP 2FA countdown codes with optional auto-copy on autofill.
  • Add, search, edit, copy, or soft-delete Passwords, API Tokens, SSH credentials, and Secure Notes across your Personal Store and writable Team Vaults.
  • Save or update logins on submit with configurable behavior (Ask before saving, Auto-save new logins, or Auto-save updates + Undo toast).
  • Opt-in high-confidence token detection & right-click "Save selection as Sinduk Token".
  • Offline strong password & Diceware passphrase generator.
  • Keys stay inside `sinduk-nm` process memory with automatic idle lock and optional OS keychain caching.

  Requires the open-source `sinduk` CLI (`pipx install sinduk`) and running:
  sinduk browser install-host --chrome --extension-id <EXTENSION_ID>
  ```
- **Category:** `Productivity` (or `Workflow & Planning` / `Developer Tools`)
- **Language:** `English`
- **Official URL / Homepage URL:** `https://mhosen.com/sinduk/`
- **Support URL:** `https://github.com/imShakil/sinduk/issues`

---

## 3. Privacy Practices Tab (Copy-Paste Ready)

- **Single purpose description:**
  > Manage and autofill locally encrypted passwords, API tokens, TOTP codes, and SSH credentials from a user's local `sinduk` vault via Chrome Native Messaging.

- **Permission justifications:**
  - **`nativeMessaging`:** Bridges requests over stdio to the locally installed `com.sinduk.host` (`sinduk-nm`) executable so all decryption, Argon2id KDF, and vault writes remain outside the browser.
  - **`tabs`:** Reads active/updated tab URLs to compute matching entry counts on the extension toolbar badge, target the active tab during keyboard-shortcut autofill, and open the user's local `sinduk web` tab when requested.
  - **`activeTab`:** Accesses the active tab upon explicit user interaction from the popup or shortcut (`Ctrl/Cmd+Shift+L`).
  - **`https://*/*` & `http://*/*` Host Permissions:** Allows the top-frame-only (`all_frames: false`) content script to inspect visible login fields, autofill credentials when explicitly triggered by the user, and optionally offer to save submitted logins into the user's local vault.
  - **`clipboardWrite`:** Copies usernames, passwords, SSH commands, generated secrets, or TOTP codes only when clicked by the user (or when TOTP auto-copy is enabled during autofill).
  - **`contextMenus`:** Adds a context menu item (*"Save selection as Sinduk Token"*) so users can save selected API keys into their local vault.
  - **`storage`:** Saves non-secret extension preferences (`sindukSettings`) in `chrome.storage.local`. Never stores passwords, keys, or secrets.

- **Are you using remote code?**
  > **No.** All extension scripts and styles are bundled locally with strict CSP (`script-src 'self'; object-src 'none';`).

- **Data usage certification:**
  - Select **No data collected** across all user data categories (authentication, personal info, web history, etc. stay strictly on the user's local device via `sinduk-nm`).
  - **Privacy Policy URL:** `https://mhosen.com/sinduk/privacy.html`

---

## 4. Store Graphics & Post-Draft Step

Generated under `dist/chrome-web-store/` (RGB PNGs without alpha channel, ready for Chrome Web Store upload):
- `screenshot-1-unlock.png` (`1280x800`)
- `screenshot-2-autofill.png` (`1280x800`)
- `screenshot-3-vault.png` (`1280x800`)
- `screenshot-4-generator.png` (`1280x800`)
- `promo-small-440x280.png` (`440x280`)
- `promo-marquee-1400x560.png` (`1400x560`)

### Important Post-Upload Step (Default Extension ID)
1. Upload `dist/sinduk-chrome-<version>.zip` as a new item in the **Chrome Web Store Developer Dashboard**.
2. Google assigns your permanent 32-character **Extension ID** immediately after uploading the package (shown on the Package / Status page).
3. Record that permanent ID as `DEFAULT_CHROME_EXTENSION_ID` in `sinduk/commands/browser.py` so end users can run `sinduk browser install-host --chrome` without passing `--extension-id`.
