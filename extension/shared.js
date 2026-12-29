/* Shared settings and helpers for Sinduk MV3 extension. */

const SINDUK_HOST = "com.sinduk.host";

const DEFAULT_SETTINGS = {
  autoLockMinutes: 15,
  autoCopyTotp: true,
  tokenDetectionEnabled: false,
  autoSaveMode: "prompt", // "prompt" | "new_only" | "all"
  defaultVault: "personal",
  ignoredDomains: [],
  webUiUrl: "http://127.0.0.1:58371",
  generator: {
    passphrase: false,
    length: 20,
    words: 4,
    uppercase: true,
    lowercase: true,
    digits: true,
    special: true,
    avoidAmbiguous: false,
    capitalize: true,
    includeNumber: true,
    separator: "-",
  },
};

const HIGH_CONFIDENCE_TOKEN_PATTERNS = [
  /\bghp_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{24,}\b/,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/,
  /\bxox[bp]-[A-Za-z0-9-]{16,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bsinduk_tok_[A-Za-z0-9_-]{20,}\b/,
];

function storageGet(key) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (val, err) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(val || {});
    };
    try {
      const maybePromise = chrome.storage.local.get(key, (res) => {
        const err = chrome.runtime?.lastError;
        done(res, err ? new Error(err.message || "Storage read failed") : null);
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then((res) => done(res, null), (err) => done(null, err));
      }
    } catch (e) {
      done(null, e);
    }
  });
}

function storageSet(items) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (err) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve();
    };
    try {
      const maybePromise = chrome.storage.local.set(items, () => {
        const err = chrome.runtime?.lastError;
        done(err ? new Error(err.message || "Storage write failed") : null);
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(() => done(null), (err) => done(err));
      }
    } catch (e) {
      done(e);
    }
  });
}

async function loadSettings() {
  const res = await storageGet("sindukSettings");
  const saved = res?.sindukSettings || {};
  return {
    ...DEFAULT_SETTINGS,
    ...saved,
    generator: { ...DEFAULT_SETTINGS.generator, ...(saved.generator || {}) },
  };
}

async function saveSettings(patch) {
  const current = await loadSettings();
  const next = {
    ...current,
    ...patch,
    generator: { ...current.generator, ...(patch.generator || {}) },
  };
  await storageSet({ sindukSettings: next });
  return next;
}

function getHostnameFromUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return u.hostname.toLowerCase();
  } catch {
    return "";
  }
}

function isDomainIgnored(rawUrl, ignoredDomains) {
  const host = getHostnameFromUrl(rawUrl);
  if (!host) return true;
  return (ignoredDomains || []).some((d) => host === d || host.endsWith("." + d));
}

function detectHighConfidenceToken(text) {
  const clean = String(text || "").trim();
  if (!clean || clean.length > 512) return "";
  for (const re of HIGH_CONFIDENCE_TOKEN_PATTERNS) {
    const m = re.exec(clean);
    if (m) return m[0];
  }
  return "";
}
