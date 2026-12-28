/* Shared helpers and Native Messaging bridge for Sinduk MV3 extension. */

const SINDUK_HOST = "com.sinduk.host";

const DEFAULT_SETTINGS = {
  autoLockMinutes: 15,
  autoCopyTotp: true,
  tokenDetectionEnabled: false,
  autoSaveMode: "prompt", // "prompt" | "new_only" | "all"
  defaultVault: "personal",
  ignoredDomains: [],
  webUiUrl: "http://127.0.0.1:58371",
};

const HIGH_CONFIDENCE_TOKEN_PATTERNS = [
  /\bghp_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{24,}\b/,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/,
  /\bxox[bp]-[A-Za-z0-9-]{16,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bsinduk_tok_[A-Za-z0-9_-]{20,}\b/,
];

function sendHost(action, payload = {}) {
  return new Promise((resolve, reject) => {
    const req = { action, ...payload };
    try {
      chrome.runtime.sendNativeMessage(SINDUK_HOST, req, (resp) => {
        const err = chrome.runtime.lastError;
        if (err) {
          return reject(new Error(err.message || "Native host unavailable"));
        }
        if (!resp) {
          return reject(new Error("Empty response from sinduk-nm host"));
        }
        if (!resp.ok) {
          return reject(new Error(resp.error || "Host request failed"));
        }
        resolve(resp);
      });
    } catch (e) {
      reject(e);
    }
  });
}

async function loadSettings() {
  const res = await chrome.storage.local.get("sindukSettings");
  return { ...DEFAULT_SETTINGS, ...(res?.sindukSettings || {}) };
}

async function saveSettings(patch) {
  const current = await loadSettings();
  const next = { ...current, ...patch };
  await chrome.storage.local.set({ sindukSettings: next });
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
