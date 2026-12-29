/* Service worker for Sinduk MV3 extension: badge matching, autofill shortcut, context menu, and save/auto-save orchestration. */

// Firefox runs this as an event page, where the manifest loads shared.js first and importScripts is undefined.
if (typeof importScripts === "function") importScripts("shared.js");

// The unlocked key lives only in the sinduk-nm process, so every request must share one long-lived host.
// (sendNativeMessage would start a fresh, locked process each time.) The open port also keeps this context alive.
let hostPort = null;
let nextRequestId = 1;
const pendingRequests = new Map();

function connectHost() {
  const port = chrome.runtime.connectNative(SINDUK_HOST);
  port.onMessage.addListener((resp) => {
    const pending = pendingRequests.get(resp?.request_id);
    if (!pending) return;
    pendingRequests.delete(resp.request_id);
    if (resp.ok) pending.resolve(resp);
    else pending.reject(new Error(resp.error || "Host request failed"));
  });
  port.onDisconnect.addListener(() => {
    // Chrome reports the reason in lastError, Firefox in port.error.
    const reason = chrome.runtime.lastError?.message || port.error?.message || "Native host unavailable";
    if (hostPort === port) hostPort = null;
    for (const [id, pending] of pendingRequests) {
      if (pending.port !== port) continue;
      pendingRequests.delete(id);
      pending.reject(new Error(reason));
    }
  });
  return port;
}

function sendHost(action, payload = {}) {
  return new Promise((resolve, reject) => {
    const requestId = nextRequestId++;
    try {
      hostPort ??= connectHost();
      pendingRequests.set(requestId, { resolve, reject, port: hostPort });
      hostPort.postMessage({ ...payload, action, request_id: requestId });
    } catch (e) {
      pendingRequests.delete(requestId);
      reject(e);
    }
  });
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "sinduk-save-token",
    title: "Save selection as Sinduk Token",
    contexts: ["selection"],
  });
});

async function updateBadgeForTab(tabId, url) {
  if (!tabId || !getHostnameFromUrl(url || "")) {
    if (tabId) await chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
    return;
  }
  try {
    const res = await sendHost("match_tab", { url });
    const count = (res.matches || []).length;
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#10b981" });
    await chrome.action.setBadgeText({ tabId, text: count > 0 ? String(count) : "" });
  } catch {
    await chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
  }
}

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (tab?.url) void updateBadgeForTab(tabId, tab.url);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab?.url) {
    void updateBadgeForTab(tabId, tab.url);
  }
});

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== "autofill-login") return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url) return;
  try {
    const res = await sendHost("match_tab", { url: tab.url });
    const top = res.matches?.[0];
    if (!top) return;
    const settings = await loadSettings();
    await chrome.tabs.sendMessage(tab.id, {
      type: "SINDUK_AUTOFILL",
      match: top,
      autoCopyTotp: Boolean(settings.autoCopyTotp),
    });
  } catch {
    // Locked or no host installed; user can unlock via popup.
  }
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "sinduk-save-token" || !tab?.id) return;
  const raw = String(info.selectionText || "").trim();
  if (!raw || raw.length > 512) return;
  const host = getHostnameFromUrl(tab.url || "");
  try {
    const status = await sendHost("status");
    if (!status.unlocked) return;
    const settings = await loadSettings();
    await chrome.tabs.sendMessage(tab.id, {
      type: "SINDUK_SHOW_SAVE_PROMPT",
      kind: "token",
      domain: host,
      label: host ? `${host}-token` : "web-token",
      secret: raw,
      vaults: (status.vaults || []).filter((v) => v.writable),
      defaultVault: settings.defaultVault,
    });
  } catch {
    // Ignore when host unavailable
  }
});

async function handleFormSubmit(msg, tabId) {
  const settings = await loadSettings();
  if (isDomainIgnored(msg.url, settings.ignoredDomains)) return;

  let status;
  try {
    status = await sendHost("status");
  } catch {
    return;
  }
  if (!status.unlocked) return;

  const writableVaults = (status.vaults || []).filter((v) => v.writable);
  const matchRes = await sendHost("match_tab", { url: msg.url }).catch(() => ({ matches: [] }));
  const matches = matchRes.matches || [];
  const existing = matches.find((m) => (m.username || "").toLowerCase() === (msg.username || "").toLowerCase()) || null;
  if (existing && existing.password === msg.password) return;

  const host = getHostnameFromUrl(msg.url);
  if (settings.autoSaveMode === "all" && existing && existing.writable) {
    await sendHost("update_item", {
      id: existing.id,
      vault: existing.vault,
      type: "password",
      username: msg.username || existing.username,
      password: msg.password,
      domain: existing.domain || host,
      uris: existing.uris,
      notes: existing.notes,
      tags: existing.tags,
      folder: existing.folder,
      totp: existing.totp,
    });
    await chrome.tabs.sendMessage(tabId, {
      type: "SINDUK_TOAST_SAVED",
      message: `Updated ${existing.label} in ${existing.vault}`,
      undo: { mode: "restore_password", vault: existing.vault, existing },
    });
    return;
  }

  if ((settings.autoSaveMode === "new_only" || settings.autoSaveMode === "all") && !existing) {
    const targetVault = writableVaults.some((v) => v.name === settings.defaultVault)
      ? settings.defaultVault
      : "personal";
    const saved = await sendHost("save_item", {
      vault: targetVault,
      label: host || "web-login",
      type: "password",
      username: msg.username || "",
      password: msg.password,
      domain: host,
      uris: [msg.url.split("?")[0]],
    });
    await chrome.tabs.sendMessage(tabId, {
      type: "SINDUK_TOAST_SAVED",
      message: `Saved login for ${host} to ${targetVault}`,
      undo: { mode: "delete_new", vault: targetVault, id: saved.id },
    });
    void updateBadgeForTab(tabId, msg.url);
    return;
  }

  await chrome.tabs.sendMessage(tabId, {
    type: "SINDUK_SHOW_SAVE_PROMPT",
    kind: "password",
    domain: host,
    url: msg.url.split("?")[0],
    label: existing ? existing.label : host,
    username: msg.username || "",
    password: msg.password,
    existingId: existing?.writable ? existing.id : null,
    existingVault: existing?.writable ? existing.vault : null,
    vaults: writableVaults,
    defaultVault: settings.defaultVault,
  });
}

async function handleTokenCopied(msg, tabId) {
  const settings = await loadSettings();
  if (!settings.tokenDetectionEnabled || isDomainIgnored(msg.url, settings.ignoredDomains)) return;
  const detected = detectHighConfidenceToken(msg.text);
  if (!detected) return;
  try {
    const status = await sendHost("status");
    if (!status.unlocked) return;
    const host = getHostnameFromUrl(msg.url);
    await chrome.tabs.sendMessage(tabId, {
      type: "SINDUK_SHOW_SAVE_PROMPT",
      kind: "token",
      domain: host,
      label: host ? `${host}-token` : "api-token",
      secret: detected,
      vaults: (status.vaults || []).filter((v) => v.writable),
      defaultVault: settings.defaultVault,
    });
  } catch {
    // Host locked or missing
  }
}

async function handleConfirmSave(msg, tabId) {
  if (msg.existingId && msg.existingVault) {
    await sendHost("update_item", {
      id: msg.existingId,
      vault: msg.existingVault,
      type: "password",
      username: msg.username || "",
      password: msg.password,
      domain: msg.domain,
      uris: msg.url ? [msg.url] : [msg.domain],
    });
  } else if (msg.kind === "token") {
    await sendHost("save_item", {
      vault: msg.vault || "personal",
      label: msg.label || "api-token",
      type: "token",
      secret: msg.secret,
      domain: msg.domain || "",
    });
  } else {
    await sendHost("save_item", {
      vault: msg.vault || "personal",
      label: msg.label || msg.domain || "web-login",
      type: "password",
      username: msg.username || "",
      password: msg.password,
      domain: msg.domain || "",
      uris: msg.url ? [msg.url] : [msg.domain],
    });
  }
  if (tabId && msg.pageUrl) void updateBadgeForTab(tabId, msg.pageUrl);
  return { ok: true };
}

async function handleUndoSave(msg) {
  const undo = msg.undo;
  if (!undo) return { ok: false };
  if (undo.mode === "delete_new" && undo.id) {
    await sendHost("delete_item", { vault: undo.vault || "personal", id: undo.id });
    return { ok: true };
  }
  if (undo.mode === "restore_password" && undo.existing) {
    const prev = undo.existing;
    await sendHost("update_item", {
      id: prev.id,
      vault: prev.vault,
      type: "password",
      username: prev.username,
      password: prev.password,
      domain: prev.domain,
      uris: prev.uris,
      notes: prev.notes,
      tags: prev.tags,
      folder: prev.folder,
      totp: prev.totp,
    });
    return { ok: true };
  }
  return { ok: false };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const tabId = sender?.tab?.id;
  if (msg?.type === "SINDUK_HOST_REQUEST") {
    // Only the popup may issue raw host requests; content scripts run inside untrusted pages.
    if (sender?.id !== chrome.runtime.id || sender.url?.split(/[?#]/)[0] !== chrome.runtime.getURL("popup.html")) {
      return false;
    }
    sendHost(msg.action, msg.payload).then(sendResponse).catch((e) => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  if (msg?.type === "SINDUK_FORM_SUBMIT" && tabId) {
    void handleFormSubmit(msg, tabId);
    return false;
  }
  if (msg?.type === "SINDUK_TOKEN_COPIED" && tabId) {
    void handleTokenCopied(msg, tabId);
    return false;
  }
  if (msg?.type === "SINDUK_CONFIRM_SAVE") {
    handleConfirmSave(msg, tabId).then(sendResponse).catch((e) => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  if (msg?.type === "SINDUK_UNDO_SAVE") {
    handleUndoSave(msg).then(sendResponse).catch((e) => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  if (msg?.type === "SINDUK_IGNORE_DOMAIN" && msg.domain) {
    loadSettings()
      .then((s) => {
        const list = [...new Set([...(s.ignoredDomains || []), String(msg.domain).toLowerCase()])];
        return saveSettings({ ignoredDomains: list });
      })
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
  return false;
});
