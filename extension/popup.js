/* Popup controller for Sinduk MV3 extension. */

let activeTab = null;
let cachedVaults = [];
let editingItem = null;
let currentSettings = { ...DEFAULT_SETTINGS };

async function sendHost(action, payload = {}) {
  // Routed through the background script, which owns the single host connection.
  const resp = await chrome.runtime.sendMessage({ type: "SINDUK_HOST_REQUEST", action, payload });
  if (!resp?.ok) throw new Error(resp?.error || "Native host unavailable");
  return resp;
}

function installHostCommand() {
  if (chrome.runtime.getURL("").startsWith("moz-extension:")) return "sinduk browser install-host --firefox";
  const browser = navigator.userAgent.includes("Edg/") ? "edge" : "chrome";
  return `sinduk browser install-host --${browser} --extension-id ${chrome.runtime.id}`;
}

let msgTimer = null;

function showMsg(text, isError = false) {
  const el = document.getElementById("msgBanner");
  el.textContent = text;
  el.className = isError ? "banner error" : "banner";
  if (msgTimer) clearTimeout(msgTimer);
  msgTimer = setTimeout(() => { el.classList.add("hidden"); }, isError ? 6500 : 3500);
}

async function copyText(val, label = "Copied") {
  if (!val) return;
  await navigator.clipboard.writeText(val);
  showMsg(`${label} copied to clipboard.`);
}

function makeBtn(label, cls, onClick) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = `btn ${cls}`;
  btn.textContent = label;
  btn.addEventListener("click", onClick);
  return btn;
}

function setLockedUI(masterSet = true, hostError = "") {
  document.getElementById("statusBadge").textContent = "Locked";
  document.getElementById("statusBadge").className = "badge badge-warn";
  document.getElementById("lockBtn").classList.add("hidden");
  document.getElementById("lockedView").classList.remove("hidden");
  document.getElementById("unlockedView").classList.add("hidden");
  const hint = document.getElementById("hostHint");
  if (hostError) {
    document.getElementById("installCmd").textContent = installHostCommand();
    hint.classList.remove("hidden");
  } else if (!masterSet) {
    document.getElementById("installCmd").textContent = "sinduk init";
    hint.classList.remove("hidden");
  } else {
    hint.classList.add("hidden");
  }
}

function populateVaultSelects(vaults) {
  cachedVaults = vaults || [{ name: "personal", writable: true }];
  const writable = cachedVaults.filter((v) => v.writable);
  for (const id of ["vaultFilter", "fVault", "sDefaultVault"]) {
    const sel = document.getElementById(id);
    const prev = sel.value;
    sel.replaceChildren();
    if (id === "vaultFilter") {
      sel.append(new Option("All vaults", ""));
    }
    const list = id === "vaultFilter" ? cachedVaults : writable;
    for (const v of list) {
      sel.append(new Option(v.name === "personal" ? "Personal Store" : v.name, v.name));
    }
    if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
  }
}

async function fillIntoActiveTab(match) {
  if (!activeTab?.id) return;
  try {
    const resp = await chrome.tabs.sendMessage(activeTab.id, {
      type: "SINDUK_AUTOFILL",
      match,
      autoCopyTotp: Boolean(currentSettings.autoCopyTotp),
    });
    if (resp?.ok) {
      showMsg(currentSettings.autoCopyTotp && match.has_totp ? "Filled login & copied TOTP." : "Filled login.");
    } else {
      showMsg(resp?.error || "Could not fill on this page.", true);
    }
  } catch {
    showMsg("Reload the tab before autofilling.", true);
  }
}

function renderSiteMatches(matches) {
  const list = document.getElementById("siteMatches");
  document.getElementById("siteHost").textContent = activeTab?.url ? getHostnameFromUrl(activeTab.url) || "Unsupported tab" : "";
  list.replaceChildren();
  if (!matches.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No saved logins match this site.";
    list.append(empty);
    return;
  }
  for (const m of matches) {
    const card = document.createElement("div");
    card.className = "item-card";
    const head = document.createElement("div");
    head.className = "item-head";
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = m.label;
    const tag = document.createElement("span");
    tag.className = "badge badge-ok";
    tag.textContent = m.vault === "personal" ? "Personal" : m.vault;
    head.append(title, tag);

    const sub = document.createElement("div");
    sub.className = "item-sub";
    sub.textContent = `${m.username || "(no username)"} · ${m.match_kind}`;

    const actions = document.createElement("div");
    actions.className = "row-actions";
    actions.append(
      makeBtn("Fill", "btn-primary btn-xs", () => { void fillIntoActiveTab(m); }),
      makeBtn("User", "btn-ghost btn-xs", () => { void copyText(m.username, "Username"); }),
      makeBtn("Pass", "btn-ghost btn-xs", () => { void copyText(m.password, "Password"); })
    );
    if (m.has_totp && m.totp_code) {
      actions.append(
        makeBtn(`TOTP ${m.totp_code} (${m.totp_remaining}s)`, "btn-ghost btn-xs", () => {
          void copyText(m.totp_code, "TOTP code");
        })
      );
    }
    card.append(head, sub, actions);
    list.append(card);
  }
}

function itemSubtitle(item) {
  if (item.type === "password") return `${item.username || "(no user)"} · ${item.domain || item.vault}`;
  if (item.type === "ssh") return `${item.ssh_user || "user"}@${item.ssh_host || "host"}:${item.ssh_port || 22}`;
  return `${item.type} · ${item.vault}`;
}

function itemPrimaryCopy(item) {
  if (item.type === "ssh") {
    const keyPart = item.ssh_key_path ? ` -i ${item.ssh_key_path}` : "";
    const portPart = item.ssh_port && item.ssh_port !== 22 ? ` -p ${item.ssh_port}` : "";
    return `ssh${portPart}${keyPart} ${item.ssh_user ? item.ssh_user + "@" : ""}${item.ssh_host}`;
  }
  return item.password || item.secret || "";
}

function renderVaultList(items) {
  const list = document.getElementById("vaultList");
  list.replaceChildren();
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No matching secrets found.";
    list.append(empty);
    return;
  }
  for (const item of items) {
    const card = document.createElement("div");
    card.className = "item-card";
    const head = document.createElement("div");
    head.className = "item-head";
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = item.label;
    const badge = document.createElement("span");
    badge.className = "badge badge-ok";
    badge.textContent = `${item.type} · ${item.vault}`;
    head.append(title, badge);

    const sub = document.createElement("div");
    sub.className = "item-sub";
    sub.textContent = itemSubtitle(item);

    const actions = document.createElement("div");
    actions.className = "row-actions";
    actions.append(makeBtn(item.type === "ssh" ? "Copy SSH" : "Copy", "btn-ghost btn-xs", () => {
      void copyText(itemPrimaryCopy(item), item.label);
    }));
    if (item.has_totp && item.totp_code) {
      actions.append(makeBtn(`TOTP ${item.totp_code}`, "btn-ghost btn-xs", () => {
        void copyText(item.totp_code, "TOTP");
      }));
    }
    if (item.writable) {
      actions.append(
        makeBtn("Edit", "btn-ghost btn-xs", () => openItemForm(item)),
        makeBtn("Trash", "btn-danger btn-xs", () => { void deleteItem(item); })
      );
    }
    card.append(head, sub, actions);
    list.append(card);
  }
}

function toggleTypeFields() {
  const t = document.getElementById("fType").value;
  document.getElementById("fieldsPassword").classList.toggle("hidden", t !== "password");
  document.getElementById("fieldsToken").classList.toggle("hidden", t !== "token");
  document.getElementById("fieldsSsh").classList.toggle("hidden", t !== "ssh");
  document.getElementById("fieldsNote").classList.toggle("hidden", t !== "note");
}

function openItemForm(item = null, prefillPassword = "") {
  editingItem = item;
  const form = document.getElementById("itemForm");
  form.classList.remove("hidden");
  document.getElementById("formTitle").textContent = item ? `Edit ${item.label}` : "New secret";
  document.getElementById("fVault").value = item?.vault || currentSettings.defaultVault || "personal";
  document.getElementById("fVault").disabled = Boolean(item);
  document.getElementById("fType").value = item?.type || "password";
  document.getElementById("fType").disabled = Boolean(item);
  document.getElementById("fLabel").value = item?.label || "";
  document.getElementById("fLabel").disabled = Boolean(item);
  document.getElementById("fUsername").value = item?.username || "";
  document.getElementById("fPassword").value = prefillPassword || item?.password || "";
  document.getElementById("fDomain").value = item?.domain || getHostnameFromUrl(activeTab?.url || "");
  document.getElementById("fTotp").value = item?.totp || "";
  document.getElementById("fTokenSecret").value = item?.type === "token" ? item.secret || "" : "";
  document.getElementById("fTokenId").value = "";
  document.getElementById("fTokenDomain").value = item?.domain || "";
  document.getElementById("fSshUser").value = item?.ssh_user || "";
  document.getElementById("fSshHost").value = item?.ssh_host || "";
  document.getElementById("fSshPort").value = String(item?.ssh_port || 22);
  document.getElementById("fSshKey").value = item?.ssh_key_path || "";
  document.getElementById("fSshPass").value = item?.type === "ssh" ? item.password || "" : "";
  document.getElementById("fNoteBody").value = item?.type === "note" ? item.secret || "" : "";
  document.getElementById("fTags").value = (item?.tags || []).join(", ");
  toggleTypeFields();
}

function collectFormPayload() {
  const type = document.getElementById("fType").value;
  const tags = document.getElementById("fTags").value.split(",").map((s) => s.trim()).filter(Boolean);
  const base = { vault: document.getElementById("fVault").value, label: document.getElementById("fLabel").value.trim(), type, tags };
  if (type === "password") {
    return {
      ...base,
      username: document.getElementById("fUsername").value.trim(),
      password: document.getElementById("fPassword").value,
      domain: document.getElementById("fDomain").value.trim(),
      totp: document.getElementById("fTotp").value.trim(),
    };
  }
  if (type === "token") {
    return {
      ...base,
      secret: document.getElementById("fTokenSecret").value,
      token_id: document.getElementById("fTokenId").value.trim(),
      domain: document.getElementById("fTokenDomain").value.trim(),
    };
  }
  if (type === "ssh") {
    return {
      ...base,
      ssh_user: document.getElementById("fSshUser").value.trim(),
      ssh_host: document.getElementById("fSshHost").value.trim(),
      ssh_port: Number(document.getElementById("fSshPort").value || 22),
      ssh_key_path: document.getElementById("fSshKey").value.trim(),
      password: document.getElementById("fSshPass").value,
    };
  }
  return { ...base, notes: document.getElementById("fNoteBody").value };
}

async function deleteItem(item) {
  try {
    await sendHost("delete_item", { vault: item.vault, id: item.id });
    showMsg(`Moved ${item.label} to trash.`);
    await refreshVaultList();
  } catch (e) {
    showMsg(e.message, true);
  }
}

async function refreshVaultList() {
  const res = await sendHost("list_items", {
    vault: document.getElementById("vaultFilter").value,
    item_type: document.getElementById("typeFilter").value,
    query: document.getElementById("vaultSearch").value.trim(),
  });
  renderVaultList(res.items || []);
}

async function refreshUnlockedData() {
  const res = await sendHost("status");
  if (!res.unlocked) {
    setLockedUI(res.master_set);
    return;
  }
  document.getElementById("statusBadge").textContent = "Unlocked";
  document.getElementById("statusBadge").className = "badge badge-ok";
  document.getElementById("lockBtn").classList.remove("hidden");
  document.getElementById("lockedView").classList.add("hidden");
  document.getElementById("unlockedView").classList.remove("hidden");
  populateVaultSelects(res.vaults);
  document.getElementById("sDefaultVault").value = currentSettings.defaultVault || "personal";

  if (activeTab?.url) {
    const matchRes = await sendHost("match_tab", { url: activeTab.url }).catch(() => ({ matches: [] }));
    renderSiteMatches(matchRes.matches || []);
  }
  await refreshVaultList();
}

function readGeneratorOptions() {
  const passphrase = document.getElementById("genPassphrase").checked;
  const val = Number(document.getElementById("genLength").value);
  return {
    passphrase,
    length: passphrase ? (currentSettings.generator?.length || 20) : val,
    words: passphrase ? val : (currentSettings.generator?.words || 4),
    uppercase: document.getElementById("genUpper").checked,
    lowercase: document.getElementById("genLower").checked,
    digits: document.getElementById("genDigits").checked,
    special: document.getElementById("genSpecial").checked,
    avoidAmbiguous: document.getElementById("genNoAmbiguous").checked,
    capitalize: document.getElementById("genPhraseCap").checked,
    includeNumber: document.getElementById("genPhraseNum").checked,
    separator: document.getElementById("genPhraseSep").value,
  };
}

function syncGeneratorControlsUI() {
  const gen = currentSettings.generator || DEFAULT_SETTINGS.generator;
  const isPhrase = Boolean(gen.passphrase);
  document.getElementById("genPassphrase").checked = isPhrase;
  document.getElementById("genUpper").checked = gen.uppercase !== false;
  document.getElementById("genLower").checked = gen.lowercase !== false;
  document.getElementById("genDigits").checked = gen.digits !== false;
  document.getElementById("genSpecial").checked = gen.special !== false;
  document.getElementById("genNoAmbiguous").checked = Boolean(gen.avoidAmbiguous);
  document.getElementById("genPhraseCap").checked = gen.capitalize !== false;
  document.getElementById("genPhraseNum").checked = gen.includeNumber !== false;
  document.getElementById("genPhraseSep").value = gen.separator ?? "-";

  const slider = document.getElementById("genLength");
  slider.min = isPhrase ? "3" : "8";
  slider.max = isPhrase ? "12" : "64";
  slider.value = String(isPhrase ? (gen.words || 4) : (gen.length || 20));
  document.getElementById("genPasswordOpts").classList.toggle("hidden", isPhrase);
  document.getElementById("genPassphraseOpts").classList.toggle("hidden", !isPhrase);
}

async function regenerateValue() {
  const opts = readGeneratorOptions();
  document.getElementById("genLenLabel").textContent = opts.passphrase
    ? `Words: ${opts.words}`
    : `Length: ${opts.length}`;
  const payload = opts.passphrase
    ? {
        passphrase: true,
        words: opts.words,
        capitalize: opts.capitalize,
        include_number: opts.includeNumber,
        separator: opts.separator,
      }
    : {
        length: opts.length,
        uppercase: opts.uppercase,
        lowercase: opts.lowercase,
        digits: opts.digits,
        special: opts.special,
        avoid_ambiguous: opts.avoidAmbiguous,
      };
  const res = await sendHost("generate_password", payload);
  document.getElementById("genValue").textContent = res.value;
}

function populateSettingsUI() {
  document.getElementById("sAutoLock").value = String(currentSettings.autoLockMinutes);
  document.getElementById("sAutoTotp").checked = Boolean(currentSettings.autoCopyTotp);
  document.getElementById("sTokenDetect").checked = Boolean(currentSettings.tokenDetectionEnabled);
  document.getElementById("sAutoSaveMode").value = currentSettings.autoSaveMode || "prompt";
  document.getElementById("sWebUiUrl").value = currentSettings.webUiUrl || "http://127.0.0.1:58371";
  document.getElementById("sIgnoredDomains").value = (currentSettings.ignoredDomains || []).join(", ");
  syncGeneratorControlsUI();
}

async function initPopup() {
  currentSettings = await loadSettings();
  populateSettingsUI();
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  activeTab = tab || null;
  try {
    await refreshUnlockedData();
    await regenerateValue();
  } catch (e) {
    setLockedUI(true, e.message);
  }
}

document.getElementById("unlockBtn").addEventListener("click", async () => {
  try {
    const pw = document.getElementById("masterPw").value;
    const ttl = Number(document.getElementById("rememberTtl").value || 0);
    await sendHost("unlock", {
      password: pw,
      remember_ttl: ttl || null,
      idle_timeout_seconds: currentSettings.autoLockMinutes * 60,
    });
    document.getElementById("masterPw").value = "";
    await refreshUnlockedData();
    await regenerateValue();
  } catch (e) {
    showMsg(e.message, true);
  }
});

document.getElementById("masterPw").addEventListener("keydown", (e) => {
  if (e.key === "Enter") document.getElementById("unlockBtn").click();
});

document.getElementById("lockBtn").addEventListener("click", async () => {
  await sendHost("lock", { clear_keychain: true }).catch(() => {});
  setLockedUI(true);
});

document.getElementById("openWebBtn").addEventListener("click", async () => {
  const btn = document.getElementById("openWebBtn");
  const targetUrl = currentSettings.webUiUrl || "http://127.0.0.1:58371";
  btn.disabled = true;
  try {
    const res = await sendHost("start_web_ui", { url: targetUrl });
    await chrome.tabs.create({ url: res.url || targetUrl });
  } catch (e) {
    if (/unavailable|not found/i.test(e.message)) {
      await chrome.tabs.create({ url: targetUrl });
    } else {
      showMsg(e.message, true);
    }
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("copyInstallCmdBtn").addEventListener("click", () => {
  void copyText(document.getElementById("installCmd").textContent, "Install command");
});

for (const btn of document.querySelectorAll(".tab")) {
  btn.addEventListener("click", () => {
    for (const b of document.querySelectorAll(".tab")) b.classList.remove("active");
    for (const p of document.querySelectorAll(".tab-panel")) p.classList.remove("active");
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
}

document.getElementById("newItemBtn").addEventListener("click", () => openItemForm(null));
document.getElementById("cancelFormBtn").addEventListener("click", () => {
  document.getElementById("itemForm").classList.add("hidden");
  editingItem = null;
});
document.getElementById("fType").addEventListener("change", toggleTypeFields);

document.getElementById("itemForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const payload = collectFormPayload();
    if (editingItem) {
      await sendHost("update_item", { ...payload, id: editingItem.id });
      showMsg(`Updated ${editingItem.label}.`);
    } else {
      await sendHost("save_item", payload);
      showMsg(`Saved ${payload.label}.`);
    }
    document.getElementById("itemForm").classList.add("hidden");
    editingItem = null;
    await refreshUnlockedData();
  } catch (err) {
    showMsg(err.message, true);
  }
});

for (const id of ["vaultSearch", "vaultFilter", "typeFilter"]) {
  document.getElementById(id).addEventListener("input", () => { void refreshVaultList(); });
}

async function handleGeneratorOptionChange() {
  const opts = readGeneratorOptions();
  currentSettings = await saveSettings({ generator: opts });
  await regenerateValue();
}

document.getElementById("genPassphrase").addEventListener("change", async () => {
  const isPhrase = document.getElementById("genPassphrase").checked;
  currentSettings = await saveSettings({ generator: { passphrase: isPhrase } });
  syncGeneratorControlsUI();
  await regenerateValue();
});

for (const poolId of ["genUpper", "genLower", "genDigits", "genSpecial"]) {
  document.getElementById(poolId).addEventListener("change", (e) => {
    const anyChecked = ["genUpper", "genLower", "genDigits", "genSpecial"].some(
      (id) => document.getElementById(id).checked
    );
    if (!anyChecked) {
      e.target.checked = true;
      showMsg("Keep at least one character type enabled.", true);
      return;
    }
    void handleGeneratorOptionChange();
  });
}

for (const optId of ["genNoAmbiguous", "genPhraseCap", "genPhraseNum", "genPhraseSep"]) {
  document.getElementById(optId).addEventListener("change", () => { void handleGeneratorOptionChange(); });
}

document.getElementById("genLength").addEventListener("input", () => { void regenerateValue(); });
document.getElementById("genLength").addEventListener("change", () => { void handleGeneratorOptionChange(); });
document.getElementById("regenBtn").addEventListener("click", () => { void regenerateValue(); });
document.getElementById("copyGenBtn").addEventListener("click", () => {
  void copyText(document.getElementById("genValue").textContent, "Generated secret");
});
document.getElementById("useGenBtn").addEventListener("click", () => {
  const val = document.getElementById("genValue").textContent;
  document.querySelector('[data-tab="vault"]').click();
  openItemForm(null, val);
});

function readGeneralSettingsFromUI() {
  const rawMins = Number(document.getElementById("sAutoLock").value);
  const mins = Number.isFinite(rawMins) && rawMins >= 1 ? Math.min(480, Math.round(rawMins)) : 15;
  const ignored = document.getElementById("sIgnoredDomains").value
    .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const selectedVault = document.getElementById("sDefaultVault").value;
  return {
    autoLockMinutes: mins,
    autoCopyTotp: document.getElementById("sAutoTotp").checked,
    tokenDetectionEnabled: document.getElementById("sTokenDetect").checked,
    autoSaveMode: document.getElementById("sAutoSaveMode").value || "prompt",
    defaultVault: selectedVault || currentSettings.defaultVault || "personal",
    webUiUrl: document.getElementById("sWebUiUrl").value.trim() || "http://127.0.0.1:58371",
    ignoredDomains: ignored,
  };
}

async function persistGeneralSettings({ notify = false, syncIdle = false } = {}) {
  try {
    const patch = readGeneralSettingsFromUI();
    currentSettings = await saveSettings(patch);
    if (syncIdle) {
      await sendHost("set_idle_timeout", { seconds: patch.autoLockMinutes * 60 }).catch(() => {});
    }
    if (notify) {
      const btn = document.getElementById("saveSettingsBtn");
      btn.textContent = "Saved ✓";
      setTimeout(() => { btn.textContent = "Save settings"; }, 1800);
      showMsg("Settings saved.");
    }
  } catch (e) {
    showMsg(e.message || "Failed to save settings.", true);
  }
}

for (const settingId of [
  "sAutoLock",
  "sAutoTotp",
  "sTokenDetect",
  "sAutoSaveMode",
  "sDefaultVault",
  "sWebUiUrl",
  "sIgnoredDomains",
]) {
  document.getElementById(settingId).addEventListener("change", () => {
    void persistGeneralSettings({ syncIdle: settingId === "sAutoLock" });
  });
}

document.getElementById("saveSettingsBtn").addEventListener("click", () => {
  void persistGeneralSettings({ notify: true, syncIdle: true });
});

queueMicrotask(() => { void initPopup(); });
