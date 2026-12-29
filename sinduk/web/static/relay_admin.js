/* Relay admin console (/admin). The token is kept in memory only. */

let adminToken = "";
let cachedAudit = [];
let cachedPeople = [];
let cachedAcls = [];
let cachedDevices = [];
let cachedTokens = [];
let cachedVaults = [];
let cachedSends = [];
let cachedAuthMethods = {};
let cachedHealth = {};
let auditLimit = 100;
let canManageOrg = false;
let me = {};
let cachedOffboarding = [];
let cachedRequests = {};
let cachedWebhooks = [];
let webhookEvents = null;
let connected = false;
let stale = false;

const BANNER_CLASSES = { ok: "alert-success", warn: "alert-warn", err: "alert-error" };

/** Messages go to the sign-in card while signed out, and to the console banner otherwise. */
function showBanner(kind, message) {
  if (!connected) {
    const box = document.getElementById("authMsg");
    box.className = "alert " + BANNER_CLASSES[kind];
    box.textContent = message;
    return;
  }
  document.getElementById("banner").className = "alert banner show " + BANNER_CLASSES[kind];
  document.getElementById("bannerMsg").textContent = message;
}

function hideBanner() {
  document.getElementById("banner").classList.remove("show");
  document.getElementById("authMsg").classList.add("hidden");
}

function textCell(value, mono = false) {
  const td = document.createElement("td");
  if (mono) td.className = "mono";
  td.textContent = String(value ?? "");
  return td;
}

const BADGES = {
  active: "badge-ok",
  completed: "badge-ok",
  pending: "badge-warn",
  expired: "badge-warn",
  revoked: "badge-bad",
  completed_unverified: "badge-warn",
};
const ROLES = { owner: "Owner", org_admin: "Org admin", member: "Member", auditor: "Auditor", machine: "Machine" };
const PERMS = { read: "Read only", write: "Read and write", owner: "Owner" };
const OFFBOARDING = { pending: "In progress", completed: "Completed", completed_unverified: "Completed without proof" };

function timeCell(seconds) {
  const date = new Date((seconds || 0) * 1000);
  const td = textCell(date.toLocaleString(), true);
  td.title = date.toISOString();
  return td;
}

function badgeCell(status, label) {
  const td = document.createElement("td");
  const span = document.createElement("span");
  span.className = "badge " + (BADGES[status] || "badge-bad");
  span.textContent = label;
  td.appendChild(span);
  return td;
}

function actionCell(label, cls, onClick) {
  const td = document.createElement("td");
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn btn-xs " + cls;
  btn.textContent = label;
  btn.addEventListener("click", onClick);
  td.appendChild(btn);
  return td;
}

function emptyRow(colspan, msg) {
  const tr = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = colspan;
  td.className = "empty";
  td.textContent = msg;
  tr.appendChild(td);
  return tr;
}

function makeRow(cells) {
  const tr = document.createElement("tr");
  for (const cell of cells) tr.appendChild(cell);
  return tr;
}

async function api(path, opts = {}) {
  const headers = {
    "Content-Type": "application/json",
    ...opts.headers,
  };
  if (adminToken && !headers.Authorization) headers.Authorization = "Bearer " + adminToken;
  const res = await fetch(path, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (res.ok) return data;
  let message = data.error || ("HTTP " + res.status);
  if (data.retry_after) message += `. Try again in ${data.retry_after} s`;
  if (res.status === 401 && connected && headers.Authorization === "Bearer " + adminToken) {
    message = "Your session has ended. Sign in again.";
    endSession("err", message);
  }
  throw Object.assign(new Error(message), { status: res.status });
}

function principalNameCell(x) {
  const td = document.createElement("td");
  td.append(UI.el("div", { textContent: x.name || "" }));
  const bits = [];
  if (x.email) bits.push(x.email);
  if (x.idp_issuer) {
    bits.push(String(x.idp_issuer).includes("accounts.google.com") ? "Google verified" : "SSO verified");
  }
  if (x.sinduk_user_id) {
    bits.push(x.sinduk_user_id.length > 16 ? x.sinduk_user_id.slice(0, 14) + "…" : x.sinduk_user_id);
  }
  if (bits.length) {
    td.append(UI.el("div", { className: "sub-meta", textContent: bits.join(" · ") }));
  }
  return td;
}

function principalActionsCell(x, canOffboard, canManagePrincipal, canSetPassword) {
  const td = document.createElement("td");
  const wrap = document.createElement("div");
  wrap.className = "row-actions";
  if (canSetPassword(x)) {
    wrap.append(UI.button("Password", "btn-ghost btn-xs", () => setPrincipalPassword(x)));
  }
  if (canManagePrincipal(x)) {
    wrap.append(UI.button("Role", "btn-ghost btn-xs", () => editPrincipalRole(x)));
    wrap.append(UI.button("Email / SSO", "btn-ghost btn-xs", () => editPrincipalEmail(x)));
  }
  if (canOffboard(x)) {
    wrap.append(UI.button("Offboard", "btn-danger btn-xs", () => offboard(x)));
  }
  if (wrap.childElementCount) td.append(wrap);
  return td;
}

function setConnectedUI(who) {
  if (!connected) {
    hideBanner();
    document.getElementById("tokenInput").value = "";
    document.getElementById("loginPassword").value = "";
  }
  connected = true;
  document.getElementById("statusText").textContent = `${who.name} (${ROLES[who.org_role] || "no role"})`;
  document.getElementById("authScreen").classList.add("hidden");
  document.getElementById("console").classList.remove("hidden");
}

function setStale(isStale) {
  stale = isStale;
  const badge = document.getElementById("connBadge");
  badge.className = "badge " + (isStale ? "badge-warn" : "badge-ok");
  badge.textContent = isStale ? "Out of date" : "Connected";
}

const byName = (a, b) => a.localeCompare(b);

function personName(id) {
  return cachedPeople.find((x) => x.id === id)?.name || "";
}

/** Audit details such as "<principal id>:write" are easier to read with the name. */
function describeDetail(detail) {
  const [id, ...rest] = String(detail || "").split(":");
  const name = personName(id);
  return name ? [name, ...rest].join(": ") : detail;
}

/** An ID nobody needs to read: shown shortened, copied in full. */
function idCell(id) {
  const td = document.createElement("td");
  const short = id.length > 14 ? id.slice(0, 8) + "…" : id;
  const btn = UI.button(short, "btn-ghost btn-xs id-btn", async () => {
    if (!(await UI.copy(id))) return UI.notify("ID", id);
    btn.textContent = "Copied";
    setTimeout(() => { btn.textContent = short; }, 1200);
  });
  btn.title = "Copy " + id;
  td.append(btn);
  return td;
}

/** Refill the person pickers and vault suggestions, keeping what is selected. */
function renderPickers(acls) {
  const active = cachedPeople.filter((x) => x.active);
  for (const select of document.querySelectorAll("select[data-people]")) {
    const current = select.value;
    select.replaceChildren(
      UI.el("option", { value: "", textContent: "Choose a person" }),
      ...active.map((x) => UI.el("option", { value: x.id, textContent: personLabel(x, active) }))
    );
    select.value = active.some((x) => x.id === current) ? current : "";
  }
  const vaults = [...new Set([...acls.map((x) => x.vault_id), ...cachedVaults.map((v) => v.vault_id)])].sort(byName);
  document.getElementById("knownVaults").replaceChildren(...vaults.map((v) => UI.el("option", { value: v })));
}

function personLabel(person, all) {
  const twin = all.some((x) => x.name === person.name && x.id !== person.id);
  return twin ? `${person.name} (${person.id.slice(0, 8)})` : person.name;
}

function matchesSearch(q, fields) {
  if (!q) return true;
  return fields.some((v) => String(v || "").toLowerCase().includes(q));
}

function buildAuditQueryString(limitVal) {
  const params = new URLSearchParams({ limit: String(limitVal) });
  const action = document.getElementById("auditActionFilter")?.value.trim();
  const vaultId = document.getElementById("auditVaultFilter")?.value.trim();
  if (action) params.set("action", action);
  if (vaultId) params.set("vault_id", vaultId);
  return params.toString();
}

function renderAudit() {
  const q = document.getElementById("auditFilter").value.trim().toLowerCase();
  const rows = cachedAudit.filter((x) =>
    matchesSearch(q, [x.action, x.vault_name, x.principal_id, personName(x.principal_id), x.token_label, x.ip, describeDetail(x.detail)])
  );
  const body = document.getElementById("auditBody");
  const loadMoreBtn = document.getElementById("auditLoadMoreBtn");
  loadMoreBtn?.classList.toggle("hidden", cachedAudit.length < auditLimit);
  if (!rows.length) {
    body.replaceChildren(emptyRow(6, "No matching audit entries."));
    return;
  }
  body.replaceChildren(
    ...rows.map((x) =>
      makeRow([
        timeCell(x.timestamp),
        textCell(x.action),
        textCell(x.vault_name, true),
        textCell(personName(x.principal_id) || x.token_label),
        textCell(x.ip || "—", true),
        textCell(describeDetail(x.detail)),
      ])
    )
  );
}

function renderPrincipals(principals, acls, canManage) {
  const q = (document.getElementById("peopleFilter")?.value || "").trim().toLowerCase();
  const byVaults = (id) => acls.filter((x) => x.principal_id === id).map((x) => x.vault_id).sort(byName).join(", ");
  const filtered = principals.filter((x) => matchesSearch(q, [x.name, x.email, x.org_role, x.kind, x.id, byVaults(x.id)]));
  const isEditableTarget = (x) => canManage && x.active && ((x.org_role !== "owner" && x.org_role !== "org_admin") || me.org_role === "owner");
  const canOffboard = (x) => isEditableTarget(x) && x.org_role !== "owner";
  const canManagePrincipal = (x) => isEditableTarget(x);
  const canSetPassword = (x) => x.active && x.kind === "person" && (
    x.id === me.principal_id || me.org_role === "owner" || (me.org_role === "org_admin" && x.org_role !== "owner" && x.org_role !== "org_admin")
  );
  const body = document.getElementById("principalsBody");
  if (!filtered.length) {
    body.replaceChildren(emptyRow(6, principals.length ? "No matching people or machines." : "No one here yet."));
    return;
  }
  body.replaceChildren(
    ...filtered.map((x) =>
      makeRow([
        principalNameCell(x),
        textCell(x.kind === "machine" ? "Machine (CI)" : ROLES[x.org_role] || x.org_role),
        textCell(byVaults(x.id) || "None"),
        badgeCell(x.active ? "active" : "inactive", x.active ? "Active" : "Offboarded"),
        idCell(x.id),
        principalActionsCell(x, canOffboard, canManagePrincipal, canSetPassword),
      ])
    )
  );
}

function offboardingStatusCell(x) {
  const td = document.createElement("td");
  const vaults = x.vaults || [];
  const proven = vaults.filter((v) => v.removal_verified).length;
  const span = UI.el("span", {
    className: "badge " + (BADGES[x.status] || "badge-bad"),
    textContent: `${OFFBOARDING[x.status] || x.status} · ${proven} of ${vaults.length} vaults proven`,
  });
  td.append(span);
  if (vaults.length) {
    const pills = UI.el("div", { className: "proof-list" });
    for (const v of vaults) {
      pills.append(UI.el("span", {
        className: v.removal_verified ? "proof-pill verified" : "proof-pill",
        textContent: `${v.vault_id}: ${v.removal_verified ? "verified" : "pending"}`,
      }));
    }
    td.append(pills);
  }
  return td;
}

function renderOffboarding(offboarding, canManage) {
  const body = document.getElementById("offboardingBody");
  if (!offboarding.length) {
    body.replaceChildren(emptyRow(5, "No offboarding records."));
    return;
  }
  body.replaceChildren(
    ...offboarding.map((x) =>
      makeRow([
        textCell(x.name),
        offboardingStatusCell(x),
        timeCell(x.requested_at),
        idCell(x.principal_id),
        x.status === "pending" && canManage
          ? actionCell("Finish", "btn-ghost", () => completeOffboard(x.principal_id))
          : textCell(""),
      ])
    )
  );
}

function renderDevices(devices, canManage) {
  const body = document.getElementById("devicesBody");
  if (!body) return;
  const q = (document.getElementById("devicesFilter")?.value || "").trim().toLowerCase();
  const st = document.getElementById("devicesStatusFilter")?.value || "";
  const filtered = devices.filter((x) =>
    (!st || x.status === st) && matchesSearch(q, [x.principal_name, x.principal_id, x.id, x.fingerprint])
  );
  if (!filtered.length) {
    body.replaceChildren(emptyRow(5, devices.length ? "No matching devices." : "No registered devices."));
    return;
  }
  body.replaceChildren(
    ...filtered.map((x) =>
      makeRow([
        textCell(x.principal_name || x.principal_id),
        badgeCell(x.status, x.status === "active" ? "Active" : "Revoked"),
        idCell(x.id),
        textCell(x.fingerprint, true),
        x.status === "active" && canManage ? actionCell("Revoke", "btn-danger", () => revokeDevice(x)) : textCell(""),
      ])
    )
  );
}

function renderAcls(acls, canManage) {
  const body = document.getElementById("aclBody");
  const q = (document.getElementById("aclFilter")?.value || "").trim().toLowerCase();
  const filtered = acls.filter((x) => matchesSearch(q, [x.vault_id, x.principal_name, x.principal_id, x.perm]));
  if (!filtered.length) {
    body.replaceChildren(emptyRow(4, acls.length ? "No matching access grants." : "No one has access to a vault yet."));
    return;
  }
  body.replaceChildren(
    ...filtered.map((x) =>
      makeRow([
        textCell(x.vault_id, true),
        textCell(x.principal_name || x.principal_id),
        textCell(PERMS[x.perm] || x.perm),
        canManage ? actionCell("Revoke", "btn-danger", () => revokeAcl(x)) : textCell(""),
      ])
    )
  );
}

function formatBytes(bytes) {
  if (!bytes) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function switchTab(tabName) {
  for (const b of document.querySelectorAll(".nav-btn")) b.classList.toggle("active", b.dataset.tab === tabName);
  for (const p of document.querySelectorAll(".panel")) p.classList.toggle("active", p.id === "panel-" + tabName);
}

function renderVaults(vaults, canManage) {
  const body = document.getElementById("vaultsBody");
  if (!body) return;
  const q = (document.getElementById("vaultsFilter")?.value || "").trim().toLowerCase();
  const filtered = vaults.filter((v) => matchesSearch(q, [v.vault_id, v.updated_by]));
  if (!filtered.length) {
    body.replaceChildren(emptyRow(6, vaults.length ? "No matching vaults." : "No vaults hosted on this relay yet."));
    return;
  }
  body.replaceChildren(
    ...filtered.map((v) =>
      makeRow([
        textCell(v.vault_id, true),
        textCell(v.has_bundle ? `v${v.version} · seq ${v.bundle_seq}` : "ACL only", true),
        textCell(formatBytes(v.size_bytes), true),
        v.updated_at ? timeCell(v.updated_at) : textCell("Never pushed"),
        textCell(`${v.acl_count} ACLs · ${v.pending_requests} pending`),
        canManage
          ? actionCell("Grant ACL", "btn-ghost", () => {
              const inp = document.getElementById("aVault");
              if (inp) inp.value = v.vault_id;
              switchTab("acls");
            })
          : textCell(""),
      ])
    )
  );
}

function renderServerPanel(sends, canManage) {
  const grid = document.getElementById("serverStatusGrid");
  if (grid) {
    const authModes = [];
    if (cachedAuthMethods.token !== false) authModes.push("Bearer token");
    if (cachedAuthMethods.password) authModes.push("Password");
    if (cachedAuthMethods.oidc?.enabled) authModes.push(cachedAuthMethods.oidc.label || "OIDC SSO");
    const cards = [
      ["Relay Health", cachedHealth.status === "ok" ? `Healthy (${cachedHealth.api || "v2"})` : "Unknown"],
      ["Auth Methods", authModes.join(", ") || "Token"],
      ["OIDC Issuer", cachedAuthMethods.oidc?.issuer || "Disabled"],
      ["Signed-in Session", me.name ? `${me.name} (${me.auth_method || "static"})` : "—"],
    ];
    grid.replaceChildren(
      ...cards.map(([label, val]) =>
        UI.el("div", { className: "server-stat-box" },
          UI.el("div", { className: "stat-label", textContent: label }),
          UI.el("div", { className: "stat-value", textContent: val })
        )
      )
    );
  }
  const body = document.getElementById("sendsBody");
  if (!body) return;
  if (!sends.length) {
    body.replaceChildren(emptyRow(5, "No active ephemeral Sends."));
    return;
  }
  body.replaceChildren(
    ...sends.map((s) =>
      makeRow([
        idCell(s.id),
        textCell(personName(s.created_by) || s.created_by || "—"),
        textCell(`${s.views_remaining} / ${s.max_views}`, true),
        timeCell(s.expires_at),
        canManage ? actionCell("Revoke", "btn-danger", () => revokeSend(s)) : textCell(""),
      ])
    )
  );
}

function renderWebhookEventCheckboxes(supportedEvents) {
  const box = document.getElementById("wEventsBox");
  if (!box) return;
  const events = (supportedEvents && supportedEvents.length)
    ? supportedEvents
    : ["bundle.pushed", "request.created", "principal.offboarded"];
  const prev = new Set([...box.querySelectorAll("input:checked")].map((cb) => cb.value));
  const useDefault = box.childElementCount === 0;
  box.replaceChildren(
    ...events.map((ev) => {
      const id = "wev_" + ev.replace(/[^a-z0-9]+/gi, "_");
      const cb = UI.el("input", { type: "checkbox", id, value: ev, checked: useDefault || prev.has(ev) });
      cb.disabled = !canManageOrg;
      return UI.el("label", { className: "check-row", htmlFor: id }, cb, UI.el("span", { textContent: ev }));
    })
  );
}

/** The relay holds no vault key, so nothing here can add or remove a member: a vault admin has to sign that. */
function requestActionsCell(item, canManage) {
  const td = document.createElement("td");
  if (!canManage || item.status !== "pending") return td;
  const wrap = UI.el("div", { className: "row-actions" });
  // Marking a join request approved would hide it from `sinduk team approve` and waste its invite (#243)
  if (item._kind !== "join") {
    wrap.append(UI.button("Mark done", "btn-ghost btn-xs", () => resolveRelayRequest(item, "approved")));
  }
  wrap.append(UI.button("Reject", "btn-danger btn-xs", () => resolveRelayRequest(item, "rejected")));
  td.append(wrap);
  return td;
}

function renderRequests(reqData, canManage) {
  const body = document.getElementById("requestsBody");
  if (!body) return;
  const joinReqs = (reqData.join_requests || []).map((r) => ({
    ...r,
    _kind: "join",
    _kindLabel: "Join invite",
    _subject: `${r.requester_name || r.requester_user_id}`,
  }));
  const vaultReqs = (reqData.vault_requests || []).map((r) => ({
    ...r,
    _kind: "vault",
    _kindLabel: r.action === "remove_member" ? "Remove member" : "Add member",
    _subject: `${r.subject_name || r.subject_user_id}`,
  }));
  const combined = [...joinReqs, ...vaultReqs].sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
  const cntEl = document.getElementById("cntRequests");
  if (cntEl) cntEl.textContent = String(combined.filter((r) => r.status === "pending").length);
  if (!combined.length) {
    body.replaceChildren(emptyRow(6, "No vault requests."));
    return;
  }
  const statusBadges = { pending: "pending", approved: "active", rejected: "revoked" };
  body.replaceChildren(
    ...combined.map((item) =>
      makeRow([
        textCell(item._kindLabel),
        textCell(item.vault_id, true),
        textCell(item._subject),
        badgeCell(statusBadges[item.status] || "pending", item.status),
        timeCell(item.created_at),
        requestActionsCell(item, canManage),
      ])
    )
  );
}

/** Everything the console shows. An action reloads only what it changed: the relay limits requests per minute. */
const SOURCES = {
  me: { load: () => api("/api/v2/auth/verify"), store: (d) => { me = d; } },
  people: { load: () => api("/api/v2/org/principals"), store: (d) => { cachedPeople = d.principals || []; } },
  offboarding: { load: () => api("/api/v2/org/offboarding"), store: (d) => { cachedOffboarding = d.offboarding || []; } },
  devices: { load: () => api("/api/v2/org/devices"), store: (d) => { cachedDevices = d.devices || []; } },
  acls: { load: () => api("/api/v2/org/acl"), store: (d) => { cachedAcls = d.acl || []; } },
  vaults: { load: () => api("/api/v2/org/vaults"), store: (d) => { cachedVaults = d.vaults || []; } },
  requests: { load: () => api("/api/v2/org/requests"), store: (d) => { cachedRequests = d; } },
  tokens: { load: () => api("/api/v2/org/tokens"), store: (d) => { cachedTokens = d.tokens || []; } },
  webhooks: {
    load: () => api("/api/v2/org/webhooks"),
    store: (d) => { cachedWebhooks = d.webhooks || []; webhookEvents = d.supported_events; },
  },
  audit: {
    load: () => api("/api/v2/org/audit?" + buildAuditQueryString(auditLimit)),
    store: (d) => { cachedAudit = d.audit || []; },
  },
  sends: { load: () => api("/api/v2/org/sends"), store: (d) => { cachedSends = d.sends || []; } },
  health: {
    load: () => fetch("/api/v2/health").then((r) => r.json()).catch(() => ({})),
    store: (d) => { cachedHealth = d || {}; },
  },
  authMethods: {
    load: () => fetch("/api/v2/auth/methods").then((r) => r.json()).catch(() => ({})),
    store: (d) => { cachedAuthMethods = d || {}; },
  },
};

function renderAll() {
  setConsolePermissions(me.org_role === "owner" || me.org_role === "org_admin");
  renderPickers(cachedAcls);
  renderWebhookEventCheckboxes(webhookEvents);
  const counts = {
    statPrincipals: cachedPeople.filter((x) => x.active).length,
    statOffboarding: cachedOffboarding.filter((x) => x.status === "pending").length,
    statDevices: cachedDevices.filter((x) => x.status === "active").length,
    statAcls: cachedAcls.length,
    cntPeople: cachedPeople.length,
    cntOffboard: cachedOffboarding.length,
    cntDevices: cachedDevices.length,
    cntAcls: cachedAcls.length,
    cntVaults: cachedVaults.length,
    cntTokens: cachedTokens.length,
    cntWebhooks: cachedWebhooks.length,
    cntAudit: cachedAudit.length,
    cntSends: cachedSends.length,
  };
  for (const [id, n] of Object.entries(counts)) document.getElementById(id).textContent = String(n);
  renderPrincipals(cachedPeople, cachedAcls, canManageOrg);
  renderOffboarding(cachedOffboarding, canManageOrg);
  renderDevices(cachedDevices, canManageOrg);
  renderAcls(cachedAcls, canManageOrg);
  renderVaults(cachedVaults, canManageOrg);
  renderRequests(cachedRequests, canManageOrg);
  renderTokens(cachedTokens, canManageOrg);
  renderWebhooks(cachedWebhooks, canManageOrg);
  renderAudit();
  renderServerPanel(cachedSends, canManageOrg);
}

/** Reload the named sources. doneMessage reports the action that made the reload necessary. */
async function refresh(keys, doneMessage = "") {
  if (!adminToken) return;
  const token = adminToken;
  try {
    const loaded = await Promise.all(keys.map((key) => SOURCES[key].load()));
    if (token !== adminToken) return; // signed out meanwhile
    keys.forEach((key, i) => SOURCES[key].store(loaded[i]));
  } catch (err) {
    if (token === adminToken) refreshFailed(err, doneMessage);
    return;
  }
  setConnectedUI(me);
  renderAll();
  if (doneMessage) showBanner("ok", doneMessage);
  else hideBanner();
  // A partial reload leaves the rest as old as it was
  if (!stale || keys.length === Object.keys(SOURCES).length) setStale(false);
}

const refreshAll = () => refresh(Object.keys(SOURCES));
const refreshAuditOnly = () => refresh(["audit"]);
const refreshAfter = (doneMessage, ...keys) => refresh([...keys, "audit"], doneMessage);

function refreshFailed(err, doneMessage) {
  if (!connected || err.status === 403) {
    const roleHint = err.message === "Forbidden" ? " This console needs an owner, org admin or auditor role." : "";
    endSession("err", `Could not open the console: ${err.message}.${roleHint}`);
    return;
  }
  // Rate limits, network trouble and server errors pass: keep the session and what is on screen
  setStale(true);
  showBanner("warn", `${doneMessage ? doneMessage + " " : ""}Could not refresh: ${err.message}. What you see may be out of date.`);
}

/** Forget the token and everything loaded with it, and go back to the sign-in screen. */
function endSession(kind, message) {
  adminToken = "";
  me = {};
  cachedPeople = [];
  cachedOffboarding = [];
  cachedDevices = [];
  cachedAcls = [];
  cachedVaults = [];
  cachedRequests = {};
  cachedTokens = [];
  cachedWebhooks = [];
  cachedAudit = [];
  cachedSends = [];
  auditLimit = 100;
  for (const el of document.querySelectorAll("#console input, #console select")) {
    if (el.type === "checkbox") el.checked = false;
    else if (el.tagName === "SELECT") el.selectedIndex = 0;
    else el.value = "";
  }
  document.getElementById("tTtlCustom").classList.add("hidden");
  document.getElementById("wEventsBox").replaceChildren();
  renderAll();
  switchTab("people");
  setStale(false);
  hideBanner();
  connected = false;
  document.getElementById("console").classList.add("hidden");
  document.getElementById("authScreen").classList.remove("hidden");
  showBanner(kind, message);
}

function setConsolePermissions(canManage) {
  canManageOrg = canManage;
  const manageControls = [
    "addPrincipalBtn",
    "queueReqBtn",
    "issueTokenBtn",
    "addWebhookBtn",
    "registerDeviceBtn",
    "grantAclBtn",
    "dId",
    "dPrincipal",
    "dFp",
    "dIssueToken",
    "aVault",
    "aPrincipal",
    "aPerm",
    "tPrincipal",
    "tLabel",
    "tTtl",
    "tTtlCustom",
    "tCidrs",
    "wUrl",
    "wSecret",
  ];
  for (const id of manageControls) {
    const el = document.getElementById(id);
    if (el) el.disabled = !canManage;
  }
  for (const cb of document.querySelectorAll("#wEventsBox input[type='checkbox']")) {
    cb.disabled = !canManage;
  }
}

const TOKEN_STATUS_LABELS = { active: "Active", expired: "Expired", revoked: "Revoked" };

function canRevokeToken(tok, canManage) {
  if (!canManage || !tok.active) return false;
  return (tok.org_role !== "owner" && tok.org_role !== "org_admin") || me.org_role === "owner";
}

function renderTokens(tokens, canManage) {
  const body = document.getElementById("tokensBody");
  const q = (document.getElementById("tokensFilter")?.value || "").trim().toLowerCase();
  const st = document.getElementById("tokensStatusFilter")?.value || "";
  const filtered = tokens.filter((x) =>
    (!st || x.status === st)
    && matchesSearch(q, [x.name, x.principal_name, x.principal_id, x.auth_method, (x.allowed_cidrs || []).join(",")])
  );
  if (!filtered.length) {
    body.replaceChildren(emptyRow(8, tokens.length ? "No matching tokens." : "No bearer tokens issued yet."));
    return;
  }
  body.replaceChildren(
    ...filtered.map((x) =>
      makeRow([
        textCell(x.name),
        textCell(x.principal_name || x.principal_id || "Legacy"),
        textCell(x.auth_method || "static"),
        textCell((x.allowed_cidrs || []).join(", ") || "Any IP", true),
        x.expires_at ? timeCell(x.expires_at) : textCell("Never"),
        badgeCell(x.status, TOKEN_STATUS_LABELS[x.status] || x.status),
        idCell(x.id),
        canRevokeToken(x, canManage) ? actionCell("Revoke", "btn-danger", () => revokeToken(x)) : textCell(""),
      ])
    )
  );
}

function webhookActionsCell(hook, canManage) {
  const td = document.createElement("td");
  if (!canManage) return td;
  const wrap = UI.el("div", { className: "row-actions" });
  wrap.append(
    UI.button("Test", "btn-ghost btn-xs", () => testWebhook(hook)),
    UI.button("Remove", "btn-danger btn-xs", () => deleteWebhook(hook))
  );
  td.append(wrap);
  return td;
}

function renderWebhooks(webhooks, canManage) {
  const body = document.getElementById("webhooksBody");
  if (!webhooks.length) {
    body.replaceChildren(emptyRow(5, "No webhooks configured."));
    return;
  }
  body.replaceChildren(
    ...webhooks.map((x) =>
      makeRow([
        textCell(x.url, true),
        textCell((x.events || []).join(", ")),
        textCell(x.has_signing_secret ? "HMAC-SHA256" : "None"),
        idCell(x.id),
        webhookActionsCell(x, canManage),
      ])
    )
  );
}

async function testWebhook(hook) {
  try {
    const res = await api("/api/v2/org/webhooks/" + encodeURIComponent(hook.id) + "/test", { method: "POST" });
    const r = res.result || {};
    if (r.ok) showBanner("ok", `Webhook test delivered cleanly (HTTP ${r.status_code}).`);
    else showBanner("err", `Webhook test failed: ${r.error || ("HTTP " + r.status_code)}`);
  } catch (err) { showBanner("err", err.message); }
}

async function revokeSend(sendItem) {
  const confirmed = await UI.confirm({
    title: "Revoke active Send?",
    message: `Recipients will no longer be able to open ${sendItem.id}.`,
    confirmLabel: "Revoke Send",
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api("/api/v2/sends/" + encodeURIComponent(sendItem.id), { method: "DELETE" });
    await refreshAfter("Ephemeral Send revoked.", "sends");
  } catch (err) { showBanner("err", err.message); }
}

async function revokeToken(tok) {
  const confirmed = await UI.confirm({
    title: "Revoke bearer token?",
    message: `Token "${tok.name}" for ${tok.principal_name || tok.principal_id} will stop working immediately.`,
    confirmLabel: "Revoke token",
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api("/api/v2/org/tokens/" + encodeURIComponent(tok.id) + "/revoke", { method: "POST" });
    await refreshAfter("Token revoked.", "tokens");
  } catch (err) { showBanner("err", err.message); }
}

async function deleteWebhook(hook) {
  const confirmed = await UI.confirm({
    title: "Remove webhook?",
    message: `Stop delivering relay events to ${hook.url}?`,
    confirmLabel: "Remove",
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api("/api/v2/org/webhooks/" + encodeURIComponent(hook.id), { method: "DELETE" });
    await refreshAfter("Webhook removed.", "webhooks");
  } catch (err) { showBanner("err", err.message); }
}

async function exportAudit(fmt) {
  if (!adminToken) return;
  try {
    const res = await fetch("/api/v2/org/audit/export?" + buildAuditQueryString(Math.max(1000, auditLimit)) + "&format=" + encodeURIComponent(fmt), {
      headers: { Authorization: "Bearer " + adminToken },
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.error || ("HTTP " + res.status));
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sinduk-audit-log." + fmt;
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (err) { showBanner("err", err.message); }
}

function dialogField(id, labelText, control) {
  return UI.el("div", { className: "field" }, UI.el("label", { htmlFor: id, textContent: labelText }), control);
}

function dialogActions(close, submitLabel, onSubmit, btnClass = "btn-primary") {
  return UI.el(
    "div",
    { className: "ui-dialog-actions" },
    UI.button("Cancel", "btn-ghost", () => close(null)),
    UI.button(submitLabel, btnClass, onSubmit)
  );
}

function showDialogError(errorEl, message, focusEl) {
  errorEl.textContent = message;
  errorEl.classList.remove("hidden");
  focusEl?.focus();
}

function parseOptionalSindukId(inputEl, errorEl) {
  const clean = inputEl.value.trim();
  if (clean && !clean.startsWith("sdk_")) {
    showDialogError(errorEl, "Sinduk user ID must start with sdk_", inputEl);
    return null;
  }
  return clean;
}

function buildSelectEl(id, options, selectedValue = "") {
  const sel = UI.el(
    "select",
    { id },
    ...options.map(([value, textContent]) => UI.el("option", { value, textContent }))
  );
  if (selectedValue) sel.value = selectedValue;
  return sel;
}

async function setPrincipalPassword(principal) {
  const next = await UI.openDialog((close) => {
    const pw = UI.el("input", {
      type: "password",
      id: "pwNext",
      minlength: "8",
      autocomplete: "new-password",
      placeholder: "New password (min 8 chars)",
    });
    const confirm = UI.el("input", {
      type: "password",
      id: "pwConfirm",
      minlength: "8",
      autocomplete: "new-password",
      placeholder: "Confirm password",
    });
    const error = UI.el("div", { className: "alert alert-error hidden" });
    const submit = () => {
      if (pw.value.length < 8) return showDialogError(error, "Password must be at least 8 characters.", pw);
      if (pw.value !== confirm.value) return showDialogError(error, "Passwords do not match.", confirm);
      return close(pw.value);
    };
    confirm.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    return [
      UI.el("h2", { textContent: `Set relay password for ${principal.name}` }),
      dialogField("pwNext", "Password", pw),
      dialogField("pwConfirm", "Confirm password", confirm),
      error,
      dialogActions(close, "Save password", submit),
    ];
  });
  if (!next) return;
  try {
    await api("/api/v2/org/principals/" + encodeURIComponent(principal.id) + "/password", {
      method: "POST",
      body: JSON.stringify({ password: next }),
    });
    showBanner("ok", `Updated relay password for ${principal.name}.`);
  } catch (err) { showBanner("err", err.message); }
}

async function editPrincipalRole(principal) {
  const roleChoices = [["member", "Member"], ["machine", "Machine"], ["auditor", "Auditor"]];
  if (me.org_role === "owner") roleChoices.push(["org_admin", "Org admin"], ["owner", "Owner"]);
  const result = await UI.openDialog((close) => {
    const role = buildSelectEl("editRoleSel", roleChoices, principal.org_role || "member");
    const sdkId = UI.el("input", {
      type: "text",
      id: "editSdkId",
      value: principal.sinduk_user_id || "",
      placeholder: "Optional sdk_… user identity",
      autocomplete: "off",
    });
    const error = UI.el("div", { className: "alert alert-error hidden" });
    const submit = () => {
      const cleanSdk = parseOptionalSindukId(sdkId, error);
      if (cleanSdk === null) return;
      return close({ org_role: role.value, sinduk_user_id: cleanSdk });
    };
    return [
      UI.el("h2", { textContent: `Update role & identity for ${principal.name}` }),
      dialogField("editRoleSel", "Organization role", role),
      dialogField("editSdkId", "Sinduk User ID (optional, for verified offboarding)", sdkId),
      error,
      dialogActions(close, "Save", submit),
    ];
  });
  if (!result) return;
  const payload = { org_role: result.org_role };
  if (result.sinduk_user_id && result.sinduk_user_id !== (principal.sinduk_user_id || "")) {
    payload.sinduk_user_id = result.sinduk_user_id;
  }
  try {
    await api("/api/v2/org/principals/" + encodeURIComponent(principal.id), {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
    await refreshAfter(`Updated ${principal.name}.`, "me", "people", "tokens");
  } catch (err) { showBanner("err", err.message); }
}

async function editPrincipalEmail(principal) {
  const result = await UI.openDialog((close) => {
    const emailInput = UI.el("input", {
      type: "email",
      id: "editEmailInput",
      value: principal.email || "",
      placeholder: "user@example.com (blank to clear)",
      autocomplete: "email",
    });
    const clearIdp = UI.el("input", { type: "checkbox", id: "editClearIdp" });
    const submit = () => close({ email: emailInput.value.trim(), clear_idp: Boolean(clearIdp.checked) });
    emailInput.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    return [
      UI.el("h2", { textContent: `Email & SSO binding for ${principal.name}` }),
      dialogField("editEmailInput", "Email address", emailInput),
      UI.el("label", { className: "check-row", htmlFor: "editClearIdp" }, clearIdp, UI.el("span", { textContent: "Clear existing SSO / IdP binding (user re-links on next login)" })),
      dialogActions(close, "Save", submit),
    ];
  });
  if (!result) return;
  try {
    await api("/api/v2/org/principals/" + encodeURIComponent(principal.id) + "/email", {
      method: "POST",
      body: JSON.stringify(result),
    });
    await refreshAfter(`Updated email / SSO settings for ${principal.name}.`, "people");
  } catch (err) { showBanner("err", err.message); }
}

async function offboard(principal) {
  const id = principal.id;
  const defaultVaults = cachedAcls
    .filter((a) => a.principal_id === id)
    .map((a) => a.vault_id)
    .sort(byName)
    .join(", ");
  const opts = await UI.openDialog((close) => {
    const vaultsIn = UI.el("input", {
      type: "text",
      id: "offboardVaults",
      value: defaultVaults,
      placeholder: "Comma-separated vault IDs (blank = current ACLs)",
    });
    const sdkIn = UI.el("input", {
      type: "text",
      id: "offboardSdkId",
      value: principal.sinduk_user_id || "",
      placeholder: "Optional sdk_… identity for cryptographic removal proof",
    });
    const error = UI.el("div", { className: "alert alert-error hidden" });
    const submit = () => {
      const cleanSdk = parseOptionalSindukId(sdkIn, error);
      if (cleanSdk === null) return;
      const vaultList = vaultsIn.value.split(",").map((s) => s.trim()).filter(Boolean);
      return close({ vault_ids: vaultList, sinduk_user_id: cleanSdk });
    };
    return [
      UI.el("h2", { textContent: `Offboard ${principal.name}?` }),
      UI.el("p", {
        textContent: "All their relay tokens stop working immediately. A vault admin must then push a signed removal and key rotation for each target vault.",
      }),
      dialogField("offboardVaults", "Target vaults", vaultsIn),
      dialogField("offboardSdkId", "Sinduk User ID (optional)", sdkIn),
      error,
      dialogActions(close, "Offboard", submit, "btn-danger"),
    ];
  });
  if (!opts) return;
  const payload = {};
  if (opts.vault_ids.length) payload.vault_ids = opts.vault_ids;
  if (opts.sinduk_user_id) payload.sinduk_user_id = opts.sinduk_user_id;
  try {
    await api("/api/v2/org/principals/" + encodeURIComponent(id) + "/offboard", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    await refreshAfter("Offboarding started (relay access revoked immediately).", "people", "offboarding", "devices", "acls", "vaults", "requests", "tokens");
  } catch (err) { showBanner("err", err.message); }
}

async function resolveRelayRequest(item, status) {
  const endpoint = item._kind === "join"
    ? `/api/v2/vaults/${encodeURIComponent(item.vault_id)}/join-requests/${encodeURIComponent(item.id)}/resolve`
    : `/api/v2/vaults/${encodeURIComponent(item.vault_id)}/requests/${encodeURIComponent(item.id)}/resolve`;
  try {
    await api(endpoint, { method: "POST", body: JSON.stringify({ status }) });
    const done = status === "approved"
      ? "Request marked done. This does not change the vault: a vault admin must add or remove the member."
      : "Request rejected.";
    await refreshAfter(done, "requests", "vaults");
  } catch (err) { showBanner("err", err.message); }
}
async function completeOffboard(id) {
  const path = "/api/v2/org/principals/" + encodeURIComponent(id) + "/offboard/complete";
  let done = "Offboarding completed: every vault has a signed removal and key rotation.";
  try {
    try {
      await api(path, { method: "POST" });
    } catch (err) {
      // 409: a signed removal is not on the relay yet (#153); only an explicit override marks it done.
      if (err.status !== 409) throw err;
      const confirmed = await UI.confirm({
        title: "Complete without proof?",
        message: err.message + "\n\nIt will be recorded as 'completed_unverified'.",
        confirmLabel: "Complete anyway",
        danger: true,
      });
      if (!confirmed) return;
      await api(path, { method: "POST", body: JSON.stringify({ force: true }) });
      done = "Offboarding marked completed_unverified.";
    }
    await refreshAfter(done, "people", "offboarding");
  } catch (err) { showBanner("err", err.message); }
}
async function revokeDevice(device) {
  const id = device.id;
  const confirmed = await UI.confirm({
    title: "Revoke this device?",
    message: `${id} (${device.principal_name || device.principal_id}) loses relay access immediately.`,
    confirmLabel: "Revoke device",
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api("/api/v2/org/devices/" + encodeURIComponent(id) + "/revoke", { method: "POST" });
    await refreshAfter("Device revoked.", "devices", "tokens");
  } catch (err) { showBanner("err", err.message); }
}
async function revokeAcl(entry) {
  const v = entry.vault_id;
  const p = entry.principal_id;
  const confirmed = await UI.confirm({
    title: "Revoke vault access?",
    message: `${entry.principal_name || p} can no longer sync ${v}. They stay a member of the vault until a vault admin removes them.`,
    confirmLabel: "Revoke access",
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api("/api/v2/vaults/" + encodeURIComponent(v) + "/acl/" + encodeURIComponent(p), { method: "DELETE" });
    await refreshAfter("Access revoked.", "acls", "vaults");
  } catch (err) { showBanner("err", err.message); }
}

for (const btn of document.querySelectorAll(".nav-btn")) {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
}

document.getElementById("bannerClose").addEventListener("click", hideBanner);

async function signIn(token) {
  adminToken = token;
  await refreshAll();
}

async function connect() {
  const token = document.getElementById("tokenInput").value.trim();
  if (!token) return showBanner("err", "Paste an admin token first.");
  await signIn(token);
}

async function passwordLogin() {
  const identifier = document.getElementById("loginIdentifier").value.trim();
  const password = document.getElementById("loginPassword").value;
  if (!identifier || !password) {
    return showBanner("err", "Enter email or username and password.");
  }
  try {
    const res = await api("/api/v2/auth/login", {
      method: "POST",
      body: JSON.stringify({ identifier, password }),
    });
    await signIn(res.token || "");
  } catch (err) { showBanner("err", err.message); }
}

async function logout() {
  await api("/api/v2/auth/logout", { method: "POST" }).catch(() => {});
  endSession("ok", "Signed out.");
}

async function initAuth() {
  const params = new URLSearchParams(location.search);
  const oidcErr = params.get("oidc_error");
  const oidcCode = params.get("oidc_code");
  if (oidcErr || oidcCode) {
    history.replaceState(null, "", location.pathname);
  }
  if (oidcErr) {
    showBanner("err", oidcErr);
  } else if (oidcCode) {
    try {
      const res = await fetch("/api/v2/auth/oidc/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: oidcCode }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
      await signIn(data.token || "");
    } catch (err) { showBanner("err", err.message); }
  }

  try {
    const res = await fetch("/api/v2/auth/methods");
    if (!res.ok) return;
    const methods = await res.json();
    const pwEnabled = Boolean(methods.password);
    const oidcEnabled = Boolean(methods.oidc?.enabled);
    document.getElementById("passwordAuthBox")?.classList.toggle("hidden", !pwEnabled);
    document.getElementById("ssoAuthBox")?.classList.toggle("hidden", !oidcEnabled);
    if (oidcEnabled) {
      const btn = document.getElementById("ssoLoginBtn");
      btn.textContent = methods.oidc.label || (methods.oidc.provider === "google" ? "Sign in with Google" : "Sign in with SSO");
    }
    if (!pwEnabled && !oidcEnabled) {
      document.getElementById("authSubtitle").textContent = "Paste an owner, org admin or auditor token to connect.";
      document.getElementById("authDivider").classList.add("hidden");
    }
  } catch { /* keep default form usable if endpoint unavailable */ }
}

UI.renderIcons();
UI.initTheme();
UI.bindActions();
document.getElementById("connectBtn").addEventListener("click", connect);
document.getElementById("logoutBtn").addEventListener("click", logout);
document.getElementById("passwordLoginBtn").addEventListener("click", passwordLogin);
document.getElementById("ssoLoginBtn").addEventListener("click", () => { location.assign("/api/v2/auth/oidc/start"); });
for (const id of ["loginIdentifier", "loginPassword"]) {
  document.getElementById(id).addEventListener("keydown", (e) => {
    if (e.key === "Enter") void passwordLogin();
  });
}
document.getElementById("refreshBtn").addEventListener("click", refreshAll);
document.getElementById("peopleFilter")?.addEventListener("input", () => renderPrincipals(cachedPeople, cachedAcls, canManageOrg));
document.getElementById("devicesFilter")?.addEventListener("input", () => renderDevices(cachedDevices, canManageOrg));
document.getElementById("devicesStatusFilter")?.addEventListener("change", () => renderDevices(cachedDevices, canManageOrg));
document.getElementById("aclFilter")?.addEventListener("input", () => renderAcls(cachedAcls, canManageOrg));
document.getElementById("vaultsFilter")?.addEventListener("input", () => renderVaults(cachedVaults, canManageOrg));
document.getElementById("tokensFilter")?.addEventListener("input", () => renderTokens(cachedTokens, canManageOrg));
document.getElementById("tokensStatusFilter")?.addEventListener("change", () => renderTokens(cachedTokens, canManageOrg));
document.getElementById("tTtl")?.addEventListener("change", (e) => {
  document.getElementById("tTtlCustom")?.classList.toggle("hidden", e.target.value !== "custom");
});
document.getElementById("auditFilter").addEventListener("input", renderAudit);
document.getElementById("applyAuditFilterBtn")?.addEventListener("click", () => { auditLimit = 100; void refreshAuditOnly(); });
document.getElementById("auditLoadMoreBtn")?.addEventListener("click", () => { auditLimit += 100; void refreshAuditOnly(); });
document.getElementById("exportAuditCsvBtn").addEventListener("click", () => { void exportAudit("csv"); });
document.getElementById("exportAuditJsonBtn").addEventListener("click", () => { void exportAudit("json"); });
renderWebhookEventCheckboxes(null);
queueMicrotask(() => {
  void initAuth();
});

/** Rows of "vault + access" inputs for the Add dialog. */
function accessRow() {
  const vault = UI.el("input", { type: "text", placeholder: "Vault name, e.g. app/prod" });
  vault.setAttribute("list", "knownVaults");
  vault.setAttribute("aria-label", "Vault name");
  const perm = UI.el("select", {}, ...Object.entries(PERMS).map(([value, textContent]) => UI.el("option", { value, textContent })));
  perm.setAttribute("aria-label", "Access");
  perm.value = "write";
  const row = UI.el("div", { className: "access-row" }, vault, perm);
  row.read = () => ({ vault: vault.value.trim(), perm: perm.value });
  return row;
}

function askNewPerson() {
  const roleChoices = [
    ["member", "Member: syncs the vaults you choose"],
    ["machine", "Machine: a CI job or server"],
    ["auditor", "Auditor: sees this console, changes nothing"],
  ];
  if (me.org_role === "owner") {
    roleChoices.push(["org_admin", "Org admin: manages people and access"], ["owner", "Owner: full org control"]);
  }
  return UI.openDialog((close) => {
    const name = UI.el("input", { type: "text", id: "newName", placeholder: "e.g. Alice, or ci-prod", autocomplete: "off" });
    const email = UI.el("input", {
      type: "email",
      id: "newEmail",
      placeholder: "alice@example.com (optional, enables SSO invite)",
      autocomplete: "email",
    });
    const password = UI.el("input", {
      type: "password",
      id: "newPassword",
      placeholder: "Optional initial relay password (min 8 chars)",
      autocomplete: "new-password",
    });
    const issueToken = UI.el("input", { type: "checkbox", id: "newIssueToken", checked: true });
    const role = buildSelectEl("newRole", roleChoices);
    const rows = UI.el("div", {}, accessRow());
    const error = UI.el("div", { className: "alert alert-error hidden" });
    const submit = () => {
      const access = [...rows.children].map((r) => r.read()).filter((x) => x.vault);
      if (!name.value.trim()) return showDialogError(error, "Enter a name.", name);
      if (password.value && password.value.length < 8) {
        return showDialogError(error, "Password must be at least 8 characters.", password);
      }
      return close({
        name: name.value.trim(),
        role: role.value,
        email: email.value.trim(),
        password: password.value,
        issueToken: Boolean(issueToken.checked),
        access,
      });
    };
    name.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    return [
      UI.el("h2", { textContent: "Add or invite a person or machine" }),
      dialogField("newName", "Name", name),
      dialogField("newEmail", "Email (for invite / SSO)", email),
      dialogField("newPassword", "Initial relay password (optional)", password),
      dialogField("newRole", "Role", role),
      UI.el("label", { className: "check-row", htmlFor: "newIssueToken" }, issueToken, UI.el("span", { textContent: "Issue initial bearer token now" })),
      UI.el(
        "fieldset",
        { className: "field" },
        UI.el("legend", { textContent: "Vaults they may sync (optional)" }),
        rows,
        UI.button("Another vault", "btn-ghost btn-xs", () => rows.append(accessRow()))
      ),
      error,
      dialogActions(close, "Add", submit),
    ];
  });
}

document.getElementById("addPrincipalBtn").addEventListener("click", async () => {
  const person = await askNewPerson();
  if (!person) return;
  try {
    const payload = {
      name: person.name,
      kind: person.role === "machine" ? "machine" : "person",
      org_role: person.role,
      issue_token: person.issueToken,
    };
    if (person.email) payload.email = person.email;
    if (person.password) payload.password = person.password;
    const res = await api("/api/v2/org/principals", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    // The token can't be fetched again, so a failed grant must not hide it
    const failed = [];
    for (const { vault, perm } of person.access) {
      await grantAccess(vault, res.principal.id, perm).catch((err) => failed.push(`${vault}: ${err.message}`));
    }
    if (res.token) {
      await UI.showOnce({
        title: `Send this to ${res.principal.name}`,
        message: "Run this on their computer to connect. It contains their personal access token, so send it privately. "
          + "It can't be shown again.",
        value: `sinduk sync config set --server ${location.origin} --token ${res.token}`,
      });
    }
    let done = res.token ? `Added ${res.principal.name}.` : `Invited ${res.principal.name} (no static bearer token issued).`;
    if (person.role === "member" && person.access.length) {
      done = `${res.principal.name} can now sync. To read secrets, a vault admin must also add their Sinduk ID to the vault.`;
    }
    await refreshAfter(failed.length ? "" : done, "people", "acls", "vaults", "tokens");
    if (failed.length) showBanner("err", `Added ${res.principal.name}, but some access was not granted. ` + failed.join("; "));
  } catch (err) { showBanner("err", err.message); }
});

function grantAccess(vault, principalId, perm) {
  return api("/api/v2/vaults/" + encodeURIComponent(vault) + "/acl", {
    method: "POST",
    body: JSON.stringify({ principal_id: principalId, perm }),
  });
}

document.getElementById("queueReqBtn")?.addEventListener("click", async () => {
  const req = await UI.openDialog((close) => {
    const vault = UI.el("input", { type: "text", id: "reqVault", placeholder: "e.g. app/prod", autocomplete: "off" });
    vault.setAttribute("list", "knownVaults");
    const action = buildSelectEl("reqAction", [["add_member", "Add member"], ["remove_member", "Remove member"]]);
    const subjId = UI.el("input", { type: "text", id: "reqSubjectId", placeholder: "User ID (sdk_... or prn_...)" });
    const subjName = UI.el("input", { type: "text", id: "reqSubjectName", placeholder: "Display name" });
    const role = buildSelectEl("reqRole", [["viewer", "Viewer"], ["editor", "Editor"], ["admin", "Admin"]]);
    const error = UI.el("div", { className: "alert alert-error hidden" });
    const submit = () => {
      if (!vault.value.trim() || !subjId.value.trim() || !subjName.value.trim()) {
        return showDialogError(error, "Vault ID, subject user ID, and display name are required.", vault);
      }
      return close({
        vault_id: vault.value.trim(),
        action: action.value,
        subject_user_id: subjId.value.trim(),
        subject_name: subjName.value.trim(),
        role: role.value,
      });
    };
    return [
      UI.el("h2", { textContent: "Queue vault membership request" }),
      dialogField("reqVault", "Vault ID", vault),
      dialogField("reqAction", "Action", action),
      dialogField("reqSubjectId", "Subject User ID", subjId),
      dialogField("reqSubjectName", "Subject Name", subjName),
      dialogField("reqRole", "Vault role", role),
      error,
      dialogActions(close, "Queue request", submit),
    ];
  });
  if (!req) return;
  try {
    await api("/api/v2/org/requests", { method: "POST", body: JSON.stringify(req) });
    await refreshAfter(`Queued ${req.action} request for ${req.vault_id}.`, "requests", "vaults");
  } catch (err) { showBanner("err", err.message); }
});

document.getElementById("registerDeviceBtn").addEventListener("click", async () => {
  try {
    const issueTokEl = document.getElementById("dIssueToken");
    const issueToken = Boolean(issueTokEl?.checked);
    const res = await api("/api/v2/org/devices", {
      method: "POST",
      body: JSON.stringify({
        device_id: document.getElementById("dId").value,
        principal_id: document.getElementById("dPrincipal").value,
        fingerprint: document.getElementById("dFp").value,
        issue_token: issueToken,
      }),
    });
    document.getElementById("dId").value = "";
    document.getElementById("dFp").value = "";
    if (issueTokEl) issueTokEl.checked = false;
    if (res.token) {
      await UI.showOnce({
        title: "Device-bound token issued",
        message: "This token is tied to the registered device and is shown once.",
        value: `sinduk sync config set --server ${location.origin} --token ${res.token}`,
      });
    }
    await refreshAfter("Device registered.", "devices", "tokens");
  } catch (err) { showBanner("err", err.message); }
});

document.getElementById("grantAclBtn").addEventListener("click", async () => {
  try {
    const vault = document.getElementById("aVault").value.trim();
    const person = document.getElementById("aPrincipal").value;
    if (!vault || !person) return showBanner("err", "Enter a vault name and choose a person.");
    await grantAccess(vault, person, document.getElementById("aPerm").value);
    await refreshAfter("Access granted.", "acls", "vaults");
  } catch (err) { showBanner("err", err.message); }
});

document.getElementById("issueTokenBtn").addEventListener("click", async () => {
  try {
    const principalId = document.getElementById("tPrincipal").value;
    const label = document.getElementById("tLabel").value.trim() || "api-token";
    const ttlRaw = document.getElementById("tTtl").value.trim();
    const customTtl = document.getElementById("tTtlCustom")?.value.trim() || "";
    const cidrsRaw = document.getElementById("tCidrs").value.trim();
    if (!principalId) return showBanner("err", "Choose a person or machine.");
    const payload = { principal_id: principalId, label, allowed_cidrs: cidrsRaw };
    if (ttlRaw === "custom") {
      if (!customTtl || Number(customTtl) <= 0) return showBanner("err", "Enter a custom TTL in seconds.");
      payload.ttl_seconds = Number(customTtl);
    } else if (ttlRaw) {
      payload.ttl_seconds = Number(ttlRaw);
    }
    const res = await api("/api/v2/org/tokens", { method: "POST", body: JSON.stringify(payload) });
    document.getElementById("tLabel").value = "";
    document.getElementById("tCidrs").value = "";
    const customEl = document.getElementById("tTtlCustom");
    if (customEl) customEl.value = "";
    await UI.showOnce({
      title: "Bearer token issued",
      message: "Save this token now. It can't be shown again.",
      value: `sinduk sync config set --server ${location.origin} --token ${res.token}`,
    });
    await refreshAfter("Token issued.", "tokens");
  } catch (err) { showBanner("err", err.message); }
});

document.getElementById("addWebhookBtn").addEventListener("click", async () => {
  try {
    const url = document.getElementById("wUrl").value.trim();
    const events = [...document.querySelectorAll("#wEventsBox input[type='checkbox']:checked")].map((cb) => cb.value);
    const signingSecret = document.getElementById("wSecret").value.trim();
    if (!url || !events.length) return showBanner("err", "Enter a webhook URL and select at least one event.");
    await api("/api/v2/org/webhooks", {
      method: "POST",
      body: JSON.stringify({ url, events, signing_secret: signingSecret }),
    });
    document.getElementById("wUrl").value = "";
    document.getElementById("wSecret").value = "";
    await refreshAfter("Webhook added.", "webhooks");
  } catch (err) { showBanner("err", err.message); }
});
