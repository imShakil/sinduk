/* Relay admin console (/admin). The token is kept in memory only. */

let adminToken = "";
let cachedAudit = [];
let cachedPeople = [];
let me = {};

function showBanner(kind, message) {
  const b = document.getElementById("banner");
  const msg = document.getElementById("bannerMsg");
  b.className = "alert banner show " + (kind === "ok" ? "alert-success" : "alert-error");
  msg.textContent = message;
}

function textCell(value, mono = false) {
  const td = document.createElement("td");
  if (mono) td.className = "mono";
  td.textContent = String(value ?? "");
  return td;
}

const BADGES = { active: "badge-ok", completed: "badge-ok", pending: "badge-warn", completed_unverified: "badge-warn" };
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
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function principalNameCell(x) {
  const td = document.createElement("td");
  td.append(UI.el("div", { textContent: x.name || "" }));
  if (x.email || x.idp_issuer) {
    const bits = [];
    if (x.email) bits.push(x.email);
    if (x.idp_issuer) {
      bits.push(String(x.idp_issuer).includes("accounts.google.com") ? "Google verified" : "SSO verified");
    }
    td.append(UI.el("div", { className: "sub-meta", textContent: bits.join(" · ") }));
  }
  return td;
}

function principalActionsCell(x, canOffboard, canSetPassword) {
  const td = document.createElement("td");
  const wrap = document.createElement("div");
  wrap.className = "row-actions";
  if (canSetPassword(x)) {
    wrap.append(UI.button("Password", "btn-ghost btn-xs", () => setPrincipalPassword(x)));
  }
  if (canOffboard(x)) {
    wrap.append(UI.button("Offboard", "btn-danger btn-xs", () => offboard(x)));
  }
  if (wrap.childElementCount) td.append(wrap);
  return td;
}

function setConnectedUI(who) {
  const badge = document.getElementById("connBadge");
  badge.className = "badge badge-ok";
  badge.textContent = "Connected";
  document.getElementById("statusText").textContent = `${who.name} (${ROLES[who.org_role] || "no role"})`;
  document.getElementById("authCard")?.classList.add("hidden");
  document.getElementById("logoutBtn")?.classList.remove("hidden");
}

function setSignedOutUI(statusMsg = "Enter an org admin token or sign in to connect") {
  const badge = document.getElementById("connBadge");
  badge.className = "badge badge-warn";
  badge.textContent = "Not connected";
  document.getElementById("statusText").textContent = statusMsg;
  document.getElementById("addPrincipalBtn").disabled = true;
  document.getElementById("authCard")?.classList.remove("hidden");
  document.getElementById("logoutBtn")?.classList.add("hidden");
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
  const vaults = [...new Set(acls.map((x) => x.vault_id))].sort(byName);
  document.getElementById("knownVaults").replaceChildren(...vaults.map((v) => UI.el("option", { value: v })));
}

function personLabel(person, all) {
  const twin = all.some((x) => x.name === person.name && x.id !== person.id);
  return twin ? `${person.name} (${person.id.slice(0, 8)})` : person.name;
}

function renderAudit() {
  const q = document.getElementById("auditFilter").value.trim().toLowerCase();
  const rows = cachedAudit.filter((x) => {
    if (!q) return true;
    return [x.action, x.vault_name, x.principal_id, personName(x.principal_id), x.token_label, describeDetail(x.detail)]
      .some((v) => String(v || "").toLowerCase().includes(q));
  });
  const body = document.getElementById("auditBody");
  if (!rows.length) {
    body.replaceChildren(emptyRow(5, "No matching audit entries."));
    return;
  }
  body.replaceChildren(
    ...rows.map((x) =>
      makeRow([
        timeCell(x.timestamp),
        textCell(x.action),
        textCell(x.vault_name, true),
        textCell(personName(x.principal_id) || x.token_label),
        textCell(describeDetail(x.detail)),
      ])
    )
  );
}

async function refreshAll() {
  if (!adminToken) return;
  try {
    const [who, p, o, d, a, au] = await Promise.all([
      api("/api/v2/auth/verify"),
      api("/api/v2/org/principals"),
      api("/api/v2/org/offboarding"),
      api("/api/v2/org/devices"),
      api("/api/v2/org/acl"),
      api("/api/v2/org/audit?limit=100"),
    ]);
    me = who;
    const principals = p.principals || [];
    cachedPeople = principals;
    const offboarding = o.offboarding || [];
    const devices = d.devices || [];
    const acls = a.acl || [];
    cachedAudit = au.audit || [];
    const canManage = me.org_role === "owner" || me.org_role === "org_admin";
    document.getElementById("addPrincipalBtn").disabled = !canManage;
    renderPickers(acls);
    const vaultsOf = (id) => acls.filter((x) => x.principal_id === id).map((x) => x.vault_id).sort(byName).join(", ");
    const canOffboard = (x) => canManage && x.active && x.org_role !== "owner" && (x.org_role !== "org_admin" || me.org_role === "owner");
    const canSetPassword = (x) => x.active && x.kind === "person" && (
      x.id === me.principal_id || me.org_role === "owner" || (me.org_role === "org_admin" && x.org_role !== "owner" && x.org_role !== "org_admin")
    );

    setConnectedUI(me);

    const activePrincipals = principals.filter((x) => x.active).length;
    const pendingOff = offboarding.filter((x) => x.status === "pending").length;
    const activeDevices = devices.filter((x) => x.status === "active").length;

    document.getElementById("statPrincipals").textContent = String(activePrincipals);
    document.getElementById("statOffboarding").textContent = String(pendingOff);
    document.getElementById("statDevices").textContent = String(activeDevices);
    document.getElementById("statAcls").textContent = String(acls.length);

    document.getElementById("cntPeople").textContent = String(principals.length);
    document.getElementById("cntOffboard").textContent = String(offboarding.length);
    document.getElementById("cntDevices").textContent = String(devices.length);
    document.getElementById("cntAcls").textContent = String(acls.length);
    document.getElementById("cntAudit").textContent = String(cachedAudit.length);

    document.getElementById("principalsBody").replaceChildren(
      ...(principals.length
        ? principals.map((x) =>
            makeRow([
              principalNameCell(x),
              textCell(x.kind === "machine" ? "Machine (CI)" : ROLES[x.org_role] || x.org_role),
              textCell(vaultsOf(x.id) || "None"),
              badgeCell(x.active ? "active" : "inactive", x.active ? "Active" : "Offboarded"),
              idCell(x.id),
              principalActionsCell(x, canOffboard, canSetPassword),
            ])
          )
        : [emptyRow(6, "No one here yet.")])
    );

    document.getElementById("offboardingBody").replaceChildren(
      ...(offboarding.length
        ? offboarding.map((x) =>
            makeRow([
              textCell(x.name),
              badgeCell(
                x.status,
                `${OFFBOARDING[x.status] || x.status} · ${(x.vaults || []).filter((v) => v.removal_verified).length} of ${(x.vaults || []).length} vaults proven`
              ),
              timeCell(x.requested_at),
              idCell(x.principal_id),
              x.status === "pending"
                ? actionCell("Finish", "btn-ghost", () => completeOffboard(x.principal_id))
                : textCell(""),
            ])
          )
        : [emptyRow(5, "No offboarding records.")])
    );

    document.getElementById("devicesBody").replaceChildren(
      ...(devices.length
        ? devices.map((x) =>
            makeRow([
              textCell(x.principal_name || x.principal_id),
              badgeCell(x.status, x.status === "active" ? "Active" : "Revoked"),
              idCell(x.id),
              textCell(x.fingerprint, true),
              x.status === "active" ? actionCell("Revoke", "btn-danger", () => revokeDevice(x)) : textCell(""),
            ])
          )
        : [emptyRow(5, "No registered devices.")])
    );

    document.getElementById("aclBody").replaceChildren(
      ...(acls.length
        ? acls.map((x) =>
            makeRow([
              textCell(x.vault_id, true),
              textCell(x.principal_name || x.principal_id),
              textCell(PERMS[x.perm] || x.perm),
              actionCell("Revoke", "btn-danger", () => revokeAcl(x)),
            ])
          )
        : [emptyRow(4, "No one has access to a vault yet.")])
    );

    renderAudit();
  } catch (err) {
    const badge = document.getElementById("connBadge");
    badge.className = "badge badge-bad";
    badge.textContent = "Not connected";
    document.getElementById("statusText").textContent = err.message;
    document.getElementById("addPrincipalBtn").disabled = true;
    document.getElementById("authCard")?.classList.remove("hidden");
    document.getElementById("logoutBtn")?.classList.add("hidden");
    showBanner("err", "Failed to load console data: " + err.message);
  }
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
      if (pw.value.length < 8) {
        error.textContent = "Password must be at least 8 characters.";
        error.classList.remove("hidden");
        return pw.focus();
      }
      if (pw.value !== confirm.value) {
        error.textContent = "Passwords do not match.";
        error.classList.remove("hidden");
        return confirm.focus();
      }
      return close(pw.value);
    };
    confirm.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    return [
      UI.el("h2", { textContent: `Set relay password for ${principal.name}` }),
      UI.el("div", { className: "field" }, UI.el("label", { htmlFor: "pwNext", textContent: "Password" }), pw),
      UI.el("div", { className: "field" }, UI.el("label", { htmlFor: "pwConfirm", textContent: "Confirm password" }), confirm),
      error,
      UI.el(
        "div",
        { className: "ui-dialog-actions" },
        UI.button("Cancel", "btn-ghost", () => close(null)),
        UI.button("Save password", "btn-primary", submit)
      ),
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

async function offboard(principal) {
  const id = principal.id;
  const confirmed = await UI.confirm({
    title: `Offboard ${principal.name}?`,
    message: "All their relay tokens stop working immediately. This can't be undone; to let them back in, add them again.\n\n"
      + "A vault admin must then remove them from each vault, which rotates its key.",
    confirmLabel: "Offboard",
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api("/api/v2/org/principals/" + encodeURIComponent(id) + "/offboard", { method: "POST" });
    showBanner("ok", "Offboarding started (relay access revoked immediately).");
    await refreshAll();
  } catch (err) { showBanner("err", err.message); }
}
async function completeOffboard(id) {
  try {
    const path = "/api/v2/org/principals/" + encodeURIComponent(id) + "/offboard/complete";
    try {
      await api(path, { method: "POST" });
      showBanner("ok", "Offboarding completed: every vault has a signed removal and key rotation.");
    } catch (err) {
      // A signed removal is not on the relay yet (#153); only an explicit override marks it done.
      const confirmed = await UI.confirm({
        title: "Complete without proof?",
        message: err.message + "\n\nIt will be recorded as 'completed_unverified'.",
        confirmLabel: "Complete anyway",
        danger: true,
      });
      if (!confirmed) return;
      await api(path, { method: "POST", body: JSON.stringify({ force: true }) });
      showBanner("ok", "Offboarding marked completed_unverified.");
    }
    await refreshAll();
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
    showBanner("ok", "Device revoked.");
    await refreshAll();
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
    showBanner("ok", "Access revoked.");
    await refreshAll();
  } catch (err) { showBanner("err", err.message); }
}

for (const btn of document.querySelectorAll(".nav-btn")) {
  btn.addEventListener("click", () => {
    for (const b of document.querySelectorAll(".nav-btn")) b.classList.remove("active");
    for (const p of document.querySelectorAll(".panel")) p.classList.remove("active");
    btn.classList.add("active");
    document.getElementById("panel-" + btn.dataset.tab).classList.add("active");
  });
}

document.getElementById("bannerClose").addEventListener("click", () => {
  document.getElementById("banner").classList.remove("show");
});
async function connect() {
  adminToken = document.getElementById("tokenInput").value.trim();
  await refreshAll();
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
      headers: {},
      body: JSON.stringify({ identifier, password }),
    });
    adminToken = res.token || "";
    document.getElementById("loginPassword").value = "";
    document.getElementById("tokenInput").value = "";
    document.getElementById("banner").classList.remove("show");
    await refreshAll();
  } catch (err) { showBanner("err", err.message); }
}

async function logout() {
  if (adminToken) {
    await api("/api/v2/auth/logout", { method: "POST" }).catch(() => {});
  }
  adminToken = "";
  cachedAudit = [];
  cachedPeople = [];
  me = {};
  document.getElementById("tokenInput").value = "";
  document.getElementById("loginPassword").value = "";
  for (const id of ["statPrincipals", "statOffboarding", "statDevices", "statAcls"]) {
    document.getElementById(id).textContent = "—";
  }
  for (const id of ["cntPeople", "cntOffboard", "cntDevices", "cntAcls", "cntAudit"]) {
    document.getElementById(id).textContent = "0";
  }
  document.getElementById("principalsBody").replaceChildren(emptyRow(6, "Connect with an org admin token to load principals."));
  document.getElementById("offboardingBody").replaceChildren(emptyRow(5, "No offboarding records."));
  document.getElementById("devicesBody").replaceChildren(emptyRow(5, "No registered devices."));
  document.getElementById("aclBody").replaceChildren(emptyRow(4, "No one has access to a vault yet."));
  document.getElementById("auditBody").replaceChildren(emptyRow(5, "No matching audit entries."));
  setSignedOutUI("Signed out");
  showBanner("ok", "Signed out.");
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
      adminToken = data.token || "";
      document.getElementById("tokenInput").value = "";
      await refreshAll();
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
      document.getElementById("authSubtitle").textContent = "Paste an admin bearer token above to connect.";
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
document.getElementById("auditFilter").addEventListener("input", renderAudit);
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
    const role = UI.el(
      "select",
      { id: "newRole" },
      UI.el("option", { value: "member", textContent: "Member: syncs the vaults you choose" }),
      UI.el("option", { value: "machine", textContent: "Machine: a CI job or server" }),
      UI.el("option", { value: "auditor", textContent: "Auditor: sees this console, changes nothing" })
    );
    if (me.org_role === "owner") {
      role.append(UI.el("option", { value: "org_admin", textContent: "Org admin: manages people and access" }));
    }
    const rows = UI.el("div", {}, accessRow());
    const error = UI.el("div", { className: "alert alert-error hidden" });
    const submit = () => {
      const access = [...rows.children].map((r) => r.read()).filter((x) => x.vault);
      if (!name.value.trim()) {
        error.textContent = "Enter a name.";
        error.classList.remove("hidden");
        return name.focus();
      }
      if (password.value && password.value.length < 8) {
        error.textContent = "Password must be at least 8 characters.";
        error.classList.remove("hidden");
        return password.focus();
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
      UI.el("div", { className: "field" }, UI.el("label", { htmlFor: "newName", textContent: "Name" }), name),
      UI.el("div", { className: "field" }, UI.el("label", { htmlFor: "newEmail", textContent: "Email (for invite / SSO)" }), email),
      UI.el("div", { className: "field" }, UI.el("label", { htmlFor: "newPassword", textContent: "Initial relay password (optional)" }), password),
      UI.el("div", { className: "field" }, UI.el("label", { htmlFor: "newRole", textContent: "Role" }), role),
      UI.el("label", { className: "check-row", htmlFor: "newIssueToken" }, issueToken, UI.el("span", { textContent: "Issue initial bearer token now" })),
      UI.el(
        "fieldset",
        { className: "field" },
        UI.el("legend", { textContent: "Vaults they may sync (optional)" }),
        rows,
        UI.button("Another vault", "btn-ghost btn-xs", () => rows.append(accessRow()))
      ),
      error,
      UI.el("div", { className: "ui-dialog-actions" }, UI.button("Cancel", "btn-ghost", () => close(null)), UI.button("Add", "btn-primary", submit)),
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
    await refreshAll();
    if (!res.token && !failed.length) {
      showBanner("ok", `Invited ${res.principal.name} (no static bearer token issued).`);
    }
    if (failed.length) showBanner("err", "Some access was not granted. " + failed.join("; "));
    else if (person.role === "member" && person.access.length) {
      showBanner("ok", `${res.principal.name} can now sync. To read secrets, a vault admin must also add their Sinduk ID to the vault.`);
    }
  } catch (err) { showBanner("err", err.message); }
});

function grantAccess(vault, principalId, perm) {
  return api("/api/v2/vaults/" + encodeURIComponent(vault) + "/acl", {
    method: "POST",
    body: JSON.stringify({ principal_id: principalId, perm }),
  });
}

document.getElementById("registerDeviceBtn").addEventListener("click", async () => {
  try {
    await api("/api/v2/org/devices", {
      method: "POST",
      body: JSON.stringify({
        device_id: document.getElementById("dId").value,
        principal_id: document.getElementById("dPrincipal").value,
        fingerprint: document.getElementById("dFp").value,
      }),
    });
    showBanner("ok", "Device registered.");
    await refreshAll();
  } catch (err) { showBanner("err", err.message); }
});

document.getElementById("grantAclBtn").addEventListener("click", async () => {
  try {
    const vault = document.getElementById("aVault").value.trim();
    const person = document.getElementById("aPrincipal").value;
    if (!vault || !person) return showBanner("err", "Enter a vault name and choose a person.");
    await grantAccess(vault, person, document.getElementById("aPerm").value);
    showBanner("ok", "Access granted.");
    await refreshAll();
  } catch (err) { showBanner("err", err.message); }
});
