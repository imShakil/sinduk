/* Relay admin console (/admin). The token is kept in memory only. */

let adminToken = "";
let cachedAudit = [];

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
    "Authorization": "Bearer " + adminToken,
    ...opts.headers,
  };
  const res = await fetch(path, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function renderAudit() {
  const q = document.getElementById("auditFilter").value.trim().toLowerCase();
  const rows = cachedAudit.filter((x) => {
    if (!q) return true;
    return [x.action, x.vault_name, x.principal_id, x.token_label, x.detail]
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
        textCell(x.principal_id || x.token_label, true),
        textCell(x.detail),
      ])
    )
  );
}

async function refreshAll() {
  if (!adminToken) return;
  try {
    const [p, o, d, a, au] = await Promise.all([
      api("/api/v2/org/principals"),
      api("/api/v2/org/offboarding"),
      api("/api/v2/org/devices"),
      api("/api/v2/org/acl"),
      api("/api/v2/org/audit?limit=100"),
    ]);
    const principals = p.principals || [];
    const offboarding = o.offboarding || [];
    const devices = d.devices || [];
    const acls = a.acl || [];
    cachedAudit = au.audit || [];

    const badge = document.getElementById("connBadge");
    badge.className = "badge badge-ok";
    badge.textContent = "Connected";
    document.getElementById("statusText").textContent = location.host;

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
              textCell(x.id, true),
              textCell(x.name),
              textCell(x.kind === "machine" ? "Machine" : "Person"),
              textCell(ROLES[x.org_role] || x.org_role),
              badgeCell(x.active ? "active" : "inactive", x.active ? "Active" : "Offboarded"),
              x.active ? actionCell("Offboard", "btn-danger", () => offboard(x)) : textCell(""),
            ])
          )
        : [emptyRow(6, "No one here yet.")])
    );

    document.getElementById("offboardingBody").replaceChildren(
      ...(offboarding.length
        ? offboarding.map((x) =>
            makeRow([
              textCell(x.principal_id, true),
              textCell(x.name),
              badgeCell(
                x.status,
                `${OFFBOARDING[x.status] || x.status} · ${(x.vaults || []).filter((v) => v.removal_verified).length} of ${(x.vaults || []).length} vaults proven`
              ),
              timeCell(x.requested_at),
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
              textCell(x.id, true),
              textCell(x.principal_name || x.principal_id),
              textCell(x.fingerprint, true),
              badgeCell(x.status, x.status === "active" ? "Active" : "Revoked"),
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
    showBanner("err", "Failed to load console data: " + err.message);
  }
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
    refreshAll();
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
    refreshAll();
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
    refreshAll();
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
    refreshAll();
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
function connect() {
  adminToken = document.getElementById("tokenInput").value.trim();
  refreshAll();
}

UI.renderIcons();
UI.initTheme();
UI.bindActions();
document.getElementById("connectBtn").addEventListener("click", connect);
document.getElementById("refreshBtn").addEventListener("click", refreshAll);
document.getElementById("auditFilter").addEventListener("input", renderAudit);

document.getElementById("addPrincipalBtn").addEventListener("click", async () => {
  try {
    const res = await api("/api/v2/org/principals", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("pName").value,
        kind: document.getElementById("pKind").value,
        org_role: document.getElementById("pRole").value,
      }),
    });
    document.getElementById("pName").value = "";
    refreshAll();
    if (res.token) {
      await UI.showOnce({
        title: `Access token for ${res.principal.name}`,
        message: "Send it to them privately. The relay doesn't store it, so it can't be shown again.",
        value: res.token,
      });
    }
  } catch (err) { showBanner("err", err.message); }
});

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
    refreshAll();
  } catch (err) { showBanner("err", err.message); }
});

document.getElementById("grantAclBtn").addEventListener("click", async () => {
  try {
    const vault = document.getElementById("aVault").value;
    await api("/api/v2/vaults/" + encodeURIComponent(vault) + "/acl", {
      method: "POST",
      body: JSON.stringify({
        principal_id: document.getElementById("aPrincipal").value,
        perm: document.getElementById("aPerm").value,
      }),
    });
    showBanner("ok", "Access granted.");
    refreshAll();
  } catch (err) { showBanner("err", err.message); }
});
