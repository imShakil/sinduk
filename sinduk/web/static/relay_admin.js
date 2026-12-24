/* Relay admin console (/admin). The token is kept in memory only. */

let adminToken = "";
let cachedAudit = [];

function showBanner(kind, message, codeText = "") {
  const b = document.getElementById("banner");
  const msg = document.getElementById("bannerMsg");
  b.className = "banner show " + kind;
  const nodes = [document.createTextNode(message)];
  if (codeText) {
    nodes.push(document.createTextNode(" "));
    const code = document.createElement("code");
    code.textContent = codeText;
    nodes.push(code);
  }
  msg.replaceChildren(...nodes);
}

function textCell(value, mono = false) {
  const td = document.createElement("td");
  if (mono) td.className = "mono";
  td.textContent = String(value ?? "");
  return td;
}

function badgeCell(cls, label) {
  const td = document.createElement("td");
  const span = document.createElement("span");
  span.className = "badge " + cls;
  span.textContent = label;
  td.appendChild(span);
  return td;
}

function actionCell(label, cls, onClick) {
  const td = document.createElement("td");
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = cls + " sm";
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
        textCell(new Date((x.timestamp || 0) * 1000).toISOString(), true),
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
    badge.className = "badge active";
    badge.textContent = "Connected";
    document.getElementById("statusText").textContent = "Authenticated to Relay v2";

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
              textCell(x.kind),
              textCell(x.org_role),
              badgeCell(x.active ? "active" : "inactive", x.active ? "active" : "inactive"),
              x.active ? actionCell("Offboard", "danger", () => offboard(x)) : textCell("—"),
            ])
          )
        : [emptyRow(6, "No principals found.")])
    );

    document.getElementById("offboardingBody").replaceChildren(
      ...(offboarding.length
        ? offboarding.map((x) =>
            makeRow([
              textCell(x.principal_id, true),
              textCell(x.name),
              badgeCell(
                x.status,
                (x.status === "pending" ? "offboarding pending" : x.status) +
                  " (" + (x.vaults || []).filter((v) => v.removal_verified).length + "/" +
                  (x.vaults || []).length + " vaults proven)"
              ),
              textCell(new Date((x.requested_at || 0) * 1000).toISOString(), true),
              x.status === "pending"
                ? actionCell("Mark Completed", "secondary", () => completeOffboard(x.principal_id))
                : textCell("—"),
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
              badgeCell(x.status, x.status),
              x.status === "active" ? actionCell("Revoke", "danger", () => revokeDevice(x)) : textCell("—"),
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
              textCell(x.perm),
              actionCell("Revoke", "danger", () => revokeAcl(x)),
            ])
          )
        : [emptyRow(4, "No vault ACL entries.")])
    );

    renderAudit();
  } catch (err) {
    const badge = document.getElementById("connBadge");
    badge.className = "badge revoked";
    badge.textContent = "Error";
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
    showBanner("ok", "Device revoked on relay.");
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
    showBanner("ok", "Vault ACL revoked.");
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
document.getElementById("connectBtn").addEventListener("click", () => {
  adminToken = document.getElementById("tokenInput").value.trim();
  refreshAll();
});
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
    showBanner("ok", "Vault ACL granted.");
    refreshAll();
  } catch (err) { showBanner("err", err.message); }
});
