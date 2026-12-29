/* The page an invite link opens. The secret stays in the URL fragment and is only sent in a request body. */

(() => {
  const el = (id) => document.getElementById(id);

  if (matchMedia("(prefers-color-scheme: light)").matches) document.documentElement.dataset.theme = "light";

  function showError(message) {
    el("joinTitle").textContent = "This invite can't be used";
    el("joinIntro").textContent = "Ask the person who invited you for a new link.";
    el("joinError").textContent = message;
    el("joinError").classList.remove("hidden");
  }

  async function load() {
    const inviteId = location.pathname.split("/").filter(Boolean).at(-1);
    const secret = location.hash.slice(1);
    if (!secret) return showError("The link is incomplete. Copy all of it, including the part after #.");
    let invite;
    try {
      const res = await fetch("/api/v2/join/info", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ invite_id: inviteId, secret }),
      });
      invite = await res.json();
      if (!res.ok) return showError(invite.error || "The relay did not accept this link.");
    } catch {
      return showError("The relay could not be reached. Check your connection and reload.");
    }
    el("joinTitle").textContent = `${invite.invited_by} invited you to Sinduk`;
    el("joinIntro").textContent = `Hi ${invite.name}. This connects you to ${location.host}. `
      + `The link expires on ${new Date(invite.expires_at * 1000).toLocaleString()}.`;
    el("joinCommand").textContent = `sinduk join "${location.href}"`;
    el("joinVaults").textContent = invite.vaults.join(", ");
    el("joinVaultStep").classList.toggle("hidden", !invite.vaults.length);
    el("joinSteps").classList.remove("hidden");
  }

  for (const btn of document.querySelectorAll("[data-copy]")) {
    btn.addEventListener("click", async () => {
      const code = el(btn.dataset.copy);
      try {
        await navigator.clipboard.writeText(code.textContent);
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = "Copy"; }, 1500);
      } catch {
        getSelection().selectAllChildren(code);
      }
    });
  }
  // Pasting another invite into the same tab only changes the fragment
  addEventListener("hashchange", () => location.reload());
  void load();
})();
