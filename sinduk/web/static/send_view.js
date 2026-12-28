/* Browser-side WebCrypto AES-256-GCM decryptor for /send/<id>#<key>. */

(() => {
  function b64uDecode(str) {
    const clean = String(str || "").trim().replace(/-/g, "+").replace(/_/g, "/");
    const pad = clean.length % 4 ? "=".repeat(4 - (clean.length % 4)) : "";
    const bin = atob(clean + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function showError(msg) {
    const errEl = document.getElementById("sendError");
    errEl.textContent = msg;
    errEl.classList.remove("hidden");
  }

  async function reveal() {
    const keyFrag = location.hash ? location.hash.slice(1).trim() : "";
    if (!keyFrag) {
      showError("Missing decryption key in URL (#fragment).");
      return;
    }
    const parts = location.pathname.split("/").filter(Boolean);
    const sendId = parts[parts.length - 1];
    const btn = document.getElementById("revealSendBtn");
    btn.disabled = true;
    try {
      const res = await fetch("/api/v2/sends/" + encodeURIComponent(sendId));
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Send not found, expired, or already burned.");

      const rawKey = b64uDecode(keyFrag);
      const nonce = b64uDecode(data.nonce);
      const ct = b64uDecode(data.ciphertext);
      const aad = new TextEncoder().encode("sinduk-send-v1");
      const cryptoKey = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
      const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, cryptoKey, ct);
      const payload = JSON.parse(new TextDecoder().decode(plainBuf));

      document.getElementById("sendPrompt").classList.add("hidden");
      document.getElementById("sendResult").classList.remove("hidden");
      document.getElementById("sendTitle").textContent = payload.name || "Shared secret";
      document.getElementById("sendPlaintext").value = payload.text || "";
      const rem = Math.max(0, (data.max_views || 1) - (data.view_count || 1));
      document.getElementById("sendMeta").textContent = data.burned
        ? "Burned: removed from relay."
        : `${rem} view(s) remaining.`;
    } catch (e) {
      showError(e?.message || "Failed to decrypt secret.");
      btn.disabled = false;
    }
  }

  document.getElementById("revealSendBtn").addEventListener("click", () => { void reveal(); });
  document.getElementById("copySendBtn").addEventListener("click", async () => {
    const val = document.getElementById("sendPlaintext").value;
    if (val) await navigator.clipboard.writeText(val).catch(() => {});
  });
})();
