/* Content script (top-frame only) for Sinduk autofill, form detection, token copy detection, and Shadow-DOM prompts. */

(() => {
  if (globalThis.window !== globalThis.top) return;

  let lastDetectedKey = "";
  let lastDetectedAt = 0;

  function isVisibleInput(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const style = getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden" && el.offsetParent !== null;
  }

  function findCredentialInputs(root = document) {
    const pwInputs = [...root.querySelectorAll('input[type="password"]')].filter(isVisibleInput);
    const pwInput = pwInputs[0] || null;
    if (!pwInput) return { userInput: null, pwInput: null };

    const scope = pwInput.form || root;
    const textInputs = [
      ...scope.querySelectorAll('input[type="email"], input[type="text"], input[type="tel"], input:not([type])'),
    ].filter(isVisibleInput);

    let userInput = null;
    for (const inp of textInputs) {
      if (inp.compareDocumentPosition(pwInput) & Node.DOCUMENT_POSITION_FOLLOWING) {
        userInput = inp;
      }
    }
    return { userInput: userInput || textInputs[0] || null, pwInput };
  }

  function fillInputValue(input, value) {
    if (!input || value === undefined || value === null) return;
    input.focus();
    input.value = String(value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function emitFormSubmission(scope) {
    const { userInput, pwInput } = findCredentialInputs(scope || document);
    const pw = pwInput?.value || "";
    if (!pw) return;
    const username = userInput?.value?.trim() || "";
    const dedupeKey = `${location.origin}|${username}|${pw.length}`;
    const now = Date.now();
    if (dedupeKey === lastDetectedKey && now - lastDetectedAt < 2500) return;
    lastDetectedKey = dedupeKey;
    lastDetectedAt = now;
    void chrome.runtime.sendMessage({
      type: "SINDUK_FORM_SUBMIT",
      url: location.href,
      username,
      password: pw,
    });
  }

  document.addEventListener(
    "submit",
    (e) => {
      emitFormSubmission(e.target instanceof Element ? e.target : document);
    },
    true
  );

  document.addEventListener(
    "keydown",
    (e) => {
      if (e.key === "Enter" && e.target instanceof HTMLInputElement && e.target.type === "password") {
        emitFormSubmission(e.target.form || document);
      }
    },
    true
  );

  document.addEventListener("copy", () => {
    const selected = globalThis.getSelection()?.toString() || "";
    if (selected.trim()) {
      void chrome.runtime.sendMessage({ type: "SINDUK_TOKEN_COPIED", url: location.href, text: selected });
    }
  });

  function removePromptHost() {
    document.getElementById("sinduk-ext-prompt-host")?.remove();
  }

  function createShadowBox() {
    removePromptHost();
    const host = document.createElement("div");
    host.id = "sinduk-ext-prompt-host";
    host.style.cssText = "position:fixed;bottom:16px;right:16px;z-index:2147483647;";
    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent =
      ".box{font-family:system-ui,-apple-system,sans-serif;background:#111917;color:#e2f0eb;" +
      "border:1px solid rgba(52,211,153,0.35);border-radius:10px;padding:12px 14px;width:310px;" +
      "box-shadow:0 12px 32px rgba(0,0,0,0.45);font-size:13px;line-height:1.4}" +
      ".title{font-weight:700;color:#34d399;margin-bottom:4px}" +
      ".meta{color:#8aab9c;font-size:12px;margin-bottom:8px;word-break:break-all}" +
      "select,input{width:100%;box-sizing:border-box;background:#0b0f0e;color:#e2f0eb;" +
      "border:1px solid rgba(52,211,153,0.25);border-radius:6px;padding:6px 8px;margin-bottom:8px;font:inherit}" +
      ".actions{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}" +
      "button{border:0;border-radius:6px;padding:6px 10px;font:inherit;font-weight:600;cursor:pointer}" +
      ".primary{background:#34d399;color:#021a10}.ghost{background:#18211e;color:#e2f0eb}";
    const box = document.createElement("div");
    box.className = "box";
    shadow.append(style, box);
    document.documentElement.append(host);
    return box;
  }

  function renderSavePrompt(msg) {
    const box = createShadowBox();
    const title = document.createElement("div");
    title.className = "title";
    if (msg.existingId) title.textContent = "Update saved Sinduk login?";
    else if (msg.kind === "token") title.textContent = "Save detected token to Sinduk?";
    else title.textContent = "Save login to Sinduk?";

    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = msg.kind === "token" ? `${msg.label} (${msg.domain || "page"})` : `${msg.username || "(no username)"} · ${msg.domain}`;

    const labelInput = document.createElement("input");
    labelInput.type = "text";
    labelInput.value = msg.label || msg.domain || "secret";
    labelInput.setAttribute("aria-label", "Label");

    const vaultSelect = document.createElement("select");
    vaultSelect.setAttribute("aria-label", "Target vault");
    for (const v of msg.vaults || [{ name: "personal" }]) {
      const opt = document.createElement("option");
      opt.value = v.name;
      opt.textContent = v.name === "personal" ? "Personal Store" : `Vault: ${v.name}`;
      vaultSelect.append(opt);
    }
    if (msg.existingVault) {
      vaultSelect.value = msg.existingVault;
      vaultSelect.disabled = true;
    } else if (msg.defaultVault) {
      vaultSelect.value = msg.defaultVault;
    }

    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "primary";
    saveBtn.textContent = msg.existingId ? "Update" : "Save";
    saveBtn.addEventListener("click", () => {
      void chrome.runtime.sendMessage(
        {
          type: "SINDUK_CONFIRM_SAVE",
          kind: msg.kind,
          vault: vaultSelect.value,
          label: labelInput.value.trim(),
          username: msg.username,
          password: msg.password,
          secret: msg.secret,
          domain: msg.domain,
          url: msg.url,
          pageUrl: location.href,
          existingId: msg.existingId,
          existingVault: msg.existingVault,
        },
        () => removePromptHost()
      );
    });

    const ignoreBtn = document.createElement("button");
    ignoreBtn.type = "button";
    ignoreBtn.className = "ghost";
    ignoreBtn.textContent = "Never for site";
    ignoreBtn.addEventListener("click", () => {
      void chrome.runtime.sendMessage({ type: "SINDUK_IGNORE_DOMAIN", domain: msg.domain }, () => removePromptHost());
    });

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "ghost";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.addEventListener("click", removePromptHost);

    const actions = document.createElement("div");
    actions.className = "actions";
    actions.append(ignoreBtn, dismissBtn, saveBtn);
    box.append(title, meta, labelInput, vaultSelect, actions);
  }

  function renderSavedToast(msg) {
    const box = createShadowBox();
    const title = document.createElement("div");
    title.className = "title";
    title.textContent = msg.message || "Saved to Sinduk";
    const undoBtn = document.createElement("button");
    undoBtn.type = "button";
    undoBtn.className = "ghost";
    undoBtn.textContent = "Undo";
    undoBtn.addEventListener("click", () => {
      void chrome.runtime.sendMessage({ type: "SINDUK_UNDO_SAVE", undo: msg.undo }, () => removePromptHost());
    });
    const okBtn = document.createElement("button");
    okBtn.type = "button";
    okBtn.className = "primary";
    okBtn.textContent = "OK";
    okBtn.addEventListener("click", removePromptHost);
    const actions = document.createElement("div");
    actions.className = "actions";
    actions.append(undoBtn, okBtn);
    box.append(title, actions);
    setTimeout(removePromptHost, 6000);
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === "SINDUK_AUTOFILL") {
      const m = msg.match;
      if (m?.domain?.startsWith("https://") && location.protocol !== "https:") {
        sendResponse({ ok: false, error: "Blocked https -> http downgrade" });
        return false;
      }
      const { userInput, pwInput } = findCredentialInputs();
      if (!pwInput) {
        sendResponse({ ok: false, error: "No visible password field found" });
        return false;
      }
      if (userInput && m.username) fillInputValue(userInput, m.username);
      fillInputValue(pwInput, m.password);
      if (msg.autoCopyTotp && m.has_totp && m.totp_code) {
        void navigator.clipboard?.writeText(m.totp_code).catch(() => {});
      }
      sendResponse({ ok: true });
      return false;
    }
    if (msg?.type === "SINDUK_SHOW_SAVE_PROMPT") {
      renderSavePrompt(msg);
    } else if (msg?.type === "SINDUK_TOAST_SAVED") {
      renderSavedToast(msg);
    }
    return false;
  });
})();
