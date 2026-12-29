/* Helpers shared by the client web UI and the relay admin console. No dependencies. */

const UI = (() => {
  /** Escape text for use in HTML content and in quoted attributes. */
  function esc(value) {
    const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
    return String(value ?? '').replace(/[&<>"'`]/g, c => map[c]);
  }

  function el(tag, props = {}, ...children) {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...children.filter(c => c !== null && c !== undefined));
    return node;
  }

  /** Inline SVG markup for an icon in icons.js. Decorative: the control needs its own label. */
  function icon(name) {
    if (!ICONS[name]) throw new Error(`Unknown icon: ${name}`);
    return `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]}</svg>`;
  }

  /** Fill in <i data-icon="name"></i> placeholders written in the page templates. */
  function renderIcons(root = document) {
    for (const node of root.querySelectorAll('i[data-icon]')) node.outerHTML = icon(node.dataset.icon);
  }

  // ---------------------------------------------------------------- theme

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const next = theme === 'dark' ? 'light' : 'dark';
    for (const btn of document.querySelectorAll('[data-theme-toggle]')) {
      btn.innerHTML = icon(theme === 'dark' ? 'sun' : 'moon');
      btn.title = `Switch to ${next} theme`;
      btn.setAttribute('aria-label', btn.title);
    }
  }

  function initTheme() {
    const saved = localStorage.getItem('sinduk.theme');
    const system = globalThis.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    applyTheme(saved === 'light' || saved === 'dark' ? saved : system);
    for (const btn of document.querySelectorAll('[data-theme-toggle]')) {
      btn.addEventListener('click', () => {
        const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
        localStorage.setItem('sinduk.theme', theme);
        applyTheme(theme);
      });
    }
  }

  async function copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false; // no permission, or the page is on plain http
    }
  }

  /** Show a modal <dialog> and resolve with the value passed to close(). */
  function openDialog(build, { dismissable = true } = {}) {
    return new Promise(resolve => {
      const dialog = el('dialog', { className: 'ui-dialog' });
      let result = null;
      const close = value => { result = value; dialog.close(); };
      dialog.append(...build(close));
      const title = dialog.querySelector('h2');
      if (title) { title.id = 'ui-dialog-title'; dialog.setAttribute('aria-labelledby', title.id); }
      if (!dismissable) {
        dialog.addEventListener('cancel', e => e.preventDefault());
        // Browsers force-close on a second Esc even if 'cancel' was prevented, so stop the key itself
        dialog.addEventListener('keydown', e => { if (e.key === 'Escape') e.preventDefault(); });
      }
      dialog.addEventListener('click', e => { if (dismissable && e.target === dialog) close(null); });
      dialog.addEventListener('close', () => { dialog.remove(); resolve(result); });
      document.body.append(dialog);
      dialog.showModal();
    });
  }

  function button(label, className, onclick) {
    return el('button', { type: 'button', className: `btn ${className}`, textContent: label, onclick });
  }

  /**
   * Ask before an action. Resolves true only if confirmed. With typeToConfirm the user must
   * type that text first; use it for actions that destroy data.
   */
  async function confirm({ title, message, confirmLabel = 'Confirm', danger = false, typeToConfirm = '' }) {
    const ok = await openDialog(close => {
      const go = button(confirmLabel, danger ? 'btn-danger-solid' : 'btn-primary', () => close(true));
      const cancel = button('Cancel', 'btn-ghost', () => close(false));
      let typed = null;
      if (typeToConfirm) {
        go.disabled = true;
        const input = el('input', { type: 'text', autocomplete: 'off', spellcheck: false });
        input.addEventListener('input', () => { go.disabled = input.value !== typeToConfirm; });
        typed = el('label', { className: 'ui-dialog-type' }, 'Type ', el('code', { textContent: typeToConfirm }), ' to confirm', input);
      }
      cancel.autofocus = !typeToConfirm;
      return [
        el('h2', { textContent: title }),
        el('p', { textContent: message }),
        typed,
        el('div', { className: 'ui-dialog-actions' }, cancel, go),
      ].filter(Boolean);
    });
    return ok === true;
  }

  /** Show a value that can't be retrieved again. Stays open until the user says it is saved. */
  function showOnce({ title, message, value, copyLabel = 'Copy', closeLabel = "I've saved it" }) {
    return openDialog(close => {
      const field = el('input', { type: 'text', readOnly: true, value, className: 'ui-secret' });
      field.setAttribute('aria-label', title);
      field.addEventListener('focus', () => field.select());
      const copyBtn = button(copyLabel, 'btn-primary', async () => {
        if (await copy(value)) copyBtn.textContent = 'Copied';
        else { field.focus(); copyBtn.textContent = 'Press ⌘/Ctrl+C'; }
      });
      return [
        el('h2', { textContent: title }),
        el('p', { textContent: message }),
        el('div', { className: 'ui-secret-row' }, field, copyBtn),
        el('div', { className: 'ui-dialog-actions' }, button(closeLabel, 'btn-ghost', () => close(true))),
      ];
    }, { dismissable: false });
  }

  const notify = (title, message) => openDialog(close => [
    el('h2', { textContent: title }),
    el('p', { textContent: message }),
    el('div', { className: 'ui-dialog-actions' }, button('OK', 'btn-primary', () => close(true))),
  ]);

  // ---------------------------------------------------------------- event delegation
  //
  // The Content-Security-Policy forbids inline handlers. Markup names a global function instead:
  //   data-click="switchTab('ssh', 'manual', this)"   data-click="quickCopy($id)" data-id="…"
  // Arguments can only be quoted strings, numbers, this, this.value, event, or $id (data-id).
  // Nothing is evaluated, and values from data go in data-id, never in the call text.

  function parseCalls(spec) {
    return spec.split(';').map(s => s.trim()).filter(Boolean).map(call => {
      const m = /^(\w+)\((.*)\)$/.exec(call);
      if (!m) throw new Error(`Bad handler: ${spec}`);
      return { name: m[1], args: m[2].trim() ? m[2].split(',').map(a => a.trim()) : [] };
    });
  }

  function resolveArg(arg, node, event) {
    if (arg === 'this') return node;
    if (arg === 'this.value') return node.value;
    if (arg === 'event') return event;
    if (arg === '$id') return node.dataset.id;
    if (/^-?\d+$/.test(arg)) return Number(arg);
    const m = /^'([^']*)'$/.exec(arg);
    if (m) return m[1];
    throw new Error(`Bad handler argument: ${arg}`);
  }

  function delegate(type, attribute, filter = () => true) {
    document.addEventListener(type, event => {
      const node = event.target.closest?.(`[${attribute}]`);
      if (!node || !filter(event)) return;
      for (const { name, args } of parseCalls(node.getAttribute(attribute))) {
        globalThis[name](...args.map(a => resolveArg(a, node, event)));
      }
    });
  }

  function bindActions() {
    delegate('click', 'data-click');
    delegate('change', 'data-change');
    delegate('input', 'data-input');
    delegate('keydown', 'data-keydown');
    delegate('keydown', 'data-enter', e => e.key === 'Enter' && !e.isComposing);
  }

  return { esc, el, icon, renderIcons, initTheme, copy, openDialog, button, confirm, showOnce, notify, bindActions };
})();
