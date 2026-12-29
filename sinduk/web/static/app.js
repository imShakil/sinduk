/* ========================================================================
   Sinduk Web UI — app.js
   ======================================================================== */

const { esc, icon } = UI;

const S = {
  secrets: [],
  vaults: [],
  currentVault: '',
  view: 'folders',
  viewMode: 'grid',
  myVaultRole: null,
  myIdentity: null,
  filter: 'all',
  folderFilter: '',
  tagFilter: '',
  query: '',
  currentId: null,
  currentSecret: null,
  editingId: null,
  members: [],
  trashItems: [],
  totpTimer: null,
  currentTotpCode: '',
  sshConnectionId: null,
  socket: null,
  backupFile: null,
  revealTimer: null,
  sshOutputPoller: null,
  envFile: null,
  importFilename: '',
  pendingRecoveryKey: '',
  pendingRecoveryKeyId: '',
};

// ------------------------------------------------------------------
// Boot
// ------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', async () => {
  UI.renderIcons();
  UI.initTheme();
  initSidebarState();
  UI.bindActions();
  bindBackdrops();
  bindDropZone('env-upload-zone', 'env-file-input', loadEnvFile);
  bindDropZone('upload-zone', 'backup-file-input', setBackupFile);
  document.addEventListener('keydown', handleGlobalKeydown);
  document.addEventListener('click', e => {
    const wrap = document.getElementById('topbar-tools-wrap');
    if (wrap && !wrap.contains(e.target)) closeTopbarToolsMenu();
  });
  S.socket = io();
  bindSocketEvents();
  const res = await api('GET', '/api/auth/check');
  if (!res) return showLogin();
  if (!res.configured) return showSetup();
  if (res.authenticated) await enterApp();
  else showLogin();
});

function bindBackdrops() {
  // ssh-backdrop is left out on purpose: a stray click must not drop a live connection
  const closers = {
    'edit-backdrop': closeEditModal,
    'view-backdrop': closeViewModal,
    'new-vault-backdrop': closeNewVaultModal,
    'team-backdrop': closeTeamModal,
    'audit-backdrop': closeAuditModal,
    'env-backdrop': closeEnvModal,
    'backup-backdrop': closeBackupModal,
    'security-backdrop': closeSecurityModal,
    'sync-backdrop': closeSyncModal,
    'identity-backdrop': closeIdentityModal,
    'health-backdrop': closeHealthModal,
    'history-backdrop': closeHistoryModal,
    'env-tools-backdrop': closeEnvToolsModal,
  };
  for (const [id, close] of Object.entries(closers)) {
    const backdrop = document.getElementById(id);
    backdrop?.addEventListener('click', async e => { if (e.target === backdrop) await close(); });
  }
}

function bindDropZone(zoneId, inputId, onFile) {
  const zone = document.getElementById(zoneId);
  if (!zone) return;
  zone.addEventListener('click', () => document.getElementById(inputId).click());
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('drag-over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('drag-over'));
  zone.addEventListener('drop', e => {
    e.preventDefault();
    zone.classList.remove('drag-over');
    if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]);
  });
}

// Topbar Tools dropdown
function toggleTopbarToolsMenu(e) {
  e?.stopPropagation?.();
  const menu = document.getElementById('topbar-tools-menu');
  const btn = document.getElementById('topbar-tools-btn');
  if (!menu) return;
  const open = menu.classList.contains('hidden');
  menu.classList.toggle('hidden', !open);
  btn?.setAttribute('aria-expanded', open ? 'true' : 'false');
}

function closeTopbarToolsMenu() {
  const menu = document.getElementById('topbar-tools-menu');
  const btn = document.getElementById('topbar-tools-btn');
  menu?.classList.add('hidden');
  btn?.setAttribute('aria-expanded', 'false');
}

// Mobile menu drawer
function toggleMobileMenu() {
  const drawer = document.getElementById('mobile-drawer');
  const overlay = document.getElementById('mobile-drawer-overlay');
  if (!drawer) return;
  const isHidden = drawer.classList.contains('hidden');
  drawer.classList.toggle('hidden', !isHidden);
  overlay.classList.toggle('hidden', !isHidden);
  document.body.style.overflow = isHidden ? 'hidden' : '';
}

function closeMobileMenu() {
  const drawer = document.getElementById('mobile-drawer');
  const overlay = document.getElementById('mobile-drawer-overlay');
  if (!drawer) return;
  drawer.classList.add('hidden');
  overlay.classList.add('hidden');
  document.body.style.overflow = '';
}

// Mobile sidebar/filter sheet & desktop collapse toggle
function applySidebarCollapsed(collapsed) {
  const sidebar = document.querySelector('.sidebar');
  const btn = document.getElementById('sidebar-collapse-btn');
  if (!sidebar) return;
  sidebar.classList.toggle('collapsed', collapsed);
  if (btn) {
    const label = collapsed ? 'Expand sidebar' : 'Minimize sidebar';
    btn.innerHTML = icon(collapsed ? 'panel-left-open' : 'panel-left-close');
    btn.title = label;
    btn.setAttribute('aria-label', label);
  }
}

function initSidebarState() {
  applySidebarCollapsed(localStorage.getItem('sinduk.sidebarCollapsed') === '1');
}

function toggleSidebarCollapsed() {
  const sidebar = document.querySelector('.sidebar');
  if (!sidebar) return;
  const next = !sidebar.classList.contains('collapsed');
  localStorage.setItem('sinduk.sidebarCollapsed', next ? '1' : '0');
  applySidebarCollapsed(next);
}

function toggleMobileSidebar() {
  const sidebar = document.querySelector('.sidebar');
  if (!sidebar) return;
  sidebar.classList.toggle('mobile-open');
}

function closeMobileSidebar() {
  const sidebar = document.querySelector('.sidebar');
  if (sidebar) sidebar.classList.remove('mobile-open');
}

async function handleGlobalKeydown(e) {
  if (document.getElementById('app').classList.contains('hidden')) return; // signed out
  // An open dialog handles its own keys
  if (document.querySelector('dialog[open]')) return;
  // Esc closes the open modal
  if (e.key === 'Escape') {
    closeTopbarToolsMenu();
    const open = {
      view: closeViewModal, edit: closeEditModal, ssh: closeSSHModal, backup: closeBackupModal, env: closeEnvModal,
      'new-vault': closeNewVaultModal, team: closeTeamModal, sync: closeSyncModal, audit: closeAuditModal,
      identity: closeIdentityModal, 'env-tools': closeEnvToolsModal, security: closeSecurityModal,
      health: closeHealthModal, history: closeHistoryModal,
    };
    for (const [name, close] of Object.entries(open)) {
      if (!document.getElementById(`${name}-backdrop`).classList.contains('hidden')) { await close(); return; }
    }
  }
  // Ctrl/Cmd+K = search focus
  if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
    e.preventDefault();
    document.getElementById('search-input').focus();
  }
  // Ctrl/Cmd+N = add secret
  if ((e.ctrlKey || e.metaKey) && e.key === 'n') {
    e.preventDefault();
    openAddModal();
  }
}

// ------------------------------------------------------------------
// Setup (first run)
// ------------------------------------------------------------------
function showSetup() {
  hide('login-overlay'); hide('app');
  show('setup-overlay');
  document.getElementById('setup-pw').focus();
}

async function doSetup() {
  const pw = val('setup-pw'), pw2 = val('setup-pw2');
  if (pw.length < 6) return showMsg('setup-error', 'error', 'Password must be at least 6 characters.');
  if (pw !== pw2) return showMsg('setup-error', 'error', 'Passwords do not match.');
  hide('setup-error');
  const res = await api('POST', '/api/setup/init', { password: pw, confirm: pw2 });
  if (res?.success) {
    S.pendingRecoveryKey = res.recovery_key || '';
    S.pendingRecoveryKeyId = res.recovery_key_id || '';
    hide('setup-overlay');
    await enterApp();
  }
  else showMsg('setup-error', 'error', res?.error || 'Setup failed.');
}

// ------------------------------------------------------------------
// Login / Logout
// ------------------------------------------------------------------
function showLogin() {
  hide('setup-overlay'); hide('app');
  showPasswordLogin();
  show('login-overlay');
  void checkWebAuthnStatus();
  document.getElementById('login-pw').focus();
}

function bufToB64u(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  for (const b of bytes) bin += String.fromCodePoint(b);
  const b64 = btoa(bin).replaceAll('+', '-').replaceAll('/', '_');
  let end = b64.length;
  while (end > 0 && b64[end - 1] === '=') end--;
  return b64.slice(0, end);
}

function b64uToBuf(str) {
  const clean = String(str || '').replaceAll('-', '+').replaceAll('_', '/');
  const pad = clean.length % 4 ? '='.repeat(4 - (clean.length % 4)) : '';
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.codePointAt(i);
  return out;
}

async function checkWebAuthnStatus() {
  const btn = document.getElementById('login-passkey-btn');
  if (!btn || !globalThis.PublicKeyCredential) return;
  try {
    const st = await api('GET', '/api/auth/webauthn/status');
    btn.classList.toggle('hidden', !st?.registered);
  } catch {
    btn.classList.add('hidden');
  }
}

async function doPasskeyLogin() {
  if (!globalThis.PublicKeyCredential) return showMsg('login-error', 'error', 'Passkeys not supported in this browser.');
  hide('login-error');
  try {
    const opts = await api('POST', '/api/auth/webauthn/login/options', {});
    if (opts?.error) return showMsg('login-error', 'error', opts.error);
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: b64uToBuf(opts.challenge),
        rpId: opts.rpId,
        timeout: opts.timeout || 60000,
        userVerification: opts.userVerification || 'preferred',
        allowCredentials: (opts.allowCredentials || []).map((c) => ({ type: 'public-key', id: b64uToBuf(c.id) })),
      },
    });
    if (!cred?.response) return showMsg('login-error', 'error', 'Passkey prompt cancelled.');
    const res = await api('POST', '/api/auth/webauthn/login/verify', {
      id: cred.id,
      challenge: opts.challenge,
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      signature: bufToB64u(cred.response.signature),
    });
    if (res?.success) {
      hide('login-overlay');
      await enterApp();
    } else {
      showMsg('login-error', 'error', res?.error || 'Passkey unlock failed.');
    }
  } catch (e) {
    showMsg('login-error', 'error', e?.message || 'Passkey unlock failed.');
  }
}

function showPasswordLogin() {
  hide('login-recovery-box');
  show('login-password-box');
  const sub = document.getElementById('login-subtitle');
  if (sub) sub.textContent = 'Enter your master password to continue.';
  hide('login-error');
  hide('recover-error');
  document.getElementById('login-pw')?.focus();
}

function showRecoveryLogin() {
  hide('login-password-box');
  show('login-recovery-box');
  const sub = document.getElementById('login-subtitle');
  if (sub) sub.textContent = 'Reset your forgotten master password with your Personal Recovery Key.';
  hide('login-error');
  hide('recover-error');
  document.getElementById('recover-key')?.focus();
}

async function doLogin() {
  const pw = val('login-pw');
  if (!pw) return showMsg('login-error', 'error', 'Password required.');
  hide('login-error');
  const res = await api('POST', '/api/auth/login', { password: pw });
  if (res?.success) { document.getElementById('login-pw').value = ''; hide('login-overlay'); await enterApp(); }
  else showMsg('login-error', 'error', res?.error || 'Invalid password.');
}

async function doRecoverMaster() {
  const recoveryKey = val('recover-key');
  const pw = val('recover-pw');
  const pw2 = val('recover-pw2');
  const rotate = Boolean(document.getElementById('recover-rotate')?.checked);
  if (!recoveryKey) return showMsg('recover-error', 'error', 'Personal Recovery Key is required.');
  if (pw.length < 6) return showMsg('recover-error', 'error', 'Password must be at least 6 characters.');
  if (pw !== pw2) return showMsg('recover-error', 'error', 'Passwords do not match.');
  hide('recover-error');
  const res = await api('POST', '/api/auth/recover', {
    recovery_key: recoveryKey,
    new_password: pw,
    confirm: pw2,
    rotate,
  });
  if (res?.success) {
    document.getElementById('recover-key').value = '';
    document.getElementById('recover-pw').value = '';
    document.getElementById('recover-pw2').value = '';
    S.pendingRecoveryKey = res.recovery_key || '';
    S.pendingRecoveryKeyId = res.key_id || '';
    hide('login-overlay');
    await enterApp();
    showToast('Master password reset and re-encrypted cleanly');
  } else {
    showMsg('recover-error', 'error', res?.error || 'Recovery failed.');
  }
}

async function doLogout() {
  await api('POST', '/api/auth/logout');
  location.reload(); // drop decrypted values and labels from memory and the page
}

async function enterApp() {
  showApp();
  renderEmergencyKitBanner();
  await loadVaults();
  await loadSecrets();
  refreshSyncStatusPill().catch(console.error);
}

function renderEmergencyKitBanner() {
  const banner = document.getElementById('emergency-kit-banner');
  const preview = document.getElementById('emergency-kit-preview');
  if (!banner || !preview) return;
  if (!S.pendingRecoveryKey) {
    banner.classList.add('hidden');
    return;
  }
  const key = S.pendingRecoveryKey;
  preview.textContent = key.length > 22 ? `${key.slice(0, 16)}…${key.slice(-6)}` : key;
  banner.classList.remove('hidden');
}

function dismissEmergencyKit() {
  S.pendingRecoveryKey = '';
  S.pendingRecoveryKeyId = '';
  renderEmergencyKitBanner();
  document.getElementById('backup-download-kit-btn')?.classList.add('hidden');
}

async function copyEmergencyKit() {
  if (!S.pendingRecoveryKey) return;
  if (await UI.copy(S.pendingRecoveryKey)) showToast('Personal Recovery Key copied');
}

function downloadEmergencyKit() {
  if (!S.pendingRecoveryKey) return;
  const content = [
    'SINDUK EMERGENCY RECOVERY KIT',
    '============================',
    `Created: ${new Date().toISOString()}`,
    `Key ID:  ${S.pendingRecoveryKeyId || 'local'}`,
    '',
    'Personal Recovery Key (resets a forgotten local master password offline):',
    S.pendingRecoveryKey,
    '',
    'CLI usage:',
    `  SINDUK_PERSONAL_RECOVERY_KEY="${S.pendingRecoveryKey}" sinduk recover`,
    '',
    'Keep this document offline in a safe place. Anyone with this key and access to',
    'your local ~/.config/sinduk/recovery_wrap.bin can reset your master password.',
  ].join('\n');
  const blob = new Blob([content + '\n'], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sinduk_emergency_kit_${new Date().toISOString().slice(0, 10)}.txt`;
  a.click();
  URL.revokeObjectURL(url);
  showToast('Emergency Recovery Kit downloaded');
}

function showApp() {
  show('app');
  // Show the mobile filter FAB (only visible on mobile via CSS)
  const fab = document.getElementById('mobile-sidebar-btn');
  if (fab) fab.classList.remove('hidden');
}

// ------------------------------------------------------------------
// Vaults (Phase 3)
// ------------------------------------------------------------------
async function loadVaults() {
  const res = await api('GET', '/api/vaults');
  S.vaults = res?.vaults || [];
  renderVaultSelect();
  renderVaultFolders();
}

function _groupVaultsByProject(vaults) {
  const projects = new Map();
  const standalone = [];
  for (const v of vaults) {
    const slash = v.name.indexOf('/');
    if (slash > 0) {
      const project = v.name.slice(0, slash);
      const env = v.name.slice(slash + 1);
      if (!projects.has(project)) projects.set(project, []);
      projects.get(project).push({ ...v, project, env });
    } else {
      standalone.push(v);
    }
  }
  return { projects, standalone };
}

function renderVaultFolders() {
  const grid = document.getElementById('vaults-folder-grid');
  if (!grid) return;

  const personalCard = `
    <div class="vault-folder-card" data-click="openVaultFolder('')">
      <div class="vault-folder-top">
        <span class="vault-folder-icon">${icon('lock')}</span>
        <span class="badge badge-vault">personal</span>
      </div>
      <div class="vault-folder-name">Personal Store</div>
      <div class="vault-folder-meta">Your private encrypted secrets</div>
    </div>`;

  const { projects, standalone } = _groupVaultsByProject(S.vaults);
  const projectCards = Array.from(projects.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([projName, envs]) => {
      const totalSecrets = envs.reduce((acc, item) => acc + (item.secret_count ?? 0), 0);
      const envChips = envs
        .slice()
        .sort((a, b) => a.env.localeCompare(b.env))
        .map(v => `
          <button type="button" class="env-chip" data-click="openVaultFolder($id)" data-id="${esc(v.name)}">
            <span>${esc(v.env)}</span>
            <span class="env-chip-meta">${v.secret_count ?? 0} · ${esc(v.role)}</span>
          </button>`)
        .join('');
      return `
        <div class="vault-folder-card vault-project-card" data-project="${esc(projName)}">
          <div class="vault-folder-top">
            <span class="vault-folder-icon">${icon('folder')}</span>
            <button type="button" class="btn btn-ghost btn-xs" data-click="openEnvToolsModalForProject($id)" data-id="${esc(projName)}">${icon('settings')} Envs</button>
          </div>
          <div class="vault-folder-name">${esc(projName)}</div>
          <div class="vault-folder-meta">${envs.length} env${envs.length === 1 ? '' : 's'} · ${totalSecrets} secret${totalSecrets === 1 ? '' : 's'}</div>
          <div class="project-envs-row">${envChips}</div>
        </div>`;
    })
    .join('');

  const vaultCards = standalone.map(v => `
    <div class="vault-folder-card" data-click="openVaultFolder($id)" data-id="${esc(v.name)}">
      <div class="vault-folder-top">
        <span class="vault-folder-icon">${icon('folder')}</span>
        <span class="badge badge-vault">${esc(v.role)}</span>
      </div>
      <div class="vault-folder-name">${esc(v.name)}</div>
      <div class="vault-folder-meta">${v.secret_count ?? 0} secret${v.secret_count === 1 ? '' : 's'}${v.description ? ' · ' + esc(v.description) : ''}</div>
      <button type="button" class="card-action-btn vault-remove-btn" title="Remove from this computer" aria-label="Remove ${esc(v.name)} from this computer" data-click="removeVault($id)" data-id="${esc(v.name)}">${icon('trash-2')}</button>
    </div>`).join('');

  const newCard = `
    <button type="button" class="vault-folder-card vault-new-card" data-click="openNewVaultModal()">
      ${icon('plus')} <span>New vault</span>
    </button>`;

  grid.innerHTML = personalCard + projectCards + vaultCards + newCard;
  updateExplorerVisibility();
}

/**
 * Steps to share secrets with a team, shown on the home screen until they are done or hidden.
 * Someone who only uses the personal store can hide it.
 */
async function renderSetupGuide() {
  const box = document.getElementById('setup-guide');
  if (S.view !== 'folders' || localStorage.getItem('sinduk.guide') === 'hidden') return box.classList.add('hidden');
  const run = S.guideRun = (S.guideRun || 0) + 1;
  const [identity, sync] = await Promise.all([api('GET', '/api/identity'), api('GET', '/api/sync/config')]);
  // A newer call, or leaving the home screen, makes this answer out of date
  if (!identity || !sync || run !== S.guideRun || S.view !== 'folders') return;
  const vault = S.vaults.find(v => v.sync_status?.last_push_at || v.sync_status?.last_pull_at) || S.vaults[0];
  const steps = [
    { done: Boolean(identity.sinduk_id), title: 'Create your identity', text: 'It signs your changes and lets others share with you.', label: 'Create', run: 'openIdentityModal()' },
    { done: S.vaults.length > 0, title: 'Create a team vault', text: 'Or get one a teammate added you to.', label: 'New vault', run: 'openNewVaultModal()' },
    { done: sync.has_token && Boolean(sync.server_url), title: 'Connect a sync server', text: 'Your relay admin gives you the address and token.', label: 'Connect', run: 'openSyncModal()' },
    { done: Boolean(vault?.sync_status?.last_push_at || vault?.sync_status?.last_pull_at), title: 'Sync the vault', text: 'Secrets are encrypted before they leave this computer.', label: 'Sync now', run: 'syncFromGuide($id)' },
  ];
  const next = steps.findIndex(s => !s.done);
  if (next === -1) return box.classList.add('hidden');
  box.innerHTML = `
    <div class="setup-guide-head">
      <h2>Share secrets with your team</h2>
      <button type="button" class="btn btn-ghost btn-xs" data-click="hideSetupGuide()">Hide</button>
    </div>
    <ol>${steps.map((s, i) => `
      <li class="${s.done ? 'done' : ''}">
        <span class="setup-mark">${s.done ? icon('check') : i + 1}</span>
        <div><strong>${s.title}</strong><p>${s.text}</p></div>
        ${i === next ? `<button type="button" class="btn btn-primary btn-sm" data-click="${s.run}" data-id="${esc(vault?.name || '')}">${s.label}</button>` : ''}
      </li>`).join('')}
    </ol>`;
  box.classList.remove('hidden');
}

function hideSetupGuide() {
  localStorage.setItem('sinduk.guide', 'hidden');
  document.getElementById('setup-guide').classList.add('hidden');
}

async function syncFromGuide(vaultName) {
  await openVaultFolder(vaultName);
  await triggerVaultSync();
}

function canWriteCurrentStore() {
  return !S.currentVault || S.myVaultRole === 'editor' || S.myVaultRole === 'admin';
}

function applyWriteRoleState() {
  const addBtn = document.getElementById('topbar-add-btn');
  if (!addBtn) return;
  const writable = canWriteCurrentStore();
  addBtn.disabled = !writable;
  addBtn.title = writable ? 'Add secret' : 'Read-only access (viewer role)';
}

function updateExplorerVisibility() {
  renderSetupGuide().catch(console.error); // optional extra; never blocks the page
  const folderGrid = document.getElementById('vaults-folder-grid');
  const secretsGrid = document.getElementById('secrets-grid');
  const globalBox = document.getElementById('global-search-results');
  const sep = document.getElementById('breadcrumb-sep');
  const cur = document.getElementById('breadcrumb-current');
  const actions = document.getElementById('explorer-actions');
  const inboxBtn = document.getElementById('open-inbox-btn');

  if (S.view === 'folders') {
    const showGlobal = Boolean(S.query?.trim());
    folderGrid?.classList.toggle('hidden', showGlobal);
    globalBox?.classList.toggle('hidden', !showGlobal);
    secretsGrid?.classList.add('hidden');
    sep?.classList.add('hidden');
    cur?.classList.add('hidden');
    actions?.classList.add('hidden');
  } else {
    folderGrid?.classList.add('hidden');
    globalBox?.classList.add('hidden');
    secretsGrid?.classList.remove('hidden');
    sep?.classList.remove('hidden');
    if (cur) {
      cur.textContent = S.currentVault ? `${S.currentVault}` : 'Personal Store';
      cur.classList.remove('hidden');
    }
    actions?.classList.remove('hidden');
    if (inboxBtn) inboxBtn.classList.toggle('hidden', !S.currentVault);
    document.getElementById('env-tools-btn')?.classList.toggle('hidden', !S.currentVault && S.vaults.length === 0);
  }
  applyWriteRoleState();
}

function showVaultFolders() {
  S.view = 'folders';
  renderVaultFolders();
}

async function openVaultFolder(vaultName) {
  S.view = 'secrets';
  await onVaultChange(vaultName);
  updateExplorerVisibility();
}

function setViewMode(mode) {
  S.viewMode = mode === 'list' ? 'list' : 'grid';
  document.getElementById('view-grid-btn')?.classList.toggle('active', S.viewMode === 'grid');
  document.getElementById('view-list-btn')?.classList.toggle('active', S.viewMode === 'list');
  document.getElementById('secrets-grid')?.classList.toggle('secrets-list-mode', S.viewMode === 'list');
  renderGrid();
}

function renderVaultSelect() {
  const sel = document.getElementById('vault-select');
  if (!sel) return;
  const { projects, standalone } = _groupVaultsByProject(S.vaults);
  const standaloneHtml = standalone
    .map(v => `<option value="${esc(v.name)}" ${S.currentVault === v.name ? 'selected' : ''}>${esc(v.name)} (${esc(v.role)})</option>`)
    .join('');
  const projectsHtml = Array.from(projects.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([projName, envs]) => `
      <optgroup label="Project: ${esc(projName)}">
        ${envs
          .slice()
          .sort((a, b) => a.env.localeCompare(b.env))
          .map(v => `<option value="${esc(v.name)}" ${S.currentVault === v.name ? 'selected' : ''}>${esc(v.name)} (${esc(v.role)})</option>`)
          .join('')}
      </optgroup>`)
    .join('');
  sel.innerHTML = '<option value="">Personal Store</option>' + standaloneHtml + projectsHtml;

  const badgeRow = document.getElementById('vault-badge-row');
  const roleBadge = document.getElementById('vault-role-badge');
  if (S.currentVault) {
    const current = S.vaults.find(v => v.name === S.currentVault);
    S.myVaultRole = current?.role || 'viewer';
    if (roleBadge) roleBadge.textContent = S.myVaultRole;
    badgeRow?.classList.remove('hidden');
  } else {
    S.myVaultRole = null;
    badgeRow?.classList.add('hidden');
  }
  applyWriteRoleState();
}

async function onVaultChange(vaultName) {
  S.currentVault = vaultName;
  S.folderFilter = '';
  S.tagFilter = '';
  document.getElementById('filter-trash-btn')?.classList.remove('hidden');
  S.view = 'secrets';
  renderVaultSelect();
  updateExplorerVisibility();
  await loadSecrets();
  if (vaultName) await refreshInboxBadge();
}

async function refreshInboxBadge() {
  const badge = document.getElementById('inbox-count-badge');
  if (!badge || !S.currentVault) return;
  try {
    const res = await api('GET', `/api/vaults/${encodeURIComponent(S.currentVault)}/inbox?status=pending`);
    const vault = S.currentVault;
    const showCount = (count) => {
      badge.textContent = String(count);
      badge.classList.toggle('hidden', count === 0);
    };
    const count = (res?.requests || []).length;
    showCount(count);
    // Not awaited: opening a vault must not wait for the relay
    void api('GET', `/api/vaults/${encodeURIComponent(vault)}/relay-requests`).then(relay => {
      if (vault === S.currentVault) showCount(count + (relay?.requests || []).length);
    });
  } catch (_) {
    badge.classList.add('hidden');
  }
}

async function refreshTrashCount() {
  const el = document.getElementById('cnt-trash');
  const endpoint = S.currentVault
    ? `/api/vaults/${encodeURIComponent(S.currentVault)}/trash`
    : '/api/trash';
  const res = await api('GET', endpoint);
  S.trashItems = res?.items || [];
  if (el) el.textContent = String(S.trashItems.length);
}

function renderFolderTagFilters() {
  const fWrap = document.getElementById('sidebar-folders-wrap');
  const fList = document.getElementById('sidebar-folders-list');
  const tWrap = document.getElementById('sidebar-tags-wrap');
  const tList = document.getElementById('sidebar-tags-list');
  if (!fWrap || !fList || !tWrap || !tList) return;

  if (S.filter === 'trash') {
    fWrap.classList.add('hidden');
    tWrap.classList.add('hidden');
    return;
  }

  const folderCounts = new Map();
  const tagCounts = new Map();
  for (const s of S.secrets) {
    if (s.folder) folderCounts.set(s.folder, (folderCounts.get(s.folder) || 0) + 1);
    for (const tag of (s.tags || [])) {
      tagCounts.set(tag, (tagCounts.get(tag) || 0) + 1);
    }
  }

  if (folderCounts.size === 0) {
    fWrap.classList.add('hidden');
    fList.replaceChildren();
  } else {
    fWrap.classList.remove('hidden');
    fList.innerHTML = Array.from(folderCounts.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([folder, count]) => `<button type="button" class="filter-item ${S.folderFilter === folder ? 'active' : ''}" data-click="toggleFolderFilter($id)" data-id="${esc(folder)}">${icon('folder')} ${esc(folder)} <span class="filter-count">${count}</span></button>`)
      .join('');
  }

  if (tagCounts.size === 0) {
    tWrap.classList.add('hidden');
    tList.replaceChildren();
  } else {
    tWrap.classList.remove('hidden');
    tList.innerHTML = Array.from(tagCounts.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([tag, count]) => `<button type="button" class="tag-chip ${S.tagFilter === tag ? 'active' : ''}" data-click="toggleTagFilter($id)" data-id="${esc(tag)}">#${esc(tag)} (${count})</button>`)
      .join('');
  }
}

function toggleFolderFilter(folder) {
  S.folderFilter = S.folderFilter === folder ? '' : folder;
  renderFolderTagFilters();
  renderGrid();
}

function toggleTagFilter(tag) {
  S.tagFilter = S.tagFilter === tag ? '' : tag;
  renderFolderTagFilters();
  renderGrid();
}

// ------------------------------------------------------------------
// Secrets
// ------------------------------------------------------------------
async function loadSecrets() {
  const endpoint = S.currentVault ? `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets` : '/api/secrets';
  const res = await api('GET', endpoint);
  S.secrets = res?.secrets || [];
  await refreshTrashCount();
  renderFolderTagFilters();
  renderGrid();
  populateSSHDropdowns();
}

function typeIconFor(type) {
  switch (type) {
    case 'password':
      return icon('key-round');
    case 'token':
      return icon('key');
    case 'ssh':
      return icon('server');
    case 'note':
      return icon('file-text');
    default:
      return icon('lock');
  }
}

function _trashRowActions(item, isVault, writable) {
  if (!isVault) {
    return `
      <button type="button" class="btn btn-ghost btn-xs" data-click="restoreTrashItem($id)" data-id="${esc(item.id)}">${icon('refresh-cw')} Restore</button>
      <button type="button" class="btn btn-danger btn-xs" data-click="purgeTrashItem($id)" data-id="${esc(item.id)}">${icon('trash-2')} Purge</button>`;
  }
  const histBtn = `<button type="button" class="btn btn-ghost btn-xs" data-click="openDeletedHistoryModal($id)" data-id="${esc(item.id)}">${icon('scroll-text')} History</button>`;
  if (writable && item.restorable) {
    return `<button type="button" class="btn btn-ghost btn-xs" data-click="restoreVaultTrashItem($id)" data-id="${esc(item.id)}">${icon('refresh-cw')} Restore</button>${histBtn}`;
  }
  return histBtn;
}

function renderTrashView(grid) {
  const isVault = Boolean(S.currentVault);
  const writable = canWriteCurrentStore();
  const items = S.trashItems.filter(s => !S.query || s.label.toLowerCase().includes(S.query));
  if (!items.length) {
    const emptyDesc = isVault
      ? `Deleted secrets in "${esc(S.currentVault)}" appear here and can be restored from their prior signed revision.`
      : 'Deleted secrets from your Personal Store appear here until restored or purged.';
    grid.innerHTML = `<div class="empty-state"><div class="es-icon">${icon('trash-2')}</div><h3>Trash is empty</h3><p>${emptyDesc}</p></div>`;
    return;
  }
  const bannerTitle = isVault ? `${esc(S.currentVault)} — Deleted Records` : 'Personal Store Trash';
  const plural = items.length === 1 ? '' : 's';
  const emptyTrashBtn = isVault
    ? ''
    : `<button type="button" class="btn btn-danger btn-sm" data-click="purgeAllTrash()">${icon('trash-2')} Empty Trash</button>`;
  const rowsHtml = items.map(item => `
    <tr class="secrets-table-row">
      <td class="secrets-table-name">${esc(item.label)}</td>
      <td><span class="badge badge-${esc(item.type)}">${typeIconFor(item.type)} ${esc(item.type)}</span></td>
      <td class="secrets-table-date">${esc(item.deleted_date || '—')}</td>
      <td class="secrets-table-actions">${_trashRowActions(item, isVault, writable)}</td>
    </tr>`).join('');
  grid.innerHTML = `
    <div class="trash-banner">
      <div><strong>${bannerTitle}</strong> <span class="muted">(${items.length} item${plural})</span></div>
      ${emptyTrashBtn}
    </div>
    <div class="secrets-table-wrap">
      <table class="secrets-table">
        <caption>Trashed secrets</caption>
        <thead>
          <tr><th scope="col">Name</th><th scope="col">Type</th><th scope="col">Deleted</th><th scope="col">Actions</th></tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>`;
}

function renderCardMetaPills(s) {
  const pills = [];
  if (s.folder) pills.push(`<span class="badge-meta">${icon('folder')} ${esc(s.folder)}</span>`);
  if (s.has_totp) pills.push('<span class="badge-totp">2FA</span>');
  for (const tag of (s.tags || []).slice(0, 3)) {
    pills.push(`<span class="badge-meta">#${esc(tag)}</span>`);
  }
  return pills.length ? `<div class="meta-pill-row">${pills.join('')}</div>` : '';
}

function renderGrid() {
  const grid = document.getElementById('secrets-grid');

  const counts = { all: S.secrets.length, password: 0, token: 0, ssh: 0, note: 0 };
  S.secrets.forEach(s => { if (counts[s.type] !== undefined) counts[s.type]++; });
  Object.entries(counts).forEach(([k, v]) => {
    const el = document.getElementById('cnt-' + k);
    if (el) el.textContent = v;
  });
  document.getElementById('total-count').textContent = `${counts.all} secret${counts.all === 1 ? '' : 's'}`;

  if (S.filter === 'trash') {
    renderTrashView(grid);
    return;
  }

  const visible = S.secrets.filter(s => {
    const matchFilter = S.filter === 'all' || s.type === S.filter;
    const matchFolder = !S.folderFilter || s.folder === S.folderFilter;
    const matchTag = !S.tagFilter || (s.tags || []).includes(S.tagFilter);
    const matchQuery = !S.query || s.label.toLowerCase().includes(S.query);
    return matchFilter && matchFolder && matchTag && matchQuery;
  });

  if (!visible.length) {
    grid.innerHTML = `<div class="empty-state"><div class="es-icon">${icon('search')}</div><h3>${S.query ? 'No results found' : 'No secrets yet'}</h3><p>${S.query ? 'Try a different search.' : 'Click "+ Add Secret" to get started.'}</p></div>`;
    return;
  }

  if (S.viewMode === 'list') {
    grid.innerHTML = `
      <div class="secrets-table-wrap">
        <table class="secrets-table">
          <caption>Secrets listing</caption>
          <thead>
            <tr>
              <th scope="col">Name</th>
              <th scope="col">Type</th>
              <th scope="col">Last Updated</th>
              <th scope="col">Added</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            ${visible.map(s => {
              const typeIcon = typeIconFor(s.type);
              const writable = canWriteCurrentStore();
              return `
                <tr class="secrets-table-row" data-click="openViewModal($id)" data-id="${esc(s.id)}">
                  <td class="secrets-table-name">${esc(s.label)}</td>
                  <td><span class="badge badge-${esc(s.type)}">${typeIcon} ${esc(s.type)}</span></td>
                  <td class="secrets-table-date">${esc(s.update_date || '—')}</td>
                  <td class="secrets-table-date">${esc(s.creation_date || '—')}</td>
                  <td class="secrets-table-actions" data-click="">
                    <button type="button" class="card-action-btn" title="View" data-click="openViewModal($id)" data-id="${esc(s.id)}">${icon('eye')}</button>
                    <button type="button" class="card-action-btn" title="Copy" data-click="quickCopy($id)" data-id="${esc(s.id)}">${icon('copy')}</button>
                    ${writable ? `<button type="button" class="card-action-btn" title="Edit" data-click="quickEdit($id)" data-id="${esc(s.id)}">${icon('pencil')}</button>` : ''}
                    ${writable ? `<button type="button" class="card-action-btn" title="Delete" data-click="quickDelete($id)" data-id="${esc(s.id)}">${icon('trash-2')}</button>` : ''}
                    ${s.type === 'ssh' ? `<button type="button" class="card-action-btn" title="Connect SSH" data-click="quickSSH($id)" data-id="${esc(s.id)}">${icon('terminal')}</button>` : ''}
                  </td>
                </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>`;
    return;
  }

  grid.innerHTML = visible.map(s => {
    const typeIcon = typeIconFor(s.type);
    return `
    <div class="secret-card" data-click="openViewModal($id)" data-id="${esc(s.id)}">
      <div class="secret-card-top">
        <div class="secret-card-label">${esc(s.label)}</div>
        <span class="badge badge-${esc(s.type)}">${typeIcon} ${esc(s.type)}</span>
      </div>
      ${renderCardMetaPills(s)}
      <div class="secret-card-meta">Updated ${esc(s.update_date)}</div>
      <div class="secret-card-actions" data-click="">
        <button class="card-action-btn" title="Quick copy" data-click="quickCopy($id)" data-id="${esc(s.id)}">${icon('copy')}</button>
        ${s.type === 'ssh' ? `<button class="card-action-btn" title="Connect SSH" data-click="quickSSH($id)" data-id="${esc(s.id)}">${icon('terminal')}</button>` : ''}
      </div>
    </div>
  `;
  }).join('');
}

function setFilter(f, btn) {
  S.filter = f;
  document.querySelectorAll('.filter-item').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderGrid();
}

let _globalSearchTimer = null;

async function runGlobalSearch(rawQuery) {
  const q = rawQuery.trim();
  updateExplorerVisibility();
  const box = document.getElementById('global-search-results');
  if (!box || !q) return;
  box.innerHTML = '<div class="empty-state"><p>Searching across all vaults…</p></div>';
  const res = await api('GET', `/api/secrets/search?scope=all&q=${encodeURIComponent(q)}`);
  const items = res?.secrets || [];
  if (!items.length) {
    box.innerHTML = `<div class="empty-state"><div class="es-icon">${icon('search')}</div><h3>No matching secrets</h3><p>No secrets matched “${esc(q)}” across Personal Store or team vaults.</p></div>`;
    return;
  }
  box.innerHTML = `
    <div class="global-search-header">
      <span><strong>${items.length}</strong> match${items.length === 1 ? '' : 'es'} across all vaults</span>
    </div>
    <div class="secrets-grid">
      ${items.map(s => `
        <div class="secret-card" data-click="openSearchResult(this)" data-id="${esc(s.id)}" data-vault="${esc(s.vault || '')}">
          <div class="secret-card-top">
            <div class="secret-card-label">${esc(s.label)}</div>
            <span class="badge badge-${esc(s.type)}">${typeIconFor(s.type)} ${esc(s.type)}</span>
          </div>
          <div class="meta-pill-row">
            <span class="badge badge-vault">${esc(s.vault_label || 'Personal Store')}</span>
            ${s.has_totp ? '<span class="badge-totp">2FA</span>' : ''}
          </div>
          <div class="secret-card-meta">Updated ${esc(s.update_date || '—')}</div>
        </div>
      `).join('')}
    </div>`;
}

async function openSearchResult(node) {
  const id = node?.dataset?.id;
  const vault = node?.dataset?.vault || '';
  if (!id) return;
  await openVaultFolder(vault);
  await openViewModal(id);
}

function doSearch(q) {
  S.query = q.toLowerCase();
  if (S.view === 'folders') {
    clearTimeout(_globalSearchTimer);
    if (!q.trim()) {
      updateExplorerVisibility();
      return;
    }
    _globalSearchTimer = setTimeout(() => { runGlobalSearch(q).catch(console.error); }, 180);
    return;
  }
  renderGrid();
}

async function quickEdit(id) {
  await openViewModal(id);
  await openEditFromView();
}

function confirmDeleteSecret(label) {
  return UI.confirm({
    title: `Delete “${label}”?`,
    message: S.currentVault
      ? 'It is removed for everyone in this vault at their next sync.'
      : 'Moves to Personal Store Trash (you can restore or permanently purge it later).',
    confirmLabel: 'Delete',
    danger: true,
  });
}

async function restoreTrashItem(id) {
  const res = await api('POST', `/api/trash/${encodeURIComponent(id)}/restore`);
  if (res?.success) { showToast('Secret restored'); await loadSecrets(); }
  else await UI.notify('Restore failed', res?.error || 'Could not restore secret.');
}

async function restoreVaultTrashItem(id) {
  if (!S.currentVault) return;
  const res = await api('POST', `/api/vaults/${encodeURIComponent(S.currentVault)}/trash/${encodeURIComponent(id)}/restore`);
  if (res?.success) {
    showToast('Deleted record restored');
    await loadSecrets();
  } else {
    await UI.notify('Restore failed', res?.error || 'Could not restore deleted secret.');
  }
}

async function openDeletedHistoryModal(id) {
  S.currentId = id;
  await openHistoryModal();
}

async function purgeTrashItem(id) {
  const confirmed = await UI.confirm({
    title: 'Permanently purge secret?',
    message: 'This permanently destroys the secret and its revision history.',
    confirmLabel: 'Purge Forever',
    danger: true,
  });
  if (!confirmed) return;
  const res = await api('DELETE', `/api/trash/${encodeURIComponent(id)}`);
  if (res?.success) { showToast('Secret permanently purged'); await loadSecrets(); }
  else await UI.notify('Purge failed', res?.error || 'Could not purge secret.');
}

async function purgeAllTrash() {
  const confirmed = await UI.confirm({
    title: 'Empty Personal Store Trash?',
    message: 'Every trashed secret and its revision history will be permanently deleted.',
    confirmLabel: 'Empty Trash',
    danger: true,
  });
  if (!confirmed) return;
  const res = await api('DELETE', '/api/trash');
  if (res?.success) { showToast('Trash emptied'); await loadSecrets(); }
  else await UI.notify('Purge failed', res?.error || 'Could not empty Trash.');
}

async function quickDelete(id) {
  const s = S.secrets.find(x => x.id === id);
  const label = s?.label || id;
  if (!(await confirmDeleteSecret(label))) return;
  const endpoint = S.currentVault
    ? `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets/${encodeURIComponent(id)}`
    : `/api/secrets/${encodeURIComponent(id)}`;
  const res = await api('DELETE', endpoint);
  if (!res?.success) return UI.notify('Not deleted', res?.error || 'The secret could not be deleted.');
  showToast('Secret deleted');
  await loadSecrets();
}

// Quick copy from card (no modal needed)
async function quickCopy(id) {
  const endpoint = S.currentVault
    ? `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets/${encodeURIComponent(id)}/reveal`
    : `/api/secrets/${encodeURIComponent(id)}/reveal`;
  const res = await api('GET', endpoint);
  if (!res?.secret) return;
  const s = S.secrets.find(x => x.id === id);
  const type = res.type || s?.type || 'password';
  let text = res.secret;

  if (type === 'ssh') {
    const { user, host, port } = parseSSHSecret(text);
    if (user && host) {
      const portPart = port && port !== '22' ? ` -p ${port}` : '';
      text = `${user}@${host}${portPart}`;
    } else {
      text = text.split('|')[0].replace(':', '@');
    }
  } else if (type === 'password') {
    const { pass } = parsePasswordSecret(text);
    text = pass || text;
  } else if (type === 'note') {
    text = parseNoteSecret(text).note || text;
  } else {
    const { token } = parseTokenSecret(text);
    text = token || text;
  }

  try {
    await navigator.clipboard.writeText(text);
    showToast('Copied to clipboard!');
  } catch {
    showToast('Clipboard denied', 'error');
  }
}

// Quick SSH connect from card
function quickSSH(id) {
  openSSHModal();
  // Switch to stored tab and pre-select
  const storedBtn = document.querySelector('[data-click*="stored"]');
  if (storedBtn) switchTab('ssh', 'stored', storedBtn);
  const sel = document.getElementById('ssh-stored-select');
  if (sel) sel.value = id;
}

// ------------------------------------------------------------------
// Password generator
// ------------------------------------------------------------------
function generateClientPassword(length = 20, opts = {}) {
  const upper = opts.uppercase !== false ? 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' : '';
  const lower = opts.lowercase !== false ? 'abcdefghijklmnopqrstuvwxyz' : '';
  const digits = opts.digits !== false ? '0123456789' : '';
  const special = opts.special !== false ? '!@#$%^&*()-_=+[]{}<>?' : '';
  const sets = [upper, lower, digits, special].filter(Boolean);
  if (!sets.length) return '';
  const chars = sets.join('');
  const array = new Uint32Array(length);
  window.crypto.getRandomValues(array);
  let pwd = '';
  for (let i = 0; i < length; i++) {
    pwd += chars[array[i] % chars.length];
  }
  return pwd;
}

function _readPasswordGenOptions() {
  const len = Number.parseInt(document.getElementById('gen-pw-length')?.value || '20', 10);
  const length = Number.isFinite(len) ? Math.max(8, Math.min(len, 64)) : 20;
  const uppercase = document.getElementById('gen-pw-upper')?.checked ?? true;
  const lowercase = document.getElementById('gen-pw-lower')?.checked ?? true;
  const digits = document.getElementById('gen-pw-digits')?.checked ?? true;
  const special = document.getElementById('gen-pw-special')?.checked ?? true;
  const avoidAmbiguous = document.getElementById('gen-pw-ambig')?.checked ?? false;
  return { length, uppercase, lowercase, digits, special, avoidAmbiguous };
}

async function handleGeneratePassword() {
  const opts = _readPasswordGenOptions();
  const qs = new URLSearchParams({
    mode: 'password',
    length: String(opts.length),
    uppercase: opts.uppercase ? '1' : '0',
    lowercase: opts.lowercase ? '1' : '0',
    digits: opts.digits ? '1' : '0',
    special: opts.special ? '1' : '0',
    avoid_ambiguous: opts.avoidAmbiguous ? '1' : '0',
  });
  const res = await api('GET', `/api/tools/generate-password?${qs.toString()}`);
  const pwd = res?.password || (res?.error ? '' : generateClientPassword(opts.length, opts));
  if (!pwd) return showToast(res?.error || 'Select at least one character type', 'error');
  const input = document.getElementById('edit-password');
  if (input) {
    input.value = pwd;
    input.type = 'text';
    const toggleBtn = input.parentElement?.querySelector('.pw-toggle');
    if (toggleBtn) toggleBtn.innerHTML = icon('eye-off');
    updateStrength(pwd);
    showToast('Strong password generated!');
  }
}

async function handleGeneratePassphrase() {
  const words = Number.parseInt(document.getElementById('gen-pp-words')?.value || '5', 10) || 5;
  const separator = document.getElementById('gen-pp-sep')?.value ?? '-';
  const capitalize = document.getElementById('gen-pp-cap')?.checked ? '1' : '0';
  const number = document.getElementById('gen-pp-num')?.checked ? '1' : '0';
  const qs = new URLSearchParams({
    mode: 'passphrase',
    words: String(Math.max(3, Math.min(words, 20))),
    separator,
    capitalize,
    number,
  });
  const res = await api('GET', `/api/tools/generate-password?${qs.toString()}`);
  const phrase = res?.password;
  if (!phrase) return showToast('Could not generate passphrase', 'error');
  const input = document.getElementById('edit-password');
  if (input) {
    input.value = phrase;
    input.type = 'text';
    const toggleBtn = input.parentElement?.querySelector('.pw-toggle');
    if (toggleBtn) toggleBtn.innerHTML = icon('eye-off');
    updateStrength(phrase);
    showToast('Passphrase generated!');
  }
}

function resetEditMetadataForm() {
  for (const id of ['edit-folder', 'edit-tags', 'edit-expires', 'edit-totp', 'edit-uris', 'edit-notes']) {
    const el = document.getElementById(id);
    if (el) el.value = '';
  }
  const details = document.getElementById('edit-metadata-details');
  if (details) details.open = false;
}

function populateEditMetadataForm(existingValue) {
  resetEditMetadataForm();
  if (!existingValue || typeof existingValue !== 'string') return;
  const trimmed = existingValue.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return;
  try {
    const obj = JSON.parse(trimmed);
    if (!obj || typeof obj !== 'object') return;
    const setVal = (id, v) => {
      const el = document.getElementById(id);
      if (el && v) el.value = v;
    };
    setVal('edit-folder', obj.folder || '');
    setVal('edit-tags', Array.isArray(obj.tags) ? obj.tags.join(', ') : '');
    setVal('edit-totp', obj.totp || '');
    setVal('edit-notes', obj.notes || '');
    setVal('edit-uris', Array.isArray(obj.uris) ? obj.uris.join(', ') : '');
    if (obj.expires_at) {
      const dt = new Date(Number(obj.expires_at) * 1000);
      if (!Number.isNaN(dt.getTime())) {
        setVal('edit-expires', dt.toISOString().slice(0, 10));
      }
    }
    if (obj.folder || obj.tags?.length || obj.totp || obj.notes || obj.uris?.length || obj.expires_at) {
      const details = document.getElementById('edit-metadata-details');
      if (details) details.open = true;
    }
  } catch { }
}

// ------------------------------------------------------------------
// Add / Edit modal — TYPE-AWARE FORM
// ------------------------------------------------------------------
function openAddModal() {
  S.editingId = null;
  document.getElementById('edit-title').textContent = 'Add Secret';
  document.getElementById('edit-label').value = '';
  document.getElementById('edit-label').disabled = false;
  document.getElementById('edit-type').value = 'password';
  document.getElementById('edit-type').disabled = false;
  document.querySelectorAll('.type-btn').forEach(btn => {
    btn.disabled = false;
    btn.classList.toggle('active', btn.dataset.type === 'password');
  });
  resetEditMetadataForm();
  clearStrengthMeter();
  hide('edit-error');
  renderSecretTypeForm('password');
  show('edit-backdrop');
  document.getElementById('edit-label').focus();
}

async function openEditFromView() {
  const s = S.secrets.find(x => x.id === S.currentId);
  if (!s) return;
  // Without the stored value the form would be blank, and saving would drop e.g. the username
  const stored = await fetchSecret();
  if (stored === null) return showMsg('view-msg', 'error', 'Could not load this secret to edit it.');
  closeViewModal();
  S.editingId = s.id;
  document.getElementById('edit-title').textContent = 'Edit Secret';
  document.getElementById('edit-label').value = s.label;
  document.getElementById('edit-label').disabled = true;
  document.getElementById('edit-type').value = s.type;
  document.getElementById('edit-type').disabled = true;
  document.querySelectorAll('.type-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.type === s.type);
  });
  hide('edit-error');
  document.querySelectorAll('.type-btn').forEach(btn => { btn.disabled = true; });
  renderSecretTypeForm(s.type, stored);
  populateEditMetadataForm(stored);
  show('edit-backdrop');
}

function selectType(type, btn) {
  document.getElementById('edit-type').value = type;
  document.querySelectorAll('.type-btn').forEach(b => b.classList.remove('active'));
  btn?.classList.add('active');
  renderSecretTypeForm(type);
}

function closeEditModal() {
  hide('edit-backdrop');
  document.getElementById('edit-fields-container').replaceChildren(); // don't leave values in the page
}

function parsePasswordSecret(existingValue) {
  if (!existingValue) return { user: '', pass: '', domain: '' };

  // Try JSON first
  if (typeof existingValue === 'string' && existingValue.trim().startsWith('{') && existingValue.trim().endsWith('}')) {
    try {
      const obj = JSON.parse(existingValue);
      if (typeof obj === 'object' && obj !== null) {
        return {
          user: obj.username || obj.user || '',
          pass: obj.password || obj.pass || '',
          domain: obj.domain || obj.url || '',
        };
      }
    } catch { }
  }

  // Handle legacy with domain tag
  let domain = '';
  let userPass = existingValue;
  if (userPass.includes('|domain:')) {
    const parts = userPass.split('|domain:');
    userPass = parts[0];
    domain = parts[1].trim();
  }

  const colonIdx = userPass.indexOf(':');
  if (colonIdx !== -1) {
    return {
      user: userPass.slice(0, colonIdx),
      pass: userPass.slice(colonIdx + 1),
      domain,
    };
  }
  return {
    user: '',
    pass: userPass,
    domain,
  };
}

function parseSSHSecret(existingValue) {
  let user = '';
  let host = '';
  let port = '22';
  let keyPath = '';
  let opts = '';
  let password = '';

  if (!existingValue) {
    return { user, host, port, keyPath, opts, password };
  }

  if (typeof existingValue === 'string' && existingValue.trim().startsWith('{') && existingValue.trim().endsWith('}')) {
    try {
      const obj = JSON.parse(existingValue);
      if (typeof obj === 'object' && obj !== null) {
        return {
          user: obj.user || obj.username || '',
          host: obj.host || obj.hostname || '',
          port: String(obj.port || '22'),
          keyPath: obj.key_path || obj.keyPath || obj.key || '',
          opts: obj.opts || obj.options || '',
          password: obj.password || '',
        };
      }
    } catch { }
  }

  const parts = existingValue.split('|');
  const userHost = parts[0];
  if (userHost.includes(':')) {
    const up = userHost.split(':', 2);
    user = up[0];
    host = up[1];
  } else if (userHost.includes('@')) {
    const up = userHost.split('@', 2);
    user = up[0];
    host = up[1];
  } else {
    host = userHost;
  }

  parts.slice(1).forEach((part) => {
    if (part.startsWith('key:')) keyPath = part.slice(4);
    else if (part.startsWith('port:')) port = part.slice(5);
    else if (part.startsWith('opts:')) opts = part.slice(5);
    else if (part.startsWith('pass:')) password = part.slice(5);
  });

  return { user, host, port, keyPath, opts, password };
}

function parseTokenSecret(existingValue) {
  if (!existingValue) return { tokenId: '', token: '' };
  if (typeof existingValue === 'string' && existingValue.trim().startsWith('{') && existingValue.trim().endsWith('}')) {
    try {
      const obj = JSON.parse(existingValue);
      if (typeof obj === 'object' && obj !== null) {
        const tokenId = obj.token_id || obj.client_id || obj.key_id || obj.id || '';
        const token = obj.token || obj.token_secret || obj.secret || obj.client_secret || '';
        return { tokenId: String(tokenId), token: String(token) };
      }
    } catch { }
  }
  return { tokenId: '', token: String(existingValue) };
}

function bindSSHPreviewListeners() {
  ['ssh-edit-user', 'ssh-edit-host', 'ssh-edit-port', 'ssh-edit-key', 'ssh-edit-opts'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('input', updateSSHPreview);
  });
}

function renderPasswordTypeForm(container, existingValue) {
  const { user, pass, domain } = parsePasswordSecret(existingValue);
  container.innerHTML = `
      <div class="field">
        <label for="edit-domain">Domain / Login URL <span class="optional-tag">optional — e.g. github.com or aws.amazon.com</span></label>
        <div class="input-with-icon-wrap">
          <span class="field-leading-icon">${icon('globe')}</span>
          <input type="text" id="edit-domain" placeholder="e.g. github.com or https://aws.amazon.com" value="${esc(domain)}" autocomplete="off" />
        </div>
      </div>
      <div class="field">
        <label for="edit-username">Username / Email / Account</label>
        <div class="input-with-icon-wrap">
          <span class="field-leading-icon">${icon('user')}</span>
          <input type="text" id="edit-username" placeholder="username or email" value="${esc(user)}" autocomplete="off" />
        </div>
      </div>
      <div class="field">
        <div class="field-label-row">
          <label for="edit-password">Password <span class="required-tag">*</span></label>
          <div style="display:flex;gap:.35rem">
            <button type="button" class="btn btn-ghost btn-xs btn-gen-pw" data-click="handleGeneratePassword()" title="Generate strong random password">${icon('wand-sparkles')} Generate Strong</button>
            <button type="button" class="btn btn-ghost btn-xs btn-gen-pw" data-click="handleGeneratePassphrase()" title="Generate Diceware passphrase">${icon('wand-sparkles')} Passphrase</button>
          </div>
        </div>
        <div class="pw-input-wrap">
          <input type="password" id="edit-password" placeholder="password" value="${esc(pass)}"
            data-input="updateStrength(this.value)" autocomplete="new-password" />
          <button type="button" class="pw-toggle" data-click="togglePwVisibility('edit-password', this)">${icon('eye')}</button>
        </div>
        <details class="pw-gen-options">
          <summary>Generator options</summary>
          <div class="pw-gen-grid">
            <label for="gen-pw-length">Len <input type="number" id="gen-pw-length" min="8" max="64" value="20" /></label>
            <label><input type="checkbox" id="gen-pw-upper" checked /> A-Z</label>
            <label><input type="checkbox" id="gen-pw-lower" checked /> a-z</label>
            <label><input type="checkbox" id="gen-pw-digits" checked /> 0-9</label>
            <label><input type="checkbox" id="gen-pw-special" checked /> !@#$</label>
            <label><input type="checkbox" id="gen-pw-ambig" /> No ambiguous</label>
          </div>
          <div class="pw-gen-grid">
            <label for="gen-pp-words">Words <input type="number" id="gen-pp-words" min="3" max="12" value="5" /></label>
            <label for="gen-pp-sep">Sep <select id="gen-pp-sep"><option value="-">-</option><option value="_">_</option><option value=".">.</option><option value=" ">space</option></select></label>
            <label><input type="checkbox" id="gen-pp-cap" /> Capitalize</label>
            <label><input type="checkbox" id="gen-pp-num" /> Number</label>
          </div>
        </details>
        <div id="strength-bar-wrap" class="strength-wrap">
          <div id="strength-bar" class="strength-bar"></div>
        </div>
        <div id="strength-label" class="strength-label"></div>
      </div>
    `;
  if (pass) updateStrength(pass);
}

function renderTokenTypeForm(container, existingValue) {
  const { tokenId, token } = parseTokenSecret(existingValue);
  container.innerHTML = `
      <div class="field">
        <label for="edit-token-id">Key ID / Client ID <span class="optional-tag">optional — for OAuth, API key pairs</span></label>
        <div class="input-with-icon-wrap">
          <span class="field-leading-icon">${icon('tag')}</span>
          <input type="text" id="edit-token-id" placeholder="e.g. client_id, key_id, access_key..." value="${esc(tokenId)}" autocomplete="off" />
        </div>
      </div>
      <div class="field">
        <label for="edit-token">Token / API Key / Secret Text <span class="required-tag">*</span></label>
        <div class="pw-input-wrap">
          <textarea id="edit-token" rows="4" placeholder="Paste your token, API key, JWT, or private secret here"
            data-input="updateStrength(this.value)">${esc(token)}</textarea>
          <button type="button" class="pw-toggle textarea-toggle" data-click="toggleTokenVisibility()">${icon('eye')}</button>
        </div>
        <div id="strength-bar-wrap" class="strength-wrap">
          <div id="strength-bar" class="strength-bar"></div>
        </div>
        <div id="strength-label" class="strength-label"></div>
      </div>
    `;
  if (token) updateStrength(token);
}

function renderSSHTypeForm(container, existingValue) {
  const { user, host, port, keyPath, opts, password } = parseSSHSecret(existingValue);
  container.innerHTML = `
      <div class="ssh-form-grid">
        <div class="field">
          <label for="ssh-edit-user">Username <span class="required-tag">*</span></label>
          <input type="text" id="ssh-edit-user" placeholder="ubuntu / root" value="${esc(user)}" />
        </div>
        <div class="field">
          <label for="ssh-edit-host">Hostname / IP <span class="required-tag">*</span></label>
          <input type="text" id="ssh-edit-host" placeholder="192.168.1.100 or server.com" value="${esc(host)}" />
        </div>
        <div class="field">
          <label for="ssh-edit-port">Port</label>
          <input type="number" id="ssh-edit-port" placeholder="22" value="${esc(port || '22')}" min="1" max="65535" />
        </div>
        <div class="field">
          <label for="ssh-edit-key">Key path <span class="optional-tag">optional</span></label>
          <input type="text" id="ssh-edit-key" placeholder="~/.ssh/id_rsa" value="${esc(keyPath)}" />
        </div>
      </div>
      <div class="field">
        <label for="ssh-edit-opts">Extra SSH options <span class="optional-tag">optional</span></label>
        <input type="text" id="ssh-edit-opts" placeholder="-o StrictHostKeyChecking=no" value="${esc(opts)}" />
      </div>
      <div class="field">
        <label for="ssh-edit-password">Password <span class="optional-tag">optional — for password auth</span></label>
        <div class="pw-input-wrap">
          <input type="password" id="ssh-edit-password" placeholder="SSH password (leave blank for key auth)" value="${esc(password)}" autocomplete="new-password" />
          <button type="button" class="pw-toggle" data-click="togglePwVisibility('ssh-edit-password', this)">${icon('eye')}</button>
        </div>
      </div>
      <div class="ssh-edit-preview" id="ssh-preview">
        <span class="preview-label">Preview Command:</span>
        <code id="ssh-preview-cmd">${esc(buildSSHCommandString({ user, host, port, keyPath, opts }))}</code>
      </div>
    `;
  bindSSHPreviewListeners();
}

function parseNoteSecret(existingValue) {
  if (!existingValue) return { note: '' };
  if (typeof existingValue === 'string' && existingValue.trim().startsWith('{') && existingValue.trim().endsWith('}')) {
    try {
      const obj = JSON.parse(existingValue);
      if (obj && typeof obj === 'object') {
        return { note: String(obj.note || obj.notes || existingValue) };
      }
    } catch { }
  }
  return { note: String(existingValue) };
}

function renderNoteTypeForm(container, existingValue) {
  const { note } = parseNoteSecret(existingValue);
  container.innerHTML = `
      <div class="field">
        <label for="edit-note-text">Secure Note <span class="required-tag">*</span></label>
        <textarea id="edit-note-text" rows="5" placeholder="Write recovery codes, license keys, or private notes…">${esc(note)}</textarea>
      </div>
    `;
}

// Render the right input fields based on secret type
function renderSecretTypeForm(type, existingValue = '') {
  const container = document.getElementById('edit-fields-container');
  if (!container) return;

  const totpField = document.getElementById('edit-totp-field');
  const urisField = document.getElementById('edit-uris-field');
  if (totpField) totpField.classList.toggle('hidden', type === 'note' || type === 'ssh');
  if (urisField) urisField.classList.toggle('hidden', type === 'note');

  switch (type) {
    case 'password':
      renderPasswordTypeForm(container, existingValue);
      return;
    case 'token':
      renderTokenTypeForm(container, existingValue);
      return;
    case 'ssh':
      renderSSHTypeForm(container, existingValue);
      return;
    case 'note':
      renderNoteTypeForm(container, existingValue);
      return;
    default:
      container.innerHTML = '';
  }
}

function updateSSHPreview() {
  const user = document.getElementById('ssh-edit-user')?.value || '';
  const host = document.getElementById('ssh-edit-host')?.value || '<host>';
  const port = document.getElementById('ssh-edit-port')?.value || '22';
  const key = document.getElementById('ssh-edit-key')?.value || '';
  const opts = document.getElementById('ssh-edit-opts')?.value || '';
  const portPart = port && port !== '22' ? ` -p ${port}` : '';
  const keyPart = key ? ` -i ${key}` : '';
  const optsPart = opts ? ` ${opts}` : '';
  const cmd = `ssh ${user ? user + '@' : ''}${host}${portPart}${keyPart}${optsPart}`;
  const el = document.getElementById('ssh-preview-cmd');
  if (el) el.textContent = cmd;
}

function onEditTypeChange() {
  const type = document.getElementById('edit-type').value;
  renderSecretTypeForm(type);
}

function togglePwVisibility(inputId, btn) {
  const input = document.getElementById(inputId);
  if (!input) return;
  if (input.type === 'password') { input.type = 'text'; if (btn) btn.innerHTML = icon('eye-off'); }
  else { input.type = 'password'; if (btn) btn.innerHTML = icon('eye'); }
}

function toggleTokenVisibility() {
  const ta = document.getElementById('edit-token');
  if (!ta) return;
  const btn = ta.parentElement.querySelector('.pw-toggle');
  if (ta.classList.contains('token-hidden')) {
    ta.classList.remove('token-hidden');
    if (btn) btn.innerHTML = icon('eye-off');
  } else {
    ta.classList.add('token-hidden');
    if (btn) btn.innerHTML = icon('eye');
  }
}

// Password strength
function updateStrength(value) {
  const bar = document.getElementById('strength-bar');
  const label = document.getElementById('strength-label');
  if (!bar || !label) return;
  const score = calcStrength(value);
  const levels = [
    { cls: 'str-weak', text: 'Weak', color: '#f56565' },
    { cls: 'str-fair', text: 'Fair', color: '#f6ad55' },
    { cls: 'str-good', text: 'Good', color: '#68d391' },
    { cls: 'str-strong', text: 'Strong', color: '#3ecf8e' },
  ];
  const lvl = levels[Math.min(score, 3)];
  bar.style.width = `${(score + 1) * 25}%`;
  bar.style.background = lvl.color;
  label.textContent = value ? lvl.text : '';
  label.style.color = lvl.color;
}

function calcStrength(pw) {
  if (!pw || pw.length < 4) return 0;
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 16) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  return Math.min(Math.floor(score * 0.75), 3);
}

function clearStrengthMeter() {
  const bar = document.getElementById('strength-bar');
  const label = document.getElementById('strength-label');
  if (bar) { bar.style.width = '0'; bar.style.background = ''; }
  if (label) label.textContent = '';
}

function readEditRichMetadata() {
  const folder = document.getElementById('edit-folder')?.value.trim() || '';
  const tagsRaw = document.getElementById('edit-tags')?.value || '';
  const tags = tagsRaw.split(',').map(x => x.trim()).filter(Boolean);
  const urisRaw = document.getElementById('edit-uris')?.value || '';
  const uris = urisRaw.split(',').map(x => x.trim()).filter(Boolean);
  const totp = document.getElementById('edit-totp')?.value.trim() || '';
  const notes = document.getElementById('edit-notes')?.value.trim() || '';
  const expStr = document.getElementById('edit-expires')?.value || '';
  let expires_at = null;
  if (expStr) {
    const dt = new Date(`${expStr}T23:59:59Z`);
    if (!Number.isNaN(dt.getTime())) expires_at = Math.floor(dt.getTime() / 1000);
  }
  const hasMeta = Boolean(folder || tags.length || uris.length || totp || notes || expires_at);
  return { hasMeta, folder, tags, uris, totp, notes, expires_at };
}

function attachMetaToObj(obj, rich) {
  if (rich.folder) obj.folder = rich.folder;
  if (rich.tags.length) obj.tags = rich.tags;
  if (rich.uris.length) obj.uris = rich.uris;
  if (rich.totp) obj.totp = rich.totp;
  if (rich.notes) obj.notes = rich.notes;
  if (rich.expires_at) obj.expires_at = rich.expires_at;
  return JSON.stringify(obj);
}

function collectPasswordValue(rich) {
  const user = document.getElementById('edit-username')?.value.trim() || '';
  const pass = document.getElementById('edit-password')?.value || '';
  const domain = document.getElementById('edit-domain')?.value.trim() || '';
  if (!pass) return null;
  return attachMetaToObj({ username: user, password: pass, domain }, rich);
}

function collectTokenValue(rich) {
  const tokenId = document.getElementById('edit-token-id')?.value.trim() || '';
  const token = document.getElementById('edit-token')?.value || '';
  if (!token.trim()) return null;
  if (tokenId || rich.hasMeta) {
    return attachMetaToObj({ token_id: tokenId, token: token.trim(), token_secret: token.trim() }, rich);
  }
  return token.trim();
}

function collectSSHValue(rich) {
  const user = document.getElementById('ssh-edit-user')?.value.trim() || '';
  const host = document.getElementById('ssh-edit-host')?.value.trim() || '';
  const port = Number.parseInt(document.getElementById('ssh-edit-port')?.value || '22', 10) || 22;
  const key = document.getElementById('ssh-edit-key')?.value.trim() || '';
  const opts = document.getElementById('ssh-edit-opts')?.value.trim() || '';
  const password = document.getElementById('ssh-edit-password')?.value || '';
  if (!user || !host) return null;
  return attachMetaToObj({ user, host, port, key_path: key, opts, password }, rich);
}

function collectNoteValue(rich) {
  const noteText = document.getElementById('edit-note-text')?.value.trim() || '';
  if (!noteText) return null;
  return rich.hasMeta ? attachMetaToObj({ note: noteText }, rich) : noteText;
}

// Collect secret value from the type-specific form
function collectSecretValue(type) {
  const rich = readEditRichMetadata();
  const collectors = {
    password: collectPasswordValue,
    token: collectTokenValue,
    ssh: collectSSHValue,
    note: collectNoteValue,
  };
  return collectors[type] ? collectors[type](rich) : null;
}

async function saveSecret() {
  const label = document.getElementById('edit-label').value.trim();
  const type = document.getElementById('edit-type').value;
  const secret = collectSecretValue(type);

  if (!label) return showMsg('edit-error', 'error', 'Label is required.');
  if (!secret) {
    const fieldHints = {
      password: 'a password value',
      token: 'token value',
      ssh: 'username and hostname',
      note: 'note contents',
    };
    return showMsg('edit-error', 'error', `Please fill in ${fieldHints[type] || 'all required fields'}.`);
  }
  hide('edit-error');

  let res;
  if (S.currentVault) {
    if (S.editingId) {
      res = await api('PUT', `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets/${encodeURIComponent(S.editingId)}`, { secret });
    } else {
      res = await api('POST', `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets`, { label, type, secret });
    }
  } else if (S.editingId) {
    res = await api('PUT', `/api/secrets/${encodeURIComponent(S.editingId)}`, { secret });
  } else {
    res = await api('POST', '/api/secrets', { label, type, secret });
  }

  if (res?.success) { closeEditModal(); await loadSecrets(); showToast('Secret saved!'); }
  else showMsg('edit-error', 'error', res?.error || 'Save failed.');
}

function populateViewMetadataRows(meta) {
  const toggleRow = (rowId, valId, value) => {
    const row = document.getElementById(rowId);
    const valEl = document.getElementById(valId);
    if (!row || !valEl) return;
    if (value) {
      valEl.textContent = value;
      row.classList.remove('hidden');
    } else {
      row.classList.add('hidden');
    }
  };
  toggleRow('view-folder-row', 'view-folder-val', meta?.folder || '');
  toggleRow('view-tags-row', 'view-tags-val', (meta?.tags || []).map(t => `#${t}`).join('  '));
  toggleRow('view-uris-row', 'view-uris-val', (meta?.uris || []).join(', '));
  toggleRow('view-notes-row', 'view-notes-val', meta?.notes || '');
  const expText = meta?.expires_at ? new Date(meta.expires_at * 1000).toLocaleDateString() : '';
  toggleRow('view-expires-row', 'view-expires-val', expText);
}

function stopLiveTotp() {
  if (S.totpTimer) {
    clearInterval(S.totpTimer);
    S.totpTimer = null;
  }
  S.currentTotpCode = '';
  hide('view-totp-box');
}

async function refreshLiveTotp() {
  if (!S.currentId) return;
  const endpoint = S.currentVault
    ? `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets/${encodeURIComponent(S.currentId)}/totp`
    : `/api/secrets/${encodeURIComponent(S.currentId)}/totp`;
  const res = await api('GET', endpoint);
  if (!res?.code) {
    stopLiveTotp();
    return;
  }
  S.currentTotpCode = res.code;
  let remaining = Number(res.remaining) || 30;
  const period = Number(res.period) || 30;
  const codeEl = document.getElementById('view-totp-code');
  const timerEl = document.getElementById('view-totp-timer');
  const barEl = document.getElementById('view-totp-bar');
  const updateDisplay = () => {
    if (codeEl) codeEl.textContent = res.code;
    if (timerEl) timerEl.textContent = `${remaining}s`;
    if (barEl) barEl.style.width = `${Math.max(0, Math.min(100, (remaining / period) * 100))}%`;
  };
  updateDisplay();
  show('view-totp-box');

  if (S.totpTimer) clearInterval(S.totpTimer);
  S.totpTimer = setInterval(() => {
    remaining -= 1;
    if (remaining <= 0) {
      clearInterval(S.totpTimer);
      S.totpTimer = null;
      void refreshLiveTotp();
      return;
    }
    updateDisplay();
  }, 1000);
}

async function copyTotpCode() {
  if (!S.currentTotpCode) return;
  try {
    await navigator.clipboard.writeText(S.currentTotpCode);
    showMsg('view-msg', 'success', 'TOTP code copied!');
    setTimeout(() => hide('view-msg'), 2500);
  } catch {
    showMsg('view-msg', 'error', 'Clipboard access denied.');
  }
}

// ------------------------------------------------------------------
// View modal
// ------------------------------------------------------------------
async function openViewModal(id) {
  const s = S.secrets.find(x => x.id === id);
  if (!s) return;
  S.currentId = id;
  S.currentSecret = null;
  stopLiveTotp();

  document.getElementById('view-title-text').textContent = s.label;
  document.getElementById('view-label-val').textContent = s.label;
  document.getElementById('view-type-val').innerHTML = `<span class="badge badge-${esc(s.type)}">${esc(s.type)}</span>`;
  document.getElementById('view-created-val').textContent = new Date(s.creation_time * 1000).toLocaleString();
  document.getElementById('view-updated-val').textContent = new Date(s.update_time * 1000).toLocaleString();
  populateViewMetadataRows(s);

  // Created by row
  const createdByRow = document.getElementById('view-created-by-row');
  const createdByVal = document.getElementById('view-created-by-val');
  if (s.created_by) {
    if (createdByVal) createdByVal.textContent = s.created_by;
    createdByRow?.classList.remove('hidden');
  } else {
    createdByRow?.classList.add('hidden');
  }

  // Show/hide type-specific buttons
  const sshBtn = document.getElementById('view-ssh-btn');
  if (sshBtn) sshBtn.style.display = s.type === 'ssh' ? 'inline-flex' : 'none';

  const userBtn = document.getElementById('copy-username-btn');
  if (userBtn) userBtn.style.display = s.type === 'password' ? 'inline-flex' : 'none';

  const domainBtn = document.getElementById('copy-domain-btn');
  if (domainBtn) domainBtn.style.display = 'none';

  const writable = canWriteCurrentStore();
  document.getElementById('view-edit-btn')?.classList.toggle('hidden', !writable);
  document.getElementById('view-delete-btn')?.classList.toggle('hidden', !writable);

  setRevealMasked();
  hide('view-msg');
  show('view-backdrop');
  if (s.has_totp) {
    await refreshLiveTotp();
  }
}

function setRevealMasked() {
  const el = document.getElementById('reveal-text');
  el.textContent = '••••••••••••••••';
  el.classList.add('masked');
  document.getElementById('reveal-toggle-btn').innerHTML = `${icon('eye')} Show`;
  clearTimeout(S.revealTimer);
}

function formatPasswordDisplay(text, { domainBtn, userBtn } = {}) {
  const { user, pass, domain } = parsePasswordSecret(text);
  let html = '';

  if (domain) {
    const cleanUrl = /^https?:\/\//i.test(domain) ? domain : `https://${domain}`;
    html += `<div class="reveal-structured-row"><span class="reveal-field-label">${icon('globe')} Domain:</span><a href="${esc(cleanUrl)}" target="_blank" rel="noopener noreferrer" class="reveal-domain-link">${esc(domain)} ↗</a></div>`;
  }
  if (domainBtn) {
    domainBtn.style.display = domain ? 'inline-flex' : 'none';
  }

  if (user) {
    html += `<div class="reveal-structured-row"><span class="reveal-field-label">${icon('user')} User:</span><span>${esc(user)}</span></div>`;
  }
  if (userBtn) {
    userBtn.style.display = user ? 'inline-flex' : 'none';
  }

  html += `<div class="reveal-structured-row"><span class="reveal-field-label">${icon('key-round')} Pass:</span><span class="reveal-pw-val">${esc(pass)}</span></div>`;
  return html;
}

function formatTokenDisplay(text, buttons = {}) {
  const { tokenId, token } = parseTokenSecret(text);
  if (buttons.tokenIdBtn) {
    buttons.tokenIdBtn.style.display = tokenId ? 'inline-flex' : 'none';
  }
  if (!tokenId) {
    return `<pre class="reveal-token-pre"><code>${esc(token)}</code></pre>`;
  }
  return `
    <div class="reveal-structured-row"><span class="reveal-field-label">${icon('tag')} Key ID:</span><span>${esc(tokenId)}</span></div>
    <div class="reveal-structured-row"><span class="reveal-field-label">${icon('key')} Secret:</span><span class="reveal-pw-val">${esc(token)}</span></div>
  `;
}

function hideOptionalRevealButtons(buttons) {
  for (const btn of buttons) {
    if (btn) btn.style.display = 'none';
  }
}

function setRevealVisible(text, type) {
  const el = document.getElementById('reveal-text');
  const domainBtn = document.getElementById('copy-domain-btn');
  const userBtn = document.getElementById('copy-username-btn');
  const tokenIdBtn = document.getElementById('copy-token-id-btn');

  hideOptionalRevealButtons([domainBtn, userBtn, tokenIdBtn]);
  if (type === 'ssh') {
    el.innerHTML = formatSSHDisplay(text);
  } else if (type === 'password') {
    el.innerHTML = formatPasswordDisplay(text, { domainBtn, userBtn });
  } else if (type === 'note') {
    const { note } = parseNoteSecret(text);
    el.innerHTML = `<pre class="reveal-note-pre">${esc(note)}</pre>`;
  } else {
    el.innerHTML = formatTokenDisplay(text, { tokenIdBtn });
  }

  if (S.currentSecret?.metadata) {
    populateViewMetadataRows(S.currentSecret.metadata);
    if (S.currentSecret.metadata.has_totp && !S.totpTimer) {
      void refreshLiveTotp();
    }
  }

  el.classList.remove('masked');
  document.getElementById('reveal-toggle-btn').innerHTML = `${icon('eye-off')} Hide`;
  clearTimeout(S.revealTimer);
  S.revealTimer = setTimeout(setRevealMasked, 30000);
}

function buildSSHCommandString({ user, host, port, keyPath, opts }) {
  const userPart = user ? `${user}@` : '';
  const portPart = port && String(port) !== '22' ? ` -p ${port}` : '';
  const keyPart = keyPath ? ` -i ${keyPath}` : '';
  const optsPart = opts ? ` ${opts}` : '';
  return `ssh ${userPart}${host || '<host>'}${portPart}${keyPart}${optsPart}`;
}

function formatSSHDisplay(raw) {
  const { user, host, port, keyPath, opts, password } = parseSSHSecret(raw);
  const connCmd = buildSSHCommandString({ user, host, port, keyPath, opts });
  const userHost = user ? `${user}@${host}` : host;
  const serverDisplay = port && String(port) !== '22' ? `${userHost}:${port}` : userHost;

  let html = `<div class="reveal-structured-row"><span class="reveal-field-label">${icon('server')} Server:</span><span>${esc(serverDisplay)}</span></div>`;
  if (keyPath) html += `<div class="reveal-structured-row"><span class="reveal-field-label">${icon('key-round')} Key:</span><span>${esc(keyPath)}</span></div>`;
  if (opts) html += `<div class="reveal-structured-row"><span class="reveal-field-label">${icon('settings')} Opts:</span><span>${esc(opts)}</span></div>`;
  if (password) html += `<div class="reveal-structured-row"><span class="reveal-field-label">${icon('lock')} Pass:</span><span>${esc(password)}</span></div>`;
  html += `<div class="reveal-cmd-box"><code>${esc(connCmd)}</code></div>`;
  return html;
}

async function fetchSecret() {
  if (S.currentSecret) return S.currentSecret.secret;
  const endpoint = S.currentVault
    ? `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets/${encodeURIComponent(S.currentId)}/reveal`
    : `/api/secrets/${encodeURIComponent(S.currentId)}/reveal`;
  const res = await api('GET', endpoint);
  if (res?.secret !== undefined) {
    S.currentSecret = res;
    return res.secret;
  }
  return null;
}

async function toggleReveal() {
  const el = document.getElementById('reveal-text');
  if (!el.classList.contains('masked')) { setRevealMasked(); return; }
  const text = await fetchSecret();
  if (text === null) return showMsg('view-msg', 'error', 'Failed to reveal secret.');
  const s = S.secrets.find(x => x.id === S.currentId);
  setRevealVisible(text, s?.type);
}

async function copySecret() {
  const text = await fetchSecret();
  if (text === null) return showMsg('view-msg', 'error', 'Failed to retrieve secret.');
  const s = S.secrets.find(x => x.id === S.currentId);
  let copyText = text;

  if (s?.type === 'ssh') {
    const { user, host, port, keyPath, opts } = parseSSHSecret(text);
    copyText = buildSSHCommandString({ user, host, port, keyPath, opts });
  } else if (s?.type === 'password') {
    const { pass } = parsePasswordSecret(text);
    copyText = pass || text;
  } else if (s?.type === 'note') {
    copyText = parseNoteSecret(text).note || text;
  } else {
    const { token } = parseTokenSecret(text);
    copyText = token || text;
  }

  try {
    await navigator.clipboard.writeText(copyText);
    showMsg('view-msg', 'success', 'Copied to clipboard!');
    setTimeout(() => hide('view-msg'), 2500);
  } catch {
    showMsg('view-msg', 'error', 'Clipboard access denied.');
  }
}

// Copy full secret
async function copyFullSecret() {
  const text = await fetchSecret();
  if (text === null) return showMsg('view-msg', 'error', 'Failed to retrieve secret.');
  try {
    await navigator.clipboard.writeText(text);
    showMsg('view-msg', 'success', 'Full secret copied!');
    setTimeout(() => hide('view-msg'), 2500);
  } catch {
    showMsg('view-msg', 'error', 'Clipboard access denied.');
  }
}

// Copy username specifically (for password type)
async function copyUsername() {
  const text = await fetchSecret();
  if (text === null) return;
  const s = S.secrets.find(x => x.id === S.currentId);
  if (s?.type !== 'password') return;
  const { user } = parsePasswordSecret(text);
  if (!user) return;
  try {
    await navigator.clipboard.writeText(user);
    showMsg('view-msg', 'success', 'Username copied!');
    setTimeout(() => hide('view-msg'), 2500);
  } catch { }
}

// Copy domain specifically (for password type)
async function copyDomain() {
  const text = await fetchSecret();
  if (text === null) return;
  const s = S.secrets.find(x => x.id === S.currentId);
  if (s?.type !== 'password') return;
  const { domain } = parsePasswordSecret(text);
  if (!domain) return;
  try {
    await navigator.clipboard.writeText(domain);
    showMsg('view-msg', 'success', 'Domain copied!');
    setTimeout(() => hide('view-msg'), 2500);
  } catch { }
}

// Copy Key ID / Client ID specifically (for token type with ID)
async function copyTokenId() {
  const text = await fetchSecret();
  if (text === null) return;
  const s = S.secrets.find(x => x.id === S.currentId);
  if (s?.type !== 'token') return;
  const { tokenId } = parseTokenSecret(text);
  if (!tokenId) return;
  try {
    await navigator.clipboard.writeText(tokenId);
    showMsg('view-msg', 'success', 'Key ID copied!');
    setTimeout(() => hide('view-msg'), 2500);
  } catch { }
}

function closeViewModal() {
  hide('view-backdrop');
  setRevealMasked();
  stopLiveTotp();
  S.currentSecret = null;
}

// ------------------------------------------------------------------
// Vault Health Audit & History Modals (Phase 8)
// ------------------------------------------------------------------
function closeHealthModal() { hide('health-backdrop'); }

async function loadHealthReport(checkHibp) {
  const container = document.getElementById('health-report-container');
  const title = document.getElementById('health-modal-title');
  if (title) {
    title.innerHTML = `${icon('shield-check')} Vault Health — ${esc(S.currentVault || 'Personal Store')}`;
  }
  if (container) {
    container.innerHTML = `<div class="empty-state"><p>${checkHibp ? 'Checking breached prefixes via HIBP k-anonymity…' : 'Auditing vault secrets…'}</p></div>`;
  }
  const params = new URLSearchParams();
  if (S.currentVault) params.set('vault', S.currentVault);
  if (checkHibp) params.set('hibp', '1');
  const qs = params.toString();
  const querySuffix = qs ? `?${qs}` : '';
  const res = await api('GET', `/api/tools/health${querySuffix}`);
  if (!res || res.error) {
    if (container) container.innerHTML = `<div class="alert alert-error">${esc(res?.error || 'Health check failed.')}</div>`;
    return;
  }
  renderHealthReport(res);
}

async function openHealthModal() {
  show('health-backdrop');
  await loadHealthReport(false);
}

async function runHealthHibpCheck() {
  await loadHealthReport(true);
}

function renderHealthSection(title, items, renderRight) {
  if (!items?.length) return '';
  return `
    <div class="health-section">
      <h4>${esc(title)} (${items.length})</h4>
      ${items.map(item => `
        <div class="health-item-row">
          <div>
            <strong>${esc(item.label)}</strong>
            <span class="badge badge-${esc(item.secret_type || 'password')}">${esc(item.secret_type || 'password')}</span>
          </div>
          <div style="display:flex;align-items:center;gap:.5rem">
            <span class="muted">${renderRight(item)}</span>
            ${item.id ? `<button type="button" class="btn btn-ghost btn-xs" data-click="jumpFromHealthToSecret($id)" data-id="${esc(item.id)}">Open</button>` : ''}
          </div>
        </div>
      `).join('')}
    </div>
  `;
}

function renderHealthReusedSection(reused) {
  if (!reused?.length) return '';
  const rows = reused.map(grp => {
    const names = (grp.items || []).map(x => esc(x.label)).join(', ');
    return `<div class="health-item-row"><span>${names}</span><span class="muted">Used ${grp.count} times</span></div>`;
  }).join('');
  return `<div class="health-section"><h4>Reused Passwords (${reused.length} group(s))</h4>${rows}</div>`;
}

function renderHealthHibpSummary(report) {
  if (!report.hibp_checked) return '';
  let html = '';
  if (report.pwned?.length) {
    html += renderHealthSection('Breached in HIBP', report.pwned, i => `Seen ${i.count} times in breaches`);
  } else if (!report.hibp_errors?.length) {
    html += '<div class="alert alert-success">HIBP k-anonymity check clean: 0 breached secrets found.</div>';
  }
  if (report.hibp_errors?.length) {
    html += `<div class="alert alert-error">HIBP warnings: ${esc(report.hibp_errors.join('; '))}</div>`;
  }
  return html;
}

function hasAnyHealthFindings(report) {
  return Boolean(
    report.weak?.length ||
    report.reused?.length ||
    report.expired?.length ||
    report.expiring_soon?.length ||
    report.needs_rotation?.length ||
    report.pwned?.length
  );
}

function renderHealthReport(report) {
  const container = document.getElementById('health-report-container');
  if (!container) return;
  let html = `
    <div class="health-score-banner">
      <div>
        <div class="view-row-label">Health Score</div>
        <div class="health-score-value">${esc(String(report.score))}/100</div>
      </div>
      <div class="muted">${esc(String(report.checked_secrets))} credential(s) audited across ${esc(String(report.total_items))} item(s)</div>
    </div>
  `;
  html += renderHealthSection('Weak Passwords / Tokens', report.weak, i => `${esc(i.strength_label || 'Weak')} (${i.score}/100)`);
  html += renderHealthReusedSection(report.reused);
  html += renderHealthSection('Expired Secrets', report.expired, i => `Expired ${new Date(i.expires_at * 1000).toLocaleDateString()}`);
  html += renderHealthSection('Expiring Within 30 Days', report.expiring_soon, i => `${i.days_left}d remaining`);
  html += renderHealthSection('Needs Rotation', report.needs_rotation, () => 'Flagged for rotation');
  html += renderHealthHibpSummary(report);
  if (!hasAnyHealthFindings(report)) {
    html += '<div class="alert alert-success">No local vault health issues detected.</div>';
  }
  container.innerHTML = html;
}

async function jumpFromHealthToSecret(id) {
  closeHealthModal();
  await openViewModal(id);
}

function closeHistoryModal() {
  hide('history-backdrop');
  hide('history-msg');
}

async function openHistoryModal() {
  if (!S.currentId) return;
  const s = S.secrets.find(x => x.id === S.currentId) || S.trashItems.find(x => x.id === S.currentId);
  const title = document.getElementById('history-modal-title');
  if (title) title.innerHTML = `${icon('scroll-text')} History — ${esc(s?.label || S.currentId)}`;
  hide('history-msg');
  show('history-backdrop');
  const container = document.getElementById('history-log-container');
  if (container) container.innerHTML = '<div class="empty-state"><p>Loading revisions…</p></div>';

  const endpoint = S.currentVault
    ? `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets/${encodeURIComponent(S.currentId)}/history`
    : `/api/secrets/${encodeURIComponent(S.currentId)}/history`;
  const res = await api('GET', endpoint);
  const revs = res?.revisions || [];
  if (!revs.length) {
    if (container) container.innerHTML = '<div class="empty-state"><p>No revision history recorded yet.</p></div>';
    return;
  }
  const writable = canWriteCurrentStore();
  if (container) {
    container.innerHTML = revs.map((r, idx) => {
      let actionHtml = '';
      if (idx > 0 && !r.deleted && writable) {
        actionHtml = `<button type="button" class="btn btn-ghost btn-xs" data-click="rollbackToVersion($id)" data-id="${esc(String(r.version))}">Restore v${esc(String(r.version))}</button>`;
      } else if (idx === 0) {
        actionHtml = '<span class="badge badge-note">Current</span>';
      }
      return `
      <div class="history-row">
        <div>
          <strong>v${esc(String(r.version))}</strong>
          <span class="muted"> · ${esc(r.created_date || '—')} · ${esc(r.actor || 'local')}</span>
          ${r.deleted ? '<span class="badge badge-ssh">deleted</span>' : ''}
        </div>
        ${actionHtml}
      </div>`;
    }).join('');
  }
}

async function rollbackToVersion(verStr) {
  if (!S.currentId) return;
  const version = Number.parseInt(verStr, 10);
  if (!version) return;
  const confirmed = await UI.confirm({
    title: `Roll back to v${version}?`,
    message: 'Creates a new latest revision matching that version.',
    confirmLabel: 'Restore Revision',
  });
  if (!confirmed) return;
  const endpoint = S.currentVault
    ? `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets/${encodeURIComponent(S.currentId)}/rollback`
    : `/api/secrets/${encodeURIComponent(S.currentId)}/rollback`;
  const res = await api('POST', endpoint, { version });
  if (res?.success) {
    showMsg('history-msg', 'success', `Rolled back to v${version}`);
    S.currentSecret = null;
    await loadSecrets();
    await openHistoryModal();
  } else {
    showMsg('history-msg', 'error', res?.error || 'Rollback failed.');
  }
}

async function deleteSecret() {
  if (!S.currentId) return;
  const s = S.secrets.find(x => x.id === S.currentId);
  if (!(await confirmDeleteSecret(s?.label || S.currentId))) return;
  const endpoint = S.currentVault
    ? `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets/${encodeURIComponent(S.currentId)}`
    : `/api/secrets/${encodeURIComponent(S.currentId)}`;
  const res = await api('DELETE', endpoint);
  if (res?.success) { closeViewModal(); await loadSecrets(); showToast('Deleted'); }
  else showMsg('view-msg', 'error', res?.error || 'Delete failed.');
}

function openSSHFromView() {
  closeViewModal();
  openSSHModal();
  setTimeout(() => {
    const storedTab = document.querySelector('.tab-btn[data-click*="stored"]');
    if (storedTab) {
      switchTab('ssh', 'stored', storedTab);
      document.getElementById('ssh-stored-select').value = S.currentId || '';
    }
  }, 100);
}

// ------------------------------------------------------------------
// SSH Terminal — improved with output polling + reconnect
// ------------------------------------------------------------------
function openSSHModal() { show('ssh-backdrop'); }
async function closeSSHModal() {
  if (S.sshConnectionId) {
    const confirmed = await UI.confirm({
      title: 'Disconnect from the server?',
      message: 'Closing this window ends the SSH session.',
      confirmLabel: 'Disconnect',
    });
    if (!confirmed) return;
    sshDisconnect();
  }
  hide('ssh-backdrop');
}

function toggleSSHAuth() {
  const v = document.getElementById('ssh-auth').value;
  document.getElementById('ssh-pw-field').style.display = v === 'password' ? '' : 'none';
  document.getElementById('ssh-key-fields').style.display = v === 'key' ? '' : 'none';
}

function populateSSHDropdowns() {
  const sshSecrets = S.secrets.filter(s => s.type === 'ssh');

  const ks = document.getElementById('ssh-key-select');
  ks.innerHTML = '<option value="">— Choose stored key —</option>';
  sshSecrets.forEach(s => {
    const o = document.createElement('option');
    o.value = s.id; o.textContent = s.label;
    ks.appendChild(o);
  });

  const ss = document.getElementById('ssh-stored-select');
  ss.innerHTML = '<option value="">— Choose —</option>';
  sshSecrets.forEach(s => {
    const o = document.createElement('option');
    o.value = s.id; o.textContent = s.label;
    ss.appendChild(o);
  });
}

async function sshConnect(mode) {
  const errId = mode === 'manual' ? 'ssh-manual-error' : 'ssh-stored-error';
  hide(errId);
  clearSSHStatus();

  const payloadResult = mode === 'manual'
    ? await buildManualSSHPayload(errId)
    : buildStoredSSHPayload(errId);
  if (!payloadResult.ok) return;
  const payload = payloadResult.payload;

  setSSHStatus('connecting', 'Connecting…');

  if (S.socket?.connected) {
    S.socket.emit('ssh_connect', payload);
    return;
  }

  await connectSSHViaApi(errId, payload);
}

function buildStoredSSHPayload(errId) {
  const keyId = document.getElementById('ssh-stored-select').value;
  if (!keyId) {
    showMsg(errId, 'error', 'Select a stored SSH server.');
    return { ok: false, payload: null };
  }
  return { ok: true, payload: { key_id: keyId, vault_name: S.currentVault || '' } };
}

async function buildManualSSHPayload(errId) {
  const host = val('ssh-host');
  const user = val('ssh-user');
  const port = Number.parseInt(document.getElementById('ssh-port').value, 10) || 22;
  const auth = document.getElementById('ssh-auth').value;

  if (!host || !user) {
    showMsg(errId, 'error', 'Hostname and username are required.');
    return { ok: false, payload: null };
  }

  const payload = { hostname: host, username: user, port };

  if (auth === 'password') {
    const pw = val('ssh-password');
    if (!pw) {
      showMsg(errId, 'error', 'Password is required.');
      return { ok: false, payload: null };
    }
    payload.password = pw;
    return { ok: true, payload };
  }

  const sshKey = await resolveSSHKeyFromInput(errId);
  if (!sshKey) return { ok: false, payload: null };
  payload.ssh_key = sshKey;
  return { ok: true, payload };
}

async function resolveSSHKeyFromInput(errId) {
  const keyId = document.getElementById('ssh-key-select').value;
  if (keyId) {
    const endpoint = S.currentVault
      ? `/api/vaults/${encodeURIComponent(S.currentVault)}/secrets/${encodeURIComponent(keyId)}/reveal`
      : `/api/secrets/${encodeURIComponent(keyId)}/reveal`;
    const revealed = await api('GET', endpoint);
    if (!revealed?.secret) {
      showMsg(errId, 'error', 'Could not retrieve SSH key.');
      return null;
    }
    return revealed.secret;
  }

  const pasted = val('ssh-key-paste');
  if (!pasted) {
    showMsg(errId, 'error', 'Provide an SSH key.');
    return null;
  }
  return pasted;
}

async function connectSSHViaApi(errId, payload) {
  const r = await api('POST', '/api/ssh/connect', payload);
  if (!r?.success) {
    setSSHStatus('error', 'Failed');
    showMsg(errId, 'error', r?.error || 'Connection failed.');
    return;
  }

  S.sshConnectionId = r.connection_id;
  showSSHTerminal(`Connected: ${r.message}\n`);
  startSSHOutputPoller();
}

function setSSHStatus(state, text) {
  const el = document.getElementById('ssh-status');
  if (!el) return;
  el.className = `ssh-status ssh-status-${state}`;
  el.textContent = text;
  el.style.display = 'inline-flex';
}

function clearSSHStatus() {
  const el = document.getElementById('ssh-status');
  if (el) el.style.display = 'none';
}

function showSSHTerminal(welcomeMsg) {
  hide('ssh-connect-area');
  show('ssh-terminal-wrap');
  const cmd = document.getElementById('ssh-cmd');
  cmd.disabled = false;
  cmd.focus();
  if (welcomeMsg) appendSSH(welcomeMsg);
  setSSHStatus('connected', 'Connected');
}

function hideSSHTerminal() {
  show('ssh-connect-area');
  hide('ssh-terminal-wrap');
  document.getElementById('ssh-output').textContent = '';
  document.getElementById('ssh-cmd').disabled = true;
  document.getElementById('ssh-cmd').value = '';
  clearSSHStatus();
  stopSSHOutputPoller();
}

function appendSSH(text) {
  const out = document.getElementById('ssh-output');
  out.textContent += text;
  out.scrollTop = out.scrollHeight;
}

// Poll for output when using REST fallback
function startSSHOutputPoller() {
  stopSSHOutputPoller();
  S.sshOutputPoller = setInterval(async () => {
    if (!S.sshConnectionId) return stopSSHOutputPoller();
    const r = await api('GET', `/api/ssh/output/${S.sshConnectionId}`);
    if (r?.output) appendSSH(r.output);
    if (r?.disconnected) {
      appendSSH('\n[Connection closed]\n');
      S.sshConnectionId = null;
      stopSSHOutputPoller();
      setTimeout(hideSSHTerminal, 1500);
    }
  }, 300);
}

function stopSSHOutputPoller() {
  if (S.sshOutputPoller) { clearInterval(S.sshOutputPoller); S.sshOutputPoller = null; }
}

function sshKey(e) {
  if (e.key !== 'Enter') return;
  const cmd = document.getElementById('ssh-cmd');
  const command = cmd.value;
  if (!S.sshConnectionId) return;
  // Show command echo
  appendSSH(`\r\n`);
  cmd.value = '';

  if (S.socket?.connected) {
    S.socket.emit('ssh_command', { connection_id: S.sshConnectionId, command });
  } else {
    api('POST', '/api/ssh/execute', { connection_id: S.sshConnectionId, command })
      .then(r => { if (r?.output) appendSSH(r.output); });
  }
}

function sshDisconnect() {
  if (!S.sshConnectionId) return;
  stopSSHOutputPoller();
  if (S.socket?.connected) {
    S.socket.emit('ssh_disconnect', { connection_id: S.sshConnectionId });
  } else {
    api('POST', `/api/ssh/disconnect/${S.sshConnectionId}`);
    appendSSH('\n[Disconnected]\n');
    S.sshConnectionId = null;
    setTimeout(hideSSHTerminal, 1000);
  }
}

function clearSSHOutput() {
  document.getElementById('ssh-output').textContent = '';
}

function bindSocketEvents() {
  S.socket.on('ssh_connected', d => {
    S.sshConnectionId = d.connection_id;
    showSSHTerminal(`Connected: ${d.message}\n`);
  });
  S.socket.on('ssh_output', d => {
    if (d.output) appendSSH(d.output);
  });
  S.socket.on('ssh_disconnected', d => {
    appendSSH(`\n[${d.message}]\n`);
    S.sshConnectionId = null;
    setSSHStatus('disconnected', 'Disconnected');
    setTimeout(hideSSHTerminal, 1500);
  });
  S.socket.on('error', d => {
    setSSHStatus('error', 'Error');
    const errId = document.getElementById('ssh-panel-manual').classList.contains('active')
      ? 'ssh-manual-error' : 'ssh-stored-error';
    showMsg(errId, 'error', d.message || 'SSH error');
  });
}

// ------------------------------------------------------------------
// Multi-format Secret Import (#220)
// ------------------------------------------------------------------
function _populateVaultScopeSelect(selectId, { writableOnly = false } = {}) {
  const sel = document.getElementById(selectId);
  if (!sel) return;
  const vaults = S.vaults.filter(v => !writableOnly || v.role === 'admin' || v.role === 'editor');
  const opts = ['<option value="">Personal Store</option>'].concat(
    vaults.map(v => `<option value="${esc(v.name)}">${esc(v.name)} (${esc(v.role)})</option>`)
  );
  sel.innerHTML = opts.join('');
  if (S.currentVault && vaults.some(v => v.name === S.currentVault)) {
    sel.value = S.currentVault;
  } else {
    sel.value = '';
  }
}

function openEnvModal() {
  _populateVaultScopeSelect('import-target-vault', { writableOnly: true });
  hide('env-msg');
  show('env-backdrop');
  if ((document.getElementById('import-raw-content')?.value || '').trim()) {
    void previewImportedContent();
  }
}

function closeEnvModal() {
  hide('env-backdrop');
  S.envFile = null;
  S.importFilename = '';
  const raw = document.getElementById('import-raw-content');
  if (raw) raw.value = '';
  const fileIn = document.getElementById('env-file-input');
  if (fileIn) fileIn.value = '';
  const uploadLbl = document.getElementById('env-upload-label');
  if (uploadLbl) uploadLbl.innerHTML = `${icon('upload')} Click or drag &amp; drop a <code class="inline-code">.env</code>, <code class="inline-code">.csv</code>, or <code class="inline-code">.json</code> file`;
  const preview = document.getElementById('env-preview');
  if (preview) preview.innerHTML = '';
  hide('env-import-btn');
  hide('env-msg');
}

async function onEnvFileSelected(input) {
  if (input.files[0]) await loadEnvFile(input.files[0]);
}

async function loadEnvFile(file) {
  S.envFile = file;
  S.importFilename = file.name || '';
  const text = await file.text();
  const raw = document.getElementById('import-raw-content');
  if (raw) raw.value = text;
  const lbl = document.getElementById('env-upload-label');
  if (lbl) lbl.textContent = `${file.name}`;
  await previewImportedContent();
}

let _importPreviewTimer = null;
function onImportRawInput() {
  S.importFilename = '';
  clearTimeout(_importPreviewTimer);
  _importPreviewTimer = setTimeout(() => { void previewImportedContent(); }, 250);
}

function _importActionBadge(action) {
  if (action === 'new') return '<span class="badge badge-token">new</span>';
  if (action === 'changed') return '<span class="badge badge-password">changed</span>';
  return '<span class="badge badge-note">unchanged</span>';
}

async function previewImportedContent() {
  const preview = document.getElementById('env-preview');
  const content = document.getElementById('import-raw-content')?.value || '';
  hide('env-msg');
  if (!content.trim()) {
    if (preview) preview.innerHTML = '';
    hide('env-import-btn');
    return;
  }
  const fmt = val('import-format-select') || 'auto';
  const vaultName = val('import-target-vault') || '';
  const res = await api('POST', '/api/import/preview', {
    content,
    format: fmt,
    filename: S.importFilename || '',
    vault_name: vaultName,
  });
  if (!res?.success) {
    if (preview) preview.innerHTML = '';
    hide('env-import-btn');
    showMsg('env-msg', 'error', res?.error || 'Could not parse import content.');
    return;
  }
  const items = res.items || [];
  if (!items.length) {
    preview.innerHTML = '<p class="env-no-items">No secrets found in the selected input.</p>';
    hide('env-import-btn');
    return;
  }
  const counts = res.counts || {};
  const rowsHtml = items.map(item => {
    const checked = item.action === 'skipped' ? '' : 'checked';
    const actionBadge = _importActionBadge(item.action);
    const folderChip = item.folder ? `<span class="badge-meta">${esc(item.folder)}</span>` : '';
    return `
      <div class="env-item">
        <label>
          <input type="checkbox" class="env-item-check" data-label="${esc(item.label)}" ${checked} />
          <code class="env-key">${esc(item.label)}</code>
          <span class="badge badge-${esc(item.type)}">${esc(item.type)}</span>
          ${folderChip}
          ${actionBadge}
        </label>
      </div>`;
  }).join('');
  preview.innerHTML = `
    <div class="import-preview-summary">
      <span>Detected: <strong>${esc(res.format)}</strong> · Target: <strong>${esc(vaultName || 'Personal Store')}</strong></span>
      <span>${counts.new || 0} new · ${counts.changed || 0} changed · ${counts.skipped || 0} unchanged</span>
    </div>
    <div class="env-select-all">
      <label><input type="checkbox" id="env-check-all" data-change="toggleAllEnvItems(this)" checked /> Select all</label>
    </div>
    ${rowsHtml}`;
  show('env-import-btn');
}

function toggleAllEnvItems(checkbox) {
  document.querySelectorAll('.env-item-check').forEach(cb => cb.checked = checkbox.checked);
}

async function doEnvImport() {
  const checks = document.querySelectorAll('.env-item-check:checked');
  if (!checks.length) return showMsg('env-msg', 'error', 'No items selected.');
  hide('env-msg');

  const selectedLabels = Array.from(checks).map(cb => cb.dataset.label).filter(Boolean);
  const content = document.getElementById('import-raw-content')?.value || '';
  const fmt = val('import-format-select') || 'auto';
  const vaultName = val('import-target-vault') || '';
  const updateExisting = Boolean(document.getElementById('import-update-existing')?.checked);

  const res = await api('POST', '/api/import/apply', {
    content,
    format: fmt,
    filename: S.importFilename || '',
    vault_name: vaultName,
    selected_labels: selectedLabels,
    update_existing: updateExisting,
  });
  if (!res?.success) {
    return showMsg('env-msg', 'error', res?.error || 'Import failed.');
  }
  showMsg('env-msg', 'success', `Imported ${res.imported} new, updated ${res.updated}, skipped ${res.skipped}.`);
  await loadSecrets();
  setTimeout(() => closeEnvModal(), 1600);
}

// ------------------------------------------------------------------
// Backup & Plaintext Export (#221)
// ------------------------------------------------------------------
function openBackupModal() {
  _populateVaultScopeSelect('backup-export-vault', { writableOnly: false });
  _populateVaultScopeSelect('backup-import-vault', { writableOnly: true });
  _populateVaultScopeSelect('export-data-vault', { writableOnly: false });
  onExportFormatChange(val('export-data-format') || 'json');
  hide('backup-export-msg');
  hide('backup-import-msg');
  hide('export-data-msg');
  show('backup-backdrop');
}

function closeBackupModal() { hide('backup-backdrop'); }

function onExportFormatChange(fmt) {
  document.getElementById('export-k8s-name-wrap')?.classList.toggle('hidden', fmt !== 'k8s-yaml');
}

let _relaySsoPollTimer = null;

function stopRelaySsoPoll() {
  if (_relaySsoPollTimer) {
    clearTimeout(_relaySsoPollTimer);
    _relaySsoPollTimer = null;
  }
}

async function openSecurityModal() {
  for (const id of ['security-password-msg', 'backup-recovery-msg', 'backup-passkey-msg', 'security-devices-msg', 'pair-auth-preview']) {
    hide(id);
  }
  show('security-backdrop');
  void loadSecurityStatus();
  void loadPersonalRecoveryStatus();
  void loadPasskeyStatus();
  void loadLocalDeviceStatus();
}

function closeSecurityModal() { hide('security-backdrop'); }

async function loadSecurityStatus() {
  const el = document.getElementById('sec-autolock-text');
  if (!el) return;
  const res = await api('GET', '/api/auth/security');
  if (res?.inactivity_minutes) {
    el.textContent = `Auto-lock triggers after ${res.inactivity_minutes} minute(s) of inactivity.`;
  }
}

async function lockSessionNow() {
  await api('POST', '/api/auth/lock', {});
  closeSecurityModal();
  hide('app');
  showLogin();
  showToast('Vault locked');
}

async function changeMasterPassword() {
  const current_password = document.getElementById('sec-cur-pw')?.value || '';
  const new_password = document.getElementById('sec-new-pw')?.value || '';
  const confirm = document.getElementById('sec-new-pw2')?.value || '';
  hide('security-password-msg');
  if (!current_password || !new_password) {
    return showMsg('security-password-msg', 'error', 'Enter your current and new master passwords.');
  }
  if (new_password.length < 6) {
    return showMsg('security-password-msg', 'error', 'New password must be at least 6 characters.');
  }
  if (new_password !== confirm) {
    return showMsg('security-password-msg', 'error', 'New passwords do not match.');
  }
  const res = await api('POST', '/api/auth/change-password', { current_password, new_password, confirm });
  if (!res?.success) return showMsg('security-password-msg', 'error', res?.error || 'Password change failed.');
  for (const id of ['sec-cur-pw', 'sec-new-pw', 'sec-new-pw2']) {
    const inp = document.getElementById(id);
    if (inp) inp.value = '';
  }
  showMsg('security-password-msg', 'success', res.message || 'Master password updated.');
  showToast('Master password changed');
}

async function loadLocalDeviceStatus() {
  const el = document.getElementById('sec-device-status');
  if (!el) return;
  const res = await api('GET', '/api/devices/status');
  if (!res) return;
  if (res.user_id) {
    const devPart = res.device_id ? ` · Device: ${res.device_name || 'device'} (${res.device_id})` : '';
    el.textContent = `Account: ${res.user_name || res.user_id} (${res.user_id})${devPart}`;
  } else {
    el.textContent = 'No team identity created yet. Generate a pairing code on a new device or create My ID first.';
  }
}

async function startDevicePairing() {
  hide('security-devices-msg');
  const box = document.getElementById('pair-start-output');
  const devName = val('pair-start-name');
  let res = await api('POST', '/api/devices/pair/start', { device_name: devName });
  if (res?.error && /already has identity/.test(res.error)) {
    const ok = await UI.confirm({
      title: 'Replace existing identity on this device?',
      message: `${res.error} Linking as a device of another account replaces this machine identity (a backup is saved).`,
      confirmLabel: 'Replace & Generate Code',
      danger: true,
    });
    if (!ok) return;
    res = await api('POST', '/api/devices/pair/start', { device_name: devName, force: true });
  }
  if (!res?.success) return showMsg('security-devices-msg', 'error', res?.error || 'Could not start pairing.');
  if (box) {
    box.className = 'alert alert-info';
    box.innerHTML = `<div><strong>Safety code:</strong> <code class="inline-code">${esc(res.safety_code)}</code></div><div style="margin-top:.35rem"><strong>Pairing code:</strong> <code class="inline-code" style="word-break:break-all">${esc(res.pairing_code)}</code></div>`;
    box.classList.remove('hidden');
  }
  await loadLocalDeviceStatus();
}

async function previewDevicePairing() {
  hide('security-devices-msg');
  const code = val('pair-auth-code');
  const box = document.getElementById('pair-auth-preview');
  if (!code) return showMsg('security-devices-msg', 'error', 'Paste a pairing code first.');
  const res = await api('POST', '/api/devices/pair/decode', { pairing_code: code });
  if (!res?.safety_code) return showMsg('security-devices-msg', 'error', res?.error || 'Invalid pairing code.');
  if (box) {
    box.textContent = `Device "${res.device_name}" (${res.device_id}) — verify Safety Code: ${res.safety_code}`;
    box.classList.remove('hidden');
  }
}

async function authorizeDevicePairing() {
  hide('security-devices-msg');
  const code = val('pair-auth-code');
  if (!code) return showMsg('security-devices-msg', 'error', 'Paste a pairing code first.');
  const dec = await api('POST', '/api/devices/pair/decode', { pairing_code: code });
  if (!dec?.safety_code) return showMsg('security-devices-msg', 'error', dec?.error || 'Invalid pairing code.');
  const ok = await UI.confirm({
    title: `Authorize device "${dec.device_name}"?`,
    message: `Confirm the safety code on your new device matches: ${dec.safety_code}`,
    confirmLabel: 'Authorize & Push Vaults',
  });
  if (!ok) return;
  const res = await api('POST', '/api/devices/pair/authorize', { pairing_code: code, all_vaults: true });
  if (!res?.success) return showMsg('security-devices-msg', 'error', res?.error || 'Could not authorize device.');
  showMsg('security-devices-msg', 'success', `Authorized ${res.device_name} across ${res.linked?.length || 0} vault(s).`);
  document.getElementById('pair-auth-code').value = '';
  hide('pair-auth-preview');
}

async function loadPasskeyStatus() {
  const statusEl = document.getElementById('passkey-status-msg');
  const listEl = document.getElementById('passkey-creds-list');
  if (!statusEl || !listEl) return;
  const res = await api('GET', '/api/auth/webauthn/status').catch(() => null);
  const creds = res?.credentials || [];
  statusEl.textContent = creds.length
    ? `${creds.length} passkey(s) registered for quick unlock.`
    : 'No passkeys registered yet. Requires http://localhost or HTTPS.';
  listEl.replaceChildren();
  for (const c of creds) {
    const row = UI.el('div', { style: 'display:flex;justify-content:space-between;align-items:center;padding:.35rem 0' });
    row.append(
      UI.el('span', { textContent: `${c.label} (${c.rp_id})` }),
      UI.button('Remove', 'btn-danger btn-xs', async () => {
        await api('DELETE', '/api/auth/webauthn/credentials/' + encodeURIComponent(c.id));
        await loadPasskeyStatus();
      })
    );
    listEl.append(row);
  }
}

async function registerPasskey() {
  hide('backup-passkey-msg');
  if (!globalThis.PublicKeyCredential) {
    return showMsg('backup-passkey-msg', 'error', 'WebAuthn Passkeys are not supported in this context.');
  }
  try {
    const opts = await api('POST', '/api/auth/webauthn/register/options', { label: 'Sinduk Passkey' });
    if (opts?.error) return showMsg('backup-passkey-msg', 'error', opts.error);
    const cred = await navigator.credentials.create({
      publicKey: {
        ...opts,
        challenge: b64uToBuf(opts.challenge),
        user: { ...opts.user, id: b64uToBuf(opts.user.id) },
        excludeCredentials: (opts.excludeCredentials || []).map((c) => ({ type: 'public-key', id: b64uToBuf(c.id) })),
      },
    });
    const spki = cred?.response?.getPublicKey?.();
    if (!cred?.response || !spki) {
      return showMsg('backup-passkey-msg', 'error', 'Browser did not return an ES256 SPKI public key.');
    }
    const verify = await api('POST', '/api/auth/webauthn/register/verify', {
      id: cred.id,
      challenge: opts.challenge,
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      authenticatorData: bufToB64u(cred.response.getAuthenticatorData()),
      publicKeySpki: bufToB64u(spki),
      label: 'Sinduk Passkey',
    });
    if (!verify?.success) return showMsg('backup-passkey-msg', 'error', verify?.error || 'Registration failed.');
    showMsg('backup-passkey-msg', 'success', 'Passkey registered for quick unlock.');
    await loadPasskeyStatus();
  } catch (e) {
    showMsg('backup-passkey-msg', 'error', e?.message || 'Passkey registration cancelled or failed.');
  }
}

async function shareSecretOnce() {
  if (!S.currentId) return;
  const syncCfg = await api('GET', '/api/sync/config');
  if (!syncCfg?.server_url || !syncCfg?.has_token) {
    closeViewModal();
    await openSyncModal();
    showMsg('sync-settings-msg', 'info', 'Add your sync server and access token to create ephemeral Share links.');
    return;
  }
  const form = await UI.openDialog((close) => {
    const ttl = UI.el(
      'select',
      { id: 'sendTtlSelect' },
      UI.el('option', { value: '3600', textContent: '1 hour' }),
      UI.el('option', { value: '86400', textContent: '24 hours' }),
      UI.el('option', { value: '604800', textContent: '7 days' })
    );
    ttl.value = '86400';
    const views = UI.el('input', { type: 'number', id: 'sendViewsInput', min: '1', max: '20', value: '1' });
    return [
      UI.el('h2', { textContent: 'Create ephemeral Send link' }),
      UI.el('p', { textContent: 'Encrypts locally and places the decryption key only in the URL #fragment.' }),
      UI.el('div', { className: 'field' }, UI.el('label', { htmlFor: 'sendTtlSelect', textContent: 'Expires after' }), ttl),
      UI.el('div', { className: 'field' }, UI.el('label', { htmlFor: 'sendViewsInput', textContent: 'Maximum views' }), views),
      UI.el(
        'div',
        { className: 'ui-dialog-actions' },
        UI.button('Cancel', 'btn-ghost', () => close(null)),
        UI.button('Create Send link', 'btn-primary', () => close({ ttl: Number(ttl.value), views: Number(views.value) || 1 }))
      ),
    ];
  });
  if (!form) return;
  const res = await api('POST', '/api/send', {
    secret_id: S.currentId,
    vault_name: S.currentVault || '',
    ttl_seconds: form.ttl,
    max_views: form.views,
  });
  if (res?.reason === 'no_config') {
    closeViewModal();
    await openSyncModal();
    showMsg('sync-settings-msg', 'info', 'Add your sync server and access token to create ephemeral Share links.');
    return;
  }
  if (!res?.url) return showMsg('view-msg', 'error', res?.error || 'Failed to create ephemeral Send link.');
  await UI.showOnce({
    title: 'Ephemeral Send link ready',
    message: 'The decryption key is in the #fragment and never stored on the relay. Send it privately.',
    value: res.url,
  });
}

async function loadPersonalRecoveryStatus() {
  const statusEl = document.getElementById('personal-recovery-status');
  const dlBtn = document.getElementById('backup-download-kit-btn');
  if (!statusEl) return;
  const res = await api('GET', '/api/recovery/personal');
  if (res?.configured) {
    const dt = res.created_at ? new Date(res.created_at * 1000).toLocaleDateString() : 'unknown date';
    statusEl.textContent = `Configured (key ID: ${res.key_id || 'local'} · created ${dt}).`;
  } else {
    statusEl.textContent = 'Not yet configured on this machine. Generate one now to prevent lockouts.';
  }
  if (dlBtn) dlBtn.classList.toggle('hidden', !S.pendingRecoveryKey);
}

async function rotatePersonalRecoveryKey() {
  hide('backup-recovery-msg');
  const res = await api('POST', '/api/recovery/personal');
  if (!res?.success || !res.recovery_key) {
    return showMsg('backup-recovery-msg', 'error', res?.error || 'Could not generate recovery key.');
  }
  S.pendingRecoveryKey = res.recovery_key;
  S.pendingRecoveryKeyId = res.key_id || '';
  renderEmergencyKitBanner();
  await loadPersonalRecoveryStatus();
  await UI.showOnce({
    title: 'Save your Personal Recovery Key',
    message: 'Store this key offline. It unwraps your local master key if you forget your password and will not be shown again.',
    value: res.recovery_key,
  });
}

async function doBackupExport() {
  const pw = val('backup-export-pw'), pw2 = val('backup-export-pw2');
  const vaultName = val('backup-export-vault') || '';
  if (pw.length < 6) return showMsg('backup-export-msg', 'error', 'Password must be at least 6 characters.');
  if (pw !== pw2) return showMsg('backup-export-msg', 'error', 'Passwords do not match.');
  hide('backup-export-msg');

  try {
    const resp = await fetch('/api/backup/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ password: pw, vault_name: vaultName }),
    });
    if (!resp.ok) {
      const err = await resp.json();
      return showMsg('backup-export-msg', 'error', err.error || 'Export failed.');
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const suffix = vaultName ? `_${vaultName.replace(/[^A-Za-z0-9._-]+/g, '-')}` : '';
    a.download = `sinduk${suffix}_backup_${new Date().toISOString().slice(0, 10)}.sinduk`;
    a.click();
    URL.revokeObjectURL(url);
    showMsg('backup-export-msg', 'success', 'Backup downloaded! Store it somewhere safe.');
  } catch (e) {
    showMsg('backup-export-msg', 'error', 'Export failed: ' + e.message);
  }
}

function onFileSelected(input) {
  if (input.files[0]) setBackupFile(input.files[0]);
}

function setBackupFile(file) {
  S.backupFile = file;
  document.getElementById('upload-zone-label').textContent = `${file.name}`;
}

async function doBackupImport() {
  if (!S.backupFile) return showMsg('backup-import-msg', 'error', 'Please select a backup file.');
  const pw = val('backup-import-pw');
  const vaultName = val('backup-import-vault') || '';
  if (!pw) return showMsg('backup-import-msg', 'error', 'Backup password is required.');
  const overwrite = document.getElementById('import-overwrite').checked;
  hide('backup-import-msg');

  const fd = new FormData();
  fd.append('file', S.backupFile);
  fd.append('password', pw);
  fd.append('overwrite', overwrite ? 'true' : 'false');
  if (vaultName) fd.append('vault_name', vaultName);

  try {
    const resp = await fetch('/api/backup/import', { method: 'POST', credentials: 'include', body: fd });
    const data = await resp.json();
    if (!resp.ok) return showMsg('backup-import-msg', 'error', data.error || 'Import failed.');
    showMsg('backup-import-msg', 'success',
      `Import done: ${data.imported} imported, ${data.skipped} skipped, ${data.errors} errors.`);
    await loadSecrets();
  } catch (e) {
    showMsg('backup-import-msg', 'error', 'Import failed: ' + e.message);
  }
}

async function doPlaintextExport() {
  const vaultName = val('export-data-vault') || '';
  const fmt = val('export-data-format') || 'json';
  const k8sName = val('export-k8s-name') || 'sinduk-secrets';
  hide('export-data-msg');

  const scopeLabel = vaultName || 'Personal Store';
  const confirmed = await UI.confirm({
    title: 'Export unencrypted secrets?',
    message: `You are about to download plaintext ${fmt.toUpperCase()} secrets from "${scopeLabel}". Anyone with this file can read your secrets.`,
    confirmLabel: 'Download Plaintext',
    danger: true,
  });
  if (!confirmed) return;

  try {
    const resp = await fetch('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ format: fmt, vault_name: vaultName, k8s_name: k8sName }),
    });
    if (!resp.ok) {
      const err = await resp.json();
      return showMsg('export-data-msg', 'error', err.error || 'Export failed.');
    }
    const extMap = { json: '.json', csv: '.csv', env: '.env', 'k8s-yaml': '-k8s.yaml', tfvars: '.tfvars' };
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const stem = vaultName ? vaultName.replace(/[^A-Za-z0-9._-]+/g, '-') : 'personal';
    a.download = `sinduk_${stem}${extMap[fmt] || '.txt'}`;
    a.click();
    URL.revokeObjectURL(url);
    showMsg('export-data-msg', 'success', 'Plaintext export downloaded. Handle this file securely.');
  } catch (e) {
    showMsg('export-data-msg', 'error', 'Export failed: ' + e.message);
  }
}

// ------------------------------------------------------------------
// Tab switcher
// ------------------------------------------------------------------
function switchTab(group, panel, btn) {
  btn.closest('.tabs').querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll(`[id^="${group}-panel-"]`).forEach(p => p.classList.remove('active'));
  document.getElementById(`${group}-panel-${panel}`).classList.add('active');
}

// ------------------------------------------------------------------
// Toast notifications
// ------------------------------------------------------------------
function showToast(msg, type = 'success') {
  let toast = document.getElementById('global-toast');
  if (!toast) {
    toast = document.createElement('div');
    toast.id = 'global-toast';
    document.body.appendChild(toast);
  }
  toast.textContent = msg;
  toast.className = `toast toast-${type} toast-show`;
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => toast.classList.remove('toast-show'), 2500);
}

// ------------------------------------------------------------------
// Vault Creation (Phase 3)
// ------------------------------------------------------------------
function openNewVaultModal() {
  for (const id of ['new-vault-name', 'new-vault-desc', 'new-project-name', 'new-project-desc', 'get-vault-name']) {
    const el = document.getElementById(id);
    if (el) el.value = '';
  }
  const envsEl = document.getElementById('new-project-envs');
  if (envsEl) envsEl.value = 'dev, staging, prod';
  show('new-vault-backdrop');
  pickVaultTab('create', document.getElementById('vault-tab-create'));
}

function pickVaultTab(panel, btn) {
  hide('new-vault-error');
  switchTab('vault', panel, btn);
  const labels = { get: 'Get vault', project: 'Create project', create: 'Create vault' };
  document.getElementById('new-vault-submit').textContent = labels[panel] || 'Create vault';
  const focusIds = { get: 'get-vault-name', project: 'new-project-name', create: 'new-vault-name' };
  document.getElementById(focusIds[panel] || 'new-vault-name').focus();
}

function submitNewVault() {
  if (document.getElementById('vault-panel-get')?.classList.contains('active')) return getSharedVault();
  if (document.getElementById('vault-panel-project')?.classList.contains('active')) return doCreateProject();
  return doCreateVault();
}

async function doCreateProject() {
  const name = val('new-project-name').toLowerCase();
  const envs = val('new-project-envs') || 'dev, staging, prod';
  const description = val('new-project-desc');
  if (!name) return showMsg('new-vault-error', 'error', 'Project name is required.');
  hide('new-vault-error');

  const res = await api('POST', '/api/projects', { name, envs, description });
  if (res?.reason === 'no_identity') {
    return askForIdentity('Create your identity first; project vaults are signed with it.');
  }
  if (res?.success) {
    closeNewVaultModal();
    await loadVaults();
    const first = res.vaults?.[0]?.name;
    if (first) await openVaultFolder(first);
    showToast(`Project '${name}' created (${res.vaults?.length || 0} envs)!`);
  } else {
    showMsg('new-vault-error', 'error', res?.error || 'Failed to create project.');
  }
}

function closeNewVaultModal() { hide('new-vault-backdrop'); }

async function askForIdentity(why) {
  closeNewVaultModal();
  await openIdentityModal();
  showMsg('identity-msg', 'info', why);
}

async function getSharedVault() {
  const name = val('get-vault-name').toLowerCase();
  if (!name) return showMsg('new-vault-error', 'error', 'Vault name is required.');
  if (S.vaults.some(v => v.name === name)) return showMsg('new-vault-error', 'error', 'This vault is already on this computer.');
  hide('new-vault-error');
  const identity = await api('GET', '/api/identity');
  if (!identity?.sinduk_id) return askForIdentity('Create your identity, then send the ID to a vault admin so they can add you.');

  const res = await api('POST', `/api/vaults/${encodeURIComponent(name)}/sync/pull`);
  if (res?.reason === 'no_config') {
    closeNewVaultModal();
    return handleSyncFailure('Get vault', res);
  }
  if (res?.reason === 'not_found') {
    return showMsg('new-vault-error', 'error', 'There is no vault with this name, or you have no access to it. Check the exact name, or ask your org admin to give you access.');
  }
  if (!res?.success) return showMsg('new-vault-error', 'error', res?.error || 'The server did not respond.');
  closeNewVaultModal();
  await loadVaults();
  await openVaultFolder(name);
  showToast(`Got ${name}`);
}

async function doCreateVault() {
  const name = val('new-vault-name').toLowerCase();
  const description = val('new-vault-desc');
  if (!name) return showMsg('new-vault-error', 'error', 'Vault name is required.');
  hide('new-vault-error');

  const res = await api('POST', '/api/vaults', { name, description });
  if (res?.reason === 'no_identity') {
    return askForIdentity('Create your identity first; vault changes are signed with it.');
  }
  if (res?.success) {
    closeNewVaultModal();
    await loadVaults();
    await openVaultFolder(name);
    showToast(`Vault '${name}' created!`);
  } else {
    showMsg('new-vault-error', 'error', res?.error || 'Failed to create vault.');
  }
}

// ------------------------------------------------------------------
// Team Management (Phase 3)
// ------------------------------------------------------------------
async function openTeamModal() {
  if (!S.currentVault) return;
  document.getElementById('team-modal-title').textContent = `Team: ${S.currentVault}`;
  hide('add-member-form');
  hide('team-msg');
  show('team-backdrop');
  await loadTeamDetails();
  await loadVaultInbox();
}

const VAULT_ROLES = [['viewer', 'Viewer'], ['editor', 'Editor'], ['admin', 'Admin']];

function relayRequestRow(r, members) {
  const key = esc(`${r.kind}:${r.id}`);
  const options = (items, selected) => items.map(([v, label]) =>
    `<option value="${esc(v)}"${v === selected ? ' selected' : ''}>${esc(label)}</option>`).join('');
  const removing = r.action === 'remove_member';
  const picker = removing
    ? options([['', 'Choose the member'], ...members.map(m => [m.user_id, m.name])], r.user_id)
    : options(VAULT_ROLES, r.role);
  const detail = removing
    ? 'Removing a member also changes the vault key.'
    : `Safety code: <code class="inline-code">${esc(r.safety_code)}</code>`;
  return `
    <div class="member-row relay-request">
      <div>
        <div><strong>${r.kind === 'join' ? 'Wants to join' : removing ? 'Remove' : 'Add'}</strong> · ${esc(r.name)}</div>
        <div class="relay-request-detail">${r.problems.length ? `Don't approve: ${esc(r.problems.join('; '))}.` : detail}</div>
        ${r.account && !r.problems.length ? `<div class="relay-request-detail">Relay account: ${esc(r.account)}. This doesn't replace the safety code.</div>` : ''}
      </div>
      <div class="relay-request-actions">
        ${r.problems.length ? '' : `
        <select aria-label="${removing ? 'Member to remove' : 'Vault role'}" data-relay-pick="${key}">${picker}</select>
        <button class="btn btn-primary btn-sm" data-click="approveRelayReq($id)" data-id="${key}">Approve &amp; Sign</button>`}
        <button class="btn btn-danger btn-sm" data-click="rejectRelayReq($id)" data-id="${key}">Reject</button>
      </div>
    </div>`;
}

/** Requests waiting on the relay. Loaded after the local ones, as the relay may be slow or away. */
async function loadRelayRequests() {
  const list = document.getElementById('team-relay-list');
  const vault = S.currentVault;
  const res = await api('GET', `/api/vaults/${encodeURIComponent(vault)}/relay-requests`);
  if (vault !== S.currentVault) return;
  S.relayRequests = res?.requests || [];
  list.innerHTML = res?.note
    ? `<div class="relay-request-detail">Requests from the relay: ${esc(res.note)}</div>`
    : S.relayRequests.map(r => relayRequestRow(r, res.members)).join('');
  if (S.relayRequests.length && !S.localInboxCount) document.getElementById('team-inbox-list').innerHTML = '';
}

async function resolveRelayReq(key, verb, body) {
  hide('team-msg');
  const [kind, id] = key.split(':');
  const res = await api('POST', `/api/vaults/${encodeURIComponent(S.currentVault)}/relay-requests/${kind}/${encodeURIComponent(id)}/${verb}`, body);
  await loadTeamDetails();
  await loadVaultInbox();
  await refreshInboxBadge();
  if (res?.error || !res) showMsg('team-msg', 'error', res?.error || 'The request could not be completed.');
  return Boolean(res && !res.error);
}

async function approveRelayReq(key) {
  const req = S.relayRequests.find(r => `${r.kind}:${r.id}` === key);
  const pick = document.querySelector(`[data-relay-pick="${CSS.escape(key)}"]`);
  if (!req || !pick) return;
  const removing = req.action === 'remove_member';
  if (removing && !pick.value) return showMsg('team-msg', 'error', 'Choose which member to remove.');
  const chosen = pick.selectedOptions[0].textContent;
  const confirmed = await UI.confirm(removing ? {
    title: `Remove ${chosen}?`,
    message: `They lose access to ${S.currentVault}, and the vault key changes. Replace any secrets they have seen.`,
    confirmLabel: 'Remove and sign',
    danger: true,
  } : {
    title: `Add ${req.name} as ${chosen.toLowerCase()}?`,
    message: `Ask ${req.name} for their safety code in person or on a call. Continue only if it is exactly:\n\n${req.safety_code}`,
    confirmLabel: 'The codes match',
  });
  if (!confirmed) return;
  const body = removing ? { member_id: pick.value } : { fingerprint: req.fingerprint, role: pick.value };
  if (await resolveRelayReq(key, 'approve', body)) showToast(removing ? `Removed ${chosen}` : `Added ${req.name}`);
}

async function rejectRelayReq(key) {
  await resolveRelayReq(key, 'reject');
}

async function loadVaultInbox() {
  const list = document.getElementById('team-inbox-list');
  if (!list || !S.currentVault) return;
  try {
    const res = await api('GET', `/api/vaults/${encodeURIComponent(S.currentVault)}/inbox?status=pending`);
    const reqs = res?.requests || [];
    S.localInboxCount = reqs.length;
    if (!reqs.length) {
      list.innerHTML = '<div class="muted" style="font-size:.85rem;padding:.5rem 0;">No pending requests in inbox.</div>';
      return await loadRelayRequests();
    }
    list.innerHTML = reqs.map(r => `
      <div class="member-row" style="display:flex;justify-content:space-between;align-items:center;gap:.5rem;padding:.6rem 0;border-bottom:1px solid var(--border);">
        <div>
          <div><strong>${esc(r.action)}</strong> · ${esc(r.subject_name)} (<code class="inline-code">${esc(r.subject_user_id)}</code>)</div>
          <div style="font-size:.78rem;color:var(--muted);">Role: ${esc(r.role)}${r.safety_code ? ` · Safety code: <code class="inline-code">${esc(r.safety_code)}</code>` : ''}</div>
        </div>
        <div style="display:flex;gap:.4rem;">
          <button class="btn btn-primary btn-sm" data-click="approveInboxReq($id)" data-id="${esc(r.id)}">Approve &amp; Sign</button>
          <button class="btn btn-danger btn-sm" data-click="rejectInboxReq($id)" data-id="${esc(r.id)}">Reject</button>
        </div>
      </div>`).join('');
    await loadRelayRequests();
  } catch (e) {
    list.innerHTML = `<div class="alert alert-error">${esc(e.message)}</div>`;
  }
}

async function approveInboxReq(reqId) {
  hide('team-msg');
  const res = await api('POST', `/api/vaults/${encodeURIComponent(S.currentVault)}/inbox/${encodeURIComponent(reqId)}/approve`);
  if (res?.error) showMsg('team-msg', 'error', res.error);
  await loadTeamDetails();
  await loadVaultInbox();
  await refreshInboxBadge();
}

async function rejectInboxReq(reqId) {
  hide('team-msg');
  const res = await api('POST', `/api/vaults/${encodeURIComponent(S.currentVault)}/inbox/${encodeURIComponent(reqId)}/reject`);
  if (res?.error) showMsg('team-msg', 'error', res.error);
  await loadVaultInbox();
  await refreshInboxBadge();
}

function closeTeamModal() { hide('team-backdrop'); }

function toggleAddMemberForm() {
  const form = document.getElementById('add-member-form');
  const isHidden = form.classList.contains('hidden');
  form.classList.toggle('hidden', !isHidden);
  if (isHidden) {
    document.getElementById('new-member-id').value = '';
    document.getElementById('new-member-name').value = '';
    document.getElementById('new-member-role').value = 'viewer';
    hide('add-member-error');
    document.getElementById('new-member-id').focus();
  }
}

async function loadTeamDetails() {
  // Load identity info
  const idRes = await api('GET', `/api/vaults/${encodeURIComponent(S.currentVault)}/identity`);
  if (idRes && !idRes.error) {
    S.myIdentity = idRes;
    document.getElementById('my-identity-name').textContent = idRes.user_name || '—';
    document.getElementById('my-identity-id').textContent = idRes.user_id || '—';
    const roleBadge = document.getElementById('my-vault-role');
    if (roleBadge) roleBadge.textContent = idRes.role || '—';
  }

  // Load members
  const res = await api('GET', `/api/vaults/${encodeURIComponent(S.currentVault)}/members`);
  const members = res?.members || [];
  S.members = members;

  const isAdmin = S.myIdentity?.role === 'admin';
  const addBtn = document.getElementById('add-member-toggle-btn');
  if (addBtn) addBtn.style.display = isAdmin ? 'inline-flex' : 'none';
  document.getElementById('add-machine-btn')?.classList.toggle('hidden', !isAdmin);
  document.getElementById('team-rotate-key-btn')?.classList.toggle('hidden', !isAdmin);
  const recBanner = document.getElementById('team-recovery-banner');
  if (recBanner) recBanner.classList.toggle('hidden', !(isAdmin && res?.needs_recovery));

  renderTeamMembers(members);
  await loadVaultDevices();
  await loadVaultSyncStatus();
}

async function loadVaultDevices() {
  const listEl = document.getElementById('team-devices-list');
  if (!listEl || !S.currentVault) return;
  const res = await api('GET', `/api/vaults/${encodeURIComponent(S.currentVault)}/devices`);
  const devices = res?.devices || [];
  const isAdmin = S.myIdentity?.role === 'admin';
  if (!devices.length) {
    listEl.innerHTML = '<div class="muted" style="font-size:.85rem;padding:.35rem 0;">Only root device keys in this vault.</div>';
    return;
  }
  listEl.innerHTML = devices.map(d => {
    const revBtn = isAdmin && d.status === 'active'
      ? `<button type="button" class="btn btn-danger btn-xs" data-click="revokeVaultDevice($id)" data-id="${esc(d.device_id)}">Revoke</button>`
      : `<span class="badge badge-vault">${esc(d.status)}</span>`;
    return `
      <div class="team-member-card">
        <div class="member-info">
          <div class="member-name">${esc(d.device_name || d.device_id)}</div>
          <div class="member-id"><code class="inline-code">${esc(d.device_id)}</code> · Owner: <code class="inline-code">${esc(d.user_id)}</code></div>
        </div>
        <div class="member-actions">${revBtn}</div>
      </div>`;
  }).join('');
}

async function revokeVaultDevice(deviceId) {
  if (!S.currentVault || !deviceId) return;
  const ok = await UI.confirm({
    title: `Revoke device ${deviceId}?`,
    message: 'Removes this device from the vault and rotates the vault key immediately.',
    confirmLabel: 'Revoke & Rotate Key',
    danger: true,
  });
  if (!ok) return;
  hide('team-msg');
  const res = await api('POST', `/api/vaults/${encodeURIComponent(S.currentVault)}/devices/${encodeURIComponent(deviceId)}/revoke`, {});
  if (!res?.success) return showMsg('team-msg', 'error', res?.error || 'Could not revoke device.');
  showToast('Device revoked and vault key rotated');
  await loadVaultDevices();
  await loadSecrets();
}

async function createMachineIdentityPrompt() {
  if (!S.currentVault) return;
  const form = await UI.openDialog((close) => {
    const nameInput = UI.el('input', { type: 'text', id: 'machineNameInput', placeholder: 'e.g. ci-prod' });
    const roleSel = UI.el(
      'select',
      { id: 'machineRoleSelect' },
      UI.el('option', { value: 'viewer', textContent: 'Viewer (Read-only CI)' }),
      UI.el('option', { value: 'editor', textContent: 'Editor (Can write secrets)' })
    );
    return [
      UI.el('h2', { textContent: `Create CI Machine Identity for ${S.currentVault}` }),
      UI.el('p', { textContent: 'Generates a non-interactive SINDUK_IDENTITY secret scoped to this vault.' }),
      UI.el('div', { className: 'field' }, UI.el('label', { htmlFor: 'machineNameInput', textContent: 'Machine name' }), nameInput),
      UI.el('div', { className: 'field' }, UI.el('label', { htmlFor: 'machineRoleSelect', textContent: 'Vault role' }), roleSel),
      UI.el(
        'div',
        { className: 'ui-dialog-actions' },
        UI.button('Cancel', 'btn-ghost', () => close(null)),
        UI.button('Create Machine Identity', 'btn-primary', () => {
          const n = nameInput.value.trim();
          if (n) close({ name: n, role: roleSel.value });
        })
      ),
    ];
  });
  if (!form) return;
  hide('team-msg');
  const res = await api('POST', `/api/vaults/${encodeURIComponent(S.currentVault)}/identity/machine`, {
    machine_name: form.name,
    role: form.role,
  });
  if (!res?.success || !res.SINDUK_IDENTITY) {
    return showMsg('team-msg', 'error', res?.error || 'Could not create machine identity.');
  }
  await loadTeamDetails();
  await UI.showOnce({
    title: `SINDUK_IDENTITY for ${form.name}`,
    message: 'Save this secret in your CI provider now. It grants cryptographic access to this vault and will not be shown again.',
    value: res.SINDUK_IDENTITY,
  });
}

async function rotateCurrentVaultKey() {
  if (!S.currentVault) return;
  const vault = S.currentVault;
  const confirmed = await UI.confirm({
    title: `Rotate key for ${vault}?`,
    message: 'Generates a fresh ChaCha20-Poly1305 vault key, re-encrypts every secret, and updates member key wraps.',
    confirmLabel: 'Rotate Vault Key',
  });
  if (!confirmed) return;
  hide('team-msg');
  const res = await api('POST', `/api/vaults/${encodeURIComponent(vault)}/rotate-key`, {});
  if (!res?.success) return showMsg('team-msg', 'error', res?.error || 'Failed to rotate vault key.');
  const epoch = res?.details?.key_epoch ?? '?';
  showMsg('team-msg', 'success', `Rotated vault key to epoch ${epoch}.`);
  showToast(`Vault key rotated (epoch ${epoch})`);
  await loadTeamDetails();
  await loadSecrets();
}

async function createVaultRecoveryKey() {
  if (!S.currentVault) return;
  hide('team-msg');
  const res = await api('POST', `/api/vaults/${encodeURIComponent(S.currentVault)}/recovery-key`);
  if (!res?.success || !res.recovery_key) {
    return showMsg('team-msg', 'error', res?.error || 'Failed to create recovery key.');
  }
  await loadTeamDetails();
  await UI.showOnce({
    title: `Recovery key for ${S.currentVault}`,
    message: 'Store this offline recovery key somewhere safe. It grants admin recovery access via "sinduk recovery restore" and cannot be shown again.',
    value: `SINDUK_RECOVERY_KEY=${res.recovery_key}`,
  });
}

function _renderMemberRoleOptions(currentRole) {
  const roles = [
    { value: 'viewer', label: 'Viewer' },
    { value: 'editor', label: 'Editor' },
    { value: 'admin', label: 'Admin' },
  ];
  return roles
    .map(r => {
      const isSelected = r.value === currentRole ? ' selected' : '';
      return `<option value="${r.value}"${isSelected}>${r.label}</option>`;
    })
    .join('');
}

function renderTeamMembers(members) {
  const listEl = document.getElementById('team-members-list');
  if (!listEl) return;
  const isAdmin = S.myIdentity?.role === 'admin';

  if (!members.length) {
    listEl.innerHTML = '<div class="empty-state"><p>No members found.</p></div>';
    return;
  }

  listEl.innerHTML = members.map(m => {
    const isSelf = m.user_id === S.myIdentity?.user_id;
    const dateStr = m.added_at ? new Date(m.added_at * 1000).toLocaleDateString() : '';
    const actionsHtml = isAdmin && !isSelf
      ? `<select class="member-role-select" data-change="doChangeMemberRole($id, this.value)" data-id="${esc(m.user_id)}">${_renderMemberRoleOptions(m.role)}</select>
         <button class="btn btn-danger btn-xs" data-click="doRemoveMember($id)" data-id="${esc(m.user_id)}">Remove</button>`
      : `<span class="badge badge-vault">${esc(m.role)}</span>`;

    return `
      <div class="team-member-card">
        <div class="member-info">
          <div class="member-name">${esc(m.user_name)} ${isSelf ? '<span class="tag-you">(You)</span>' : ''}</div>
          <div class="member-id">ID: <code class="inline-code">${esc(m.user_id)}</code> · Added ${dateStr}</div>
        </div>
        <div class="member-actions">
          ${actionsHtml}
        </div>
      </div>
    `;
  }).join('');
}

async function doAddMember() {
  const sindukId = val('new-member-id');
  const userName = val('new-member-name');
  const role = document.getElementById('new-member-role').value;

  if (!sindukId) return showMsg('add-member-error', 'error', 'Sinduk ID is required.');
  hide('add-member-error');

  const res = await api('POST', `/api/vaults/${encodeURIComponent(S.currentVault)}/members`, {
    sinduk_id: sindukId,
    user_name: userName,
    role: role,
  });

  if (res?.success) {
    toggleAddMemberForm();
    await loadTeamDetails();
    showToast(`${res.message}`);
  } else {
    showMsg('add-member-error', 'error', res?.error || 'Failed to add member.');
  }
}

async function doChangeMemberRole(userId, newRole) {
  const res = await api('PUT', `/api/vaults/${encodeURIComponent(S.currentVault)}/members/${encodeURIComponent(userId)}/role`, { role: newRole });
  if (res?.success) {
    showToast(`Role updated to ${newRole}`);
    await loadTeamDetails();
  } else {
    showMsg('team-msg', 'error', res?.error || 'Failed to update role.');
    await loadTeamDetails();
  }
}

async function doRemoveMember(userId) {
  const member = S.members.find(m => m.user_id === userId);
  const confirmed = await UI.confirm({
    title: `Remove ${member?.user_name || userId}?`,
    message: 'The vault key is rotated, so they cannot read anything written from now on. '
      + 'They may still have copies of secrets they already saw, so change those at their source.',
    confirmLabel: 'Remove and rotate key',
    danger: true,
  });
  if (!confirmed) return;
  const res = await api('DELETE', `/api/vaults/${encodeURIComponent(S.currentVault)}/members/${encodeURIComponent(userId)}`);
  if (res?.success) {
    showToast('Member removed');
    await loadTeamDetails();
  } else {
    showMsg('team-msg', 'error', res?.error || 'Failed to remove member.');
  }
}

/** Remove this computer's copy. Asks for the name when the vault has content nobody else has. */
async function removeVault(name) {
  const url = `/api/vaults/${encodeURIComponent(name)}`;
  const shared = await UI.confirm({
    title: `Remove “${name}” from this computer?`,
    message: 'Copies on the sync server and on other members\u2019 computers are not affected.',
    confirmLabel: 'Remove',
    danger: true,
  });
  if (!shared) return;
  let res = await api('DELETE', url);
  if (res?.sync_state) {
    const lost = res.sync_state === 'never'
      ? 'This vault was never synced, so this is the only copy. All its secrets will be lost for good.'
      : 'It has changes that were never synced. They will be lost. To keep them, cancel and sync the vault first.';
    const confirmed = await UI.confirm({
      title: 'Some of this exists only here', message: lost, confirmLabel: 'Remove anyway', danger: true, typeToConfirm: name,
    });
    if (!confirmed) return;
    res = await api('DELETE', `${url}?lose_unsynced=1`);
  }
  if (!res?.success) return UI.notify('Not removed', res?.error || 'The vault could not be removed.');
  closeTeamModal();
  S.currentVault = '';
  S.view = 'folders';
  await loadVaults();
  await loadSecrets();
  showToast(`${name} removed from this computer`);
}

function removeCurrentVault() {
  return S.currentVault ? removeVault(S.currentVault) : undefined;
}

// ------------------------------------------------------------------
// Audit Log (Phase 3)
// ------------------------------------------------------------------
async function openAuditModal() {
  if (!S.currentVault) return;
  document.getElementById('audit-modal-title').textContent = `Audit Log: ${S.currentVault}`;
  show('audit-backdrop');
  await loadAuditLog();
}

function closeAuditModal() { hide('audit-backdrop'); }

async function loadAuditLog() {
  const container = document.getElementById('audit-log-container');
  container.innerHTML = '<div class="empty-state"><p>Loading audit log…</p></div>';

  const res = await api('GET', `/api/vaults/${encodeURIComponent(S.currentVault)}/audit?limit=50`);
  const entries = res?.entries || [];

  if (!entries.length) {
    container.innerHTML = '<div class="empty-state"><p>No audit entries for this vault yet.</p></div>';
    return;
  }

  container.innerHTML = `
    <table class="audit-table">
      <thead>
        <tr>
          <th>Time</th>
          <th>User</th>
          <th>Action</th>
          <th>Details</th>
        </tr>
      </thead>
      <tbody>
        ${entries.map(e => `
          <tr>
            <td class="audit-time">${esc(e.timestamp_formatted || '')}</td>
            <td><code class="inline-code">${esc(e.user_id || 'unknown')}</code></td>
            <td><span class="audit-action-tag audit-action-${esc(e.action)}">${esc(e.action)}</span></td>
            <td class="audit-details">${esc(e.details || '')}</td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}

// ------------------------------------------------------------------
// Sync Server Management & 1-Click Sync
// ------------------------------------------------------------------
async function openSyncModal() {
  hide('sync-settings-msg');
  hide('sync-sso-box');
  stopRelaySsoPoll();
  show('sync-backdrop');
  await loadSyncSettings();
}

function closeSyncModal() {
  stopRelaySsoPoll();
  hide('sync-backdrop');
  return renderSetupGuide();
}

async function refreshSyncStatusPill() {
  const pill = document.getElementById('topbar-sync-pill');
  if (!pill) return null;
  const res = await api('GET', '/api/sync/config');
  if (!res) {
    pill.className = 'relay-status-pill hidden';
    return null;
  }
  if (res.connected) {
    pill.className = 'relay-status-pill is-ok';
    pill.textContent = 'Relay Connected';
    pill.title = `Connected to ${res.server_url}`;
  } else if (res.server_url) {
    pill.className = 'relay-status-pill is-warn';
    pill.textContent = res.token_valid === false ? 'Token Invalid' : 'Relay Issue';
    pill.title = res.error || `Cannot verify ${res.server_url}`;
  } else {
    pill.className = 'relay-status-pill';
    pill.textContent = 'Local Only';
    pill.title = 'No sync relay configured';
  }
  return res;
}

async function loadSyncSettings() {
  const ind = document.getElementById('sync-server-status-indicator');
  const banner = document.getElementById('sync-server-status-banner');
  if (ind) ind.textContent = 'Checking connection…';

  const res = await refreshSyncStatusPill();
  if (res) {
    document.getElementById('sync-server-url').value = res.server_url || '';
    document.getElementById('sync-server-token').value = '';
    document.getElementById('sync-server-token').placeholder = res.has_token
      ? `Configured (${res.token_masked}) — leave empty to keep`
      : 'sinduk_tok_...';
    document.getElementById('sync-logout-btn')?.classList.toggle('hidden', !res.has_token);

    if (res.connected) {
      if (banner) banner.className = 'alert alert-success';
      if (ind) ind.textContent = `Connected to sync server (${res.server_url})`;
    } else if (res.server_url) {
      if (banner) banner.className = 'alert alert-warning';
      if (ind) ind.textContent = res.error || `Configured but server unreachable (${res.server_url})`;
    } else {
      if (banner) banner.className = 'alert alert-info';
      if (ind) ind.textContent = 'No sync server configured yet.';
    }
  }
}

async function saveSyncSettings() {
  const server_url = val('sync-server-url');
  const token = val('sync-server-token');
  hide('sync-settings-msg');

  const res = await api('POST', '/api/sync/config', { server_url, token: token || undefined });
  if (res?.success) {
    showToast('Sync server settings saved!');
    await loadSyncSettings();
    await loadVaults();
    setTimeout(closeSyncModal, 800);
  } else {
    showMsg('sync-settings-msg', 'error', res?.error || 'Failed to save settings.');
  }
}

async function doRelayPasswordLogin() {
  const server_url = val('sync-server-url');
  const identifier = val('sync-login-ident');
  const password = document.getElementById('sync-login-pw')?.value || '';
  hide('sync-settings-msg');
  if (!server_url) return showMsg('sync-settings-msg', 'error', 'Enter your Sync Server URL first.');
  if (!identifier || !password) return showMsg('sync-settings-msg', 'error', 'Email/username and relay password are required.');
  const res = await api('POST', '/api/sync/login', { server_url, identifier, password });
  if (!res?.success) return showMsg('sync-settings-msg', 'error', res?.error || 'Relay sign-in failed.');
  document.getElementById('sync-login-pw').value = '';
  showToast('Signed in to Relay');
  await loadSyncSettings();
  await loadVaults();
}

async function startRelaySsoDeviceLogin() {
  const server_url = val('sync-server-url');
  const ssoBox = document.getElementById('sync-sso-box');
  hide('sync-settings-msg');
  stopRelaySsoPoll();
  if (!server_url) return showMsg('sync-settings-msg', 'error', 'Enter your Sync Server URL first.');
  const res = await api('POST', '/api/sync/sso/device/start', { server_url });
  if (!res?.device_code || !res?.user_code) {
    return showMsg('sync-settings-msg', 'error', res?.error || 'Could not start Relay SSO login.');
  }
  const verifyUrl = res.verification_uri_complete || res.verification_uri || '';
  if (ssoBox) {
    const safeLink = /^https?:\/\//i.test(verifyUrl)
      ? `<a href="${esc(verifyUrl)}" target="_blank" rel="noopener" style="color:var(--accent)">${esc(res.verification_uri || verifyUrl)}</a>`
      : esc(res.verification_uri || verifyUrl);
    ssoBox.innerHTML = `Open ${safeLink} and enter code <code class="inline-code">${esc(res.user_code)}</code>. Waiting for approval…`;
    ssoBox.classList.remove('hidden');
  }
  const intervalMs = Math.max(1500, Number(res.interval || 2) * 1000);
  const poll = async () => {
    if (document.getElementById('sync-backdrop')?.classList.contains('hidden')) return;
    const pRes = await api('POST', '/api/sync/sso/device/poll', { server_url, device_code: res.device_code });
    if (pRes?.status === 'complete') {
      stopRelaySsoPoll();
      if (ssoBox) ssoBox.classList.add('hidden');
      showToast('Signed in to Relay via SSO');
      await loadSyncSettings();
      await loadVaults();
      return;
    }
    if (pRes?.status === 'pending') {
      _relaySsoPollTimer = setTimeout(() => { void poll(); }, intervalMs);
      return;
    }
    stopRelaySsoPoll();
    if (ssoBox) ssoBox.classList.add('hidden');
    showMsg('sync-settings-msg', 'error', pRes?.error || 'SSO sign-in failed.');
  };
  _relaySsoPollTimer = setTimeout(() => { void poll(); }, intervalMs);
}

async function doRelayLogout() {
  hide('sync-settings-msg');
  stopRelaySsoPoll();
  await api('POST', '/api/sync/logout', {});
  showToast('Signed out from Relay');
  await loadSyncSettings();
}

async function loadVaultSyncStatus() {
  const statusEl = document.getElementById('team-sync-status-text');
  if (!statusEl || !S.currentVault) return;
  statusEl.textContent = 'Status: Checking…';

  const res = await api('GET', `/api/vaults/${encodeURIComponent(S.currentVault)}/sync/status`);
  if (!res) {
    statusEl.textContent = 'Status: Offline / Local only';
    return;
  }
  const local = res.local || {};
  const server = res.server;

  if (server?.error) {
    statusEl.textContent = `Server: ${server.error}`;
  } else if (server && server.version) {
    const pushedStr = local.last_push_at ? ` (last pushed seq ${local.last_push_version || '?'})` : '';
    statusEl.textContent = `Relay bundle: seq ${server.version}${pushedStr}`;
  } else if (local.last_push_at) {
    const pDate = new Date(local.last_push_at * 1000).toLocaleString();
    statusEl.textContent = `Last pushed: ${pDate} (v${local.last_push_version || 1})`;
  } else {
    statusEl.textContent = 'Not yet synced to server.';
  }
}

/** Report a failed push, pull or sync; without a server, open the settings instead. */
async function handleSyncFailure(what, res) {
  if (res?.reason === 'no_config') {
    await openSyncModal();
    showMsg('sync-settings-msg', 'info', 'Add your sync server and access token to sync this vault.');
    return;
  }
  await UI.notify(`${what} failed`, res?.error || 'The server did not respond.');
}

async function runVaultSync(what, action, describe) {
  if (!S.currentVault) return;
  const vault = S.currentVault;
  showToast(`${what} ${vault}…`);
  const res = await api('POST', `/api/vaults/${encodeURIComponent(vault)}/sync${action}`);
  if (!res?.success) return handleSyncFailure(what, res);
  showToast(describe(res.result || {}));
  await loadVaults();
  await loadSecrets();
  await loadVaultSyncStatus();
}

function doVaultPush() {
  return runVaultSync('Push', '/push', r => (r.updated ? `Pushed (version ${r.version})` : 'Already up to date'));
}

function doVaultPull() {
  return runVaultSync('Pull', '/pull', r => (r.up_to_date ? 'Already up to date' : `Pulled ${r.records} secrets`));
}

function triggerVaultSync() {
  return runVaultSync('Sync', '', r => {
    if (r.pulled && r.pushed) return 'Synced: got new changes and sent yours';
    if (r.pulled) return 'Synced: got new changes';
    if (r.pushed) return 'Synced: sent your changes';
    return 'Already up to date';
  });
}

// ------------------------------------------------------------------
// My identity: what a vault admin needs to add this person
// ------------------------------------------------------------------
async function openIdentityModal() {
  hide('identity-msg');
  show('identity-backdrop');
  renderIdentity(await api('GET', '/api/identity'));
}

function closeIdentityModal() {
  hide('identity-backdrop');
  return renderSetupGuide();
}

function renderIdentity(identity) {
  const ready = Boolean(identity?.sinduk_id);
  document.getElementById('identity-ready').classList.toggle('hidden', !ready);
  document.getElementById('identity-create').classList.toggle('hidden', ready);
  document.getElementById('identity-create-btn').classList.toggle('hidden', ready);
  document.getElementById('identity-new-name').value = identity?.user_name || '';
  if (!ready) return;
  document.getElementById('identity-name').textContent = identity.user_name;
  document.getElementById('identity-sinduk-id').value = identity.sinduk_id;
  document.getElementById('identity-safety-code').textContent = identity.safety_code;
}

async function createIdentity() {
  const user_name = val('identity-new-name');
  if (!user_name) return showMsg('identity-msg', 'error', 'Enter your name.');
  const res = await api('POST', '/api/identity', { user_name });
  if (res?.sinduk_id) { hide('identity-msg'); renderIdentity(res); }
  else showMsg('identity-msg', 'error', res?.error || 'Could not create your identity.');
}

async function copySindukId() {
  const field = document.getElementById('identity-sinduk-id');
  if (await UI.copy(field.value)) showToast('Sinduk ID copied');
  else field.select();
}

// ------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------
async function api(method, url, body) {
  try {
    const opts = { method, credentials: 'include', headers: {} };
    if (body) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
    const r = await fetch(url, opts);
    if (r.status === 401) { showLogin(); return null; }
    return await r.json();
  } catch (e) {
    console.error('API error', url, e);
    return null;
  }
}

function val(id) { return document.getElementById(id)?.value?.trim() || ''; }
function show(id) { document.getElementById(id)?.classList.remove('hidden'); }
function hide(id) { document.getElementById(id)?.classList.add('hidden'); }

function showMsg(id, type, text) {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = `alert alert-${type}`;
  el.textContent = text;
  el.classList.remove('hidden');
}

// ------------------------------------------------------------------
// Environment Tools (Diff, Clone, .env.example Template — Phase W2)
// ------------------------------------------------------------------
function _populateEnvToolSelects(defaultVaultA = '', defaultVaultB = '') {
  const vaultOpts = S.vaults.map(v => `<option value="${esc(v.name)}">${esc(v.name)}</option>`).join('');
  for (const id of ['env-diff-a', 'env-diff-b', 'env-clone-from', 'env-clone-to']) {
    const el = document.getElementById(id);
    if (el) el.innerHTML = vaultOpts || '<option value="">No team vaults</option>';
  }
  const tplEl = document.getElementById('env-tpl-vault');
  if (tplEl) {
    tplEl.innerHTML = '<option value="">Personal Store</option>' + vaultOpts;
    if (S.currentVault) tplEl.value = S.currentVault;
  }
  const setIfPresent = (id, valName) => {
    const el = document.getElementById(id);
    if (el && valName && S.vaults.some(v => v.name === valName)) el.value = valName;
  };
  setIfPresent('env-diff-a', defaultVaultA || S.currentVault);
  setIfPresent('env-diff-b', defaultVaultB || S.vaults.find(v => v.name !== (defaultVaultA || S.currentVault))?.name || '');
  setIfPresent('env-clone-from', defaultVaultA || S.currentVault);
  setIfPresent('env-clone-to', defaultVaultB || S.vaults.find(v => v.name !== (defaultVaultA || S.currentVault))?.name || '');
}

function openEnvToolsModalForProject(projectName) {
  const envs = S.vaults
    .filter(v => v.name.startsWith(`${projectName}/`))
    .map(v => v.name)
    .sort((a, b) => a.localeCompare(b));
  return openEnvToolsModal(envs[0] || '', envs[1] || '');
}

function openEnvToolsModal(defaultVaultA = '', defaultVaultB = '') {
  hide('env-tools-msg');
  document.getElementById('env-diff-result').innerHTML = '';
  document.getElementById('env-clone-result').innerHTML = '';
  document.getElementById('env-tpl-output').value = '';
  _populateEnvToolSelects(defaultVaultA, defaultVaultB);
  show('env-tools-backdrop');
}

function closeEnvToolsModal() {
  hide('env-tools-backdrop');
}

async function runEnvDiff() {
  hide('env-tools-msg');
  const vaultA = document.getElementById('env-diff-a')?.value || '';
  const vaultB = document.getElementById('env-diff-b')?.value || '';
  const envText = document.getElementById('env-diff-file-text')?.value || '';
  if (!vaultA) return showMsg('env-tools-msg', 'error', 'Create at least one vault to compare.');

  const payload = envText.trim()
    ? { vault_a: vaultA, env_content: envText, file_name: '.env' }
    : { vault_a: vaultA, vault_b: vaultB };
  const res = await api('POST', '/api/env/diff', payload);
  if (!res || res.error) return showMsg('env-tools-msg', 'error', res?.error || 'Diff failed.');

  const listItems = (items, cls, prefix) =>
    items.length
      ? items.map(k => `<li class="${cls}">${prefix} ${esc(k)}</li>`).join('')
      : '<li class="muted">(none)</li>';

  document.getElementById('env-diff-result').innerHTML = `
    <div class="env-diff-grid">
      <div class="env-diff-col">
        <h5>Only in ${esc(res.label_a)} (${res.missing_in_b.length})</h5>
        <ul class="env-diff-list">${listItems(res.missing_in_b, 'env-diff-rem', '-')}</ul>
      </div>
      <div class="env-diff-col">
        <h5>Only in ${esc(res.label_b)} (${res.missing_in_a.length})</h5>
        <ul class="env-diff-list">${listItems(res.missing_in_a, 'env-diff-add', '+')}</ul>
      </div>
      <div class="env-diff-col">
        <h5>Common (${res.common.length})</h5>
        <ul class="env-diff-list">${listItems(res.common, 'env-diff-eq', '=')}</ul>
      </div>
    </div>`;
}

async function runEnvClone(dryRun) {
  hide('env-tools-msg');
  const fromVault = document.getElementById('env-clone-from')?.value || '';
  const toVault = document.getElementById('env-clone-to')?.value || '';
  const only = val('env-clone-only');
  const exclude = val('env-clone-exclude');
  const overwrite = document.getElementById('env-clone-overwrite')?.checked || false;
  if (!fromVault || !toVault) return showMsg('env-tools-msg', 'error', 'Select both source and target vaults.');

  const res = await api('POST', '/api/env/clone', {
    from_vault: fromVault,
    to_vault: toVault,
    only,
    exclude,
    overwrite,
    dry_run: Boolean(dryRun),
  });
  if (!res?.success) return showMsg('env-tools-msg', 'error', res?.error || 'Clone failed.');

  const prefix = dryRun ? 'Dry run preview' : 'Cloned';
  const summary = `${prefix}: ${res.created} create, ${res.updated} update, ${res.skipped} skip.`;
  const rows = (res.actions || [])
    .map(a => `<li><code>${esc(a.action.toUpperCase())}</code> ${esc(a.label)}</li>`)
    .join('');
  const rowsHtml = rows ? `<ul class="env-diff-list" style="margin-top:.5rem">${rows}</ul>` : '';
  document.getElementById('env-clone-result').innerHTML = `
    <div class="alert alert-info">${esc(summary)}</div>
    ${rowsHtml}`;

  if (!dryRun) {
    showToast(summary);
    await loadVaults();
    if (S.currentVault === toVault) await loadSecrets();
  }
}

async function generateEnvTemplate() {
  hide('env-tools-msg');
  const vaultName = document.getElementById('env-tpl-vault')?.value || '';
  const placeholder = document.getElementById('env-tpl-placeholder')?.value || '';
  const res = await api('POST', '/api/env/template', {
    vault_name: vaultName,
    personal: !vaultName,
    placeholder,
  });
  if (!res || res.error) return showMsg('env-tools-msg', 'error', res?.error || 'Could not generate template.');
  document.getElementById('env-tpl-output').value = res.content || '';
}

async function copyEnvTemplate() {
  const txt = document.getElementById('env-tpl-output')?.value || '';
  if (!txt) return showToast('Generate a template first', 'error');
  if (await UI.copy(txt)) showToast('.env.example copied to clipboard');
}

function downloadEnvTemplate() {
  const txt = document.getElementById('env-tpl-output')?.value || '';
  if (!txt) return showToast('Generate a template first', 'error');
  const blob = new Blob([txt], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = '.env.example';
  a.click();
  URL.revokeObjectURL(url);
}
