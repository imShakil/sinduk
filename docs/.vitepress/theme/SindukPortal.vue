<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { withBase } from 'vitepress';

const latestTag = ref('v3.2.0');
const releaseUrl = ref('https://github.com/imShakil/sinduk/releases');

const activeCmd = ref('init');
const activeInstall = ref('pipx');
const copied = ref(false);

const cmdDemos: Record<string, { title: string; summary: string; lines: string[] }> = {
  init: {
    title: 'Initialize local store & recovery kit',
    summary: 'Derives an Argon2id master key locally and creates an offline Personal Recovery Key.',
    lines: [
      '$ sinduk init',
      '# Choose master password and save Personal Recovery Key (sinduk_prec_...)',
      '✓ sinduk initialized. Master password set.',
    ],
  },
  add: {
    title: 'Store passwords, tokens, SSH & notes',
    summary: 'Generate strong passwords or Diceware passphrases with 2FA TOTP seeds and tags.',
    lines: [
      '$ sinduk add github alice --generate --totp JBSWY3DPEHPK3PXP --uri https://github.com',
      '$ sinduk add --vault app/prod --type token stripe-api',
      '✓ Secret saved encrypted locally.',
    ],
  },
  project: {
    title: 'Group vaults by project & environment',
    summary: 'Isolates keys per environment (app/dev, app/staging, app/prod) with diff, template & clone.',
    lines: [
      '$ sinduk project create app --envs dev,staging,prod',
      '$ sinduk env diff app dev prod',
      '$ sinduk env clone app dev staging --overwrite',
    ],
  },
  run: {
    title: 'Inject secrets in memory & watch changes',
    summary: 'Resolves --base-vault layers and ${VAR} interpolation with zero .env files on disk.',
    lines: [
      '$ sinduk run --project app --env prod --watch -- uvicorn app:app',
      '$ sinduk k8s sync --name app-secrets --namespace prod --project app --env prod',
      '✓ Injecting decrypted secrets strictly in child process memory.',
    ],
  },
  team: {
    title: 'Share encrypted vaults with safety codes',
    summary: 'Ed25519 signed membership log + X25519 per-member key wrapping + Request Inbox.',
    lines: [
      '$ sinduk team init && sinduk team id --copy',
      '$ sinduk team create-vault eng/prod',
      '$ sinduk team add-member eng/prod --id sinduk_id_... --role editor',
    ],
  },
  server: {
    title: 'Self-host zero-knowledge Relay v2',
    summary: 'Run Waitress + SQLite WAL behind Caddy/Nginx TLS, Tailscale, or Docker Compose.',
    lines: [
      '$ pip install "sinduk[server]"',
      '$ sinduk org bootstrap --name "Alice" --email alice@example.com',
      '$ sinduk server start --daemon   # Web Admin Console at /admin',
    ],
  },
  send: {
    title: 'Ephemeral AES-256-GCM Share links',
    summary: 'Decryption key stays strictly inside the URL #fragment and never touches the relay.',
    lines: [
      '$ sinduk send create --secret api-key --ttl 1h --max-views 1 --clip',
      '✓ https://relay.example.com/send/snd_9xK2#b7...',
    ],
  },
  doctor: {
    title: 'Audit vault health & scan git diffs',
    summary: 'Checks weak, reused, expired secrets, optional HIBP k-anonymity, and pre-commit leaks.',
    lines: [
      '$ sinduk doctor --hibp',
      '$ sinduk scan --staged',
      '✓ Zero leaked secrets in staged changes.',
    ],
  },
  browser: {
    title: 'Connect Chrome, Edge & Firefox extension',
    summary: 'Native Messaging bridge (sinduk-nm) keeps keys in host memory and auto-launches Web UI.',
    lines: [
      '$ sinduk browser install-host --chrome --extension-id <EXTENSION_ID>',
      '$ sinduk browser status',
      '✓ Native host com.sinduk.host registered.',
    ],
  },
  web: {
    title: 'Launch local dashboard (127.0.0.1:58371)',
    summary: 'Passkey quick-unlock, live TOTP countdowns, Health Audit, SSH terminal & Request Inbox.',
    lines: [
      '$ sinduk web        # opens http://127.0.0.1:58371',
      '$ sinduk web start  # or keep running in background',
    ],
  },
};

const installSnippets: Record<string, string> = {
  pipx: `# Recommended for CLI + Local Web UI\npipx install "sinduk[web]"\nsinduk --version\nsinduk init`,
  pip: `# Core CLI only, or add [web], [server], [s3], [all]\npip install "sinduk[web]"\nsinduk init`,
  extension: `# 1. Load extension/ or install from Chrome Web Store\n# 2. Register Native Messaging bridge (auto-starts Web UI)\nsinduk browser install-host --chrome --extension-id <EXTENSION_ID>\nsinduk browser install-host --firefox`,
  docker: `# Self-hosted Relay v2 behind Caddy / Nginx TLS\ndocker pull imshakil/sinduk-server:latest\ndocker compose up -d\ndocker compose exec sinduk-server sinduk org bootstrap --name "Alice"`,
};

const docSections = [
  {
    title: 'Getting Started',
    desc: 'Install Sinduk, set up your Argon2id store, and save your Personal Recovery Key.',
    href: '/guide/getting-started',
  },
  {
    title: 'Projects, EnvOps & CI/CD',
    desc: 'Per-environment vaults, layering precedence, --watch restarts, K8s sync, and Python SDK.',
    href: '/guide/environments-and-ci',
  },
  {
    title: 'Team Relay & Self-Hosting',
    desc: 'Deploy sinduk-server with Docker, Caddy, or Tailscale and manage principals in /admin.',
    href: '/setup-and-hosting',
  },
  {
    title: 'Browser Extension (MV3)',
    desc: 'Zero-storage autofill, TOTP auto-copy, token detection, and sinduk-nm host setup.',
    href: '/guide/browser-extension',
  },
  {
    title: 'Local Web UI',
    desc: 'WebAuthn Passkeys, Grid/List explorer, SSH Terminal, Health Audit, and Request Inbox.',
    href: '/guide/web-ui',
  },
  {
    title: 'Recovery & Cryptography',
    desc: '3-layer offline recovery, Bundle v2 signed logs, and external crypto review spec.',
    href: '/CRYPTO_REVIEW',
  },
];

const currentDemo = computed(() => cmdDemos[activeCmd.value]);
const currentInstallText = computed(() => installSnippets[activeInstall.value]);

async function copyInstall() {
  try {
    await navigator.clipboard.writeText(currentInstallText.value);
    copied.value = true;
    setTimeout(() => { copied.value = false; }, 1800);
  } catch {
    copied.value = false;
  }
}

onMounted(async () => {
  try {
    const resp = await fetch('https://api.github.com/repos/imShakil/sinduk/releases/latest', {
      headers: { Accept: 'application/vnd.github+json' },
    });
    if (!resp.ok) return;
    const data = await resp.json();
    if (typeof data?.tag_name === 'string' && data.tag_name.trim()) {
      latestTag.value = data.tag_name.trim();
    }
    if (typeof data?.html_url === 'string' && data.html_url.startsWith('https://github.com/imShakil/sinduk/releases')) {
      releaseUrl.value = data.html_url;
    }
  } catch {
    // Keep static fallback offline
  }
});
</script>

<template>
  <div class="sinduk-portal">
    <section class="portal-hero">
      <a class="portal-badge" :href="releaseUrl" target="_blank" rel="noopener">
        <span class="portal-badge-dot"></span>
        <span>{{ latestTag }} — Local-First Zero-Knowledge Secrets</span>
      </a>

      <h1 class="portal-title">
        Secrets. Local.<br /><span>Encrypted.</span>
      </h1>

      <p class="portal-sub">
        <strong>sinduk</strong> keeps passwords, API tokens, TOTP codes, and SSH logins encrypted on your machine
        with Argon2id + ChaCha20-Poly1305 AEAD — plus a local Web UI, MV3 browser extension, and self-hosted zero-knowledge relay.
      </p>

      <div class="portal-actions">
        <a class="portal-btn portal-btn-primary" :href="withBase('/guide/getting-started')">
          Read the Docs →
        </a>
        <a class="portal-btn portal-btn-ghost" :href="withBase('/guide/browser-extension')">
          Browser Extension
        </a>
        <a class="portal-btn portal-btn-ghost" :href="withBase('/setup-and-hosting')">
          Host Relay Server
        </a>
        <a class="portal-btn portal-btn-ghost" href="https://github.com/imShakil/sinduk" target="_blank" rel="noopener">
          GitHub ({{ latestTag }}) ↗
        </a>
      </div>

      <div class="portal-terminal">
        <div class="portal-terminal-bar">
          <div class="portal-dots"><i class="r"></i><i class="y"></i><i class="g"></i></div>
          <span>zsh — sinduk CLI</span>
        </div>
        <div class="portal-terminal-body">
          <div><span class="pt-p">$</span> sinduk init</div>
          <div class="pt-ok">✓ Vault initialized. Offline Personal Recovery Key saved.</div>
          <div><span class="pt-p">$</span> sinduk project create app <span class="pt-flag">--envs dev,staging,prod</span></div>
          <div class="pt-ok">✓ Created isolated encrypted vaults: app/dev, app/staging, app/prod</div>
          <div><span class="pt-p">$</span> sinduk run <span class="pt-flag">--project app --env prod --watch --</span> uvicorn app:app</div>
          <div class="pt-muted">→ Decrypting secrets strictly in child process memory (zero .env files on disk)</div>
        </div>
      </div>
    </section>

    <div class="portal-stats">
      <div class="portal-stat">
        <div class="portal-stat-val">{{ latestTag }}</div>
        <div class="portal-stat-label">Latest Release</div>
      </div>
      <div class="portal-stat">
        <div class="portal-stat-val">35+</div>
        <div class="portal-stat-label">CLI Commands</div>
      </div>
      <div class="portal-stat">
        <div class="portal-stat-val">Zero</div>
        <div class="portal-stat-label">Cloud Key Escrow</div>
      </div>
      <div class="portal-stat">
        <div class="portal-stat-val">MIT</div>
        <div class="portal-stat-label">Open Source</div>
      </div>
    </div>

    <section class="portal-section">
      <div class="portal-kicker">Documentation Hub</div>
      <h2 class="portal-h2">Everything documented in one app.</h2>
      <div class="portal-grid">
        <a
          v-for="item in docSections"
          :key="item.href"
          class="portal-card"
          :href="withBase(item.href)"
        >
          <h3>{{ item.title }}</h3>
          <p>{{ item.desc }}</p>
          <span class="portal-card-link">Open guide →</span>
        </a>
      </div>
    </section>

    <section class="portal-section">
      <div class="portal-kicker">Interactive CLI Explorer</div>
      <h2 class="portal-h2">Developer-native from terminal to CI.</h2>
      <div class="portal-split">
        <div class="portal-cmd-list">
          <button
            v-for="(val, key) in cmdDemos"
            :key="key"
            type="button"
            class="portal-cmd-btn"
            :class="{ active: activeCmd === key }"
            @click="activeCmd = key"
          >
            <strong>sinduk {{ key }}</strong>
            <span>{{ val.title }}</span>
          </button>
        </div>
        <div class="portal-terminal" style="max-width: 100%; width: 100%;">
          <div class="portal-terminal-bar">
            <div class="portal-dots"><i class="r"></i><i class="y"></i><i class="g"></i></div>
            <span>{{ currentDemo.title }}</span>
          </div>
          <div class="portal-terminal-body">
            <div class="pt-muted" style="margin-bottom: 0.65rem;">{{ currentDemo.summary }}</div>
            <div v-for="(line, i) in currentDemo.lines" :key="i" :class="{ 'pt-ok': line.startsWith('✓') }">
              {{ line }}
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="portal-section">
      <div class="portal-kicker">Extension &amp; Web UI</div>
      <h2 class="portal-h2">Same local keys across terminal, browser &amp; dashboard.</h2>
      <div class="portal-split">
        <div class="portal-mock">
          <div class="portal-terminal-bar">
            <div class="portal-dots"><i class="r"></i><i class="y"></i><i class="g"></i></div>
            <span>Chrome Extension · com.sinduk.host</span>
            <span class="portal-pill" style="margin-left: auto;">Unlocked</span>
          </div>
          <div class="portal-mock-body">
            <div class="portal-mock-row">
              <span>github-work (eng/prod)</span>
              <span class="portal-pill">Fill · TOTP 482915</span>
            </div>
            <div class="portal-mock-row">
              <span>stripe-live-api</span>
              <span class="portal-pill">TOKEN · AUTO-DETECT</span>
            </div>
            <div class="portal-mock-row">
              <span>prod-bastion</span>
              <span class="portal-pill">SSH · COPY CMD</span>
            </div>
          </div>
        </div>

        <div class="portal-mock">
          <div class="portal-terminal-bar">
            <div class="portal-dots"><i class="r"></i><i class="y"></i><i class="g"></i></div>
            <span>http://127.0.0.1:58371 — Local Web UI</span>
            <span class="portal-pill" style="margin-left: auto;">Passkey Ready</span>
          </div>
          <div class="portal-mock-body">
            <div class="portal-mock-row">
              <span>Personal Store · Passwords / Tokens / SSH / Notes</span>
              <span class="portal-pill">Health Audit</span>
            </div>
            <div class="portal-mock-row">
              <span>app/prod · Admin · Request Inbox (1)</span>
              <span class="portal-pill">Approve &amp; Sign</span>
            </div>
            <div class="portal-mock-row">
              <span>One-Time Ephemeral Share · #fragment key</span>
              <span class="portal-pill">AES-256-GCM</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section id="install" class="portal-section">
      <div class="portal-kicker">Install</div>
      <h2 class="portal-h2">Up and running in 30 seconds.</h2>
      <div class="portal-install-tabs">
        <button
          v-for="tab in Object.keys(installSnippets)"
          :key="tab"
          type="button"
          class="portal-tab"
          :class="{ active: activeInstall === tab }"
          @click="activeInstall = tab"
        >
          {{ tab }}
        </button>
      </div>
      <div class="portal-install-box">
        <button type="button" class="portal-copy-btn" @click="copyInstall">
          {{ copied ? 'Copied!' : 'Copy' }}
        </button>
        <pre style="margin: 0;"><code>{{ currentInstallText }}</code></pre>
      </div>
    </section>

    <div class="portal-meta-bar">
      <div>
        <a :href="withBase('/privacy.html')" style="color: var(--sinduk-accent); text-decoration: none;">Extension Privacy Policy</a>
        ·
        <a :href="withBase('/reference/cli')" style="color: var(--sinduk-accent); text-decoration: none;">CLI Reference</a>
        ·
        <a href="https://pypi.org/project/sinduk/" target="_blank" rel="noopener" style="color: var(--sinduk-accent); text-decoration: none;">PyPI</a>
      </div>
      <img alt="hits" src="https://hitscounter.dev/api/hit?url=https%3A%2F%2Fmhosen.com%2Fsinduk&label=&icon=cloud-check-fill&color=%23000&message=&style=social&tz=UTC" />
    </div>
  </div>
</template>
