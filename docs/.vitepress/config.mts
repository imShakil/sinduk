import { defineConfig } from 'vitepress';

export default defineConfig({
  base: '/sinduk/',
  title: 'Sinduk',
  description: 'Local-first, zero-knowledge secrets manager, team vaults, browser extension, and self-hosted relay.',
  appearance: 'dark',
  cleanUrls: false,
  lastUpdated: true,
  srcExclude: ['Gaps_feedback.md'],
  ignoreDeadLinks: [/^(\.\/)?\.\.\/sinduk\//, /privacy\.html$/],

  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/sinduk/logo.svg' }],
    ['link', { rel: 'alternate icon', href: '/sinduk/favicon.ico' }],
    ['meta', { name: 'theme-color', content: '#0b0f0e' }],
  ],

  themeConfig: {
    logo: '/logo.svg',
    siteTitle: 'Sinduk',
    search: {
      provider: 'local',
    },

    nav: [
      { text: 'Portal', link: '/' },
      { text: 'Docs', link: '/guide/getting-started' },
      { text: 'CLI Reference', link: '/reference/cli' },
      { text: 'Hosting & Relay', link: '/setup-and-hosting' },
      { text: 'Extension', link: '/guide/browser-extension' },
    ],

    sidebar: [
      {
        text: 'Getting Started',
        items: [
          { text: 'Overview & Quick Start', link: '/guide/getting-started' },
          { text: 'Installation & Extras', link: '/guide/installation' },
          { text: 'Secrets, TOTP & Generator', link: '/guide/secrets-and-totp' },
        ],
      },
      {
        text: 'Apps & Developer Tools',
        items: [
          { text: 'Local Web UI (sinduk web)', link: '/guide/web-ui' },
          { text: 'Browser Extension (MV3)', link: '/guide/browser-extension' },
          { text: 'Projects, EnvOps & CI/CD', link: '/guide/environments-and-ci' },
          { text: 'Ephemeral Sharing (sinduk send)', link: '/guide/send' },
          { text: 'Import, Export & Backups', link: '/guide/import-export-backup' },
        ],
      },
      {
        text: 'Teams & Self-Hosted Relay',
        items: [
          { text: 'Team Vaults & Roles', link: '/guide/team-vaults' },
          { text: 'Setup & Hosting Guide', link: '/setup-and-hosting' },
          { text: 'Relay v2 Deployment', link: '/relay-deployment' },
          { text: 'SSO & Enterprise Identity', link: '/phases/phase-6-sso' },
        ],
      },
      {
        text: 'Security & Architecture',
        items: [
          { text: '3-Layer Recovery & Devices', link: '/guide/recovery' },
          { text: 'Cryptography Review', link: '/CRYPTO_REVIEW' },
          { text: 'Architecture & Threat Model', link: '/phases/' },
          { text: 'Signed Team Protocol (v3)', link: '/phases/phase-2-signed-protocol' },
          { text: 'Lifecycle & Offboarding', link: '/phases/phase-5-lifecycle-admin' },
        ],
      },
      {
        text: 'Reference & Publishing',
        items: [
          { text: 'CLI Command Reference', link: '/reference/cli' },
          { text: 'Chrome Web Store Guide', link: '/chrome-web-store' },
          { text: 'Extension Releases', link: '/extension-releases' },
          { text: 'Developer Guidelines', link: '/developer-guidelines' },
        ],
      },
    ],

    socialLinks: [
      { icon: 'github', link: 'https://github.com/imShakil/sinduk' },
    ],

    editLink: {
      pattern: 'https://github.com/imShakil/sinduk/edit/main/docs/:path',
      text: 'Edit this page on GitHub',
    },

    footer: {
      message: 'MIT License · Local-first & zero-knowledge',
      copyright: 'Built by imShakil',
    },
  },
});
