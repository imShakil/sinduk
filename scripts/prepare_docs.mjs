import { copyFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const publicDir = resolve(rootDir, 'docs/public');
const themeFontsDir = resolve(rootDir, 'docs/.vitepress/theme/fonts');

mkdirSync(publicDir, { recursive: true });
mkdirSync(themeFontsDir, { recursive: true });

const copies = [
  ['docs/logo.svg', 'docs/public/logo.svg'],
  ['docs/privacy.html', 'docs/public/privacy.html'],
  ['sinduk/web/static/favicon.ico', 'docs/public/favicon.ico'],
  ['sinduk/web/static/vendor/syne-latin-wght-normal.woff2', 'docs/.vitepress/theme/fonts/syne-latin-wght-normal.woff2'],
  ['sinduk/web/static/vendor/jetbrains-mono-latin-wght-normal.woff2', 'docs/.vitepress/theme/fonts/jetbrains-mono-latin-wght-normal.woff2'],
];

for (const [srcRel, dstRel] of copies) {
  const src = resolve(rootDir, srcRel);
  const dst = resolve(rootDir, dstRel);
  if (existsSync(src)) {
    copyFileSync(src, dst);
  }
}
