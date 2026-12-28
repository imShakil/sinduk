// Shared helpers for the browser checks. Run them with tests/browser/run.sh
const { chromium } = require('playwright-core'); const fs = require('fs');
const HOME = process.env.HOME_T, SHOT = process.env.SHOT; fs.mkdirSync(SHOT, { recursive: true });
exports.C='http://127.0.0.1:58471'; exports.R='http://127.0.0.1:58480'; exports.HOME=HOME;
async function captureWithRetry(page, path) {
  const opts = { path, animations: 'disabled' };
  try {
    return await page.screenshot(opts);
  } catch {
    await page.waitForTimeout(250);
    return await page.screenshot(opts);
  }
}

exports.start = async (scheme='dark') => {
  const args = process.platform === 'linux' ? ['--disable-dev-shm-usage', '--disable-gpu'] : [];
  const b = await chromium.launch({ channel: 'chrome', headless: true, args });
  const ctx = await b.newContext({ viewport: { width: 1280, height: 800 }, colorScheme: scheme, permissions: ['clipboard-read','clipboard-write'] });
  const p = await ctx.newPage(); p.setDefaultTimeout(6000); const bad = [], ext = [];
  p.on('pageerror', e => bad.push('pageerror ' + e.message));
  p.on('console', m => m.type()==='error' && !/40[0-9] \(/.test(m.text()) && bad.push('console ' + m.text()));
  p.on('request', r => { const h=new URL(r.url()); if (!/^127\.0\.0\.1$/.test(h.hostname) && h.protocol.startsWith('http')) ext.push(r.url()); });
  p.on('dialog', d => { bad.push('native dialog: ' + d.message()); d.dismiss(); });
  return { b, p, bad, ext, shot: n => captureWithRetry(p, `${SHOT}/${n}.png`) };
};
let n=0, f=0; exports.ok = (c, m) => { n++; if (!c) { f++; } console.log((c ? 'ok   ' : 'FAIL ') + m); };
exports.done = () => { console.log(`${n-f}/${n} checks passed`); process.exitCode = f ? 1 : 0; };
