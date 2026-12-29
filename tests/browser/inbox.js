const { start, ok, done, C, R, HOME } = require('./lib'); const fs = require('fs'), crypto = require('crypto');
// A vault admin approves a join request from the relay in the client web UI
(async () => {
  const tok = fs.readFileSync(HOME + '/owner.tok', 'utf8'), V = R + '/api/v2/vaults/team-infra';
  const post = (u, b, auth = true) => fetch(u, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(auth && { Authorization: `Bearer ${tok}` }) }, body: JSON.stringify(b) });
  const raw = t => Buffer.from(crypto.generateKeyPairSync(t).publicKey.export({ format: 'jwk' }).x, 'base64url'), ed = raw('ed25519'), x = raw('x25519');
  const sha = b => crypto.createHash('sha256').update(b).digest('hex');
  const carol = { user_id: 'sdk_' + sha(ed).slice(0, 16), sinduk_id: 'sinduk_id_' + Buffer.concat([ed, x, Buffer.from('Carol <b>')]).toString('base64url') };
  const join = async (id, extra = {}) => { await post(V + '/invites', { invite_id: id, secret_hash: sha('s') }); const r = await post(V + '/join-requests', { invite_id: id, secret: 's', name: 'Carol', ...carol, ...extra }, false); if (r.status !== 201) throw new Error('join ' + await r.text()); };
  const a = await start('light'), p = a.p;
  await p.goto(C); await p.fill('#setup-pw', 'Correct-Horse-9!x'); await p.fill('#setup-pw2', 'Correct-Horse-9!x'); await p.keyboard.press('Enter'); await p.waitForSelector('.vault-folder-card');
  const api = (u, b) => p.evaluate(([u, b]) => fetch(u, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }).then(async r => { if (!r.ok) throw new Error(u + " " + await r.text()); }), [u, b]);
  await api('/api/identity', { user_name: 'Alice' }); await api('/api/vaults', { name: 'team-infra' }); await api('/api/sync/config', { server_url: R, token: tok });
  await join('one'); await join('two', { user_id: 'sdk_other' }); await p.reload();
  await p.click('.vault-folder-card:has-text("team-infra")'); await p.waitForSelector('#inbox-count-badge:not(.hidden) >> text=2'); ok(true, 'the badge counts requests on the relay');
  await p.click('#open-inbox-btn'); await p.waitForSelector('.relay-request'); const good = p.locator('.relay-request', { hasText: 'Safety code' }), bad = p.locator('.relay-request', { hasText: "Don't approve" });
  ok(await good.count() === 1 && await p.locator('.relay-request b').count() === 0, 'a name is shown literally'); ok(await bad.locator('text=Approve & Sign').count() === 0, 'a mismatched identity cannot be approved'); await good.scrollIntoViewIfNeeded(); await a.shot('5-inbox');
  await good.locator('select').selectOption('editor'); await good.locator('text=Approve & Sign').click(); const code = await good.locator('code').textContent();
  ok((await p.textContent('dialog[open]')).includes(code), 'approving asks to compare the safety code'); await a.shot('5-inbox-confirm'); await p.click('dialog button:has-text("The codes match")');
  await p.waitForSelector('#team-members-list >> text=Carol <b>'); await p.waitForFunction(() => document.querySelectorAll('.relay-request').length === 1); ok(true, 'the member is added and the request leaves the inbox');
  await bad.locator('text=Reject').click(); await p.waitForFunction(() => !document.querySelector('.relay-request')); ok(true, 'a request can be rejected');
  const { requests } = await fetch(V + '/join-requests', { headers: { Authorization: `Bearer ${tok}` } }).then(r => r.json()); ok(requests.map(r => r.status).sort().join() === 'approved,rejected', 'the relay knows both outcomes');
  await p.setViewportSize({ width: 390, height: 800 }); ok(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth) <= 0, 'fits a phone');
  ok(!a.bad.length && !a.ext.length, `clean ${a.bad[0] || ''}${a.ext[0] || ''}`); await a.b.close(); done();
})().catch(e => { console.log('CRASH', e.message.slice(0, 500)); process.exit(1); });
