const { start, ok, done, C, R, HOME } = require('./lib'); const fs = require('fs'), path = require('path'); const { spawnSync } = require('child_process');
// From "Invite person" to the new member reading a secret, with nothing copied but the link
(async () => {
  const tok = fs.readFileSync(HOME + '/owner.tok', 'utf8'), H = { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' };
  const get = u => fetch(R + u, { headers: H }).then(r => r.json()), post = (u, b) => fetch(R + u, { method: 'POST', headers: H, body: JSON.stringify(b || {}) }).then(r => r.json());
  const home = path.join(HOME, 'bob'); fs.mkdirSync(home); fs.writeFileSync(home + '/.sinduk-browser-test', '');
  const bobRuns = (...args) => { const r = spawnSync(process.env.PYTHON || 'python', [__dirname + '/new_member.py', ...args], { env: { ...process.env, HOME: home }, encoding: 'utf8' }); if (r.status !== 0) throw new Error(`${args[0]}: ${r.stdout}${r.stderr}`); return r.stdout; };
  // Alice has a synced vault
  const c = await start('light'), q = c.p;
  await q.goto(C); await q.fill('#setup-pw', 'Correct-Horse-9!x'); await q.fill('#setup-pw2', 'Correct-Horse-9!x'); await q.keyboard.press('Enter'); await q.waitForSelector('.vault-folder-card');
  const api = (u, b) => q.evaluate(([u, b]) => fetch(u, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }).then(async r => { if (!r.ok) throw new Error(u + ' ' + await r.text()); }), [u, b]);
  await api('/api/identity', { user_name: 'Alice' }); await api('/api/sync/config', { server_url: R, token: tok }); await api('/api/vaults', { name: 'team-infra' });
  await api('/api/vaults/team-infra/secrets', { label: 'db', type: 'token', secret: 's3cret-value' }); await api('/api/vaults/team-infra/sync/push', {});
  // The admin invites Bob
  const a = await start('light'), p = a.p, row = n => p.locator('#principalsBody tr', { hasText: n });
  await p.goto(R + '/admin'); await p.fill('#tokenInput', tok); await p.click('#connectBtn'); await p.waitForSelector('#console >> text=Olivia Owner');
  await p.click('#addPrincipalBtn'); await p.fill('#newName', 'Bob'); await p.locator('dialog .access-row', { hasText: 'team-infra' }).locator('input').check(); await p.selectOption('dialog .access-row select', 'read');
  ok(!(await p.isVisible('#newPassword')) && !(await p.isVisible('#newConnect')), 'no password or token in the normal flow'); await a.shot('7-invite');
  await p.click('dialog button:text-is("Create invite link")'); await p.waitForSelector('dialog .ui-secret'); const url = await p.inputValue('dialog .ui-secret'); await a.shot('7-link');
  ok(url.startsWith(R + '/join/inv_'), 'the link is shown once'); await p.click('dialog button:text-is("Copy invite")'); ok(await p.evaluate(() => navigator.clipboard.readText()) === url, 'and can be copied'); await p.click('dialog button:text-is("Done")');
  await row('Bob').locator('.badge >> text=Invited').waitFor(); ok(await row('Bob').locator('text=Offboard').count() === 0, 'Bob shows as invited');
  // Bob joins, Alice approves, Bob reads
  const out = bobRuns('join', url), code = out.match(/safety code: ([\d ]+)/)[1].trim();
  await p.click('#refreshBtn'); await row('Bob').locator('text=Waiting for vault approval').waitFor(); ok(await row('Bob').locator('.sub-meta >> text=team-infra').count() > 0, 'the console names the vault still waiting'); await a.shot('7-waiting');
  await q.reload(); await q.click('.vault-folder-card:has-text("team-infra")'); await q.click('#open-inbox-btn'); await q.waitForSelector('.relay-request');
  ok(await q.textContent('.relay-request code') === code, 'Bob and Alice see the same safety code'); ok(await q.inputValue('.relay-request select') === 'viewer', 'read access suggests viewer');
  await q.click('.relay-request >> text=Approve & Sign'); await q.click('dialog button:has-text("The codes match")'); await q.waitForSelector('#team-members-list >> text=Bob');
  ok(bobRuns('read', 'team-infra', 'db').includes('SECRET=s3cret-value'), 'Bob reads the shared secret');
  await p.click('#refreshBtn'); await row('Bob').locator('.badge >> text=Ready').waitFor(); ok(true, 'and shows as ready');
  // New link, cancel, expired
  await p.click('#addPrincipalBtn'); await p.fill('#newName', 'Eve'); await p.fill('#newEmail', 'not an email'); await p.click('dialog button:text-is("Create invite link")'); ok(await p.isVisible('dialog >> text=Enter a valid email'), 'a mistyped email is caught');
  await p.fill('#newEmail', 'eve@example.com'); await p.click('dialog button:text-is("Create invite link")'); await p.waitForSelector('dialog .ui-secret'); const first = await p.inputValue('dialog .ui-secret'); await p.click('dialog button:text-is("Done")');
  await row('Eve').locator('text=New link').click(); await p.click('dialog button:has-text("Create new link")'); await p.waitForSelector('dialog .ui-secret'); ok(await p.inputValue('dialog .ui-secret') !== first, 'a new link replaces the old one'); await p.click('dialog button:text-is("Done")');
  await p.waitForSelector('#bannerMsg >> text=New link created for Eve'); await p.route('**/api/v2/org/invites', async r => { const res = await r.fetch(), d = await res.json(); d.invites.forEach(i => { i.status = 'expired'; }); await r.fulfill({ response: res, json: d }); }); await p.click('#refreshBtn'); await row('Eve').locator('text=Invite expired').waitFor(); ok(true, 'an expired invite says so'); await p.unroute('**/api/v2/org/invites');
  await row('Eve').locator('text=Cancel invite').click(); await p.click('dialog button:has-text("Cancel invite")'); await p.waitForFunction(() => !/Eve/.test(document.getElementById('principalsBody').textContent)); ok(true, 'cancelling removes the unused account');
  await row('Bob').locator('text=New link').click(); await p.click('dialog button:has-text("Create new link")'); await p.waitForSelector('dialog .ui-secret'); await p.click('dialog button:text-is("Done")'); await p.waitForSelector('#bannerMsg >> text=New link created for Bob');
  ok(await row('Bob').locator('text=Offboard').count() === 1 && await row('Bob').locator('text=Cancel invite').count() === 0, 'someone with access can always be offboarded');
  // A machine
  await p.click('#addMachineBtn'); await p.fill('#machineName', 'ci-prod'); await p.locator('dialog .access-row', { hasText: 'team-infra' }).locator('input').check(); await p.fill('#machineCidrs', '10.0.0.0/8'); await a.shot('7-machine'); await p.click('dialog button:text-is("Add machine")');
  await p.waitForSelector('dialog .ui-secret'); ok((await p.inputValue('dialog .ui-secret')).startsWith('sinduk_tok_'), 'a machine gets a token'); await p.click("dialog button:has-text(\"I've saved it\")"); await row('ci-prod').waitFor();
  const m = (await get('/api/v2/org/tokens')).tokens.filter(t => t.principal_name === 'ci-prod'); ok(m.length === 1 && m[0].expires_at && m[0].allowed_cidrs.join() === '10.0.0.0/8', 'only one, that expires and is limited to its addresses');
  ok((await get('/api/v2/org/acl')).acl.find(x => x.principal_name === 'ci-prod').perm === 'read', 'with read-only access by default');
  await p.click('#addMachineBtn'); await p.fill('#machineName', 'ci-bad'); await p.fill('#machineCidrs', 'nonsense'); await p.click('dialog button:text-is("Add machine")'); await p.waitForSelector('#bannerMsg >> text=no token was issued'); ok(true, 'a machine without a token is reported');
  // Sorting, request filters, clearing an ID
  await p.click('[data-tab=people]'); const names = () => p.$$eval('#principalsBody tr td:first-child > div:first-child', d => d.map(x => x.textContent)); await p.click('#panel-people th button:text-is("Name")'); const up = await names(); await p.click('#panel-people th button:text-is("Name")');
  ok(up.join() === [...up].sort((x, y) => x.localeCompare(y)).join() && (await names()).join() === [...up].reverse().join() && await p.locator('#panel-people th[aria-sort=descending]').count() === 1, 'columns sort both ways');
  await p.click('[data-tab=requests]'); ok(await p.locator('.nav-btn[aria-current=page]').textContent().then(t => /Requests/.test(t)), 'the open section is announced'); await p.selectOption('#requestsStatusFilter', 'pending'); ok(await p.locator('#requestsBody >> text=No matching requests').count() === 1, 'requests filter by status'); await p.selectOption('#requestsStatusFilter', ''); await p.fill('#requestsFilter', 'bob'); ok(await p.locator('#requestsBody tr').count() === 1, 'and by person');
  await p.click('[data-tab=people]'); await row('Bob').locator('text=Role').click(); await p.fill('#editSdkId', ''); await p.click('dialog button:text-is("Save")'); await p.waitForSelector('#bannerMsg >> text=Updated Bob'); ok(!(await get('/api/v2/org/principals')).principals.find(x => x.name === 'Bob').sinduk_user_id, 'a Sinduk ID can be cleared');
  ok(!a.bad.length && !a.ext.length && !c.bad.length, `clean ${a.bad[0] || ''}${a.ext[0] || ''}${c.bad[0] || ''}`); await a.b.close(); await c.b.close(); done();
})().catch(e => { console.log('CRASH', e.message.slice(0, 900)); process.exit(1); });
