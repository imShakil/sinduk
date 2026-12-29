const { start, ok, done, R, HOME } = require('./lib'); const fs = require('fs');
// Machines in the admin console: with a token, and signing in from GitHub Actions
(async () => {
  const tok = fs.readFileSync(HOME + '/owner.tok', 'utf8'), get = u => fetch(R + u, { headers: { Authorization: `Bearer ${tok}` } }).then(r => r.json());
  const a = await start('light'), p = a.p, row = n => p.locator('#principalsBody tr', { hasText: n });
  await fetch(R + '/api/v2/vaults/team-infra/acl', { method: 'POST', headers: { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ principal_id: (await get('/api/v2/auth/verify')).principal_id, perm: 'owner' }) });
  await p.goto(R + '/admin'); await p.fill('#tokenInput', tok); await p.click('#connectBtn'); await p.waitForSelector('#console:not(.hidden)');
  await p.click('[data-tab=github]'); await p.click('#addGithubBtn'); ok(await p.isVisible('dialog >> text=Add a machine first'), 'without a machine it says what to do first'); await p.click('dialog button:text-is("OK")'); await p.click('[data-tab=people]');
  await p.click('#addMachineBtn'); await p.fill('#machineName', 'ci-prod'); await p.locator('dialog .access-row', { hasText: 'team-infra' }).locator('input').check(); await p.fill('#machineCidrs', '10.0.0.0/8'); await a.shot('7-machine'); await p.click('dialog button:text-is("Add machine")');
  await p.waitForSelector('dialog .ui-secret'); ok((await p.inputValue('dialog .ui-secret')).startsWith('sinduk_tok_'), 'a machine gets a token'); await p.click("dialog button:has-text(\"I've saved it\")"); await row('ci-prod').waitFor();
  const m = (await get('/api/v2/org/tokens')).tokens.filter(t => t.principal_name === 'ci-prod'); ok(m.length === 1 && m[0].expires_at && m[0].allowed_cidrs.join() === '10.0.0.0/8', 'only one, that expires and is limited to its addresses');
  ok((await get('/api/v2/org/acl')).acl.find(x => x.principal_name === 'ci-prod').perm === 'read', 'with read-only access by default');
  await p.click('#addMachineBtn'); await p.fill('#machineName', 'ci-bad'); await p.fill('#machineCidrs', 'nonsense'); await p.click('dialog button:text-is("Add machine")'); await p.waitForSelector('#bannerMsg >> text=no token was issued'); ok(true, 'a machine without a token is reported');
  // Signing in from GitHub Actions
  await p.click('#addMachineBtn'); await p.fill('#machineName', 'ci-github'); await p.selectOption('#machineConnect', 'github'); ok(!(await p.isVisible('#machineTtl')) && await p.isVisible('#ghRepository'), 'GitHub Actions asks for a repository, not a token'); await p.fill('#ghRepository', 'nonsense'); await p.click('dialog button:text-is("Add machine")'); ok(await p.isVisible('dialog >> text=as owner/name'), 'a mistyped repository is caught');
  await p.fill('#ghRepository', 'Acme/App'); await p.fill('#ghRef', 'main'); await a.shot('7-machine-github'); await p.click('dialog button:text-is("Add machine")'); await row('ci-github').waitFor(); await p.waitForSelector('#bannerMsg >> text=id-token: write');
  ok(!(await get('/api/v2/org/tokens')).tokens.some(t => t.principal_name === 'ci-github'), 'no token is created'); await p.click('[data-tab=github]'); const rule = p.locator('#githubBody tr', { hasText: 'acme/app' }); ok(/main.*ci-github.*Never/.test((await rule.textContent())), 'the rule is listed');
  await p.click('#addGithubBtn'); await p.fill('#ghRepository', 'acme/other'); await p.fill('#ghEnvironment', 'production'); await p.click('dialog button:text-is("Allow")'); await p.locator('#githubBody tr', { hasText: 'acme/other' }).waitFor(); await a.shot('7-github');
  await rule.locator('text=Remove').click(); await p.click('dialog button:text-is("Remove")'); await p.waitForFunction(() => document.querySelectorAll('#githubBody tr').length === 1); ok((await get('/api/v2/org/github-rules')).rules.map(r => r.repository).join() === 'acme/other', 'a repository can be added and removed');
  await p.setViewportSize({ width: 390, height: 800 }); ok(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth) <= 0, 'fits a phone');
  ok(!a.bad.length && !a.ext.length, `clean ${a.bad[0] || ''}${a.ext[0] || ''}`); await a.b.close(); done();
})().catch(e => { console.log('CRASH', e.message.slice(0, 900)); process.exit(1); });
