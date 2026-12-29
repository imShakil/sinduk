const { start, ok, done, R, HOME } = require('./lib'); const fs = require('fs');
// Signing in and out of the relay admin console, and what happens when a reload fails
(async () => {
  const tok = fs.readFileSync(HOME + '/owner.tok', 'utf8'), H = { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' };
  const post = (u, b) => fetch(R + u, { method: 'POST', headers: H, body: JSON.stringify(b || {}) }).then(r => r.json());
  const { principals: [owner] } = await fetch(R + '/api/v2/org/principals', { headers: H }).then(r => r.json());
  const bob = (await post('/api/v2/org/principals', { name: 'Bob', kind: 'person', org_role: 'member' })).principal;
  await post(`/api/v2/org/principals/${bob.id}/offboard`, { vault_ids: ['app/prod'] });
  const second = await post('/api/v2/org/tokens', { principal_id: owner.id, label: 'second' });
  const a = await start('light'), p = a.p; await p.goto(R + '/admin');
  const connect = async (t) => { await p.fill('#tokenInput', t); await p.click('#connectBtn'); };
  ok(await p.isVisible('#authCard') && !(await p.isVisible('nav')) && !(await p.isVisible('.stats')), 'signed out shows only the sign-in card'); await a.shot('4-signin');
  await p.click('#connectBtn'); ok(/Paste an admin token/.test(await p.textContent('#authMsg')), 'connecting without a token says so');
  await connect('nope'); await p.waitForSelector('#authMsg >> text=Invalid or revoked token'); ok(!(await p.isVisible('#console')), 'a bad token stays on the sign-in card'); await a.shot('4-signin-error');
  await connect(second.token); await p.waitForSelector('#console >> text=Olivia Owner');
  ok(!(await p.isVisible('#banner')) && !(await p.isVisible('#authScreen')), 'signing in clears the earlier error'); ok(await p.inputValue('#tokenInput') === '', 'the token does not stay in the page');
  for (const [id, tab] of [['peopleFilter', 'people'], ['devicesFilter', 'devices'], ['aclFilter', 'acls'], ['vaultsFilter', 'vaults'], ['tokensFilter', 'tokens']]) {
    await p.click(`[data-tab=${tab}]`);
    ok(await p.evaluate(i => { const e = document.getElementById(i), s = getComputedStyle(e), c = document.createElement('canvas').getContext('2d'); c.font = s.font; return c.measureText(e.placeholder).width <= e.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight); }, id), `${id} shows its whole hint`);
  }
  // only a missing proof may offer the override
  await p.click('[data-tab=offboarding]'); await p.route('**/offboard/complete', r => r.fulfill({ status: 404, json: { error: 'Boom' } }));
  await p.click('#offboardingBody >> text=Finish'); await p.waitForSelector('#bannerMsg >> text=Boom'); ok(await p.locator('dialog[open]').count() === 0, 'another error never offers to complete without proof');
  await p.unroute('**/offboard/complete'); await p.click('#offboardingBody >> text=Finish'); await p.waitForSelector('dialog >> text=Complete without proof?'); ok(true, 'a missing proof does'); await p.click('dialog button:has-text("Cancel")');
  // the relay can't add members, so it must not claim to
  const invite = 'browser-invite', secret = 'browser-secret', V = '/api/v2/vaults/app%2Fprod';
  await post(V + '/invites', { invite_id: invite, secret_hash: require('crypto').createHash('sha256').update(secret).digest('hex') });
  await post(V + '/join-requests', { invite_id: invite, secret, user_id: 'sdk_carol', name: 'Carol', sinduk_id: 'sinduk_id_carol', safety_code: '1234' });
  await p.click('#refreshBtn'); await p.click('[data-tab=requests]'); const carol = p.locator('#requestsBody tr', { hasText: 'Carol' }), removal = p.locator('#requestsBody tr', { hasText: 'Remove member' });
  await carol.waitFor(); ok(!(await p.isVisible('#banner')), 'a successful refresh clears an old error'); ok((await carol.locator('button').allTextContents()).join() === 'Reject', 'a join request can only be rejected here'); await a.shot('4-requests');
  await removal.locator('text=Mark done').click(); await p.click('dialog button:has-text("Mark done")'); await p.waitForSelector('#bannerMsg >> text=This does not change the vault'); ok(true, 'marking a member request done says the vault is unchanged');
  await carol.locator('text=Reject').click(); await p.click('dialog button:has-text("Reject")'); await p.waitForSelector('#bannerMsg >> text=Request rejected.'); ok(await carol.locator('text=rejected').count() === 1, 'a join request can be rejected');
  // an action reloads only what it changed
  let calls = 0; p.on('request', r => { if (/\/api\/v2\//.test(r.url())) calls++; });
  await p.click('[data-tab=acls]'); await p.fill('#aVault', 'app/prod'); await p.selectOption('#aPrincipal', { label: 'Olivia Owner' }); await p.click('#grantAclBtn'); await p.waitForSelector('#bannerMsg >> text=Access granted.');
  ok(calls <= 4 && await p.locator('#aclBody >> text=app/prod').count() === 1, `granting access takes ${calls} requests`);
  // the token is revoked elsewhere
  await post(`/api/v2/org/tokens/${second.token_info.id}/revoke`); await p.click('#refreshBtn'); await p.waitForSelector('#authMsg >> text=Your session has ended');
  ok(!(await p.isVisible('#console')) && await p.locator('#principalsBody >> text=Olivia').count() === 0, 'a revoked token ends the session and clears the data');
  // rate limit
  await connect(tok); await p.waitForSelector('#console >> text=Olivia Owner');
  for (let i = 0; i < 15 && await p.textContent('#connBadge') === 'Connected'; i++) { const res = p.waitForResponse(/org\/sends/); await p.click('#refreshBtn'); await res; await p.waitForTimeout(100); }
  ok(await p.textContent('#connBadge') === 'Out of date' && /Rate limit exceeded. Try again in \d+ s/.test(await p.textContent('#bannerMsg')), 'the rate limit is a warning'); await a.shot('4-rate-limit');
  ok(await p.isVisible('#logoutBtn') && await p.isVisible('#principalsBody >> text=Olivia Owner') && !(await p.isVisible('#authScreen')), 'and keeps the session and data');
  await p.click('#logoutBtn'); await p.waitForSelector('#authMsg >> text=Signed out.'); ok(await p.locator('#principalsBody >> text=Olivia').count() === 0, 'signing out clears the data');
  await p.setViewportSize({ width: 390, height: 800 }); ok(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth) <= 0, 'sign-in fits a phone'); await a.shot('4-signin-phone');
  const bad = a.bad.filter(m => !/ 429 \(/.test(m)); // the rate limit check causes these
  ok(!bad.length && !a.ext.length, `clean ${bad[0] || ''}${a.ext[0] || ''}`); await a.b.close(); done();
})().catch(e => { console.log('CRASH', e.message.slice(0, 500)); process.exit(1); });
