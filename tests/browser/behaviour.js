const { start, ok, done, C, R, HOME } = require('./lib'); const fs=require('fs'); const { execFileSync }=require('child_process');
(async () => {
  const tok = fs.readFileSync(HOME + '/owner.tok', 'utf8');
  // ---------- admin
  const a = await start(); let p = a.p;
  await p.goto(R + '/admin'); await p.fill('#tokenInput', tok); await p.click('#connectBtn');
  await p.waitForSelector('text=Olivia Owner');
  ok(await p.locator('#principalsBody tr', { hasText: 'Olivia' }).locator('text=Offboard').count() === 0, 'the owner has no Offboard button');
  await p.click('#addPrincipalBtn'); await p.click('dialog button:text-is("Create invite link")'); ok(await p.locator('dialog >> text=Enter a name.').isVisible(), 'a name is required');
  await p.fill('#newName', 'Alice'); await p.fill('dialog .access-row input', 'team-infra'); await p.selectOption('dialog .access-row select', 'write'); await p.click('text=Another vault'); await a.shot('3-add'); await p.click('dialog summary'); await p.selectOption('#newConnect', 'token'); await p.click('dialog button:text-is("Add person")'); await p.waitForSelector('dialog .ui-secret');
  await a.shot('1-token'); await p.keyboard.press('Escape'); await p.keyboard.press('Escape');
  ok(await p.locator('dialog[open]').count() === 1, 'one-time token dialog survives Esc');
  await p.click('dialog button:has-text("Copy")'); const cmd = await p.inputValue('dialog input'), aliceTok = cmd.split('--token ')[1]; ok(cmd.startsWith('sinduk sync config set --server '+R+' --token sinduk_tok_'), 'ready-to-run command');
  ok(await p.evaluate(() => navigator.clipboard.readText()) === cmd, 'token copied');
  await p.click("dialog button:has-text(\"I've saved it\")");
  await p.waitForSelector('#principalsBody tr:has-text("Alice") >> text=team-infra'); ok(true, 'vault access granted while adding');
  await p.click('[data-tab=acls]'); await p.click('#grantAclBtn'); ok(await p.locator('#bannerMsg >> text=choose a person').isVisible(), 'grant needs a person');
  await p.fill('#aVault', 'team-infra'); await p.selectOption('#aPrincipal', { label: 'Alice' }); await p.selectOption('#aPerm', 'owner'); await p.click('#grantAclBtn');
  await p.waitForSelector('#aclBody >> text=Owner'); ok(true, 'owner access can be granted');
  await p.click('#aclBody button:has-text("Revoke")'); await a.shot('1-revoke'); await p.click('dialog button:has-text("Cancel")');
  ok(await p.locator('#aclBody >> text=team-infra').count() === 1, 'cancel keeps access');
  await p.click('[data-tab=people]'); await p.locator('#principalsBody tr', { hasText: 'Alice' }).locator('text=Offboard').click();
  ok(await p.locator('dialog h2:has-text("Offboard Alice?")').count() === 1, 'offboard asks first'); await p.keyboard.press('Escape');
  ok(await p.locator('#principalsBody tr', { hasText: 'Alice' }).locator('text=Active').count() === 1, 'Esc leaves Alice active');
  // ---------- client
  const c = await start(); p = c.p; global.cur = c;
  await p.goto(C); await p.fill('#setup-pw', 'Correct-Horse-9!x'); await p.fill('#setup-pw2', 'Correct-Horse-9!x'); await p.keyboard.press('Enter');
  await p.waitForSelector('.vault-folder-card');
  ok(await p.locator('#setup-guide li.done').count() === 0 && await p.locator('#setup-guide >> text=Create your identity').isVisible(), 'first-run guide starts at identity');
  await p.click('button[title="Create new team vault"]'); await p.fill('#new-vault-name', 'team-infra'); await p.click('#new-vault-submit');
  await p.waitForSelector('#identity-create:not(.hidden)'); ok(true, 'creating a vault without identity leads to identity setup');
  await p.fill('#identity-new-name', 'Alice'); await p.keyboard.press('Enter'); await p.waitForSelector('#identity-ready:not(.hidden)');
  await p.click('#identity-backdrop >> text=Copy'); ok((await p.evaluate(() => navigator.clipboard.readText())).startsWith('sinduk_id_'), 'sinduk_id copied');
  await c.shot('1-identity'); await p.keyboard.press('Escape');
  await p.click('button[title="Create new team vault"]'); await p.fill('#new-vault-name', 'team-infra'); await p.click('#new-vault-submit');
  await p.waitForSelector('#vault-badge-row:not(.hidden)');
  await p.click('.topbar >> text=Add'); await p.click('[data-type=token]'); await p.fill('#edit-label', 'API "key" <b>'); await p.fill('#edit-token', 'tok"en<1>'); await p.click('text=Save Secret');
  await p.waitForSelector('.secret-card'); ok((await p.textContent('.secret-card-label')) === 'API "key" <b>', 'label shown literally');
  await p.click('#vault-badge-row >> text=Sync'); await p.waitForSelector('#sync-backdrop:not(.hidden)');
  ok(/Add your sync server/.test(await p.textContent('#sync-settings-msg')), 'sync without a server opens settings');
  await p.fill('#sync-server-url', R); await p.fill('#sync-server-token', aliceTok); await p.click('text=Save & Test'); await p.waitForSelector('#sync-backdrop.hidden', { state: 'attached' });
  await p.click('#vault-badge-row >> text=Sync'); await p.waitForFunction(() => /sent your changes/.test(document.getElementById('global-toast')?.textContent)); ok(true, 'first sync pushes');
  await p.waitForTimeout(400); await p.click('#vault-badge-row >> text=Sync'); await p.waitForFunction(() => /Already up to date/.test(document.getElementById('global-toast')?.textContent)); ok(true, 'second sync is a no-op');
  await p.click('.secret-card'); await p.click('#view-backdrop >> text=Edit'); ok(await p.inputValue('#edit-token') === 'tok"en<1>', 'quoted value survives the edit form'); await p.keyboard.press('Escape');
  await p.click('.topbar >> text=Add'); await p.fill('#edit-label', 'github'); await p.fill('#edit-username', 'alice'); await p.fill('#edit-domain', 'github.com'); await p.fill('#edit-password', 'old-pass'); await p.click('text=Save Secret'); await p.waitForFunction(() => document.querySelectorAll('.secret-card').length === 2);
  await p.click('.secret-card:has-text("github")'); await p.click('#view-backdrop >> text=Edit'); await p.fill('#edit-password', 'new-pass'); await p.click('text=Save Secret'); await p.waitForSelector('#edit-backdrop.hidden', { state: 'attached' });
  await p.click('.secret-card:has-text("github")'); await p.click('#reveal-toggle-btn'); await p.waitForSelector('.reveal-pw-val'); const shown = await p.textContent('#reveal-text');
  ok(/alice/.test(shown) && /github\.com/.test(shown) && /new-pass/.test(shown), 'changing a password keeps username and domain'); await p.keyboard.press('Escape');
  await p.keyboard.press('Control+k'); ok(await p.evaluate(() => document.activeElement.id) === 'search-input', 'shortcuts work right after sign-in');
  await p.click('text=All Vaults'); await p.waitForTimeout(300); ok(!(await p.isVisible('#setup-guide')), 'guide disappears when all steps are done'); await p.click('.vault-folder-card:has-text("team-infra")');
  // malicious teammate: signed record whose id/type/label carry markup
  execFileSync(process.env.PYTHON || 'python', [__dirname + '/hostile_secret.py'], { env: { ...process.env, HOME }, stdio: 'inherit' });
  await p.click('text=All Vaults'); await p.click('.vault-folder-card:has-text("team-infra")'); await p.waitForFunction(() => document.querySelectorAll('.secret-card').length === 3);
  await p.locator('.secret-card').first().hover(); for (const v of ['#view-list-btn', '#view-grid-btn']) { await p.click(v); }
  for (const x of await p.locator('.secret-card').all()) { await x.click(); await p.keyboard.press('Escape'); }
  await p.waitForTimeout(300); ok(await p.evaluate(() => window.pwned === undefined), 'markup in a synced secret never runs');
  ok(await p.locator('.secret-card img').count() === 0, 'and is not rendered as HTML');
  await p.locator('.secret-card', { hasText: 'API' }).click(); await p.click('#view-backdrop >> text=Delete'); await c.shot('1-delete'); await p.click('dialog button:has-text("Delete")');
  await p.waitForFunction(() => document.querySelectorAll('.secret-card').length === 2); ok(true, 'delete works through the dialog');
  // remove and get back
  const home = () => p.click('.explorer-toolbar >> text=All Vaults'), card = p.locator('.vault-folder-card:has-text("team-infra")');
  await home(); await card.hover(); await card.locator('.vault-remove-btn').click(); await p.click('dialog button:has-text("Cancel")'); ok(await card.count() === 1, 'cancel keeps the vault');
  await p.request.post(C + '/api/vaults/team-infra/secrets', { data: { label: 'late', type: 'token', secret: 'x' }, headers: { Origin: C } });
  await card.click(); await p.waitForSelector('.secret-card:has-text("late")'); await p.click('#vault-badge-row >> text=Sync'); await p.waitForFunction(() => /Synced|up to date/.test(document.getElementById('global-toast')?.textContent));
  await home(); await card.hover(); await card.locator('.vault-remove-btn').click(); await c.shot('4-remove'); await p.click('dialog button:text-is("Remove")');
  await p.waitForFunction(() => !document.body.textContent.includes('Got team-infra') && document.querySelectorAll('.vault-remove-btn').length === 0); ok(true, 'a synced vault is removed after one question');
  await p.click('.vault-new-card'); await p.click('#vault-tab-get'); await p.fill('#get-vault-name', 'no-such-vault'); await p.click('#new-vault-submit'); ok(/no access/.test(await p.textContent('#new-vault-error:not(.hidden)')), 'getting an unknown vault explains why');
  await c.shot('4-get'); await p.fill('#get-vault-name', 'team-infra'); await p.keyboard.press('Enter'); await p.waitForSelector('.secret-card:has-text("late")'); ok(true, 'a shared vault can be fetched from the UI');
  await home(); await p.click('.vault-new-card'); await p.fill('#new-vault-name', 'only-here'); await p.request.post(C + '/api/sync/config', { data: {}, headers: { Origin: C } }); await p.click('#new-vault-submit'); await p.waitForSelector('#breadcrumb-current:has-text("only-here")');
  await p.click('#vault-badge-row >> text=Team'); await p.click('text=Remove from this computer'); await p.click('dialog button:text-is("Remove")');
  ok(await p.locator('dialog button:has-text("Remove anyway")').isDisabled(), 'the only copy needs its name typed'); await p.fill('dialog input', 'only-here'); await p.click('dialog button:has-text("Remove anyway")');
  await p.waitForFunction(() => document.querySelectorAll('.vault-remove-btn').length === 1); ok(true, 'and is then removed');
  await p.click('.topbar >> text=SSH'); await p.click('text=Stored Servers'); ok(await p.locator('#ssh-panel-stored.active').count() === 1, 'tabs work'); await p.keyboard.press('Escape');
  // sidebar minimize/expand + persistence across reload
  const fullW = await p.locator('.sidebar').evaluate(el => el.getBoundingClientRect().width);
  await p.click('#sidebar-collapse-btn'); await p.waitForTimeout(260);
  const slimW = await p.locator('.sidebar').evaluate(el => el.getBoundingClientRect().width);
  ok(fullW > 200 && slimW < 70, 'sidebar minimizes cleanly');
  await p.reload(); await p.waitForSelector('.vault-folder-card');
  ok(await p.locator('.sidebar.collapsed').count() === 1, 'sidebar collapsed state is remembered');
  await p.click('#sidebar-collapse-btn'); await p.waitForTimeout(260);
  ok(await p.locator('.sidebar').evaluate(el => el.getBoundingClientRect().width) > 200, 'sidebar expands back');
  await p.click('.topbar >> text=Sign out'); await p.waitForSelector('#login-overlay:not(.hidden)'); await p.fill('#login-pw', 'Correct-Horse-9!x'); await p.keyboard.press('Enter'); await p.waitForSelector('.vault-folder-card'); ok(true, 'vaults load right after signing in');
  for (const [n, s] of [['admin', a], ['client', c]]) { ok(!s.bad.length, `${n}: no script/CSP errors ${s.bad.slice(0,4).join(' | ')}`); ok(!s.ext.length, `${n}: no outside requests ${s.ext[0]||''}`); await s.b.close(); }
  done();
})().catch(async e => { console.log('CRASH', e.message.slice(0, 600), 'errors:', (global.cur?.bad||[]).join(' | ')); await global.cur?.shot('crash'); process.exit(1); });
