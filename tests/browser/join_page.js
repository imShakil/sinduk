const { start, ok, done, R, HOME } = require('./lib'); const fs = require('fs');
// The page an invite link opens
(async () => {
  const tok = fs.readFileSync(HOME + '/owner.tok', 'utf8');
  const post = (u, b) => fetch(R + u, { method: 'POST', headers: { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' }, body: JSON.stringify(b || {}) }).then(r => r.json());
  const { url, invite } = await post('/api/v2/org/invites', { name: 'Bob <b>', vaults: [{ vault_id: 'app/prod', perm: 'write' }] });
  for (const theme of ['dark', 'light']) {
    const a = await start(theme), p = a.p, urls = []; p.on('request', r => urls.push(r.url()));
    await p.goto(url); await p.waitForSelector('#joinSteps:not(.hidden)');
    ok(/Olivia Owner invited you/.test(await p.textContent('h1')) && /Hi Bob <b>\./.test(await p.textContent('#joinIntro')), `${theme}: says who invited whom`);
    await p.click('[data-copy=joinCommand]'); ok(await p.evaluate(() => navigator.clipboard.readText()) === `sinduk join "${url}"`, 'the command is copied whole');
    ok(!urls.some(u => u.includes(url.split('#')[1]) && !u.includes('#')), 'the secret is never part of a requested address'); await a.shot(`6-join-${theme}`);
    await p.setViewportSize({ width: 390, height: 800 }); ok(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth) <= 0, 'fits a phone'); await a.shot(`6-join-phone-${theme}`);
    ok(!a.bad.length && !a.ext.length, `clean ${a.bad[0] || ''}${a.ext[0] || ''}`); await a.b.close();
  }
  const a = await start('light'), p = a.p;
  await p.goto(url.split('#')[0]); await p.waitForSelector('#joinError >> text=incomplete'); ok(true, 'a cut-off link says so');
  await post(`/api/v2/org/invites/${invite.id}/cancel`); await p.goto('about:blank'); await p.goto(url); await p.waitForSelector('#joinError >> text=cancelled'); ok(await p.isHidden('#joinSteps'), 'a cancelled link shows no command');
  await a.b.close(); done();
})().catch(e => { console.log('CRASH', e.message.slice(0, 500)); process.exit(1); });
