const { start, ok, done, C, R, HOME } = require('./lib'); const fs=require('fs');
// WCAG contrast of every visible text node against its nearest opaque background
const contrast = () => { const lum=c=>{const v=c.slice(0,3).map(x=>{x/=255;return x<=.03928?x/12.92:((x+.055)/1.055)**2.4});return .2126*v[0]+.7152*v[1]+.0722*v[2]};
  const parse=s=>{const m=s.match(/[\d.]+/g).map(Number);return m.length<4?[...m,1]:m}; const over=(a,b)=>a.slice(0,3).map((x,i)=>x*a[3]+b[i]*(1-a[3])).concat(1);
  const bg=e=>{const st=[];for(;e;e=e.parentElement){const c=parse(getComputedStyle(e).backgroundColor);st.push(c);if(c[3]===1)break}let r=[0,0,0,1];for(const c of st.reverse())r=over(c,r);return r};
  const out=new Set(),w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);while(w.nextNode()){const t=w.currentNode,e=t.parentElement;if(!t.textContent.trim()||!e.checkVisibility({opacityProperty:true,visibilityProperty:true})||e.disabled||e.tagName==='OPTION')continue;
  const top=document.querySelector('dialog[open]')||[...document.querySelectorAll('.modal-backdrop:not(.hidden)')][0]; if(top&&!top.contains(e))continue;
  const b=bg(e),f=over(parse(getComputedStyle(e).color),b),x=lum(f),y=lum(b),r=(Math.max(x,y)+.05)/(Math.min(x,y)+.05);if(r<4.5)out.add(`${r.toFixed(1)} "${t.textContent.trim().slice(0,24)}" .${e.className}`)}return [...out]};
const overflow = () => document.documentElement.scrollWidth - innerWidth;
(async () => {
  const tok = fs.readFileSync(HOME + '/owner.tok', 'utf8'); const H={ Authorization:`Bearer ${tok}`,'Content-Type':'application/json' };
  const post=(u,b)=>fetch(R+u,{method:'POST',headers:H,body:JSON.stringify(b)}).then(r=>r.json());
  const bob=await post('/api/v2/org/principals',{name:'Bob Rahman',kind:'person',org_role:'member'}), ci=await post('/api/v2/org/principals',{name:'ci-prod',kind:'machine',org_role:'machine'}), eve=await post('/api/v2/org/principals',{name:'Eve',kind:'person',org_role:'auditor'});
  await post('/api/v2/vaults/app%2Fprod/acl',{principal_id:bob.principal.id,perm:'write'}); await post('/api/v2/vaults/app%2Fprod/acl',{principal_id:ci.principal.id,perm:'read'}); await post('/api/v2/vaults/app%2Fprod/acl',{principal_id:eve.principal.id,perm:'read'});
  await post('/api/v2/org/devices',{device_id:'dev_bob_mac',principal_id:bob.principal.id,fingerprint:'9f:21'}); await post(`/api/v2/org/principals/${eve.principal.id}/offboard`,{});
  let first=true;
  for (const theme of ['dark','light']) {
    const a=await start(theme), p=a.p; await p.goto(R+'/admin'); ok(await p.evaluate(()=>document.documentElement.dataset.theme)===theme, `admin follows the system ${theme} theme`);
    await p.fill('#tokenInput',tok); await p.keyboard.press('Enter'); await p.waitForSelector('text=Bob Rahman'); await a.shot(`2-admin-${theme}`); const low=[];
    for (const t of ['people','offboarding','devices','acls','vaults','requests','tokens','github','webhooks','audit','server']) { await p.click(`[data-tab=${t}]`); low.push(...await p.evaluate(contrast)); }
    await p.click('[data-tab=people]'); await p.click('#addPrincipalBtn'); await p.waitForTimeout(250); low.push(...await p.evaluate(contrast)); await a.shot(`3-add-${theme}`); await p.keyboard.press('Escape'); await p.click('#addMachineBtn'); await p.waitForTimeout(250); low.push(...await p.evaluate(contrast)); await a.shot(`3-machine-${theme}`); await p.keyboard.press('Escape');
    await p.click('[data-tab=offboarding]'); if(theme==='dark') await a.shot('2-admin-offboarding'); ok(!low.length, `admin ${theme} contrast ${[...new Set(low)].slice(0,6).join('; ')}`);
    await p.setViewportSize({width:390,height:800}); await p.click('[data-tab=people]'); ok(await p.evaluate(overflow)<=0, `admin ${theme} fits a phone`); if(theme==='light') await a.shot('2-admin-phone');
    ok(!a.bad.length && !a.ext.length, `admin ${theme} clean ${a.bad[0]||''}${a.ext[0]||''}`); await a.b.close();
    const c=await start(theme), q=c.p; await q.goto(C); const cl=[];
    if (first) { await q.fill('#setup-pw','Correct-Horse-9!x'); await q.fill('#setup-pw2','Correct-Horse-9!x'); await q.keyboard.press('Enter'); await q.waitForSelector('.vault-folder-card'); await q.click('.topbar >> text=My ID'); await q.waitForSelector('#identity-create:not(.hidden)'); await q.fill('#identity-new-name','Alice'); await q.keyboard.press('Enter'); await q.waitForSelector('#identity-ready:not(.hidden)'); await q.keyboard.press('Escape');
      await q.click('button[title="Create new team vault"]'); await q.fill('#new-vault-name','team-infra'); await q.fill('#new-vault-desc','Backend and databases'); await q.click('#new-vault-submit'); await q.waitForSelector('#vault-badge-row:not(.hidden)');
      const o={origin:C}; for (const [label,type,secret] of [['github','password','alice:pw|domain:github.com'],['stripe-key','token','sk_test'],['prod-server','ssh','root:10.0.0.1|port:22']]) await q.evaluate(b=>fetch('/api/vaults/team-infra/secrets',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}).then(r=>r.status),{label,type,secret}); first=false; await q.reload(); }
    else { cl.push(...await q.evaluate(contrast)); await c.shot('2-login-light'); await q.fill('#login-pw','Correct-Horse-9!x'); await q.keyboard.press('Enter'); }
    await q.waitForSelector('.vault-folder-card'); await q.waitForSelector('#setup-guide:not(.hidden)'); cl.push(...await q.evaluate(contrast)); await c.shot(`2-client-home-${theme}`);
    await q.click('.vault-folder-card:has-text("team-infra")'); await q.waitForSelector('.secret-card'); cl.push(...await q.evaluate(contrast)); await c.shot(`2-client-vault-${theme}`); await q.click('#view-list-btn'); await q.waitForTimeout(250); cl.push(...await q.evaluate(contrast));
    for (const [open,name] of [['button[title="Create new team vault"]','newvault'],['#vault-badge-row >> text=Team','team'],['#vault-badge-row >> text=Log','audit'],['.topbar >> text=Add','add'],['.topbar >> text=My ID','id'],['.topbar >> text=Backup','backup'],['.topbar >> text=SSH','ssh']]) { await q.click(open); await q.waitForTimeout(450); cl.push(...await q.evaluate(contrast)); if (['team','audit','add'].includes(name)) await c.shot(`2-${name}-${theme}`); await q.keyboard.press('Escape'); }
    ok(!cl.length, `client ${theme} contrast ${[...new Set(cl)].slice(0,14).join('; ')}`);
    await q.setViewportSize({width:390,height:800}); ok(await q.evaluate(overflow)<=0, `client ${theme} fits a phone`); await c.shot(`2-client-phone-${theme}`);
    await q.setViewportSize({width:1280,height:800}); await q.click('[data-theme-toggle]'); await q.reload(); await q.waitForSelector('.vault-folder-card'); ok(await q.evaluate(()=>document.documentElement.dataset.theme)!==theme, 'theme choice is remembered');
    ok(!c.bad.length && !c.ext.length, `client ${theme} clean ${c.bad[0]||''}${c.ext[0]||''}`); await c.b.close();
  }
  done();
})().catch(e => { console.log('CRASH', e.message.slice(0, 500)); process.exit(1); });
