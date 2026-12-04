// SPDX-License-Identifier: GPL-3.0-or-later
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {Store}=require('../src/lib/store.cjs'),{DEFAULTS}=require('../src/lib/settings.cjs');
const {AccountCoordinator}=require('../src/lib/accounts.cjs'),{TrafficLedger}=require('../src/lib/traffic.cjs');
const safe={isEncryptionAvailable:()=>true,encryptString:s=>Buffer.from(s).reverse(),decryptString:b=>Buffer.from(b).reverse().toString()};
function setup(){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'fox-accounts-'));return {dir,store:new Store(dir,{...safe})};}
test('legacy account migrates without dropping its refresh token or server cache',()=>{const {dir}=setup();try{const auth={email:'one@example.com',access_token:'old',refresh_token:'refresh'};fs.writeFileSync(path.join(dir,'vault.bin'),safe.encryptString(JSON.stringify({auth,settings:DEFAULTS})));const s=new Store(dir,safe);assert.equal(s.accounts.length,1);assert.deepEqual(s.auth,auth);s.persist();const next=new Store(dir,safe);assert.equal(next.activeAccountId,s.activeAccountId);assert.deepEqual(next.auth,auth);}finally{fs.rmSync(dir,{recursive:true,force:true});}});
test('account tokens stay bound to their owner through switching and refresh',()=>{const {dir,store:s}=setup();try{const first=s.addAccount({email:'one@example.com',access_token:'one'}),bound=s.accountStore(first);const second=s.addAccount({email:'two@example.com',access_token:'two'});bound.setAuth({email:'one@example.com',access_token:'renewed'});assert.equal(s.auth.access_token,'two');assert.equal(s.accounts.find(a=>a.id===first).auth.access_token,'renewed');s.addAccount({email:'ONE@example.com',access_token:'updated'});assert.equal(s.accounts.length,2);s.selectAccount(second);s.removeAccount(first);assert.equal(s.activeAccountId,second);assert(!JSON.stringify(s.publicAccounts()).includes('access_token'));assert(!fs.readFileSync(path.join(dir,'vault.bin'),'utf8').includes('access_token'));}finally{fs.rmSync(dir,{recursive:true,force:true});}});
test('account update rolls back when encrypted storage is unavailable',()=>{const {dir,store:s}=setup();try{s.addAccount({email:'one@example.com',access_token:'one'});s.safe.isEncryptionAvailable=()=>false;assert.throws(()=>s.addAccount({email:'two@example.com',access_token:'two'}));assert.equal(s.accounts.length,1);assert.equal(s.auth.access_token,'one');}finally{fs.rmSync(dir,{recursive:true,force:true});}});
test('automatic switching skips exhausted accounts and verifies the backup pass',async()=>{const {dir,store:s}=setup();try{const a=s.addAccount({email:'one@example.com'}),b=s.addAccount({email:'two@example.com'});s.selectAccount(a);const calls=[],manager=new AccountCoordinator(s,id=>({pass:async()=>{calls.push(id);return {token:id,quotaLimit:'50',quotaRemaining:id===a?'0':'25'};}}));const result=await manager.prepare();assert.equal(result.id,b);assert.equal(s.activeAccountId,b);assert.deepEqual(calls,[a,b]);assert.equal(s.accounts.find(p=>p.id===a).status,'exhausted');}finally{fs.rmSync(dir,{recursive:true,force:true});}});
test('automatic switching respects manual preference and bounds an exhausted pool',async()=>{const {dir,store:s}=setup();try{const a=s.addAccount({email:'one@example.com'});s.addAccount({email:'two@example.com'});s.selectAccount(a);let calls=0;const manager=new AccountCoordinator(s,()=>({pass:async()=>{calls++;return {quotaRemaining:'0'};}}));s.setAccountPreferences(false);await assert.rejects(manager.prepare());assert.equal(calls,1);assert.equal(s.activeAccountId,a);s.setAccountPreferences(true);calls=0;await assert.rejects(manager.prepare());assert.equal(calls,2);}finally{fs.rmSync(dir,{recursive:true,force:true});}});
test('a network error does not silently switch the selected account',async()=>{const {dir,store:s}=setup();try{const a=s.addAccount({email:'one@example.com'});s.addAccount({email:'two@example.com'});s.selectAccount(a);let calls=0;const manager=new AccountCoordinator(s,()=>({pass:async()=>{calls++;throw Error('Offline');}}));await assert.rejects(manager.prepare(),/Offline/);assert.equal(calls,1);assert.equal(s.activeAccountId,a);const check=new AccountCoordinator(s,()=>({account:async()=>{throw Error('Offline');}}));assert.equal(await check.confirmExhausted(a,{status:429}),false);assert.equal(await check.confirmExhausted(a,{quota:{remaining:'0',limit:'50'}}),true);}finally{fs.rmSync(dir,{recursive:true,force:true});}});
test('traffic totals survive disconnect and restart without double counting',()=>{let now=1000,saved;const ledger=new TrafficLedger(null,s=>{saved=structuredClone(s)},()=>now);ledger.begin();ledger.observe(100,200);ledger.observe(100,200);now+=6000;ledger.observe(140,250);ledger.finish();assert.equal(saved.totalUp,140);assert.equal(saved.totalDown,250);assert.equal(saved.session.duration,6000);const next=new TrafficLedger(saved,s=>{saved=s},()=>now);assert.equal(next.session.down,250);next.begin();next.observe(20,30);next.finish();assert.equal(saved.totalUp,160);assert.equal(saved.totalDown,280);assert.equal(saved.session.up,20);});
test('account handover continues one traffic session with a new transport counter',()=>{let now=1000,saved;const ledger=new TrafficLedger(null,s=>{saved=s},()=>now);ledger.begin();ledger.observe(100,200);ledger.suspended=true;ledger.observe(1000,2000);now+=2000;ledger.begin(true);ledger.observe(10,20);ledger.finish();assert.equal(saved.totalUp,110);assert.equal(saved.totalDown,220);assert.equal(saved.session.up,110);assert.equal(saved.session.duration,2000);});

test('concurrent token requests share one refresh and logout cannot restore a session',async()=>{const {Auth}=require('../src/lib/auth.cjs');let count=0,release;const saved={auth:{access_token:'old',refresh_token:'refresh',expiresAt:0},setAuth(value){this.auth=value;}};const auth=new Auth({},saved);auth.request=async()=>{count++;await new Promise(r=>{release=r});return {access_token:'new',expires_in:3600};};const a=auth.token(),b=auth.token();release();assert.deepEqual(await Promise.all([a,b]),['new','new']);assert.equal(count,1);saved.auth={access_token:'old',refresh_token:'refresh',expiresAt:0};const pending=auth.token();saved.auth=null;release();await assert.rejects(pending,/Account changed/);assert.equal(saved.auth,null);});

test('account policy migration, backup ordering and opt-in alerts are bounded',()=>{
 const {accountPreferences,updateAccountPreferences,orderedAccounts,QuotaAlerts}=require('../src/lib/account-policy.cjs');
 const now=1000000,p=accountPreferences({autoSwitch:false});
 assert.deepEqual(p,{autoSwitch:false,backupOrder:'saved',quotaNotifications:false});
 const prefs=updateAccountPreferences(updateAccountPreferences(updateAccountPreferences(p,true),{backupOrder:'verified'}),{quotaNotifications:true});
 const profiles=[{id:'one',auth:{},active:true,status:'ready',checkedAt:now,quota:{limit:'100',remaining:'9'}},{id:'two',auth:{},status:'ready',checkedAt:1,quota:{remaining:'50'}},{id:'three',auth:{},status:'ready',checkedAt:now,quota:{remaining:'20'}}];
 assert.deepEqual(orderedAccounts(profiles,'one',prefs,[],now).map(a=>a.id),['one','three','two']);
 assert.deepEqual(orderedAccounts(profiles,'one',p,[],now).map(a=>a.id),['one']);
 assert.throws(()=>updateAccountPreferences(p,{backupOrder:'invalid'}));
 const alerts=new QuotaAlerts(),s={accounts:profiles,accountPreferences:prefs};
 assert.match(alerts.observe(s,now),/10%/);assert.equal(alerts.observe(s,now),null);
 profiles[0].quota.remaining='0';assert.match(alerts.observe(s,now),/no data/);assert.equal(alerts.observe(s,now),null);
 profiles[0].quota.remaining='15';assert.equal(alerts.observe(s,now),null);
 profiles[0].quota.remaining='20';assert.equal(alerts.observe(s,now),null);
 profiles[0].quota.remaining='8';assert.match(alerts.observe(s,now),/10%/);
 assert.equal(alerts.observe({...s,accountPreferences:p},now),null);
 assert.equal(alerts.observe(s,now+900001),null);
 profiles[0].quota.remaining='garbage';assert.equal(alerts.observe(s,now),null);
});
test('a backup-account transport error does not cascade through saved accounts',async()=>{
 const {dir,store:s}=setup();try{
  const a=s.addAccount({email:'one@example.test'}),b=s.addAccount({email:'two@example.test'}),c=s.addAccount({email:'three@example.test'});s.selectAccount(a);
  const calls=[],manager=new AccountCoordinator(s,id=>({pass:async()=>{calls.push(id);if(id===a)return {quotaRemaining:'0'};throw Error('offline');}}));
  await assert.rejects(manager.prepare(),/offline/);assert.deepEqual(calls,[a,b]);assert.equal(s.activeAccountId,a);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('account preferences survive reload and rollback without changing credentials',()=>{
 const {dir,store:s}=setup();try{
  s.addAccount({email:'one@example.test',access_token:'fixture'});s.setAccountPreferences({backupOrder:'verified'});s.setAccountPreferences({quotaNotifications:true});s.setAccountPreferences(false);
  const restored=new Store(dir,safe);assert.deepEqual(restored.accountPreferences,{autoSwitch:false,backupOrder:'verified',quotaNotifications:true});
  s.safe.isEncryptionAvailable=()=>false;assert.throws(()=>s.setAccountPreferences({quotaNotifications:false}));assert.equal(s.accountPreferences.quotaNotifications,true);assert.equal(s.auth.access_token,'fixture');
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});


test('cancelled account preparation never selects a late backup',async()=>{
 const {dir,store:s}=setup();try{
  const a=s.addAccount({email:'one@example.test'}),b=s.addAccount({email:'two@example.test'});s.selectAccount(a);
  let current=true,release;const manager=new AccountCoordinator(s,id=>({pass:async()=>id===a?{quotaRemaining:'0'}:new Promise(r=>release=r)}));
  const pending=manager.prepare({isCurrent:()=>current});await new Promise(r=>setImmediate(r));current=false;release({token:'fixture',quotaRemaining:'50'});
  await assert.rejects(pending,/cancelled/);assert.equal(s.activeAccountId,a);assert.equal(s.accounts.find(p=>p.id===b).quota,null);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('malformed quota facts never trigger an exhaustion handover',()=>{
 const {knownEmpty}=require('../src/lib/accounts.cjs');
 for(const remaining of [false,null,[],{},-1,'-1','', '0x0','bad'])assert.equal(knownEmpty({remaining}),false);
 assert(knownEmpty({remaining:'0'}));assert(!knownEmpty({remaining:0,unlimited:true}));
});
test('obsolete proxy-pass response cannot report exhaustion against a new session',async()=>{
 const {ProxyPassRecovery}=require('../src/lib/proxy-pass-recovery.cjs');
 let active=true,release,exhausted=0;
 const r=new ProxyPassRecovery({getPass:()=>new Promise(r=>release=r),applyPass:()=>assert.fail('stale application'),onExhausted:()=>exhausted++,canApply:()=>active,log:()=>{}});
 const pending=r.handle({status:403});active=false;release({quotaRemaining:'0'});assert.equal(await pending,false);
 await r.handle({status:429,quota:{remaining:'0'}});assert.equal(exhausted,0);
});
