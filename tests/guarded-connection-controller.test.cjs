// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto');
const {GuardedConnectionController}=require('../src/lib/guarded-connection-controller.cjs');
const {qualification,verifyFiles,names,proofNames}=require('../src/lib/qualified-windows-guard.cjs');
const settings={proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false,warpMode:'off',transport:'auto',upstream:{enabled:false}};
const resolved=[{candidate:{id:'edge',host:'edge.example',port:443},ip:'1.2.3.4'},{candidate:{id:'second',host:'second.example',port:443},ip:'1.2.3.5'}];
function fixture(initial='off'){
 let state=initial,now=100000,prepares=0,attempts=0,fail=null;
 const runtime={snapshot:()=>({state,active:state==='armed'}),connect:async(plan,i,options)=>{
  attempts++;assert.equal(options.sessionData.pass.token,'fixture');assert.equal(plan.attempts[i].ip,resolved[i].ip);
  if(fail){state=fail.state;throw Object.assign(Error('fixture failure'),{status:fail.status});}
  state='armed';return runtime.snapshot();
 },stop:async({disable}={})=>{state=disable?'off':'blocked';return runtime.snapshot();}};
 const controller=new GuardedConnectionController({runtime,now:()=>now});
 const input={mode:'advanced',settings,accountId:'a',prepare:async()=>{prepares++;return {accountId:'a',pass:{token:'fixture',expiresAt:200000},resolved};}};
 return {controller,input,advance:()=>{now=200000;},failure:f=>{fail=f;},counts:()=>[prepares,attempts]};
}
test('retained advanced guard reuses exact plan without unguarded bootstrap',async()=>{
 const f=fixture();await f.controller.connect(f.input);await f.controller.stop({explicit:true});
 await f.controller.connect(f.input);assert.deepEqual(f.counts(),[1,2]);await f.controller.stop();
 f.advance();await assert.rejects(f.controller.connect(f.input),/remains blocked/);
 assert.equal(f.controller.snapshot().state,'blocked');assert.deepEqual(f.counts(),[1,2]);
 await f.controller.disable();assert.equal(f.controller.snapshot().state,'off');
});
test('recovered block without authenticated plan never calls prepare',async()=>{
 const f=fixture('blocked');await assert.rejects(f.controller.connect(f.input),/remains blocked/);assert.deepEqual(f.counts(),[0,0]);
});
test('uncertainty and authentication failures are terminal, not direct fallback',async()=>{
 for(const error of [{state:'uncertain'},{state:'blocked',status:403}]){
  const f=fixture();f.failure(error);await assert.rejects(f.controller.connect(f.input),/fixture failure/);assert.deepEqual(f.counts(),[1,1]);
 }
});
test('aborted connection and incompatible settings do not bootstrap',async()=>{
 const f=fixture(),abort=new AbortController();abort.abort();
 await assert.rejects(f.controller.connect({...f.input,signal:abort.signal}));
 await assert.rejects(f.controller.connect({...f.input,settings:{...settings,lanAccess:true}}),/requires/);
 assert.deepEqual(f.counts(),[0,0]);
});
test('qualification requires all independent proofs, exact inventory, and bytes',()=>{
 for(const arch of ['x64','ia32','arm64'])assert.equal(qualification(arch),null);
 const directory=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'predator-guard-fixture-'));
 try{
  const files={};for(const name of names){const bytes=Buffer.from('fixture '+name);fs.writeFileSync(path.join(directory,name),bytes);files[name]=crypto.createHash('sha256').update(bytes).digest('hex');}
  const acceptance=Object.fromEntries(proofNames.map(n=>[n,true]));
  const spec={approved:true,evidenceSha256:'a'.repeat(64),files,acceptance};
  const pins={schema:1,version:require('../package.json').version,windows:{x64:spec}};
  assert.equal(qualification('x64',pins),spec);
  for(const name of proofNames){assert.throws(()=>qualification('x64',{...pins,windows:{x64:{...spec,acceptance:{...acceptance,[name]:false}}}}),/incomplete/);}
  verifyFiles(directory,spec);fs.appendFileSync(path.join(directory,names[0]),'changed');assert.throws(()=>verifyFiles(directory,spec),/integrity/);
 }finally{fs.rmSync(directory,{recursive:true,force:true});}
});


test('restart restores a valid pass only for exact retained native bootstrap',async()=>{
 const {planGuardConnection}=require('../src/lib/guard-connection-plan.cjs');
 let state='off',persisted=null,retained=null,prepared=0,connected=0,now=100000;
 const store={load:()=>structuredClone(persisted),save:v=>{persisted=structuredClone(v);},clear:()=>{persisted=null;}};
 const runtime={snapshot:()=>({state,active:state==='armed'}),retainedBootstrap:()=>state==='blocked'?retained:null,
  connect:async(plan,i,options)=>{assert(persisted,'must persist before arming');if(retained)assert.deepEqual(plan.bootstrap,retained);retained=plan.bootstrap;assert.equal(options.sessionData.pass.token,'fixture');connected++;state='armed';return runtime.snapshot();},
  stop:async({disable}={})=>{state=disable?'off':'blocked';return runtime.snapshot();}};
 const input={mode:'advanced',settings,accountId:'a',prepare:async()=>{prepared++;return {accountId:'a',pass:{token:'fixture',expiresAt:200000,refreshToken:'never-save'},resolved};}};
 const start=()=>new GuardedConnectionController({runtime,now:()=>now,reconnectStore:store});
 await start().connect(input);assert.equal(persisted.pass.refreshToken,undefined);
 const a=start();await a.stop({explicit:true});
 await start().connect(input);assert.equal(prepared,1);assert.equal(connected,2);await a.stop();
 const good=structuredClone(persisted);
 persisted.bootstrap.owner='cd'.repeat(12);
 await assert.rejects(start().connect(input),/remains blocked/);
 persisted=structuredClone(good);persisted.resolved[0].ip='1.2.3.8';
 await assert.rejects(start().connect(input),/remains blocked/);
 persisted=structuredClone(good);await assert.rejects(start().connect({...input,accountId:'other'}),/remains blocked/);
 now=200000;await assert.rejects(start().connect(input),/remains blocked/);
 assert.equal(state,'blocked');assert.equal(prepared,1);assert.equal(connected,2);
 await start().disable();assert.equal(persisted,null);
});
test('failed encrypted persistence aborts before any persistent firewall arm',async()=>{
 const f=fixture();f.controller.reconnectStore={load:()=>null,save:()=>{throw Error('vault unavailable');},clear:()=>{}};
 await assert.rejects(f.controller.connect(f.input),/vault unavailable/);
 assert.deepEqual(f.counts(),[1,0]);
});
test('guard reconnect remains only in encrypted vault, not public settings or backup',()=>{
 const {Store}=require('../src/lib/store.cjs');
 const {makeBackup}=require('../src/lib/secure-backup.cjs');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-guard-vault-'));
 // Fixture only; actual Electron uses OS-bound safeStorage.
 const safe={isEncryptionAvailable:()=>true,encryptString:s=>Buffer.from(s).map(b=>b^0x53),decryptString:b=>Buffer.from(b).map(v=>v^0x53).toString()};
 try{
  let store=new Store(dir,safe);const id=store.addAccount({email:'fixture@example.test',token:'auth-fixture'});
  store.setGuardReconnect({schema:1,accountId:id,pass:{token:'private-pass-fixture'}});
  assert(!fs.readFileSync(path.join(dir,'vault.bin')).includes(Buffer.from('private-pass-fixture')));
  store=new Store(dir,safe);assert.equal(store.guardReconnect.pass.token,'private-pass-fixture');
  assert(!JSON.stringify(store.publicSettings()).includes('private-pass-fixture'));
  assert(!JSON.stringify(store.publicAccounts()).includes('private-pass-fixture'));
  assert(!JSON.stringify(makeBackup(store,true)).includes('private-pass-fixture'));
  store.setAuth(null);assert.equal(store.guardReconnect,null);
  assert.equal(new Store(dir,safe).guardReconnect,null);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});


test('native guard distribution never accepts candidate binaries or missing qualification',()=>{
 const g=require('../scripts/native-guard-resources.cjs');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-guard-package-'));
 const prev=process.env.PREDATOR_REQUIRE_NATIVE_GUARD,warp=process.env.PREDATOR_REQUIRE_BUNDLED_WARP;
 try{
  delete process.env.PREDATOR_REQUIRE_NATIVE_GUARD;delete process.env.PREDATOR_REQUIRE_BUNDLED_WARP;
  assert.deepEqual(g.nativeGuardResources('x64'),[]);
  assert.equal(g.verifyPackagedGuard(dir,'x64'),false);
  process.env.PREDATOR_REQUIRE_BUNDLED_WARP='1';
  assert.deepEqual(g.nativeGuardResources('x64'),[]);
  assert.equal(g.verifyPackagedGuard(dir,'x64'),false);
  fs.writeFileSync(path.join(dir,names[0]),'candidate');
  assert.throws(()=>g.verifyPackagedGuard(dir,'x64'),/Unqualified/);
  process.env.PREDATOR_REQUIRE_NATIVE_GUARD='1';
  assert.throws(()=>g.nativeGuardResources('x64'),/qualification required/);
  assert.throws(()=>g.assertReleaseGuardQualification(),/Missing independently qualified/);
 }finally{
  if(prev===undefined)delete process.env.PREDATOR_REQUIRE_NATIVE_GUARD;else process.env.PREDATOR_REQUIRE_NATIVE_GUARD=prev;
  if(warp===undefined)delete process.env.PREDATOR_REQUIRE_BUNDLED_WARP;else process.env.PREDATOR_REQUIRE_BUNDLED_WARP=warp;
  fs.rmSync(dir,{recursive:true,force:true});
 }
});
