// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {policy,linuxRules,macRules,GuardLifecycle}=require('../src/lib/kill-switch-policy.cjs');
const {NftGuard,expectedNftTable,parseNftOwners,fingerprint}=require('../src/lib/kill-switch-native.cjs');
const {MacGuardNative,PARENT}=require('../src/lib/mac-kill-switch.cjs');
const {UnixGuardAdapter,ownershipCheck,successor,createNativeRecovery}=require('../src/lib/unix-guard-runtime.cjs');
const {DesktopGuardSession}=require('../src/lib/desktop-guard-session.cjs');
const settings={proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false};
function fixture(platform){
 const p=policy({platform,mode:'advanced',stage:'bootstrap',interfaceName:platform==='linux'?'foxvpn0':null,settings,owner:'ab'.repeat(12),peers:[{ip:'1.2.3.4',protocol:'tcp',port:443}]});
 const q=policy({platform,mode:'advanced',interfaceName:platform==='linux'?'foxvpn0':'utun7',settings,owner:'cd'.repeat(12),peers:p.peers});
 const entries=new Map(),rules=new Map(),writes=[];let locked=false,live=false,foreign=false;
 const journal={get:async o=>entries.get(o),save:async(o,v)=>entries.set(o,v),remove:async o=>entries.delete(o),owners:async()=>[...entries.keys()].sort(),
  withLock:async fn=>{assert(!locked,'recursive journal lock');locked=true;try{return await fn();}finally{locked=false;}}};
 const seed=(v,{pending=false,corrupt=false}={})=>{
  const native=platform==='linux'?expectedNftTable(v):macRules(v).install;
  const digest=platform==='linux'?fingerprint(native):fingerprint(native.split('\n').filter(Boolean));
  rules.set(v.owner,corrupt?(platform==='linux'?[]:'pass all\n'):native);
  entries.set(v.owner,{phase:pending?'pending':'installed',policy:v,...(pending?{}:{digest})});
 };
 const run=async(exe,args,body='')=>{
  if(exe==='ifconfig'){if(!live)throw Error('tunnel absent');return 'utun7: flags=8051\n inet 172.29.0.1\n inet6 fdfe:dcba:9876::1';}
  if(exe==='nft'){
   if(args.join(' ')==='-j list tables')return JSON.stringify({nftables:[...rules.keys(),...(foreign?['ef'.repeat(12)]:[])].map(o=>({table:{family:'inet',name:'predatorvpn_'+o}}))});
   if(args.join(' ').startsWith('-j list table inet '))return JSON.stringify({nftables:rules.get(args[4].slice('predatorvpn_'.length))});
   if(args.includes('--check'))return '';
   if(body.startsWith('delete table inet predatorvpn_')){const o=body.trim().slice('delete table inet predatorvpn_'.length);writes.push(['remove',o]);rules.delete(o);return '';}
   const v=[p,q,...[...entries.values()].map(e=>e.policy)].find(v=>linuxRules(v).install===body);
   assert(v,'unexpected nft command');writes.push(['install',v.owner]);rules.set(v.owner,expectedNftTable(v));return '';
  }
  if(args.join(' ')==='-s info')return 'Status: Enabled';
  if(args.join(' ')==='-sr')return PARENT;
  if(args.join(' ')==='-ss')return '';
  if(args.join(' ')==='-v -s Interfaces')return 'lo0 (skip)\nen0';
  if(args.join(' ')==='-a com.predatorvpn -s Anchors')return [...rules.keys(),...(foreign?['ef'.repeat(12)]:[])].map(o=>'com.predatorvpn/guard-'+o).join('\n');
  if(args.includes('-n'))return '';
  const o=args[1].split('guard-')[1];assert(o);
  if(args.includes('-sr'))return rules.get(o)||'';
  if(args.includes('-f')){writes.push([body?'install':'remove',o]);if(body)rules.set(o,body);else rules.delete(o);return '';}
  assert.fail('unexpected native command');
 };
 const guard=platform==='linux'?new NftGuard(run,{journal,isolatedLab:true,attest:async v=>v.stage==='bootstrap'||live}):new MacGuardNative({run,journal,isolatedLab:true});
 const adapter=new UnixGuardAdapter({platform,ownerJournal:journal,discover:()=>guard.discoverOwners(),make:()=>guard,isolatedLab:true});
 return {p,q,guard,adapter,seed,rules,entries,writes,foreign:()=>{foreign=true;},live:()=>{live=true;}};
}
for(const platform of ['linux','darwin']){
 test(platform+' crash after installing both stages prefers exact bootstrap; stale tunnel may be absent',async()=>{
  const f=fixture(platform);f.seed(f.p);f.seed(f.q,{pending:true});
  assert.equal(await f.adapter.reconcileTransition(f.p,f.q),'before');
  assert.deepEqual(f.writes,[['remove',f.q.owner]]);
  assert.deepEqual([...f.rules.keys()],[f.p.owner]);assert.equal(await f.adapter.status(f.p),'present');
 });
 test(platform+' crash with exact old tunnel only can downgrade without restoring tunnel permit',async()=>{
  const f=fixture(platform);f.seed(f.q,{pending:true});
  let stored={schema:1,current:f.q,pending:{before:f.q,after:f.p}};
  const journal={load:async()=>stored,save:async v=>{stored=v;}};
  const session=new DesktopGuardSession({adapter:f.adapter,journal,
   startTunnel:async()=>assert.fail('recovery started tunnel'),stopTunnel:async()=>assert.fail('recovery stopped unrelated tunnel'),
   bindPolicy:async()=>assert.fail('recovery granted permit'),bootstrapPolicy:v=>successor(v,'bootstrap',null)});
  const result=await session.recoverBlocked();assert.equal(result.state,'blocked');
  assert.equal(stored.current.stage,'bootstrap');assert.equal(stored.pending,null);
  assert.deepEqual(f.writes,[['install',stored.current.owner],['remove',f.q.owner]]);
 });
 test(platform+' modified or foreign native ownership remains uncertain and is never removed',async()=>{
  const f=fixture(platform);f.seed(f.p);f.seed(f.q,{corrupt:true});
  assert.equal(await f.adapter.reconcileTransition(f.p,f.q),'unknown');assert.deepEqual(f.writes,[]);
  f.foreign();await assert.rejects(f.adapter.reconcileTransition(f.p,f.q),/Unknown Unix firewall ownership/);
  assert.deepEqual(f.writes,[]);
 });
 test(platform+' independent inventory prevents empty session from silently ignoring orphaned rules or metadata',async()=>{
  const f=fixture(platform);f.seed(f.p);
  for(const native of [true,false]){
   if(!native)f.rules.clear();
   const g=new GuardLifecycle(f.adapter,{journal:{load:async()=>null,save:async()=>assert.fail('unexpected save')}});
   await assert.rejects(g.restoreJournal(),/Unknown Unix firewall ownership/);assert.equal(g.state,'uncertain');
   assert.deepEqual(f.writes,[]);
  }
 });
 test(platform+' explicit disable clears only matching absent owner metadata',async()=>{
  const f=fixture(platform);f.seed(f.p);f.rules.clear();
  const g=new GuardLifecycle(f.adapter,{journal:{load:async()=>({schema:1,current:f.p,pending:null}),save:async()=>{}}});
  await g.restoreJournal();assert.equal(g.state,'uncertain');
  await g.disconnect({explicit:true,disable:true});assert.equal(g.state,'off');assert.equal(f.entries.size,0);assert.deepEqual(f.writes,[]);
 });
}
test('native recovery entrypoint rejects Windows/nonroot and malformed namespace inventories',()=>{
 assert.throws(()=>createNativeRecovery({isolatedLab:false}),/Root-only/);
 assert.throws(()=>createNativeRecovery({isolatedLab:true,platform:'win32'}),/Root-only/);
 assert.throws(()=>parseNftOwners(JSON.stringify({nftables:[{table:{family:'ip',name:'predatorvpn_'+('ab'.repeat(12))}}]})),/Unknown nft/);
 assert.throws(()=>ownershipCheck('linux',['ab'.repeat(12),'ab'.repeat(12)],[],[]),/Unknown Unix/);
});
test('Unix ownership journal refuses stale transaction directories and unknown entries',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {GuardJournal}=require('../src/lib/mac-guard-journal.cjs');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-unix-inventory-'));
 try{
  const f=fixture('linux'),j=new GuardJournal(dir,{platform:'linux',fixture:true});
  await j.save(f.p.owner,{phase:'pending',policy:f.p});assert.deepEqual(await j.owners(),[f.p.owner]);
  fs.mkdirSync(path.join(dir,'.native-transaction.lock'));
  await assert.rejects(j.owners(),/Unfinished/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});


for(const platform of ['linux','darwin']){
 test(platform+' shared connection lifecycle arms before start and blocks before stopping',async()=>{
  const {createUnixSession}=require('../src/lib/unix-guard-runtime.cjs');
  const f=fixture(platform),lease={held:true};let record=null,stops=0;
  const session=createUnixSession({platform,adapter:f.adapter,lease,journal:{load:async()=>record,save:async v=>{record=v;}},
   startTunnel:async()=>{assert.equal(await f.adapter.status(f.p),'present');f.live();return platform==='linux'?'foxvpn0':'utun7';},
   stopTunnel:async()=>{assert.equal(record.current.stage,'bootstrap');assert.equal(await f.adapter.status(record.current),'present');stops++;}
  });
  assert.equal((await session.recoverBlocked()).state,'off');
  assert.equal((await session.connect(f.p)).state,'armed');
  assert.equal((await session.stop({explicit:true})).state,'blocked');assert.equal(stops,1);
  assert.equal((await session.stop({explicit:true,disable:true})).state,'off');assert.equal(f.rules.size,0);assert.equal(f.entries.size,0);
 });
 test(platform+' lost native lease prevents new policy mutations',async()=>{
  const {createUnixSession}=require('../src/lib/unix-guard-runtime.cjs');
  const f=fixture(platform),lease={held:true};let record=null;
  const session=createUnixSession({platform,adapter:f.adapter,lease,journal:{load:async()=>record,save:async v=>{record=v;}},
   startTunnel:async()=>assert.fail('unexpected tunnel'),stopTunnel:async()=>{}});
  await session.recoverBlocked();lease.held=false;
  await assert.rejects(session.connect(f.p),/lease lost/);
  assert.deepEqual(f.writes,[]);assert.equal(record,null);
 });
}
