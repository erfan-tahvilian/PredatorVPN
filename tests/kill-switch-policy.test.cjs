// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {compatible,policy,linuxRules,macRules,windowsArguments,GuardLifecycle}=require('../src/lib/kill-switch-policy.cjs');
const settings={proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false,subscriptionsEnabled:false,upstream:{enabled:false}};
const config=(platform='linux',mode='standard',overrides={})=>policy({platform,mode,interfaceName:{linux:'foxvpn0',darwin:'utun7',win32:'FoxVPN'}[platform],settings,owner:'ab'.repeat(12),peers:[{ip:'1.2.3.4',protocol:'tcp',port:443},{ip:'2001:4860::1',protocol:'udp',port:2499}],...overrides});
test('kill switch requires compatible full tunnel without silently changing settings',()=>{
 assert(compatible(settings));
 for(const patch of [{proxyOnly:true},{lanAccess:true},{doh:'off'},{bind:'0.0.0.0'},{subscriptionsEnabled:true},{upstream:{enabled:true}},{splitTunnelingEnabled:true,splitMode:'include',excludedApps:[],bypassDomains:[],bypassCidrs:[]},{splitTunnelingEnabled:true,splitMode:'exclude',excludedApps:['browser.exe'],bypassDomains:[],bypassCidrs:[]}]){
  assert.throws(()=>config('linux','standard',{settings:{...settings,...patch}}));
 }
 assert.equal(settings.lanAccess,false);
});
test('kill switch rejects injection, nonpublic addresses and wildcard interfaces',()=>{
 for(const ip of ['127.0.0.1','10.0.0.1','192.168.1.1','100.64.1.1','::1','::ffff:192.168.1.1','fe80::1%eth0','1.2.3.4; flush ruleset'])assert.throws(()=>config('linux','standard',{peers:[{ip,protocol:'tcp',port:443}]}));
 for(const i of ['utun*','en0','utun1; flush'])assert.throws(()=>config('darwin','standard',{interfaceName:i}));
 assert.throws(()=>config('linux','standard',{owner:'evil;flush'}));
 assert.throws(()=>config('linux','standard',{peers:[{ip:'1.2.3.4',protocol:'tcp',port:0}]}));
});
test('linux nft policy defaults to drop on both families, only owned table removal',()=>{
 const r=linuxRules(config());
 assert.match(r.install,/table inet predatorvpn_[a-f0-9]{24}/);
 assert.match(r.install,/hook output priority -5; policy drop/);
 assert.match(r.install,/oifname "foxvpn0" accept/);
 assert.match(r.install,/ip daddr 1\.2\.3\.4 tcp dport 443 accept/);
 assert.match(r.install,/ip6 daddr 2001:4860::1 udp dport 2499 accept/);
 assert.doesNotMatch(r.install,/ct state established|dport 53|flush ruleset/);
 assert.equal(r.remove,'delete table inet predatorvpn_'+'ab'.repeat(12)+'\n');
});
test('mac candidate uses a dedicated anchor, no wildcard utun or global state flush',()=>{
 const r=macRules(config('darwin'));
 assert.match(r.anchor,/^com\.predatorvpn\/guard-[a-f0-9]{24}$/);
 assert.match(r.install,/pass out quick on utun7 all no state/);
 assert.match(r.install,/block drop out quick all\n$/);
 assert.doesNotMatch(r.install,/utun\*|flush|port 53/);
});
test('windows native adapter arguments are structured and bounded',()=>{
 assert.deepEqual(windowsArguments(config('win32'),'C:\\Program Files\\Predator VPN'),['check','FoxVPN','C:\\Program Files\\Predator VPN','tcp,1.2.3.4,443','udp,2001:4860::1,2499']);
 assert.throws(()=>windowsArguments(config('win32'),'reset'));
});
function fixture(){let installed=false,removes=0;return {adapter:{install:async()=>{installed=true},status:async()=>installed?"present":"absent",remove:async()=>{removes++;installed=false}},removed:()=>removes};}
test('standard retains tunnel-stage rules as uncertain on failure and removes on explicit disconnect',async()=>{
 const f=fixture(),g=new GuardLifecycle(f.adapter);await g.arm(config());assert.equal(g.state,'armed');
 await g.interrupted();assert.equal(g.state,'uncertain');await g.disconnect();assert.equal(f.removed(),0);
 await g.disconnect({explicit:true});assert.equal(g.state,'off');assert.equal(f.removed(),1);
});
test('advanced retains bootstrap block even on explicit disconnect until separately disabled',async()=>{
 const f=fixture(),g=new GuardLifecycle(f.adapter);await g.arm(config('linux','advanced',{stage:'bootstrap'}));await g.disconnect({explicit:true});assert.equal(g.state,'blocked');assert.equal(f.removed(),0);
 await g.disconnect({explicit:true,disable:true});assert.equal(g.state,'off');assert.equal(f.removed(),1);
});
test('installation failure never silently removes rules or reports armed',async()=>{
 let removes=0;const g=new GuardLifecycle({install:async()=>{throw Error('fixture partial failure')},status:async()=>"unknown",remove:async()=>{removes++}});
 await assert.rejects(g.arm(config()));assert.equal(g.state,'uncertain');assert.equal(removes,0);await assert.rejects(g.arm(config()));
});

function nftFixture(){
 const {NftGuard,expectedNftTable}=require('../src/lib/kill-switch-native.cjs');
 const p=config(),r=linuxRules(p),entries=new Map(),calls=[];
 let current=null,ready=true,corrupt=false;
 let locked=false;
 const journal={get:async k=>entries.get(k),save:async(k,v)=>entries.set(k,v),remove:async k=>entries.delete(k),
  withLock:async fn=>{if(locked)throw Error('Fixture transaction busy');locked=true;try{return await fn();}finally{locked=false;}}};
 const attest=async()=>ready;
 const run=async(exe,args,input)=>{
  calls.push({exe,args,input});
  if(args.includes('tables'))return JSON.stringify({nftables:current?[{table:{family:'inet',name:r.table}}]:[]});
  if(args.includes('table'))return JSON.stringify({nftables:current});
  if(args.includes('--check')){assert.equal(input,r.install);return '';}
  if(input===r.install){assert.equal(entries.get(p.owner).phase,'pending');current=structuredClone(expectedNftTable(p));if(corrupt)current[2].rule.expr[0].match.right='eth0';return '';}
  if(input===r.remove){current=null;return '';}
  throw Error('Unexpected native call');
 };
 const guard=new NftGuard(run,{journal,attest,isolatedLab:true});
 return {guard,p,r,calls,entries,journal,run,attest,current:()=>current,setReady:v=>ready=v,setCorrupt:v=>corrupt=v};
}
test('native nft adapter persists owner, verifies complete table and detects drift across restart',async()=>{
 const {NftGuard}=require('../src/lib/kill-switch-native.cjs'),f=nftFixture(),{p,r,guard}=f;
 await guard.install(p);assert.equal(await guard.status(p),'present');
 const restarted=new NftGuard(f.run,{journal:f.journal,attest:f.attest,isolatedLab:true});
 assert.equal(await restarted.status(p),'present');
 f.current().at(-1).rule.expr[0].counter.packets++;assert.equal(await restarted.status(p),'present');
 f.current()[2].rule.expr[0].match.right='eth0';assert.equal(await restarted.status(p),'unknown');await assert.rejects(restarted.remove(p));
 f.current()[2].rule.expr[0].match.right='lo';f.setReady(false);assert.equal(await restarted.status(p),'unknown');
 await restarted.remove(p);assert.equal(await restarted.status(p),'absent');assert.equal(f.entries.size,0);
 assert(f.calls.every(c=>c.exe==='nft'&&!c.input.includes('flush ruleset')));
});
test('native nft wrong rule content with unchanged count stays pending and cannot be removed',async()=>{
 const f=nftFixture();f.setCorrupt(true);await assert.rejects(f.guard.install(f.p));assert.equal(f.entries.get(f.p.owner).phase,'pending');assert.equal(await f.guard.status(f.p),'unknown');await assert.rejects(f.guard.remove(f.p));assert(!f.calls.some(c=>c.input===f.r.remove));
});
test('native nft rejects failed attestation and same owner with different policy',async()=>{
 const f=nftFixture();f.setReady(false);await assert.rejects(f.guard.install(f.p));assert.equal(f.entries.size,0);
 f.setReady(true);await f.guard.install(f.p);const wrong={...f.p,mode:'advanced'};
 assert.equal(await f.guard.status(wrong),'unknown');await assert.rejects(f.guard.remove(wrong));assert.equal(f.entries.size,1);
 await f.guard.remove(f.p);assert.equal(f.entries.size,0);
});
test('native nft requires isolated lab and explicit owner for mutations',async()=>{
 const {NftGuard}=require('../src/lib/kill-switch-native.cjs'),f=nftFixture(),g=new NftGuard(f.run,{journal:f.journal,attest:f.attest});
 await assert.rejects(g.install(f.p));await assert.rejects(g.remove(f.p));await assert.rejects(f.guard.install({...f.p,owner:undefined}));assert.equal(f.calls.length,0);
});
test('persistent Linux guard journal survives restart and refuses cross-platform entry',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {GuardJournal}=require('../src/lib/mac-guard-journal.cjs'),p=config();
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-nft-fixture-'));
 try{
  const j=new GuardJournal(dir,{fixture:true,platform:'linux'});
  await j.save(p.owner,{phase:'pending',policy:p});await j.save(p.owner,{phase:'installed',policy:p,digest:'a'.repeat(64)});
  const restarted=new GuardJournal(dir,{fixture:true,platform:'linux'});assert.equal((await restarted.get(p.owner)).phase,'installed');
  await assert.rejects(new GuardJournal(dir,{fixture:true}).get(p.owner));await restarted.remove(p.owner);
  assert.throws(()=>new GuardJournal(dir,{platform:'linux'}));
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('native PF parser check never enables or flushes firewall',async()=>{
 const {PfGuardCheck}=require('../src/lib/kill-switch-native.cjs');const p=config('darwin');
 let calls=[];await new PfGuardCheck(async(...args)=>{calls.push(args)}).check(p);
 assert.deepEqual(calls,[['pfctl',['-n','-a',macRules(p).anchor,'-f','-'],macRules(p).install]]);
});
test('inspection failure cannot be confused with firewall removal',async()=>{
 const g=new GuardLifecycle({install:async()=>{},status:async()=> 'unknown',remove:async()=>{}});
 await assert.rejects(g.arm(config()));assert.equal(g.state,'uncertain');
 await assert.rejects(g.disconnect({explicit:true}));assert.equal(g.state,'uncertain');
});

test('native readback errors invalidate an armed state without unblocking',async()=>{
 let fail=false;const g=new GuardLifecycle({install:async()=>{},status:async()=>{if(fail)throw Error('fixture unavailable');return 'present'},remove:async()=>{throw Error('must not remove')}});
 await g.arm(config());fail=true;await g.interrupted();assert.equal(g.state,'uncertain');
 await g.disconnect();assert.equal(g.state,'uncertain');
});
test('native policy check helper exposes no production mutation command',()=>{
 assert.throws(()=>windowsArguments(config('win32'),'C:\\Program Files\\Predator VPN','arm'));
 assert.throws(()=>windowsArguments(config('win32'),'C:\\Program Files\\Predator VPN','disarm'));
});

test('PF lab adapter refuses attachment unless a trusted isolated parent is verified',async()=>{
 const {PfGuardLab}=require('../src/lib/kill-switch-native.cjs');const p=config('darwin');
 let calls=0;const guard=new PfGuardLab(async()=>{calls++;return ''},async()=>false);
 await assert.rejects(guard.install(p));assert.equal(calls,0);
});
test('PF lab adapter loads and removes only its owned child anchor',async()=>{
 const {PfGuardLab}=require('../src/lib/kill-switch-native.cjs');const p=config('darwin'),r=macRules(p);
 let current='',calls=[];
 const run=async(exe,args,input)=>{calls.push({exe,args,input});if(args.includes('-sr'))return current;if(args.includes('-n'))return '';current=input;return '';};
 const guard=new PfGuardLab(run,async()=>true);
 await guard.install(p);assert.equal(await guard.status(p),'present');current+='foreign rule';assert.equal(await guard.status(p),'unknown');await assert.rejects(guard.remove(p));
 current=r.install;await guard.remove(p);assert.equal(await guard.status(p),'absent');
 assert(calls.every(c=>c.exe==='pfctl'&&c.args.includes(r.anchor)&&!c.args.includes('-F')&&!c.args.includes('-d')&&!c.args.includes('-e')));
});

test('nft explicit crash recovery adopts exact pending journal without changing firewall',async()=>{
 const {NftGuard}=require('../src/lib/kill-switch-native.cjs'),f=nftFixture();
 await f.guard.install(f.p);f.entries.set(f.p.owner,{phase:'pending',policy:f.p});
 const writes=()=>f.calls.filter(c=>c.input===f.r.install||c.input===f.r.remove).length;
 const count=writes(),g=new NftGuard(f.run,{journal:f.journal,attest:f.attest,isolatedLab:true});
 assert.equal(await g.status(f.p),'unknown');f.setReady(false);
 assert.equal(await g.recover(f.p),'unknown');assert.equal(f.entries.get(f.p.owner).phase,'pending');
 f.setReady(true);assert.equal(await g.recover(f.p),'present');assert.equal(writes(),count);
 assert.equal(f.entries.get(f.p.owner).phase,'installed');
});
test('nft recovery never adopts foreign or modified pending policy',async()=>{
 const f=nftFixture();f.setCorrupt(true);await assert.rejects(f.guard.install(f.p));
 assert.equal(await f.guard.recover(f.p),'unknown');assert.equal(f.entries.get(f.p.owner).phase,'pending');
 f.entries.delete(f.p.owner);assert.equal(await f.guard.recover(f.p),'unknown');assert.equal(f.entries.size,0);
});
test('restarted guard lifecycle never claims armed or clears missing policy automatically',async()=>{
 for(const status of ['present','absent','unknown']){
  let removes=0;const g=new GuardLifecycle({recover:async()=>status,status:async()=>status,remove:async()=>removes++});
  const p=config('linux','advanced',{stage:'bootstrap'});assert.equal(await g.restore(p),status==='present'?'blocked':'uncertain');
  await g.disconnect({explicit:true});assert.equal(removes,0);
  await assert.rejects(g.arm(p));
 }
});

test('nft competing native transaction refuses second install and reports unknown',async()=>{
 const {NftGuard}=require('../src/lib/kill-switch-native.cjs'),f=nftFixture();
 let enter,release;const entered=new Promise(r=>enter=r),hold=new Promise(r=>release=r);
 const g=new NftGuard(async(...args)=>{if(args[1].includes('--check')){enter();await hold;}return f.run(...args);},
  {journal:f.journal,attest:f.attest,isolatedLab:true});
 const install=g.install(f.p);
 try{await entered;await assert.rejects(f.guard.install(f.p));await assert.rejects(f.guard.remove(f.p));assert.equal(await f.guard.status(f.p),'unknown');}
 finally{release();}
 await install;assert.equal(await f.guard.status(f.p),'present');
});
test('native nft refuses journal without cross-process lock contract',()=>{
 const {NftGuard}=require('../src/lib/kill-switch-native.cjs'),f=nftFixture();
 const {withLock,...unlocked}=f.journal;
 assert.throws(()=>new NftGuard(f.run,{journal:unlocked,attest:f.attest,isolatedLab:true}));
});

test('a restored tunnel-stage policy never proves a blocked host',async()=>{
 const p=config('linux','advanced'),g=new GuardLifecycle({status:async()=>'present'});
 assert.equal(await g.restore(p),'uncertain');assert.equal(await g.refresh(),'uncertain');
 await g.interrupted();assert.equal(g.state,'uncertain');
});
test('ambiguous stage transition requires explicit reconciliation and exact observations',async()=>{
 const before=config('linux','advanced',{stage:'bootstrap'}),after=config('linux','advanced',{owner:'cd'.repeat(12)});
 let installed=new Set();let removes=0;
 const g=new GuardLifecycle({install:async p=>installed.add(p.owner),status:async p=>installed.has(p.owner)?'present':'absent',transition:async()=>{installed.add(after.owner);throw Error('lost acknowledgement');},remove:async()=>{removes++;}});
 await g.arm(before);await assert.rejects(g.transition(after));
 assert.equal(await g.reconcilePending(),'uncertain');assert(g.pending);
 // An isolated operator's later readback finds exactly one policy.
 installed=new Set([before.owner]);assert.equal(await g.reconcilePending(),'blocked');assert.equal(g.pending,null);
 assert.equal(g.current,before);assert.equal(removes,0);
});
