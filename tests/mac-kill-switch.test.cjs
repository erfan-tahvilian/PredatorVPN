// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {policy,macRules}=require('../src/lib/kill-switch-policy.cjs');
const {MacGuardNative,PARENT,parentReady,tunnelOwned,expectedReadback}=require('../src/lib/mac-kill-switch.cjs');
const p=policy({platform:'darwin',mode:'advanced',interfaceName:'utun7',owner:'ab'.repeat(12),settings:{proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false},peers:[{ip:'1.2.3.4',protocol:'tcp',port:443}]});
function fixture(){
 let child='',root=PARENT+'\nanchor "com.apple/*" all',states='',info='Status: Enabled for 0 days',interfaces='lo0 (skip)\nen0\nutun7',ifconfig='utun7: flags=8051\n inet 172.29.0.1 --> 172.29.0.1 netmask 0xfffffffc\n inet6 fdfe:dcba:9876::1 prefixlen 126',children='',writes=0,corrupt=false;
 const entries=new Map();
 let locked=false;
 const journal={get:async k=>entries.get(k),save:async(k,v)=>entries.set(k,v),remove:async k=>entries.delete(k),
  withLock:async fn=>{if(locked)throw Error('Fixture transaction busy');locked=true;try{return await fn();}finally{locked=false;}}};
 const run=async(exe,args,input)=>{
  if(exe==='ifconfig')return ifconfig;
  if(args.join(' ')==='-s info')return info;
  if(args.join(' ')==='-sr')return root;
  if(args.join(' ')==='-ss')return states;
  if(args.join(' ')==='-v -s Interfaces')return interfaces;
  if(args.join(' ')==='-a com.predatorvpn -s Anchors')return children;
  if(args.includes('-sr'))return child;
  if(args.includes('-n'))return '';
  if(args.includes('-f')){assert.equal(args[1],macRules(p).anchor);writes++;child=corrupt?'pass all\n':input;return '';}
  throw Error('Unexpected native call');
 };
 return {run,journal,entries,writes:()=>writes,guard:new MacGuardNative({run,journal,isolatedLab:true}),set:(k,v)=>{if(k==='root')root=v;else if(k==='states')states=v;else if(k==='info')info=v;else if(k==='interfaces')interfaces=v;else if(k==='ifconfig')ifconfig=v;else if(k==='children')children=v;else if(k==='child')child=v;else if(k==='corrupt')corrupt=v;}};
}
test('macOS PF requires first quick root anchor and correct tunnel IPv4/IPv6 identity',()=>{
 assert(parentReady(PARENT+'\nblock all'));assert(!parentReady('pass quick all\n'+PARENT));
 assert(!parentReady('anchor "com.predatorvpn/*" all'));
 assert(!tunnelOwned('utun8: flags=1\n inet 172.29.0.1\n inet6 fdfe:dcba:9876::1','utun7'));
});
test('macOS native preflight refuses disabled PF, stale states, skipped physical interface, wrong tunnel or foreign anchor',async()=>{
 for(const [k,v] of [['root','pass quick all\n'+PARENT],['info','Status: Disabled'],['states','all tcp fixture ESTABLISHED:ESTABLISHED'],['interfaces','en0 (skip)'],['ifconfig','utun7: flags=1\n inet 172.29.0.2'],['children','com.predatorvpn/guard-foreign']]){
  const f=fixture();f.set(k,v);await assert.rejects(f.guard.install(p));assert.equal(f.writes(),0,k);
 }
});
test('macOS PF saves ownership before load and verifies complete readback',async()=>{
 const f=fixture();await f.guard.install(p);assert.equal(await f.guard.status(p),'present');assert.equal(f.entries.get(p.owner).phase,'installed');
 const restarted=new MacGuardNative({run:f.run,journal:f.journal,isolatedLab:true});assert.equal(await restarted.status(p),'present');
 f.set('root','pass quick all');assert.equal(await restarted.status(p),'unknown');await restarted.remove(p);
 assert.equal(await restarted.status(p),'absent');assert.equal(f.entries.size,0);
});
test('macOS PF readback mismatch leaves pending recovery instead of clearing foreign rules',async()=>{
 const f=fixture();f.set('corrupt',true);await assert.rejects(f.guard.install(p));assert.equal(f.entries.get(p.owner).phase,'pending');assert.equal(await f.guard.status(p),'unknown');await assert.rejects(f.guard.remove(p));assert.equal(f.writes(),1);
});
test('macOS PF refuses mutation outside isolated validation',async()=>{
 const f=fixture();const guard=new MacGuardNative({run:f.run,journal:f.journal});await assert.rejects(guard.install(p));assert.equal(f.writes(),0);
});
test('macOS PF readback rejects extra or reordered rules',()=>{
 const r=macRules(p).install;assert(expectedReadback(r,p));assert(!expectedReadback('pass all\n'+r,p));assert(!expectedReadback(r.split('\n').filter(Boolean).reverse().join('\n'),p));
});

test('persistent guard ownership survives a process restart and rejects conflicting changes',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {GuardJournal}=require('../src/lib/mac-guard-journal.cjs');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-guard-fixture-'));
 try{
  const j=new GuardJournal(dir,{fixture:true});
  assert.equal(await j.get(p.owner),null);
  await j.save(p.owner,{phase:'pending',policy:p});
  await j.save(p.owner,{phase:'installed',policy:p,digest:'a'.repeat(64)});
  const restarted=new GuardJournal(dir,{fixture:true});
  assert.equal((await restarted.get(p.owner)).phase,'installed');
  await assert.rejects(restarted.save(p.owner,{phase:'pending',policy:p}));
  await assert.rejects(restarted.save(p.owner,{phase:'installed',policy:{...p,interfaceName:'utun8'},digest:'a'.repeat(64)}));
  await assert.rejects(restarted.get('../other'));
  await restarted.remove(p.owner);assert.equal(await restarted.get(p.owner),null);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('native journal cannot be opened in an ordinary user profile or Windows runtime',()=>{
 const {GuardJournal}=require('../src/lib/mac-guard-journal.cjs');
 assert.throws(()=>new GuardJournal(require('node:os').tmpdir()));
});

test('macOS PF same owner cannot authorize a different policy or platform',async()=>{
 const f=fixture();await f.guard.install(p);
 for(const wrong of [{...p,mode:'standard'},{...p,interfaceName:'utun8'},{...p,peers:[{ip:'8.8.8.8',protocol:'tcp',port:443}]},{...p,platform:'linux'},{...p,owner:undefined}]){
  assert.equal(await f.guard.status(wrong),'unknown');await assert.rejects(f.guard.remove(wrong));assert.equal(f.writes(),1);
 }
 await f.guard.remove(p);assert.equal(f.writes(),2);
});
test('macOS PF absent anchor does not erase another policy journal',async()=>{
 const f=fixture();await f.guard.install(p);f.set('child','');
 const wrong={...p,mode:'standard'};
 assert.equal(await f.guard.status(wrong),'unknown');await assert.rejects(f.guard.remove(wrong));assert.equal(f.entries.size,1);
 await f.guard.remove(p);assert.equal(f.entries.size,0);
});
test('macOS PF refuses removal outside isolated lab even with matching journal',async()=>{
 const f=fixture();await f.guard.install(p);
 const guard=new MacGuardNative({run:f.run,journal:f.journal});
 await assert.rejects(guard.remove(p));assert.equal(f.writes(),1);
 await f.guard.remove(p);assert.equal(f.writes(),2);
});

test('PF crash recovery promotes only exact pending anchor with valid native prerequisites',async()=>{
 const f=fixture();await f.guard.install(p);
 f.entries.set(p.owner,{phase:'pending',policy:p});assert.equal(await f.guard.status(p),'unknown');
 f.set('root','pass quick all');assert.equal(await f.guard.recover(p),'unknown');
 assert.equal(f.entries.get(p.owner).phase,'pending');
 f.set('root',PARENT);assert.equal(await f.guard.recover(p),'present');assert.equal(f.writes(),1);
 assert.equal(f.entries.get(p.owner).phase,'installed');
});
test('PF recovery cannot adopt a changed or unjournaled child',async()=>{
 const f=fixture();f.set('corrupt',true);await assert.rejects(f.guard.install(p));
 assert.equal(await f.guard.recover(p),'unknown');assert.equal(f.entries.get(p.owner).phase,'pending');
 f.entries.delete(p.owner);assert.equal(await f.guard.recover(p),'unknown');assert.equal(f.entries.size,0);
});
test('journal refuses digest replacement after confirmed install',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {GuardJournal}=require('../src/lib/mac-guard-journal.cjs'),dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-recovery-fixture-'));
 try{
  const j=new GuardJournal(dir,{fixture:true});
  await j.save(p.owner,{phase:'pending',policy:p});
  await j.save(p.owner,{phase:'installed',policy:p,digest:'a'.repeat(64)});
  await assert.rejects(j.save(p.owner,{phase:'installed',policy:p,digest:'b'.repeat(64)}));
  assert.equal((await j.get(p.owner)).digest,'a'.repeat(64));
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('PF concurrent operations cannot race a pending transaction',async()=>{
 const f=fixture();let enter,release;const entered=new Promise(r=>enter=r),hold=new Promise(r=>release=r);
 const g=new MacGuardNative({run:async(...args)=>{if(args[1].includes('-n')){enter();await hold;}return f.run(...args);},journal:f.journal,isolatedLab:true});
 const install=g.install(p);
 try{await entered;await assert.rejects(f.guard.install(p));await assert.rejects(f.guard.recover(p));await assert.rejects(f.guard.remove(p));assert.equal(await f.guard.status(p),'unknown');}
 finally{release();}
 await install;assert.equal(await f.guard.status(p),'present');assert.equal(f.writes(),1);
});
test('filesystem lock excludes another journal instance and survives operation failures safely',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {GuardJournal}=require('../src/lib/mac-guard-journal.cjs'),dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-lock-fixture-'));
 try{
  const a=new GuardJournal(dir,{fixture:true}),b=new GuardJournal(dir,{fixture:true});
  let release;const hold=new Promise(r=>release=r);
  const active=a.withLock(async()=>{await hold;return 7;});
  try{await assert.rejects(b.withLock(()=>assert.fail('second operation executed')),/busy/);}
  finally{release();}
  assert.equal(await active,7);
  await assert.rejects(b.withLock(()=>{throw Error('test failure');}),/test failure/);
  assert.equal(await a.withLock(()=>9),9);
  // A stale lock must not be automatically removed or entered.
  const lock=path.join(dir,'.native-transaction.lock');fs.mkdirSync(lock);
  await assert.rejects(a.withLock(()=>assert.fail('stale lock entered')),/recovery/);
  assert(fs.statSync(lock).isDirectory());
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('PF requires explicit journal lock contract',()=>{
 const f=fixture(),{withLock,...unlocked}=f.journal;
 assert.throws(()=>new MacGuardNative({run:f.run,journal:unlocked,isolatedLab:true}));
});

test('journal lock excludes a distinct OS process and does not steal a crashed lock',async()=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {spawn}=require('node:child_process'),{once}=require('node:events');
 const {GuardJournal}=require('../src/lib/mac-guard-journal.cjs');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-process-lock-fixture-'));
 const modulePath=require.resolve('../src/lib/mac-guard-journal.cjs');
 const code="const {GuardJournal}=require(process.argv[1]);const j=new GuardJournal(process.argv[2],{fixture:true});j.withLock(async()=>{process.stdout.write('READY\\n');await new Promise(()=>{setInterval(()=>{},1000)});}).catch(()=>process.exit(2));";
 const child=spawn(process.execPath,['-e',code,modulePath,dir],{stdio:['ignore','pipe','ignore'],windowsHide:true});
 const exited=once(child,'exit');
 let timer;
 try{
  await new Promise((resolve,reject)=>{
   let output='';
   timer=setTimeout(()=>reject(Error('Fixture child readiness timeout')),5000);
   child.stdout.on('data',data=>{output+=data;if(output.includes('READY\\n'.replace('\\n','\n')))resolve();});
   child.once('error',reject);child.once('exit',()=>reject(Error('Fixture child exited before lock')));
  });
  const j=new GuardJournal(dir,{fixture:true});
  await assert.rejects(j.withLock(()=>assert.fail('Concurrent process entered')),/busy/);
  child.kill();await exited;
  await assert.rejects(j.withLock(()=>assert.fail('Crashed lock stolen')),/recovery/);
  assert(fs.statSync(path.join(dir,'.native-transaction.lock')).isDirectory());
 }finally{
  clearTimeout(timer);
  if(child.exitCode===null&&child.signalCode===null){child.kill();await exited;}
  fs.rmSync(dir,{recursive:true,force:true});
 }
});
