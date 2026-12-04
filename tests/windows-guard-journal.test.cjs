// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {WindowsGuardJournal,frame}=require('../src/lib/windows-guard-journal.cjs');
const {checked}=require('../src/lib/windows-guard-lab.cjs');
const {GuardLifecycle}=require('../src/lib/kill-switch-policy.cjs');
const bootstrap=checked({platform:'win32',mode:'advanced',interfaceName:'FoxVPN',owner:'ab'.repeat(12),stage:'bootstrap',peers:[{ip:'1.2.3.4',protocol:'tcp',port:443}]});
const tunnel=checked({...bootstrap,stage:'tunnel',tunnelGuid:'{12345678-1234-1234-1234-123456789abc}',tunnelLuid:'1234'});
const state=(current,pending=null)=>({schema:1,current,pending});
function fake(){
 let store=Buffer.alloc(0),lost=false,ops=[];
 return {ops,set:v=>{store=Buffer.from(v);},lose:()=>{lost=true;},get:()=>store,run:async(action,request)=>{
  ops.push(action);
  if(action==='load')return Buffer.from(store);
  const a=request.readUInt32LE(0);const n=a===0xffffffff?0:a;
  assert.equal(n,store.length);assert(request.subarray(4,4+n).equals(store),'stale CAS');
  const b=request.readUInt32LE(4+n);
  assert.equal(request.length,8+n+b);store=Buffer.from(request.subarray(8+n));
  if(lost){lost=false;throw Error('lost acknowledgement');}
  return Buffer.from('OK');
 }};
}
const open=f=>new WindowsGuardJournal({fixture:true,run:f.run});
test('native journal protocol uses bounded CAS and explicit absent sentinel',()=>{
 const next=Buffer.from('abc'),payload=frame(null,next);
 assert.equal(payload.readUInt32LE(0),0xffffffff);assert.equal(payload.readUInt32LE(4),3);
 assert.equal(payload.subarray(8).toString(),'abc');
 assert.throws(()=>frame(Buffer.alloc(0),next),/previous/);
 assert.throws(()=>frame(null,Buffer.alloc(32769)),/next/);
});
test('protected journal loads before saving; concurrent writer cannot replace ownership',async()=>{
 const f=fake(),a=open(f),b=open(f);
 await assert.rejects(a.save(state(bootstrap)),/Load protected/);
 assert.equal(await a.load(),null);assert.equal(await b.load(),null);
 await a.save(state(bootstrap));await assert.rejects(b.save(state(tunnel)));
 assert.deepEqual(await b.load(),state(bootstrap));
 await a.save(state(bootstrap,{before:bootstrap,after:tunnel}));
 await assert.rejects(b.save(state(null)));
 assert.deepEqual(await b.load(),state(bootstrap,{before:bootstrap,after:tunnel}));
});
test('lost acknowledgement requires explicit load before further mutations',async()=>{
 const f=fake(),a=open(f);await a.load();
 f.lose();await assert.rejects(a.save(state(bootstrap)),/lost acknowledgement/);
 await assert.rejects(a.save(state(null)),/Load protected/);
 assert.deepEqual(await a.load(),state(bootstrap));
 await a.save(state(null));assert.deepEqual(await a.load(),state(null));
});
test('malformed, noncanonical and tampered policy records fail closed',async()=>{
 const f=fake(),a=open(f);
 for(const raw of ['{',' {"schema":1,"current":null,"pending":null}',JSON.stringify(state({...bootstrap,tunnelLuid:'1'}))]){
  f.set(raw);await assert.rejects(a.load());await assert.rejects(a.save(state(null)),/Load protected/);
 }
 assert.throws(()=>new WindowsGuardJournal({run:f.run}),/fixture/);
});
test('native journal integrates with lifecycle ownership-before-mutation and restart',async()=>{
 const f=fake(),j=open(f);let live=null;
 const adapter={status:async p=>JSON.stringify(live)===JSON.stringify(p)?'present':'absent',
  install:async p=>{assert.deepEqual(JSON.parse(f.get()),state(p));live=p;},
  transition:async(b,a)=>{assert.deepEqual(JSON.parse(f.get()),state(b,{before:b,after:a}));live=a;return 'present';},
  remove:async p=>{assert.deepEqual(JSON.parse(f.get()),state(p));live=null;}};
 const g=new GuardLifecycle(adapter,{journal:j});assert.equal(await g.restoreJournal(),'off');
 await g.arm(bootstrap);await g.transition(tunnel);
 const recovered=new GuardLifecycle(adapter,{journal:open(f)});
 assert.equal(await recovered.restoreJournal(),'uncertain');
 await recovered.transition(bootstrap);assert.equal(recovered.state,'blocked');
 await recovered.disconnect({explicit:true,disable:true});assert.equal(recovered.state,'off');assert.deepEqual(JSON.parse(f.get()),state(null));
});


test('empty journal cannot silently ignore orphaned WFP rules',async()=>{
 const {WindowsGuardLab}=require('../src/lib/windows-guard-lab.cjs');
 const f=fake();let mutations=0,owners=[bootstrap.owner];
 const adapter=new WindowsGuardLab({isolatedLab:true,strictInventory:true,appDirectory:'C:\\Program Files\\Predator VPN',run:async args=>{
  if(args[0]==='inspect-owned')return ['PredatorGuardOwners1',...owners].join('\n');
  mutations++;throw Error('Unexpected native mutation');
 }});
 const guard=new GuardLifecycle(adapter,{journal:open(f)});
 await assert.rejects(guard.restoreJournal(),/Unknown persistent WFP ownership/);
 assert.equal(guard.state,'uncertain');
 await assert.rejects(guard.arm(bootstrap),/uncertain firewall/);
 assert.equal(mutations,0);
 owners=[];assert.equal(await guard.restoreJournal(),'off');
});
test('strict inventory rejects duplicate, foreign or mismatched native ownership',async()=>{
 const {WindowsGuardLab}=require('../src/lib/windows-guard-lab.cjs');
 const f=fake();let output='PredatorGuardOwners1\n'+bootstrap.owner,phase='Requested policy matches; protection not certified';
 const adapter=new WindowsGuardLab({isolatedLab:true,strictInventory:true,appDirectory:'C:\\Program Files\\Predator VPN',run:async args=>args[0]==='inspect-owned'?output:phase});
 assert.equal(await adapter.status(bootstrap),'present');
 output='PredatorGuardOwners1';assert.equal(await adapter.status(bootstrap),'unknown');
 phase='Owned sublayer absent';assert.equal(await adapter.status(bootstrap),'absent');
 for(const bad of ['PredatorGuardOwners1\n'+bootstrap.owner+'\n'+bootstrap.owner,'PredatorGuardOwners1\n'+'cd'.repeat(12),'bad']){
  output=bad;assert.equal(await adapter.status(bootstrap),'unknown');
 }
});
