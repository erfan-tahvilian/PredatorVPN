// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {DesktopGuardSession}=require('../src/lib/desktop-guard-session.cjs');
const {policy,linuxRules,macRules}=require('../src/lib/kill-switch-policy.cjs');
const settings={proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false};
function config(stage,mode='standard',platform='linux'){
 return policy({platform,mode,stage,owner:(stage==='bootstrap'?'ab':'cd').repeat(12),interfaceName:platform==='darwin'?(stage==='bootstrap'?null:'utun7'):'foxvpn0',settings,peers:[{ip:'1.2.3.4',port:443,protocol:'tcp'}]});
}
function fixture(mode='standard'){
 const calls=[];let current=null,fail=false;
 const adapter={install:async p=>{calls.push('install');current=p;},status:async p=>current===p?'present':'absent',transition:async (before,after)=>{calls.push('transition');assert.equal(current,before);if(fail)throw Error('interrupted transaction');current=after;return 'present';},remove:async p=>{calls.push('remove');assert.equal(current,p);current=null;}};
 const session=new DesktopGuardSession({adapter,startTunnel:async()=>{calls.push('start');assert.equal(current.stage,'bootstrap');return 'foxvpn0';},stopTunnel:async()=>calls.push('stop'),bindPolicy:async()=>config('tunnel',mode),bootstrapPolicy:async()=>config('bootstrap',mode)});
 return {session,calls,fail:()=>{fail=true;},current:()=>current};
}
test('bootstrap policy has no tunnel permit on Linux or macOS',()=>{
 assert.doesNotMatch(linuxRules(config('bootstrap')).install,/oifname "foxvpn0" accept/);
 assert.doesNotMatch(macRules(config('bootstrap','standard','darwin')).install,/utun/);
});
test('native bootstrap verified before tunnel starts and downgraded before stop',async()=>{
 const f=fixture();assert.equal((await f.session.connect(config('bootstrap'))).state,'armed');
 assert.equal((await f.session.stop({explicit:true})).state,'off');
 assert.deepEqual(f.calls,['install','start','transition','transition','stop','remove']);
});
test('advanced explicit disconnect retains block',async()=>{
 const f=fixture('advanced');await f.session.connect(config('bootstrap','advanced'));
 assert.equal((await f.session.stop({explicit:true})).state,'blocked');
 assert.equal(f.current().stage,'bootstrap');assert(!f.calls.includes('remove'));
});
test('ambiguous successor failure retains predecessor and prevents deletion',async()=>{
 const f=fixture();f.fail();await assert.rejects(f.session.connect(config('bootstrap')));
 assert.equal(f.session.snapshot().state,'uncertain');assert.equal(f.current().stage,'bootstrap');
 await assert.rejects(f.session.stop({explicit:true,disable:true}));assert(!f.calls.includes('remove'));
});
test('queued connect cancellation does not start or stop an unrelated tunnel',async()=>{
 const f=fixture();const pending=f.session.connect(config('bootstrap'));const stopping=f.session.stop({explicit:true});
 await assert.rejects(pending);await stopping;assert.deepEqual(f.calls,[]);
});

test('lost native rule verification stops owned engine without removing rules',async()=>{
 const f=fixture();await f.session.connect(config('bootstrap'));
 f.session.guard.adapter.status=async()=> 'unknown';
 const state=await f.session.verify();assert.equal(state.state,'uncertain');assert.equal(state.active,false);
 assert.equal(f.session.tunnelOwned,false);assert.equal(f.calls.at(-1),'stop');assert(!f.calls.includes('remove'));
});
test('failed engine stop after rule drift retains ownership and uncertainty',async()=>{
 const f=fixture();await f.session.connect(config('bootstrap'));
 f.session.guard.adapter.status=async()=> 'unknown';f.session.stopTunnel=async()=>{throw Error('stop unconfirmed');};
 const state=await f.session.verify();assert.equal(state.state,'uncertain');assert.equal(state.active,false);assert.equal(state.tunnelShutdownPending,true);
 assert(!f.calls.includes('remove'));
});

test('native mutation is preceded by durable ownership intent; restart reconciles ambiguous transition',async t=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {GuardSessionJournal}=require('../src/lib/guard-session-journal.cjs');
 const {GuardLifecycle}=require('../src/lib/kill-switch-policy.cjs');
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'predator-guard-session-'));
 t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const validatePolicy=p=>policy({...p,settings,stage:p.stage||'tunnel'});
 const journal=new GuardSessionJournal(directory,{fixture:true,validatePolicy});
 const before=config('bootstrap'),after=config('tunnel');
 let actual=null,fail=true;
 const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const adapter={
  install:async p=>{assert.deepEqual((await journal.load()).current,p);actual=p;},
  status:async p=>eq(actual,p)?'present':'absent',
  transition:async(b,a)=>{const saved=await journal.load();assert.deepEqual(saved.pending,{before:b,after:a});actual=a;if(fail)throw Error('lost acknowledgement');return 'present';},
  remove:async p=>{assert.deepEqual((await journal.load()).current,p);actual=null;}
 };
 const original=new GuardLifecycle(adapter,{journal});
 await original.arm(before);await assert.rejects(original.transition(after),/lost acknowledgement/);
 const restored=new GuardLifecycle(adapter,{journal});
 assert.equal(await restored.restoreJournal(),'uncertain');assert(restored.pending);
 assert.equal(await restored.reconcilePending(),'uncertain');assert.deepEqual(restored.current,after);assert.equal(restored.pending,null);
 fail=false;await restored.transition(before);assert.equal(restored.state,'blocked');
 await restored.disconnect({explicit:true,disable:true});assert.equal(restored.state,'off');assert.deepEqual(await journal.load(),{schema:1,current:null,pending:null});
});
test('failed journal write never installs or removes a native guard',async()=>{
 const {GuardLifecycle}=require('../src/lib/kill-switch-policy.cjs');
 let installs=0;
 const guard=new GuardLifecycle({install:async()=>installs++},{journal:{load:async()=>null,save:async()=>{throw Error('journal full');}}});
 await assert.rejects(guard.arm(config('bootstrap')),/journal full/);assert.equal(installs,0);assert.equal(guard.state,'uncertain');
});

test('independent guard journal writer cannot overwrite active ownership or stale recovery',async t=>{
 const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
 const {GuardSessionJournal}=require('../src/lib/guard-session-journal.cjs');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-session-race-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const validatePolicy=p=>policy({...p,settings,stage:p.stage||'tunnel'});
 const open=()=>new GuardSessionJournal(dir,{fixture:true,validatePolicy});
 const first=open(),second=open(),before=config('bootstrap'),after=config('tunnel');
 await first.save({schema:1,current:before,pending:null});
 await assert.rejects(second.save({schema:1,current:after,pending:null}),/explicit restore/);
 await second.load();
 await first.save({schema:1,current:before,pending:{before,after}});
 await assert.rejects(second.save({schema:1,current:null,pending:null}),/record changed/);
 assert.deepEqual((await first.load()).pending,{before,after});
});

test('startup recovery replaces the exact previous tunnel permit without starting a tunnel',async()=>{
 const before=config('bootstrap','advanced'),after=config('tunnel','advanced');
 let actual=after,record={schema:1,current:after,pending:null},started=0,stopped=0,removed=0;
 const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const adapter={status:async p=>eq(actual,p)?'present':'absent',transition:async(b,a)=>{
  assert.deepEqual(record.pending,{before:b,after:a});assert(eq(actual,b));actual=a;return 'present';
 },remove:async()=>removed++};
 const session=new DesktopGuardSession({adapter,journal:{load:async()=>record,save:async v=>{record=v;}},startTunnel:async()=>{started++;},stopTunnel:async()=>{stopped++;},bindPolicy:async()=>after,bootstrapPolicy:async()=>before});
 const restored=await session.recoverBlocked();
 assert.equal(restored.state,'blocked');assert.equal(restored.active,false);assert.equal(started,0);assert.equal(stopped,0);assert.equal(removed,0);assert.deepEqual(actual,before);assert.deepEqual(record.current,before);
});
test('startup recovery leaves unknown native ownership uncertain',async()=>{
 const before=config('bootstrap','advanced'),after=config('tunnel','advanced');
 let record={schema:1,current:before,pending:{before,after}},mutations=0,starts=0;
 const session=new DesktopGuardSession({adapter:{status:async()=> 'unknown',transition:async()=>{mutations++;},remove:async()=>{mutations++;}},journal:{load:async()=>record,save:async v=>{record=v;}},startTunnel:async()=>{starts++;},stopTunnel:async()=>{},bindPolicy:async()=>after,bootstrapPolicy:async()=>before});
 await assert.rejects(session.recoverBlocked(),/Ambiguous/);assert.equal(mutations,0);assert.equal(starts,0);assert.equal(session.snapshot().state,'uncertain');assert(session.snapshot().transitionPending);
});
