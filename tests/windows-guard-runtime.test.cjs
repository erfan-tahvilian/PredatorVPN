// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {WindowsGuardRuntime,isolatedRuntime}=require('../src/lib/windows-guard-runtime.cjs');
const {planGuardConnection}=require('../src/lib/guard-connection-plan.cjs');
const {checked}=require('../src/lib/windows-guard-lab.cjs');
const plan=planGuardConnection({platform:'win32',mode:'advanced',settings:{proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false,warpMode:'off',transport:'h2',upstream:{enabled:false}},owner:'ab'.repeat(12),resolved:[{candidate:{id:'fixture',host:'edge.example',port:443},ip:'1.2.3.4'}]});
const bootstrap=plan.bootstrap;
const bound=checked({...bootstrap,stage:'tunnel',tunnelGuid:'{12345678-1234-1234-1234-123456789abc}',tunnelLuid:'1234'});
const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function fixture({initial=null,available=true}={}){
 const calls=[];let record=initial,actual=initial?.current||null;
 const lease={held:false,acquire:async()=>{calls.push('acquire');lease.held=available;return available;},release:async()=>{calls.push('release');lease.held=false;}};
 const assertLease=()=>assert.equal(lease.held,true,'native operation outside lease');
 const journal={load:async()=>{assertLease();calls.push('load');return record;},save:async v=>{assertLease();record=structuredClone(v);calls.push('save');}};
 const adapter={status:async p=>{assertLease();return eq(actual,p)?'present':'absent';},install:async p=>{assertLease();assert(eq(record.current,p));calls.push('arm');actual=p;},
  transition:async(b,a)=>{assertLease();assert(eq(record.pending,{before:b,after:a}));assert(eq(actual,b));actual=a;calls.push('transition');return 'present';},
  remove:async p=>{assertLease();assert(eq(actual,p));calls.push('remove');actual=null;},
  attestTunnel:async p=>{assertLease();assert(eq(actual,p));return bound;}};
 const rt=new WindowsGuardRuntime({lease,journal,adapter,startTunnel:async(_signal,context)=>{assertLease();calls.push('start');assert(eq(actual,bootstrap));return {identity:'fixture',transport:{protocol:'h2',edgeIP:context.settings.edge,candidate:context.candidate}};},stopTunnel:async()=>calls.push('stop')});
 return {rt,calls,lease,record:()=>record,actual:()=>actual};
}
test('runtime requires held lease; preserves advanced block after deliberate shutdown',async()=>{
 const f=fixture();await assert.rejects(f.rt.connect(plan,0),/lease/);
 assert.equal(await f.rt.open(),true);
 assert.equal((await f.rt.connect(plan,0)).state,'armed');
 assert.equal((await f.rt.stop({explicit:true})).state,'blocked');
 await f.rt.close();assert.equal(f.lease.held,false);assert.deepEqual(f.actual(),bootstrap);
 assert(!f.calls.includes('remove'));assert.equal(f.calls.at(-1),'release');
});
test('idle watchdog recovers only recorded stale tunnel; busy lease cannot touch journal',async()=>{
 const blocked=fixture({initial:{schema:1,current:bound,pending:null},available:false});
 assert.deepEqual(await blocked.rt.recoverIdle(),{busy:true});assert.deepEqual(blocked.calls,['acquire']);
 const f=fixture({initial:{schema:1,current:bound,pending:null}});
 const result=await f.rt.recoverIdle();assert.equal(result.state,'blocked');assert.equal(result.busy,false);
 assert.deepEqual(f.actual(),bootstrap);assert.equal(f.calls.at(-1),'release');assert(!f.calls.includes('start'));assert(!f.calls.includes('remove'));
});
test('lost lease stops the owned tunnel without a native mutation or false protected status',async()=>{
 const f=fixture();await f.rt.open();await f.rt.connect(plan,0);const n=f.calls.filter(c=>c==='transition').length;
 f.lease.held=false;await f.rt.leaseLost();assert.equal(f.rt.session.snapshot().state,'uncertain');
 assert.equal(f.rt.session.snapshot().active,false);assert.equal(f.rt.session.tunnelOwned,false);
 assert.equal(f.calls.filter(c=>c==='transition').length,n);assert.equal(f.calls.at(-1),'stop');
 assert.throws(()=>isolatedRuntime(),/isolated validation/);
});
