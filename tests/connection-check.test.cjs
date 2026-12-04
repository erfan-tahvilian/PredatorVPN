// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {ConnectionCheck}=require('../src/lib/connection-check.cjs');
const sample={ip:'192.0.2.1',country:'DE'};
test('manual connection check records HTTPS scope and monotonic elapsed time',async()=>{
 let time=50;
 const check=new ConnectionCheck({current:()=>true,now:()=>time,probe:async signal=>{assert(!signal.aborted);time+=123;return sample;}});
 assert.deepEqual(await check.run(),{...sample,elapsedMs:123,scope:'tunnel-https'});
 assert.deepEqual(sample,{ip:'192.0.2.1',country:'DE'});assert(!check.running);
});
test('disconnected and offline checks never call the tunnel probe',async()=>{
 const probe=()=>assert.fail('unexpected request');
 await assert.rejects(new ConnectionCheck({current:()=>false,probe}).run(),/Connect before/);
 await assert.rejects(new ConnectionCheck({current:()=>true,online:()=>false,probe}).run(),/Network offline/);
});
test('concurrent checks are rejected and a stale network result is discarded',async()=>{
 let current=true,done;
 const check=new ConnectionCheck({current:()=>current,probe:()=>new Promise(r=>done=r)});
 const pending=check.run();await assert.rejects(check.run(),/already in progress/);
 current=false;done(sample);await assert.rejects(pending,/Connection changed/);assert(!check.running);
});
test('timeout is bounded even when the probe ignores cancellation',async()=>{
 let signal,done;
 const check=new ConnectionCheck({current:()=>true,timeout:15,probe:s=>{signal=s;return new Promise(r=>done=r)}});
 await assert.rejects(check.run(),/timed out/);assert(signal.aborted);assert(!check.running);done(sample);
});
test('cancellation and errors never expose raw provider or credential text',async()=>{
 let current=true;
 const check=new ConnectionCheck({current:()=>current,probe:()=>new Promise(()=>{})});
 const pending=check.run();current=false;check.cancel();await assert.rejects(pending,/Connection changed/);
 const errorCheck=new ConnectionCheck({current:()=>true,probe:async()=>{throw Error('private credential fixture')}});
 await assert.rejects(errorCheck.run(),e=>e.message==='Tunnel HTTPS verification failed.');
});
