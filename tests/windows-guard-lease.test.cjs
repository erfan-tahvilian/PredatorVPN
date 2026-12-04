// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {spawn}=require('node:child_process'),{WindowsGuardLease}=require('../src/lib/windows-guard-lease.cjs');
function fixture(code,lost=()=>{}){return new WindowsGuardLease({fixture:true,lost,spawnFixture:()=>spawn(process.execPath,['-e',code],{stdio:['pipe','pipe','pipe']})});}
test('session lease held until explicit EOF and confirmed helper exit',async()=>{
 const l=fixture('process.stdout.write("READY\\n");process.stdin.resume();');
 assert.equal(await l.acquire(),true);assert.equal(l.held,true);assert.throws(()=>l.acquire(),/already/);
 await l.release();assert.equal(l.held,false);assert.equal(l.session,null);
});
test('try-only busy is not ownership; unexpected lease exit revokes readiness',async()=>{
 const busy=fixture('process.exit(3)');assert.equal(await busy.acquire({tryOnly:true}),false);assert.equal(busy.held,false);
 let lost=0;const l=fixture('process.stdout.write("READY\\n");setTimeout(()=>process.exit(0),100)',()=>lost++);
 await l.acquire();await l.session.exit;assert.equal(l.held,false);assert.equal(lost,1);
});
test('invalid acknowledgement cannot publish lease ownership',async()=>{
 const l=fixture('process.stdout.write("BAD\\n");process.stdin.resume();');
 await assert.rejects(l.acquire(),/Invalid guard lease/);assert.equal(l.held,false);
 if(l.session)await l.session.exit;
});
