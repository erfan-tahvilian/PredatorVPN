// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {WindowsGuardLab,checked}=require('../src/lib/windows-guard-lab.cjs');
const {GuardLifecycle}=require('../src/lib/kill-switch-policy.cjs');
const base={platform:'win32',interfaceName:'FoxVPN',mode:'standard',stage:'bootstrap',owner:'ab'.repeat(12),peers:[{ip:'192.0.2.1',protocol:'tcp',port:443}]};
const bound={...base,stage:'tunnel',tunnelGuid:'{12345678-1234-1234-1234-123456789abc}'};
test('WFP lab adapter refuses missing tunnel identity and requires isolation',()=>{
 assert.throws(()=>new WindowsGuardLab({appDirectory:'C:\\Program Files\\Predator VPN',run:()=>{}}),/isolated/);
 assert.throws(()=>checked({...base,stage:'tunnel'}),/GUID/);
 assert.throws(()=>checked({...base,tunnelGuid:bound.tunnelGuid}),/bootstrap/);
});
test('WFP read-only phase reconciliation uses one native classification',async()=>{
 let phase='bootstrap',calls=[];
 const g=new WindowsGuardLab({isolatedLab:true,appDirectory:'C:\\Program Files\\Predator VPN',run:async args=>{calls.push(args);return phase;}});
 assert.equal(await g.reconcileTransition(base,bound),'before');
 phase='tunnel';assert.equal(await g.reconcileTransition(base,bound),'after');
 phase='unknown';assert.equal(await g.reconcileTransition(base,bound),'unknown');
 assert.equal(await g.reconcileTransition(base,{...bound,owner:'cd'.repeat(12)}),'unknown');
 assert.equal(calls.length,3);assert(calls.every(args=>args[0]==='lab-phase'));
});
test('same-owner ambiguous transition remains uncertain until exact native reconciliation',async()=>{
 const p=checked(base),q=checked(bound);let selection='unknown',removals=0;
 const g=new GuardLifecycle({install:async()=>{},status:async()=>'present',transition:async()=>{throw Error('ack lost');},reconcileTransition:async()=>selection,remove:async()=>{removals++;}});
 await g.arm(p);await assert.rejects(g.transition(q),/ack lost/);
 assert.equal(await g.reconcilePending(),'uncertain');assert(g.pending);
 await assert.rejects(g.disconnect({explicit:true,disable:true}));
 selection='before';assert.equal(await g.reconcilePending(),'blocked');assert.equal(g.current,p);
 assert.equal(g.pending,null);assert.equal(removals,0);
});

test('WFP stale TUN recovery can only return an exact recorded tunnel policy to bootstrap',async()=>{
 const p=checked(base),q=checked({...bound,tunnelLuid:'12345678901234567'});
 const calls=[];let phase='tunnel',exact=true;
 const g=new WindowsGuardLab({isolatedLab:true,appDirectory:'C:\\Program Files\\Predator VPN',run:async args=>{
  calls.push(args);
  if(args[0]==='lab-verify')throw Error('TUN vanished');
  if(args[0]==='lab-phase')return exact?phase:'unknown';
  if(args[0]==='lab-recover-bootstrap'){assert(args.includes('--luid=12345678901234567'));phase='bootstrap';return 'ok';}
  if(args[0]==='lab-verify-bootstrap')return phase==='bootstrap'?'Requested policy matches; protection not certified':'Owned sublayer absent';
  throw Error('unexpected operation');
 }});
 exact=false;await assert.rejects(g.transition(q,p),/Previous/);assert(!calls.some(a=>a[0]==='lab-recover-bootstrap'));
 exact=true;await assert.rejects(g.transition(checked(bound),p),/Previous/);
 assert.equal(await g.transition(q,p),'present');
 assert.deepEqual(calls.slice(-4).map(a=>a[0]),['lab-verify','lab-phase','lab-recover-bootstrap','lab-verify-bootstrap']);
 assert.throws(()=>checked({...base,tunnelLuid:'1'}),/bootstrap/);
 assert.throws(()=>checked({...bound,tunnelLuid:'18446744073709551616'}),/LUID/);
});
test('WFP attestation obtains canonical GUID and LUID from native helper after bootstrap',async()=>{
 let calls=[];
 const g=new WindowsGuardLab({isolatedLab:true,appDirectory:'C:\\Program Files\\Predator VPN',run:async args=>{
  calls.push(args);return args[0]==='lab-verify-bootstrap'?'Requested policy matches; protection not certified':bound.tunnelGuid+' 12345';
 }});
 const p=await g.attestTunnel(base);assert.equal(p.tunnelGuid,bound.tunnelGuid);assert.equal(p.tunnelLuid,'12345');
 assert.deepEqual(calls.map(a=>a[0]),['lab-verify-bootstrap','lab-identify']);
});
