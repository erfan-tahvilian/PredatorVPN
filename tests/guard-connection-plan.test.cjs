// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {planGuardConnection}=require('../src/lib/guard-connection-plan.cjs');
const settings={proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false,warpMode:'off',transport:'auto',upstream:{enabled:false}};
const input={platform:'win32',mode:'advanced',settings,owner:'ab'.repeat(12),resolved:[{candidate:{id:'edge',host:'edge.example',port:443},ip:'1.2.3.4'}]};
test('guard plan pins socket address without replacing authenticated catalog identity',()=>{
 const plan=planGuardConnection(input);
 assert.equal(plan.bootstrap.stage,'bootstrap');
 assert.deepEqual(plan.bootstrap.peers.map(p=>[p.ip,p.port,p.protocol]),[['1.2.3.4',443,'tcp'],['1.2.3.4',443,'udp']]);
 assert.equal(plan.settingsFor(0).edge,'1.2.3.4');
 assert.equal(plan.attempts[0].candidate.host,'edge.example');
 assert.equal(plan.verifyTransport(0,{protocol:'h3',edgeIP:'1.2.3.4',candidate:input.resolved[0].candidate}),true);
 for(const wrong of [{protocol:'h3',edgeIP:'1.2.3.5'},{protocol:'h2',edgeIP:'1.2.3.4',candidate:{host:'other.example',port:443}},{protocol:'warp',edgeIP:'1.2.3.4'}])
  assert.throws(()=>plan.verifyTransport(0,{candidate:input.resolved[0].candidate,...wrong}),/pre-authorized/);
});
test('guarded endpoint cannot expand native rules for a private or incompatible route',()=>{
 assert.throws(()=>planGuardConnection({...input,resolved:[{...input.resolved[0],ip:'127.0.0.1'}]}),/Nonpublic/);
 assert.throws(()=>planGuardConnection({...input,settings:{...settings,warpMode:'auto'}}),/prerequisites/);
 assert.throws(()=>planGuardConnection({...input,settings:{...settings,lanAccess:true}}),/prerequisites/);
 const plan=planGuardConnection({...input,settings:{...settings,transport:'h3'}});
 assert.deepEqual(plan.bootstrap.peers.map(p=>p.protocol),['udp']);
 assert.throws(()=>plan.verifyTransport(0,{protocol:'h2',edgeIP:'1.2.3.4',candidate:input.resolved[0].candidate}),/pre-authorized/);
});

test('guarded session checks observed edge before binding the tunnel permit',async()=>{
 const {DesktopGuardSession}=require('../src/lib/desktop-guard-session.cjs');
 const plan=planGuardConnection(input);let installed=null,transitions=0,stops=0;
 const session=new DesktopGuardSession({adapter:{
  install:async p=>{installed=p;},status:async p=>p===installed?'present':'absent',
  transition:async()=>{transitions++;return 'present';},remove:async()=>{throw Error('Unexpected removal');}
 },startTunnel:async(signal,context)=>{
  assert.equal(installed,plan.bootstrap);assert.equal(context.settings.edge,'1.2.3.4');
  return {identity:'fixture-tun',transport:{protocol:'h2',edgeIP:'1.2.3.5',candidate:context.candidate}};
 },stopTunnel:async()=>{stops++;},bindPolicy:async()=>{throw Error('Must not bind mismatched edge');},bootstrapPolicy:async()=>plan.bootstrap});
 await assert.rejects(session.connectPlanned(plan,0),/pre-authorized/);
 assert.equal(transitions,0);assert.equal(stops,1);assert.equal(session.snapshot().state,'blocked');assert.equal(session.snapshot().active,false);
});
