// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {mayTryWarp,ownedSettings,networkFailure}=require('../src/lib/warp-route.cjs');
const {DEFAULTS}=require('../src/lib/settings.cjs');
const timeout=()=>Object.assign(Error('connect timed out'),{code:'ETIMEDOUT'});
test('bundled WARP admits network failures, never account or TLS identity failures',()=>{
 assert(!mayTryWarp(DEFAULTS,[timeout()]));
 assert(mayTryWarp({...DEFAULTS,warpMode:'auto'},[timeout()]));
 assert(mayTryWarp({...DEFAULTS,warpMode:'auto'},[new AggregateError([timeout(),Object.assign(Error('reset'),{code:'ECONNRESET'})])]));
 for(const e of [Object.assign(Error('denied'),{status:403}),Error('certificate invalid'),Error('Exit mismatch'),Error('CONNECT rejected (429)'),Error('Connection cancelled'),Error('unknown')]){
  assert(!networkFailure(e));assert(!mayTryWarp({...DEFAULTS,warpMode:'auto'},[timeout(),e]));
 }
 for(const s of [{warpMode:undefined},{transport:'h3'},{edge:'edge.example'},{upstream:{enabled:true}},{subscriptionsEnabled:true},{doh:'off'},{warpMode:'off'}])assert(!mayTryWarp({...DEFAULTS,warpMode:'auto',...s},[timeout()]));
 assert(!mayTryWarp(DEFAULTS,[timeout()],AbortSignal.abort()));
});
test('owned WARP route is local-only, ephemeral, and does not change saved preferences',()=>{
 const route={enabled:true,type:'socks5',host:'127.0.0.1',port:42001,username:'',password:''};
 const s=ownedSettings(DEFAULTS,route);
 assert.equal(s.transport,'h2');assert.equal(s.upstream.port,42001);assert.equal(DEFAULTS.transport,'auto');assert.equal(DEFAULTS.upstream.enabled,false);
 for(const other of [{host:'192.0.2.1'},{port:0},{password:'secret'},{type:'http'}])assert.throws(()=>ownedSettings(DEFAULTS,{...route,...other}));
 assert.throws(()=>ownedSettings({...DEFAULTS,transport:'h3'},route));
});
