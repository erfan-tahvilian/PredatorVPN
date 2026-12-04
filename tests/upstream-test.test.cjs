// SPDX-License-Identifier: GPL-3.0-or-later
const {test}=require('node:test'),assert=require('node:assert/strict'),{EventEmitter}=require('node:events');
const {testUpstream}=require('../src/lib/upstream-test.cjs');
const settings={edge:'192.0.2.1',upstream:{enabled:true,type:'http',host:'127.0.0.1',port:8080}},candidate={host:'edge.example.test',port:443};
function socket(){const s=new EventEmitter();s.destroy=()=>{s.destroyed=true;};return s;}
test('upstream test keeps TLS identity and never sends an account token',async()=>{
 const raw=socket(),secure=socket();secure.alpnProtocol='h2';
 const result=await testUpstream(settings,candidate,{dial:async(...args)=>{assert.deepEqual(args.slice(0,3),['192.0.2.1',443,settings.upstream]);return raw;},tlsConnect:options=>{assert.equal(options.servername,candidate.host);assert.equal(options.rejectUnauthorized,true);assert.deepEqual(options.ALPNProtocols,['h2']);assert.equal(options.socket,raw);queueMicrotask(()=>secure.emit('secureConnect'));return secure;}});
 assert.equal(result.ok,true);assert.equal(result.protocol,'h2');assert(raw.destroyed&&secure.destroyed);
});
test('upstream test distinguishes proxy refusal, TLS failure and timeout',async()=>{
 const raw=socket(),secure=socket();
 assert.equal((await testUpstream(settings,candidate,{dial:async()=>{throw Error('fixture');}})).phase,'proxy');
 const invalid=await testUpstream(settings,candidate,{dial:async()=>raw,tlsConnect:()=>{queueMicrotask(()=>secure.emit('error',Error('certificate')));return secure;}});
 assert.equal(invalid.phase,'tls');assert.equal(invalid.ok,false);assert(raw.destroyed&&secure.destroyed);
 const timeout=await testUpstream(settings,candidate,{timeout:10,dial:async(_h,_p,_s,signal)=>new Promise((_,reject)=>signal.addEventListener('abort',()=>reject(Error('timeout')),{once:true}))});
 assert.equal(timeout.reason,'timeout');
 await assert.rejects(testUpstream({upstream:{enabled:false}},candidate),/Enable/);
});
