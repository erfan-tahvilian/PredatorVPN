// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),net=require('node:net'),{once}=require('node:events');
const {H3Worker,AdaptiveTunnel}=require('../src/lib/h3-tunnel.cjs'),{Reader}=require('../src/lib/tunnel.cjs'),{DEFAULTS}=require('../src/lib/settings.cjs');
const {STANDARD_TEMPLATE}=require('../src/lib/connect-udp-candidate.cjs');
test('H3 UDP worker preserves framed datagram boundaries and cancels the local socket',{timeout:5000},async t=>{
 const worker=new H3Worker('unused',{udpRelay:true}),peers=new Set();
 const server=net.createServer(async socket=>{
  peers.add(socket);socket.on('error',()=>{});socket.once('close',()=>peers.delete(socket));
  const reader=new Reader(socket);
  try{
   const n=(await reader.read(4)).readUInt32BE();const req=JSON.parse(await reader.read(n));
   assert.deepEqual(req,{secret:worker.secret,host:'127.0.0.1',port:5301,mode:'udp'});
   const reply=Buffer.from('{"ok":true}'),header=Buffer.alloc(4);header.writeUInt32BE(reply.length);socket.write(Buffer.concat([header,reply]));
   for(let i=0;i<3;i++){const size=await reader.read(4),p=await reader.read(size.readUInt32BE());socket.write(size.subarray(0,2));await new Promise(r=>setImmediate(r));socket.write(Buffer.concat([size.subarray(2),p]));}
  }catch(e){if(!socket.destroyed)socket.destroy(e);}
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');
 t.after(()=>{worker.stop();for(const peer of peers)peer.destroy();server.close();});
 worker.ready=Promise.resolve();worker.port=server.address().port;worker.udpRelay=true;
 const abort=new AbortController(),flow=await worker.openUDP('127.0.0.1',5301,abort.signal),stream=flow.datagrams();
 for(const p of [Buffer.from('one'),Buffer.alloc(1400,4),Buffer.from('three')]){await flow.send(p);assert.deepEqual((await stream.next()).value,p);}
 abort.abort();await assert.rejects(flow.send(Buffer.from('late')),/Invalid/);await stream.return();
 assert.equal(worker.sockets.size<=1,true);
});
test('H3 candidate needs matching internal contract and helper support',()=>{
 const t=new AdaptiveTunnel({...DEFAULTS,transport:'h3'},()=>{},()=>{},'unused');
 t.candidate={host:'localhost',port:443};assert.equal(t.candidateUDPOpener(),null);
 const invalid=new AdaptiveTunnel({...DEFAULTS,transport:'h3'},()=>{},()=>{},'unused',{udpContract:{authority:'wrong:443',protocol:'h3',template:STANDARD_TEMPLATE}});
 invalid.candidate=t.candidate;assert.throws(()=>invalid.h3UDPContract(),/Unverified/);
 const valid=new AdaptiveTunnel({...DEFAULTS,transport:'h3'},()=>{},()=>{},'unused',{udpContract:{authority:'localhost:443',protocol:'h3',template:STANDARD_TEMPLATE}});
 valid.candidate=t.candidate;assert.equal(valid.h3UDPContract(),true);assert.throws(()=>valid.candidateUDPOpener(),/unavailable/);
});

test('provider-limited H3 uses selected worker; refusal never opens H2',async()=>{
 const signal=new AbortController().signal;
 const t=new AdaptiveTunnel({...DEFAULTS,transport:'h3'},()=>{},()=>{},'unused',{providerUDP:true});
 t.candidate={host:'localhost',port:443};t.active=true;t.protocol='h3';
 let opened=0,refuse=false,closed=0;
 const flow={close:()=>closed++};
 t.worker={udpRelay:true,openUDP:async()=>{opened++;if(refuse)throw Object.assign(Error('CONNECT-UDP rejected'),{status:403});return flow;}};
 t.session=async()=>({http3:true});
 const open=t.candidateUDPOpener();
 assert(t.h3UDPContract());
 await assert.rejects(open('127.0.0.1',12345,signal),/port/);
 assert.equal(opened,0);assert.equal(await open('127.0.0.1',443,signal),flow);
 refuse=true;await assert.rejects(open('127.0.0.1',443,signal),/rejected/);
 assert.equal(t.udpPeer,null);assert.equal(opened,2);
 refuse=false;t.worker.openUDP=async()=>{t.protocol='h2';return flow;};
 await assert.rejects(open('127.0.0.1',443,signal),/cancelled/);
 assert.equal(closed,1);assert.equal(t.udpPeer,null);
});

test('H3 worker rejects malformed readiness and does not retain stdout after handshake',{timeout:5000},async t=>{
 const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
 const {spawn}=require('node:child_process');
 // spawn is captured inside the module; inject a fixture in a separate Node
 // process rather than altering the production worker executable contract.
 const script=path.join(fs.mkdtempSync(path.join(os.tmpdir(),'predator-h3-ready-')),'check.cjs');
 t.after(()=>fs.rmSync(path.dirname(script),{recursive:true,force:true}));
 const modulePath=path.resolve('src/lib/h3-tunnel.cjs');
 fs.writeFileSync(script,[
  "const cp=require('node:child_process'),assert=require('node:assert/strict');",
  "const original=cp.spawn;",
  "let response={port:443,protocol:'h3',edgeIP:'127.0.0.1',udpRelay:true};",
  "cp.spawn=()=>original(process.execPath,['-e','process.stdin.resume(); process.stdout.write('+JSON.stringify(JSON.stringify(response)+String.fromCharCode(10))+'+String.fromCharCode(120).repeat(65536));'],{stdio:['pipe','pipe','ignore']});",
  "const {H3Worker}=require("+JSON.stringify(modulePath)+");",
  "(async()=>{response={port:65536,protocol:'h3',edgeIP:'127.0.0.1'};const bad=new H3Worker(process.execPath,{timeout:500});await assert.rejects(bad.start(),/Invalid/);",
  "response={port:12345,protocol:'h3',edgeIP:'127.0.0.1',udpRelay:true};const good=new H3Worker(process.execPath,{timeout:500});try{await good.start();assert.equal(good.port,12345);assert.equal(good.udpRelay,true);await new Promise(r=>setTimeout(r,50));assert.equal(good.dead,undefined);}finally{good.stop();}})().catch(e=>{console.error(e);process.exitCode=1;});"
 ].join('\n'));
 await new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,[script],{stdio:['ignore','ignore','pipe']});
  let error='';child.stderr.on('data',x=>error+=x);child.once('error',reject);child.once('exit',code=>code===0?resolve():reject(Error(error||String(code))));
 });
});
