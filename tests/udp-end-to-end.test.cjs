// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Entire SOCKS5 -> authenticated HTTP/2 CONNECT-UDP -> UDP path on loopback.
// The TLS fixture is not evidence that a commercial provider grants UDP.
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),net=require('node:net'),dgram=require('node:dgram'),http2=require('node:http2'),{once}=require('node:events');
const {Tunnel,Reader}=require('../src/lib/tunnel.cjs'),{DEFAULTS}=require('../src/lib/settings.cjs');
const {CapsuleDecoder,encodeDatagram,connectUDPPath,STANDARD_TEMPLATE}=require('../src/lib/connect-udp-candidate.cjs');
const cert=fs.readFileSync('tests/fixtures/localhost-cert.pem'),key=fs.readFileSync('tests/fixtures/localhost-test-key.pem');
const wait=ms=>new Promise(r=>setTimeout(r,ms));
function packet(port,data){const header=Buffer.from([0,0,0,1,127,0,0,1,0,0]);header.writeUInt16BE(port,8);return Buffer.concat([header,data]);}
test('complete SOCKS association uses distinct authenticated UDP flows and rejects a second sender',{timeout:10000},async t=>{
 const echoes=[],peers=new Set(),sessions=new Set(),clients=[],opened=[];
 const server=http2.createSecureServer({cert,key,settings:{enableConnectProtocol:true}});
 let tunnel,control;
 t.after(()=>{control?.destroy();tunnel?.stop();for(const s of sessions)s.destroy();for(const s of [...peers,...echoes,...clients])try{s.close();}catch{}server.close();});
 for(let i=0;i<2;i++){
  const echo=dgram.createSocket('udp4');echoes.push(echo);echo.on('message',(data,peer)=>echo.send(data,peer.port,peer.address));echo.bind(0,'127.0.0.1');await once(echo,'listening');
 }
 const ports=echoes.map(x=>x.address().port);
 server.on('session',s=>{sessions.add(s);s.on('error',()=>{});s.once('close',()=>sessions.delete(s));});
 server.on('stream',(stream,h)=>{
  stream.on('error',()=>{});
  const target=ports.find(port=>h[':path']===connectUDPPath('127.0.0.1',port));
  if(!target||h[':protocol']!=='connect-udp'||h['proxy-authorization']!=='Bearer local-fixture'||h['capsule-protocol']!=='?1'){stream.respond({':status':403});stream.end();return;}
  opened.push(target);
  const peer=dgram.createSocket('udp4');peers.add(peer);
  peer.on('error',()=>stream.destroy());stream.once('close',()=>{peers.delete(peer);try{peer.close();}catch{}});
  peer.on('message',data=>{if(!stream.destroyed)stream.write(encodeDatagram(data));});
  const decoder=new CapsuleDecoder();
  peer.connect(target,'127.0.0.1',()=>{
   if(stream.destroyed)return;
   stream.respond({':status':200,'capsule-protocol':'?1'});
   stream.on('data',chunk=>{try{for(const data of decoder.push(chunk))peer.send(data);}catch{stream.destroy();}});
  });
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');
 const port=server.address().port;
 tunnel=new Tunnel({...DEFAULTS,transport:'h2',edge:'127.0.0.1',bind:'127.0.0.1',socksPort:0},()=>{},()=>false,{udpContract:{authority:'localhost:'+port,protocol:'h2',template:STANDARD_TEMPLATE}});
 await tunnel.start({host:'localhost',port},{token:'local-fixture'});
 assert(tunnel.generalUDPCandidate());
 for(let i=0;i<2;i++){const c=dgram.createSocket('udp4');clients.push(c);c.bind(0,'127.0.0.1');await once(c,'listening');}
 const [client,other]=clients;
 control=net.connect(tunnel.server.address().port,'127.0.0.1');control.on('error',()=>{});
 const reader=new Reader(control);await once(control,'connect');
 control.write(Buffer.from([5,1,0]));assert.deepEqual(await reader.read(2),Buffer.from([5,0]));
 const association=Buffer.from([5,3,0,1,127,0,0,1,0,0]);association.writeUInt16BE(client.address().port,8);
 control.write(association);const response=await reader.read(10);assert.equal(response[1],0);
 const udpPort=response.readUInt16BE(8);reader.release();control.resume();
 other.send(packet(ports[0],Buffer.from('forged')),udpPort,'127.0.0.1');
 await wait(50);assert.equal(opened.length,0);
 for(const [target,body] of [[ports[0],Buffer.from('one')],[ports[1],Buffer.alloc(1200,5)],[ports[0],Buffer.from('three')]]){
  const payload=packet(target,body),reply=once(client,'message');
  client.send(payload,udpPort,'127.0.0.1');assert.deepEqual((await reply)[0],payload);
 }
 assert.deepEqual(opened.sort((a,b)=>a-b),ports.slice().sort((a,b)=>a-b));
 const live=tunnel.udpAssociations.snapshot();assert.equal(live.flows,2);assert.equal(live.sent,3);assert.equal(live.received,3);assert(live.dropped>=1);
 control.end();
 for(let i=0;i<50&&tunnel.udpAssociations.snapshot().flows;i++)await wait(20);
 assert.equal(tunnel.udpAssociations.snapshot().flows,0);
 assert.equal(tunnel.udpAssociations.snapshot().active,0);
});
