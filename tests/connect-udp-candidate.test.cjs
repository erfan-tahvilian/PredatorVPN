// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),http2=require('node:http2'),dgram=require('node:dgram'),fs=require('fs'),{once}=require('events');
const {CapsuleDecoder,encodeDatagram,varint,readVarint,openConnectUDP,connectUDPPath}=require('../src/lib/connect-udp-candidate.cjs');
const cert=fs.readFileSync('tests/fixtures/localhost-cert.pem'),key=fs.readFileSync('tests/fixtures/localhost-test-key.pem');
test('CONNECT-UDP codec preserves datagram boundaries and handles split headers and unknown capsules',()=>{
 for(const n of [0n,63n,64n,16383n,16384n,1073741824n,0x3fffffffffffffffn])assert.equal(readVarint(varint(n)).value,n);
 const packets=[Buffer.alloc(0),Buffer.from('voice fixture'),Buffer.alloc(1400,55),Buffer.alloc(65507,17)];
 const unknown=Buffer.concat([varint(29),varint(3),Buffer.from([1,2,3])]);
 const otherContext=Buffer.from([0,2,1,99]);
 const data=Buffer.concat([unknown,otherContext,...packets.map(encodeDatagram)]),decoder=new CapsuleDecoder(),got=[];
 for(let i=0;i<data.length;i+=113)got.push(...decoder.push(data.subarray(i,i+113)));
 decoder.finish();assert.deepEqual(got,packets);
 assert.throws(()=>[...new CapsuleDecoder().push(Buffer.concat([varint(0),varint(65537)]))],/limit/);
 const truncated=new CapsuleDecoder();[...truncated.push(Buffer.from([0,8,0]))];assert.throws(()=>truncated.finish(),/Truncated/);
 assert.throws(()=>encodeDatagram(Buffer.alloc(65508)),/limit/);
 assert.equal(connectUDPPath('2001:db8::1',443),'/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/');
});
async function fixture(t,enableConnectProtocol,handler){
 const server=http2.createSecureServer({cert,key,settings:{enableConnectProtocol}}),sessions=new Set();
 server.on('session',s=>{sessions.add(s);s.on('error',()=>{});s.once('close',()=>sessions.delete(s));});
 server.on('stream',handler);server.listen(0,'127.0.0.1');await once(server,'listening');
 const authority='localhost:'+server.address().port;
 const client=http2.connect('https://'+authority,{ca:cert});client.on('error',()=>{});
 t.after(()=>{client.destroy();for(const s of sessions)s.destroy();server.close();});
 await once(client,'remoteSettings');
 return {client,authority};
}
test('candidate negotiates real TLS HTTP2 CONNECT-UDP and carries local UDP echo packets',{timeout:5000},async t=>{
 const echo=dgram.createSocket('udp4');echo.on('message',(msg,peer)=>echo.send(msg,peer.port,peer.address));echo.bind(0,'127.0.0.1');await once(echo,'listening');t.after(()=>echo.close());
 const destination=echo.address().port;
 const {client,authority}=await fixture(t,true,(stream,h)=>{
  stream.on('error',()=>{});
  if(h[':protocol']!=='connect-udp'||h[':path']!==connectUDPPath('127.0.0.1',destination)||h['proxy-authorization']!=='Bearer fixture'||h['capsule-protocol']!=='?1'){stream.respond({':status':403});stream.end();return;}
  const relay=dgram.createSocket('udp4');relay.on('error',()=>stream.destroy());stream.once('close',()=>{try{relay.close();}catch{}});
  relay.on('message',payload=>{if(!stream.destroyed)stream.write(encodeDatagram(payload));});const decoder=new CapsuleDecoder();
  relay.connect(destination,'127.0.0.1',()=>{
   stream.respond({':status':200,'capsule-protocol':'?1'});
   stream.on('data',chunk=>{try{for(const payload of decoder.push(chunk))relay.send(payload);}catch{stream.destroy();}});
  });
 });
 const flow=await openConnectUDP(client,{authority,destination:'127.0.0.1',port:destination,token:'fixture'});t.after(()=>flow.close());
 const iterator=flow.datagrams(),samples=[];
 for(const data of [Buffer.from('udp fixture'),Buffer.alloc(1200,3),Buffer.alloc(48,6)]){
  const started=performance.now();await flow.send(data);const result=await iterator.next();assert.deepEqual(result.value,data);samples.push(performance.now()-started);
 }
 const quality=require('../src/lib/udp-quality.cjs').summarizeUDPEcho(samples);assert.equal(quality.received,3);assert.equal(quality.timeoutPercent,0);assert(quality.rttMs>=0&&quality.rttVariationMs>=0);
 flow.close();await iterator.return();
});
test('candidate fails closed without peer negotiation or Capsule Protocol acknowledgement',{timeout:5000},async t=>{
 const a=await fixture(t,false,()=>assert.fail('unnegotiated CONNECT sent'));
 await assert.rejects(openConnectUDP(a.client,{authority:a.authority,destination:'127.0.0.1',port:443,token:'fixture'}),/not negotiated/);
 const b=await fixture(t,true,stream=>{stream.on('error',()=>{});stream.respond({':status':200});});
 await assert.rejects(openConnectUDP(b.client,{authority:b.authority,destination:'127.0.0.1',port:443,token:'fixture'}),/did not confirm/);
});
