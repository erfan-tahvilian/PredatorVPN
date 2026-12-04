// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),http2=require('node:http2'),{once}=require('node:events');
const {Tunnel}=require('../src/lib/tunnel.cjs'),{DEFAULTS}=require('../src/lib/settings.cjs');
const {providerUDPPort,CapsuleDecoder,encodeDatagram,connectUDPPath}=require('../src/lib/connect-udp-candidate.cjs');
test('provider UDP policy denies unlisted ports before opening an authenticated dedicated H2 flow',{timeout:8000},async t=>{
 for(const p of [80,443,3478,8080,8443,49152,65534])assert(providerUDPPort(p));
 for(const p of [0,53,81,12345,49151,65535,-1,443.1,'443'])assert(!providerUDPPort(p));
 const cert=fs.readFileSync('tests/fixtures/localhost-cert.pem'),key=fs.readFileSync('tests/fixtures/localhost-test-key.pem');
 const server=http2.createSecureServer({cert,key,settings:{enableConnectProtocol:true}}),sessions=new Set();
 let opened=0,owner;
 t.after(()=>{owner?.stop();for(const s of sessions)s.destroy();server.close();});
 server.on('session',s=>{sessions.add(s);s.on('error',()=>{});s.once('close',()=>sessions.delete(s));});
 server.on('stream',(stream,h)=>{
  stream.on('error',()=>{});
  if(h[':protocol']!=='connect-udp'||h[':path']!==connectUDPPath('127.0.0.1',443)||h['proxy-authorization']!=='Bearer fixture'||h['capsule-protocol']!=='?1'){stream.respond({':status':403});stream.end();return;}
  opened++;stream.respond({':status':200,'capsule-protocol':'?1'});
  const decoder=new CapsuleDecoder();
  stream.on('data',chunk=>{for(const payload of decoder.push(chunk))stream.write(encodeDatagram(payload));});
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');
 owner=new Tunnel({...DEFAULTS,transport:'h1',edge:'127.0.0.1',bind:'127.0.0.1',socksPort:0},()=>{},()=>false,{providerUDP:true});
 await owner.start({host:'localhost',port:server.address().port},{token:'fixture'});
 assert(owner.generalUDPCandidate());assert.equal(owner.udpAssociations.snapshot().portPolicy,'provider-limited');
 const open=owner.candidateUDPOpener(),signal=owner.setupAbort.signal;
 assert.throws(()=>open('127.0.0.1',12345,signal),/port/);
 assert.equal(owner.udpPeer,null);assert.equal(opened,0);
 const flow=await open('127.0.0.1',443,signal);
 assert.notEqual(owner.udpPeer,owner);assert.equal(owner.udpPeer.settings.transport,'h2');
 const data=Buffer.from('local fixture only'),read=flow.datagrams()[Symbol.asyncIterator]();
 await flow.send(data);assert.deepEqual((await read.next()).value,data);assert.equal(opened,1);
 flow.close();await read.return();owner.stop();assert.equal(owner.udpPeer,null);
});
