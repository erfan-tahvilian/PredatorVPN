// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),https=require('node:https'),http2=require('node:http2'),net=require('node:net'),dgram=require('node:dgram'),{once}=require('node:events');
const {qualifyProvider}=require('../src/lib/provider-qualification.cjs'),{Tunnel}=require('../src/lib/tunnel.cjs'),{DEFAULTS}=require('../src/lib/settings.cjs');
const {CapsuleDecoder,encodeDatagram,connectUDPPath}=require('../src/lib/connect-udp-candidate.cjs');
const cert=fs.readFileSync('tests/fixtures/localhost-cert.pem'),key=fs.readFileSync('tests/fixtures/localhost-test-key.pem');
test('operator qualification uses authenticated nested HTTPS and two live non-DNS UDP echoes without persisting grants',{timeout:15000},async t=>{
 const expected=Buffer.from('authorized local qualification fixture');
 const origin=https.createServer({cert,key},(_q,r)=>r.end(expected));
 origin.listen(0,'127.0.0.1');await once(origin,'listening');
 const originPort=origin.address().port,httpsURL='https://localhost:'+originPort+'/';
 const peers=new Set(),sessions=new Set(),echoes=[],tcp=new Set();
 const proxy=http2.createSecureServer({cert,key,settings:{enableConnectProtocol:true},allowHTTP1:true});
 t.after(()=>{for(const s of sessions)s.destroy();for(const s of tcp)s.destroy();for(const s of [...peers,...echoes])try{s.close();}catch{}proxy.close();origin.closeAllConnections();origin.close();});
 for(let i=0;i<2;i++){
  const e=dgram.createSocket('udp4');echoes.push(e);e.on('message',(data,peer)=>e.send(data,peer.port,peer.address));e.bind(0,'127.0.0.1');await once(e,'listening');
 }
 const targets=echoes.map(e=>({host:'127.0.0.1',port:e.address().port}));
 proxy.on('connection',s=>{tcp.add(s);s.on('error',()=>{});s.once('close',()=>tcp.delete(s));});
 proxy.on('session',s=>{sessions.add(s);s.on('error',()=>{});s.once('close',()=>sessions.delete(s));});
 proxy.on('connect',(req,s)=>{if(req.httpVersionMajor!==1)return;if(req.url!=='localhost:'+originPort||req.headers['proxy-authorization']!=='Bearer fixture'){s.destroy();return;}const peer=net.connect(originPort,'127.0.0.1');peer.on('error',()=>s.destroy());s.once('close',()=>peer.destroy());peer.once('connect',()=>{s.write('HTTP/1.1 200 Connection Established\r\n\r\n');s.pipe(peer);peer.pipe(s);});});
 proxy.on('stream',(stream,h)=>{
  stream.on('error',()=>{});
  if(h['proxy-authorization']!=='Bearer fixture'){stream.respond({':status':403});stream.end();return;}
  if(h[':method']==='CONNECT'&&!h[':protocol']&&h[':authority']==='localhost:'+originPort){
   const peer=net.connect(originPort,'127.0.0.1');peer.on('error',()=>stream.destroy());stream.once('close',()=>peer.destroy());peer.once('connect',()=>{stream.respond({':status':200});stream.pipe(peer);peer.pipe(stream);});return;
  }
  const target=targets.find(a=>h[':path']===connectUDPPath(a.host,a.port));
  if(!target||h[':protocol']!=='connect-udp'||h['capsule-protocol']!=='?1'){stream.respond({':status':403});stream.end();return;}
  const peer=dgram.createSocket('udp4');peers.add(peer);peer.on('error',()=>stream.destroy());stream.once('close',()=>{peers.delete(peer);try{peer.close();}catch{}});
  const decoder=new CapsuleDecoder();peer.on('message',data=>{if(!stream.destroyed)stream.write(encodeDatagram(data));});
  peer.connect(target.port,target.host,()=>{if(stream.destroyed)return;stream.respond({':status':200,'capsule-protocol':'?1'});stream.on('data',chunk=>{try{for(const data of decoder.push(chunk))peer.send(data);}catch{stream.destroy();}});});
 });
 proxy.listen(0,'127.0.0.1');await once(proxy,'listening');
 const candidate={host:'localhost',port:proxy.address().port},settings={...DEFAULTS,edge:'127.0.0.1'};
 const attempts=[];
 const args={makeTunnel:(s,options)=>{const a=new Tunnel(s,()=>{},()=>false,options);attempts.push(a);return a;},settings,candidate,pass:{token:'fixture'},httpsURL,expectedBody:expected,udpTargets:targets};
 assert.equal((await qualifyProvider({...args,protocol:'h1'})).httpsVerified,true);
 const report=await qualifyProvider({...args,protocol:'h2'});
 assert.equal(report.udpEchoes,2);assert.equal(report.protocol,'h2');assert.match(report.scope,/single authorized session/);
 assert.equal(settings.transport,'auto');assert(attempts.every(a=>!a.active));
 await assert.rejects(qualifyProvider({...args,protocol:'h2',expectedBody:Buffer.from('wrong')}),/mismatch/);
 assert(attempts.every(a=>!a.active));
 await assert.rejects(qualifyProvider({...args,protocol:'h2',udpTargets:[targets[0],targets[0]]}),/Distinct/);
});
