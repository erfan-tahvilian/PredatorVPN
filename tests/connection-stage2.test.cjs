// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),net=require('node:net'),dgram=require('node:dgram'),fs=require('node:fs');
const {Tunnel,Reader}=require('../src/lib/tunnel.cjs');
const {DEFAULTS,validate,engineConfig}=require('../src/lib/settings.cjs');
test('MTU migrates legacy preferences, validates integers and controls all desktop TUN configurations',()=>{
 const legacy={...DEFAULTS};delete legacy.mtu;
 for(const platform of ['win32','linux','darwin']){
  assert.equal(validate(legacy,platform).mtu,1500);
  for(const mtu of [1280,1370,1500])assert.equal(engineConfig(validate({...legacy,mtu},platform),'192.0.2.1',null,null,platform).inbounds[0].mtu,mtu);
  for(const mtu of [1279,1501,1350.5,'1400',null,NaN])assert.throws(()=>validate({...legacy,mtu},platform),/MTU/);
 }
});
test('UDP routes remain fail-closed for protected traffic in every desktop mode',()=>{
 for(const platform of ['win32','linux','darwin']){
  const apps=platform==='win32'?['test.exe']:['test'];
  for(const splitMode of ['include','exclude']){
   const cfg=engineConfig(validate({...DEFAULTS,splitMode,excludedApps:apps},platform),'192.0.2.1',null,null,platform);
   const reject=cfg.route.rules.find(x=>x.network==='udp'&&x.action==='reject');assert(reject);
   if(splitMode==='include')assert.deepEqual(reject.process_name,apps);
  }
 }
});
const wait=ms=>new Promise(r=>setTimeout(r,ms));
test('DNS-only SOCKS UDP association rejects general UDP and a different sender port', {timeout:5000}, async()=>{
 const t=new Tunnel({...DEFAULTS,socksPort:0},()=>{},()=>{});
 t.session=async()=>({});let requests=0;
 t.dns=async query=>{requests++;return Buffer.from(query);};
 await t.start({country:'Fixture'},{token:'fixture'});
 const tcp=net.connect(t.server.address().port,'127.0.0.1'),reader=new Reader(tcp);
 tcp.on('error',()=>{});
 const legitimate=dgram.createSocket('udp4'),other=dgram.createSocket('udp4');
 const bind=s=>new Promise(r=>s.bind(0,'127.0.0.1',r));
 try{
  await Promise.all([bind(legitimate),bind(other)]);
  tcp.write(Buffer.from([5,1,0]));assert.deepEqual(await reader.read(2),Buffer.from([5,0]));
  tcp.write(Buffer.from([5,3,0,1,0,0,0,0,0,0]));
  const response=await reader.read(10);assert.equal(response[1],0);
  const port=response.readUInt16BE(8);
  const packet=destination=>{const p=Buffer.from([0,0,0,1,192,0,2,3,0,0]);p.writeUInt16BE(destination,8);return Buffer.concat([p,Buffer.from('123401000001000000000000076578616d706c6503636f6d0000010001','hex')]);};
  legitimate.send(packet(443),port,'127.0.0.1');await wait(100);assert.equal(requests,0);
  const received=new Promise(r=>legitimate.once('message',r));legitimate.send(packet(53),port,'127.0.0.1');
  assert.deepEqual(await received,packet(53));assert.equal(requests,1);
  other.send(packet(53),port,'127.0.0.1');await wait(150);assert.equal(requests,1);
  legitimate.send(packet(3478),port,'127.0.0.1');await wait(100);assert.equal(requests,1);
 }finally{tcp.destroy();legitimate.close();other.close();t.stop();}
});
test('unsupported generic UDP is explicitly described, not presented as supported',()=>{
 const html=fs.readFileSync('src/ui/index.html','utf8');assert.match(html,/UDP support: DNS only/);
 assert.match(html,/General UDP, online games and browser QUIC are not supported/);
});


test('cancelling an HTTP/2 startup closes a stalled TLS handshake without waiting for its timeout',{timeout:5000},async()=>{
 const accepted=new Set();let accept;
 const connected=new Promise(r=>accept=r);
 const edge=net.createServer(socket=>{accepted.add(socket);socket.on('error',()=>{});socket.on('close',()=>accepted.delete(socket));accept(socket);socket.resume();});
 await new Promise(r=>edge.listen(0,'127.0.0.1',r));
 const t=new Tunnel({...DEFAULTS,socksPort:0},()=>{},()=>{});
 try{
  const pending=t.start({host:'127.0.0.1',port:edge.address().port,country:'Fixture'},{token:'fixture'});
  const assertion=assert.rejects(pending,/cancelled/i);
  const remote=await connected;
  const closed=new Promise(r=>remote.once('close',r));
  t.stop();await assertion;await closed;
  assert.equal(t.server,null);assert.equal(t.sessions.size,0);
 }finally{t.stop();for(const socket of accepted)socket.destroy();edge.close();}
});
test('cancelling stalled HTTP and SOCKS upstream handshakes releases the proxy socket',{timeout:5000},async()=>{
 const {rawSocket}=require('../src/lib/tunnel.cjs');
 for(const type of ['http','socks5']){
  let accept;
  const connected=new Promise(r=>accept=r);
  const proxy=net.createServer(socket=>{socket.on('error',()=>{});socket.resume();accept(socket);});
  await new Promise(r=>proxy.listen(0,'127.0.0.1',r));
  const ctl=new AbortController();
  const pending=rawSocket('example.invalid',443,{enabled:true,type,host:'127.0.0.1',port:proxy.address().port},ctl.signal);
  const assertion=assert.rejects(pending,/cancelled/i);
  let remote;
  try{
   remote=await connected;
   const closed=new Promise(r=>remote.once('close',r));
   ctl.abort();await assertion;await closed;
  }finally{ctl.abort();remote?.destroy();proxy.close();}
 }
});
test('stale failed candidate cannot erase the pending tunnel or exit of a newer attempt',()=>{
 const code=fs.readFileSync('src/main.cjs','utf8');
 assert.match(code,/const verifiedExit=await attempt\.exit\([^;]+\);check\(\);exit=verifiedExit/);
 assert.match(code,/attempt\.stop\(\);if\(pendingTunnel===attempt\)pendingTunnel=null;check\(\)/);
});


test('HTTP upstream CONNECT remains functional after cancellation hardening',{timeout:5000},async()=>{
 const http=require('node:http'),{rawSocket}=require('../src/lib/tunnel.cjs');
 const openSockets=new Set();
 const proxy=http.createServer();
 proxy.on('connection',s=>{openSockets.add(s);s.on('error',()=>{});s.once('close',()=>openSockets.delete(s));});
 proxy.on('connect',(req,s)=>{assert.equal(req.url,'example.invalid:443');s.write('HTTP/1.1 200 Connection Established\r\n\r\n');s.on('data',data=>s.write(data));});
 await new Promise(r=>proxy.listen(0,'127.0.0.1',r));let socket;
 try{
  socket=await rawSocket('example.invalid',443,{enabled:true,type:'http',host:'127.0.0.1',port:proxy.address().port},new AbortController().signal);
  const answer=new Promise(r=>socket.once('data',r));socket.write('fixture-http');assert.equal((await answer).toString(),'fixture-http');
 }finally{socket?.destroy();for(const s of openSockets)s.destroy();proxy.close();}
});
test('SOCKS5 upstream CONNECT remains functional after cancellation hardening',{timeout:5000},async()=>{
 const {rawSocket}=require('../src/lib/tunnel.cjs');const clients=new Set();
 const proxy=net.createServer(async s=>{
  clients.add(s);s.on('error',()=>{});s.once('close',()=>clients.delete(s));
  try{
   const r=new Reader(s),hello=await r.read(2);assert.equal(hello[0],5);
   await r.read(hello[1]);s.write(Buffer.from([5,0]));
   const h=await r.read(4);assert.deepEqual([...h],[5,1,0,3]);
   const len=(await r.read(1))[0];assert.equal((await r.read(len)).toString(),'example.invalid');
   assert.equal((await r.read(2)).readUInt16BE(),443);
   r.release();s.write(Buffer.from([5,0,0,1,127,0,0,1,0,0]));s.on('data',data=>s.write(data));s.resume();
  }catch{ s.destroy(); }
 });
 await new Promise(r=>proxy.listen(0,'127.0.0.1',r));let socket;
 try{
  socket=await rawSocket('example.invalid',443,{enabled:true,type:'socks5',host:'127.0.0.1',port:proxy.address().port},new AbortController().signal);
  const answer=new Promise(r=>socket.once('data',r));socket.write('fixture-socks');assert.equal((await answer).toString(),'fixture-socks');
 }finally{socket?.destroy();for(const s of clients)s.destroy();proxy.close();}
});
