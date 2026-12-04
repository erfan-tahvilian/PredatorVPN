// SPDX-License-Identifier: GPL-3.0-or-later
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('fs'),https=require('https'),net=require('net'),{once}=require('events');
const {openH1}=require('../src/lib/h1-connect.cjs'),{Reader,rawSocket}=require('../src/lib/tunnel.cjs');
const cert=fs.readFileSync('tests/fixtures/localhost-cert.pem'),key=fs.readFileSync('tests/fixtures/localhost-test-key.pem');
async function fixture(fn,handler){
 const server=https.createServer({cert,key});const sockets=new Set();
 server.on('connection',s=>{sockets.add(s);s.on('error',()=>{});s.once('close',()=>sockets.delete(s));});
 server.on('connect',handler);server.listen(0,'127.0.0.1');await once(server,'listening');
 const args={edge:'127.0.0.1',identity:'localhost',edgePort:server.address().port,host:'example.invalid',port:443,token:'fixture-pass',ca:cert,dial:(h,p,s)=>rawSocket(h,p,{enabled:false},s),timeout:2000};
 try{await fn(args);}finally{for(const socket of sockets)socket.destroy();server.close();}
}
test('candidate HTTP/1.1 TLS CONNECT authenticates and preserves bytes after headers',{timeout:5000},async()=>{
 await fixture(async args=>{
  const s=await openH1(args);try{
   const r=new Reader(s);s.resume();assert.equal((await r.read(5)).toString(),'hello');
   s.write('echo');assert.equal((await r.read(4)).toString(),'echo');r.release();
  }finally{s.destroy();}
 },(req,s)=>{assert.equal(req.url,'example.invalid:443');assert.equal(req.headers.host,'example.invalid:443');assert.equal(req.headers['proxy-authorization'],'Bearer fixture-pass');s.write('HTTP/1.1 200 Connection Established\r\n\r\nhello');s.pipe(s);});
});
test('candidate HTTP/1.1 rejects quota response without replay',{timeout:5000},async()=>{
 let count=0;await fixture(async args=>{await assert.rejects(openH1(args),e=>e.status===403&&e.quota.remaining==='0');assert.equal(count,1);},(_r,s)=>{count++;s.end('HTTP/1.1 403 Forbidden\r\nX-Quota-Remaining: 0\r\nContent-Length: 0\r\n\r\n');});
});
test('candidate HTTP/1.1 rejects mismatched TLS identity and header injection',{timeout:5000},async()=>{
 let count=0;await fixture(async args=>{
  await assert.rejects(openH1({...args,identity:'wrong.invalid'}));
  await assert.rejects(openH1({...args,token:'fixture\r\nX-Injected: yes'}),/Invalid proxy pass/);
  assert.equal(count,0);
 },()=>count++);
});
test('candidate HTTP/1.1 cancels stalled CONNECT without leaving connection open',{timeout:5000},async()=>{
 let connected;const seen=new Promise(r=>connected=r);
 await fixture(async args=>{const ctl=new AbortController();const pending=openH1({...args,signal:ctl.signal});const socket=await seen;socket.on('error',()=>{});const closed=new Promise(r=>socket.once('close',r));ctl.abort();await assert.rejects(pending,/cancelled|closed/);await closed;},(_r,s)=>connected(s));
});


test('H1 selection supports authenticated nested TLS and tracks teardown',{timeout:5000},async()=>{
 const {AdaptiveTunnel}=require('../src/lib/h3-tunnel.cjs'),{DEFAULTS,validate}=require('../src/lib/settings.cjs');
 assert.equal(validate({...DEFAULTS,transport:'h1'}).transport,'h1');
 const origin=https.createServer({cert,key},(_q,r)=>r.end('nested fixture'));
 origin.listen(0,'127.0.0.1');await once(origin,'listening');
 try{
  await fixture(async args=>{
   const t=new AdaptiveTunnel({...DEFAULTS,transport:'h1',socksPort:0},()=>{},()=>{},'unused');
   try{
    await t.start({host:'localhost',port:args.edgePort},{token:'fixture-pass'});
    const response=await t.request('https://localhost:'+origin.address().port+'/');
    assert.equal(response.toString(),'nested fixture');assert(t.up>0&&t.down>0);
    const peer=await t.open('localhost',origin.address().port);assert(t.sockets.has(peer));
    const closed=new Promise(r=>peer.once('close',r));t.stop();await closed;
    assert.equal(t.sockets.size,0);
   }finally{t.stop();}
  },(req,s)=>{assert.equal(req.url,'localhost:'+origin.address().port);const peer=net.connect(origin.address().port,'127.0.0.1');peer.on('error',()=>s.destroy());s.once('close',()=>peer.destroy());peer.once('close',()=>s.destroy());peer.once('connect',()=>{s.write('HTTP/1.1 200 Connection Established\r\n\r\n');s.pipe(peer);peer.pipe(s);});});
 }finally{origin.closeAllConnections();origin.close();}
});


test('Automatic verifies actual H1 HTTPS after an H2 negotiation failure',{timeout:8000},async()=>{
 const {AdaptiveTunnel,h1FallbackAllowed}=require('../src/lib/h3-tunnel.cjs'),{DEFAULTS}=require('../src/lib/settings.cjs');
 const origin=https.createServer({cert,key},(_q,r)=>r.end('verified H1 fallback'));
 origin.listen(0,'127.0.0.1');await once(origin,'listening');
 const url='https://localhost:'+origin.address().port+'/';
 try{
  await fixture(async args=>{
   const settings={...DEFAULTS,transport:'auto',edge:'127.0.0.1',socksPort:0};
   const t=new AdaptiveTunnel(settings,()=>{},()=>false,'missing-helper',{probeURL:url});
   try{
    await t.start({host:'localhost',port:args.edgePort},{token:'fixture-pass'});
    assert.equal(t.protocol,'h1');assert.equal(settings.transport,'auto');
    assert.equal((await t.request(url)).toString(),'verified H1 fallback');
    assert.equal(t.generalUDPCandidate(),false);
   }finally{t.stop();}
  },(req,s)=>{
   assert.equal(req.url,'localhost:'+origin.address().port);assert.equal(req.headers['proxy-authorization'],'Bearer fixture-pass');
   const peer=net.connect(origin.address().port,'127.0.0.1');peer.on('error',()=>s.destroy());s.once('close',()=>peer.destroy());peer.once('close',()=>s.destroy());
   peer.once('connect',()=>{s.write('HTTP/1.1 200 Connection Established\r\n\r\n');s.pipe(peer);peer.pipe(s);});
  });
  const h2=Object.assign(Error('no h2'),{code:'ERR_PREDATOR_H2_NEGOTIATION'});
  assert(h1FallbackAllowed(h2,new AggregateError([h2,Error('QUIC unavailable')])));
  assert(!h1FallbackAllowed(h2,new AggregateError([h2,Object.assign(Error('denied'),{status:403})])));
  assert(!h1FallbackAllowed(h2,new AggregateError([h2,Error('certificate invalid')])));
  assert(!h1FallbackAllowed(Object.assign(Error('timeout'),{code:'ETIMEDOUT'})));
 }finally{origin.closeAllConnections();origin.close();}
});
