// SPDX-License-Identifier: GPL-3.0-or-later
const {test}=require('node:test'),assert=require('node:assert/strict');
const {validateDNSResponse}=require('../src/lib/dns-response.cjs');
const {Tunnel}=require('../src/lib/tunnel.cjs');
const query=Buffer.from('123401000001000000000000076578616d706c6503636f6d0000010001','hex');
function response(flags=0x8180){const r=Buffer.from(query);r.writeUInt16BE(flags,2);return r;}
test('DNS response must match ID, flags, name, question type and class',()=>{
 assert.deepEqual(validateDNSResponse(query,response()),response());
 assert.deepEqual(validateDNSResponse(query,response(0x8183)),response(0x8183));
 for(const mutate of [r=>r[0]^=1,r=>r[13]^=1,r=>r[r.length-3]=28,r=>r.writeUInt16BE(0x0100,2),r=>r.writeUInt16BE(0x8380,2),r=>r.writeUInt16BE(0x8182,2),r=>r.writeUInt16BE(0x8185,2),r=>r[12]=0xc0]){const r=response();mutate(r);assert.throws(()=>validateDNSResponse(query,r));}
});
test('encrypted DNS fails over to another authenticated resolver when response is invalid',async()=>{
 const t=new Tunnel({doh:'automatic'},()=>{},()=>{});let urls=[];
 t.request=async(url)=>{urls.push(url);return urls.length===1?response(0x8182):response();};
 assert.deepEqual(await t.dns(query,'127.0.0.1'),response());
 assert.deepEqual(urls,['https://cloudflare-dns.com/dns-query','https://dns.google/dns-query']);
});
test('explicit resolver selection never falls back to another provider or direct DNS',async()=>{
 const t=new Tunnel({doh:'quad9'},()=>{},()=>{});const urls=[];
 t.request=async(url)=>{urls.push(url);throw Error('fixture outage');};
 await assert.rejects(t.dns(query,'127.0.0.1'),/unreachable/);
 assert.deepEqual(urls,['https://dns.quad9.net/dns-query']);
});


test('DNS CONNECT deadline cancels only the stalled HTTP2 stream; the session remains usable',{timeout:5000},async()=>{
 const fs=require('fs'),http2=require('node:http2'),{once}=require('events');
 const cert=fs.readFileSync('tests/fixtures/localhost-cert.pem'),key=fs.readFileSync('tests/fixtures/localhost-test-key.pem');
 const edge=http2.createSecureServer({cert,key}),sessions=new Set();let arrived,ended;
 const entered=new Promise(r=>arrived=r),closed=new Promise(r=>ended=r);
 edge.on('session',s=>{sessions.add(s);s.on('error',()=>{});s.once('close',()=>sessions.delete(s));});
 edge.on('stream',(stream,headers)=>{stream.on('error',()=>{});if(headers[':authority']==='stalled.invalid:443'){stream.once('close',ended);arrived();return;}stream.respond({':status':200});stream.pipe(stream);});
 edge.listen(0,'127.0.0.1');await once(edge,'listening');
 const t=new Tunnel({...require('../src/lib/settings.cjs').DEFAULTS,socksPort:0},()=>{},()=>{});
 try{
  await t.start({host:'localhost',port:edge.address().port},{token:'fixture'});const session=t.current;
  const controller=new AbortController(),pending=t.open('stalled.invalid',443,false,controller.signal);
  await entered;controller.abort();await assert.rejects(pending,/cancelled/);await closed;
  assert.equal(t.current,session);assert(!session.destroyed);
  const peer=await t.open('healthy.invalid',443,false);const reader=new (require('../src/lib/tunnel.cjs').Reader)(peer);peer.write('ok');assert.equal((await reader.read(2)).toString(),'ok');peer.destroy();
 }finally{t.stop();for(const s of sessions)s.destroy();edge.close();}
});
test('HTTP3 helper cancellation closes only the pending local client',{timeout:5000},async()=>{
 const net=require('net'),{once}=require('events'),{H3Worker}=require('../src/lib/h3-tunnel.cjs');
 let arrived,ended;const entered=new Promise(r=>arrived=r),closed=new Promise(r=>ended=r),clients=new Set();
 const server=net.createServer(s=>{clients.add(s);s.on('error',()=>{});s.once('close',()=>{clients.delete(s);ended();});s.once('data',()=>arrived());});
 server.listen(0,'127.0.0.1');await once(server,'listening');
 const worker=new H3Worker('unused',{});worker.start=async()=>{};worker.port=server.address().port;
 try{const controller=new AbortController(),pending=worker.open('stalled.invalid',443,controller.signal);await entered;controller.abort();await assert.rejects(pending,/closed|cancelled/i);await closed;assert(!worker.stopped);}
 finally{worker.stop();for(const s of clients)s.destroy();server.close();}
});
