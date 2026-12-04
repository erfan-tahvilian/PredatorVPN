// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),net=require('net'),dgram=require('dgram'),{once}=require('events');
const {UDPAssociations,decodeDNSDatagram,sourceAllowed,LIMITS}=require('../src/lib/udp-associations.cjs');
const {Reader}=require('../src/lib/tunnel.cjs');
const q=Buffer.from('123401000001000000000000076578616d706c6503636f6d0000010001','hex');
function datagram(port=53){const head=Buffer.from([0,0,0,1,192,0,2,1,0,0]);head.writeUInt16BE(port,8);return Buffer.concat([head,q]);}
const wait=ms=>new Promise(r=>setTimeout(r,ms));
async function fixture(t,exchange,limits={}){
 const relay=new UDPAssociations(exchange,{...LIMITS,...limits});
 const sockets=new Set();
 const server=net.createServer(async s=>{
  sockets.add(s);s.on('error',()=>{});s.once('close',()=>sockets.delete(s));
  try{const r=new Reader(s);const v=await r.read(6);r.release();await relay.attach(s,[...v.subarray(0,4)].join('.'),v.readUInt16BE(4));}catch{s.destroy();}
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');
 const clients=[];
 t.after(()=>{relay.stop();for(const c of clients){if(c instanceof net.Socket)c.destroy();else try{c.close();}catch{}}for(const s of sockets)s.destroy();server.close();});
 return {relay,async client(){const c=dgram.createSocket('udp4');clients.push(c);c.bind(0,'127.0.0.1');await once(c,'listening');return c;},async association(port=0,ip=[0,0,0,0]){const c=net.connect(server.address().port,'127.0.0.1');clients.push(c);c.on('error',()=>{});const r=new Reader(c);const req=Buffer.from([...ip,0,0]);req.writeUInt16BE(port,4);c.write(req);const reply=await r.read(10);r.release();c.resume();return {c,code:reply[1],port:reply.readUInt16BE(8)};}};
}
test('UDP parser rejects non-DNS, fragments, invalid names, forged responses and oversized input',()=>{
 assert(decodeDNSDatagram(datagram()));
 for(const p of [datagram(443),datagram(3478),datagram(123),Buffer.alloc(4353),Buffer.alloc(9)])assert.equal(decodeDNSDatagram(p),null);
 for(const offset of [0,1,2]){const p=datagram();p[offset]=1;assert.equal(decodeDNSDatagram(p),null);}
 const bad=datagram();bad[12]|=0x80;assert.equal(decodeDNSDatagram(bad),null);
 assert.equal(decodeDNSDatagram(Buffer.concat([Buffer.from([0,0,0,3,1,0,0,53]),q])),null);
 assert(sourceAllowed('0.0.0.0','127.0.0.1'));assert(!sourceAllowed('192.0.2.1','127.0.0.1'));
});
test('explicit UDP client port cannot be claimed by another local sender',{timeout:5000},async t=>{
 let calls=0;const f=await fixture(t,async query=>{calls++;return query;});
 const client=await f.client(),other=await f.client(),assoc=await f.association(client.address().port);
 assert.equal(assoc.code,0);other.send(datagram(),assoc.port,'127.0.0.1');await wait(80);assert.equal(calls,0);
 const got=once(client,'message');client.send(datagram(),assoc.port,'127.0.0.1');assert.deepEqual((await got)[0],datagram());
 assert.equal(calls,1);assert.equal(f.relay.snapshot().dropped,1);
 const denied=await f.association(0,[192,0,2,1]);assert.equal(denied.code,2);
});
test('global UDP admission and per-association concurrency are bounded and cancel on TCP EOF',{timeout:5000},async t=>{
 let calls=0,cancels=0;const f=await fixture(t,(_q,_h,signal)=>new Promise((_,reject)=>{
  calls++;signal.addEventListener('abort',()=>{cancels++;reject(Error('cancelled'));},{once:true});
 }),{associations:2,requests:2,perAssociation:1});
 const a=await f.client(),b=await f.client(),x=await f.association(a.address().port),y=await f.association(b.address().port),z=await f.association();
 assert.equal(z.code,2);
 for(let i=0;i<5;i++){a.send(datagram(),x.port,'127.0.0.1');b.send(datagram(),y.port,'127.0.0.1');}
 await wait(100);assert.equal(calls,2);assert.equal(f.relay.snapshot().pending,2);
 x.c.end();y.c.end();await wait(100);
 assert.equal(cancels,2);assert.equal(f.relay.snapshot().pending,0);assert.equal(f.relay.snapshot().active,0);
});
test('idle timeout closes the TCP and UDP association without sending network traffic',{timeout:5000},async t=>{
 const f=await fixture(t,()=>assert.fail('unexpected exchange'),{idleMs:80});
 const a=await f.association();assert.equal(a.code,0);await once(a.c,'close');assert.equal(f.relay.snapshot().active,0);
});
