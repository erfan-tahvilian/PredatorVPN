// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {UDPFlowRelay,decodeUDPDatagram,FLOW_LIMITS}=require('../src/lib/udp-flow-relay.cjs');
const {createVerifiedUDPFlowOpener}=require('../src/lib/connect-udp-candidate.cjs');
function packet(port=443,byte=1){const data=Buffer.from([0,0,0,1,1,2,3,4,0,0,byte]);data.writeUInt16BE(port,8);return {data,parsed:decodeUDPDatagram(data)};}
test('SOCKS datagram header validation',()=>{
 const {data,parsed}=packet();assert.equal(parsed.host,'1.2.3.4');assert.equal(parsed.port,443);
 assert.deepEqual(parsed.payload,Buffer.from([1]));
 for(const i of [0,1,2]){const bad=Buffer.from(data);bad[i]=1;assert.equal(decodeUDPDatagram(bad),null);}
 assert.equal(decodeUDPDatagram(data.subarray(0,9)),null);assert.equal(packet(0).parsed,null);
});
test('no provider opener without explicit contract',()=>{
 assert.throws(()=>createVerifiedUDPFlowOpener({verifiedContract:{},authority:'edge.example:443',session:()=>{},token:()=>''}),/Unverified/);
});
test('bounded pending flow queue and no DNS fallback',async()=>{
 const controller=new AbortController();let reserved=0,dropped=0;let release;
 const done=new Promise(resolve=>{release=resolve;});
 const relay=new UDPFlowRelay({signal:controller.signal,limits:{...FLOW_LIMITS,perAssociationFlows:1,queuedPackets:2},open:(_h,_p,signal)=>new Promise((resolve,reject)=>signal.addEventListener('abort',()=>reject(Error('cancelled')),{once:true})),reply:()=>assert.fail('unexpected reply'),reserve:()=>{reserved++;return true;},release:()=>{reserved--;release();},count:k=>{if(k==='dropped')dropped++;}});
 const push=p=>relay.enqueue(p.parsed,p.data.subarray(0,p.parsed.offset));
 assert(push(packet()));assert(push(packet(443,2)));assert(!push(packet(443,3)));assert(!push(packet(444)));assert(!push(packet(53)));
 assert.equal(dropped,3);assert.equal(reserved,1);controller.abort();await done;assert.equal(reserved,0);
});
