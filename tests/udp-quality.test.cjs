// SPDX-License-Identifier: GPL-3.0-or-later
const {test}=require('node:test'),assert=require('node:assert/strict');
const {summarizeUDPEcho}=require('../src/lib/udp-quality.cjs');
const {edgeIdentity}=require('../src/lib/connect-udp-candidate.cjs');
test('UDP echo quality distinguishes timeouts and adjacent RTT variation without fabricating data',()=>{
 assert.deepEqual(summarizeUDPEcho([10,14,null,20,26]),{sent:5,received:4,timeoutPercent:20,rttMs:17.5,rttVariationMs:5});
 assert.deepEqual(summarizeUDPEcho([null,null]),{sent:2,received:0,timeoutPercent:100,rttMs:null,rttVariationMs:null});
 assert.equal(summarizeUDPEcho([1,null,9]).rttVariationMs,null);
 for(const invalid of [[],[-1],[Infinity],[NaN],['1']])assert.throws(()=>summarizeUDPEcho(invalid));
});
test('UDP candidate authority accepts explicit standard port and bracketed IPv6 only',()=>{
 assert.equal(edgeIdentity('localhost:443'),'localhost');assert.equal(edgeIdentity('[2001:db8::1]:443'),'2001:db8::1');
 for(const value of ['user@localhost:443','localhost:0','localhost:65536','localhost:443/path','localhost\r\n:443','2001:db8::1:443'])assert.throws(()=>edgeIdentity(value));
});
