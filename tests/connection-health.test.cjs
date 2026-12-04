// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {ConnectionHealth,networkFingerprint}=require('../src/lib/connection-health.cjs');
const {Tunnel}=require('../src/lib/tunnel.cjs');
const {EventEmitter}=require('node:events');
function fixture(overrides={}){
 let time=1000,online=true,network='a',count=0,retired=0;const states=[],logs=[],timers=new Set();
 const monitor=new ConnectionHealth({now:()=>time,online:()=>online,fingerprint:()=>network,probe:async()=>{count++;},retire:()=>{retired++;return true;},changed:s=>states.push(s),log:(l,m)=>logs.push(m),setTimer:fn=>{timers.add(fn);return fn;},clearTimer:fn=>timers.delete(fn),...overrides});
 return {monitor,states,logs,timers,advance:n=>time+=n,network:v=>network=v,online:v=>online=v,count:()=>count,retired:()=>retired};
}
test('interface detection is order independent and excludes loopback',()=>{
 const a={wifi:[{address:'192.0.2.1',family:'IPv4',internal:false},{address:'2001:db8::1',family:'IPv6',internal:false}],lo:[{address:'127.0.0.1',internal:true}]};
 const b={wifi:[...a.wifi].reverse()};assert.equal(networkFingerprint(a),networkFingerprint(b));
 b.wifi[0]={address:'2001:db8::2',family:'IPv6',internal:false};assert.notEqual(networkFingerprint(a),networkFingerprint(b));
});
test('healthy connection checks are bounded and an interface change triggers immediate verification',async()=>{
 const f=fixture();f.monitor.start();assert.equal(f.monitor.status.state,'verified');await f.monitor.tick();assert.equal(f.count(),0);
 f.advance(30000);await f.monitor.tick();assert.equal(f.count(),1);
 f.network('b');await f.monitor.tick();assert.equal(f.count(),2);assert.equal(f.monitor.status.state,'verified');
 f.monitor.stop();assert.equal(f.timers.size,0);
});
test('offline periods do not send probes; recovery verifies using the existing tunnel',async()=>{
 const f=fixture();f.monitor.start();f.online(false);await f.monitor.tick();assert.equal(f.monitor.status.state,'offline');assert.equal(f.count(),0);
 f.online(true);await f.monitor.tick();assert.equal(f.count(),1);assert.equal(f.monitor.status.state,'verified');assert.equal(f.retired(),0);f.monitor.stop();
});
test('failed health checks preserve routes and retire at most once after repeated failure',async()=>{
 let fail=true;const f=fixture({probe:async()=>{if(fail)throw Error('fixture private data');}});
 f.monitor.start();f.advance(30000);await f.monitor.tick();assert.equal(f.monitor.status.state,'degraded');assert.equal(f.retired(),0);
 f.advance(5000);await f.monitor.tick();assert.equal(f.retired(),1);
 f.advance(10000);await f.monitor.tick();assert.equal(f.retired(),1);
 fail=false;f.advance(15000);await f.monitor.tick();assert.equal(f.monitor.status.state,'verified');
 assert(f.logs.every(x=>!x.includes('fixture private data')));f.monitor.stop();
});
test('auth errors cannot trigger session retirement',async()=>{
 const f=fixture({probe:async()=>{throw Object.assign(Error('rejected'),{status:403});}});
 f.monitor.start();f.advance(30000);await f.monitor.tick();f.advance(5000);await f.monitor.tick();assert.equal(f.retired(),0);f.monitor.stop();
});
test('pending probes do not overlap and stale completion after stop cannot change state',async()=>{
 let done,calls=0;const f=fixture({probe:()=>{calls++;return new Promise(r=>done=r);}});
 f.monitor.start();f.advance(30000);const p=f.monitor.tick();await f.monitor.tick();assert.equal(calls,1);
 f.monitor.stop();const count=f.states.length;done();await p;assert.equal(f.states.length,count);assert.equal(f.monitor.status.state,'unknown');
});
test('suspend invalidates an in-flight result and resume requests a fresh check',async()=>{
 let done,calls=0;const f=fixture({probe:()=>{calls++;return new Promise(r=>done=r);}});
 f.monitor.start();f.advance(30000);const p=f.monitor.tick();f.monitor.suspend();f.monitor.resume();
 done();await p;assert.equal(f.monitor.status.state,'checking');const next=f.monitor.tick();assert.equal(calls,2);done();await next;assert.equal(f.monitor.status.state,'verified');f.monitor.stop();
});
test('H2 retirement is graceful and preserves existing session resources',()=>{
 const tunnel=new Tunnel({},()=>{},()=>{});const s=new EventEmitter();let closed=0;
 s.close=()=>closed++;s.destroy=()=>assert.fail('must not destroy live session');tunnel.current=s;tunnel.sessions.add(s);
 assert.equal(tunnel.retireSession(),true);assert.equal(tunnel.current,null);assert.equal(closed,1);assert(tunnel.sessions.has(s));
 assert.equal(tunnel.retireSession(),false);
});


test('background CONNECT failure never switches H3 or refreshes account',async()=>{
 const {AdaptiveTunnel}=require('../src/lib/h3-tunnel.cjs');
 const t=new AdaptiveTunnel({transport:'auto',upstream:{enabled:false}},()=>{},()=>{assert.fail('background account change');},'fixture');
 const worker={sockets:new Set(),open:async()=>{throw Error('fixture outage')},stop:()=>assert.fail('background dropped worker')};
 t.active=true;t.protocol='h3';t.worker=worker;t.session=async()=>{};
 await assert.rejects(t.open('example.invalid',443,false),/outage/);
 assert.equal(t.worker,worker);assert.equal(t.protocol,'h3');
 worker.open=async()=>{throw Object.assign(Error('rejected'),{status:403});};
 await assert.rejects(t.open('example.invalid',443,false),/rejected/);
});
test('late failure cannot stop a replacement H3 worker or change protocol',async()=>{
 const {AdaptiveTunnel}=require('../src/lib/h3-tunnel.cjs');
 const t=new AdaptiveTunnel({transport:'auto'},()=>{},()=>{},'fixture');
 let reject;const old={open:()=>new Promise((_,r)=>reject=r),stop:()=>assert.fail('stale failure stopped worker')};
 const replacement={stop:()=>assert.fail('stale failure stopped replacement')};
 t.active=true;t.protocol='h3';t.worker=old;t.session=async()=>{};
 const pending=t.open('example.invalid',443);
 await new Promise(r=>setImmediate(r));t.worker=replacement;reject(Error('old connection failed'));
 await assert.rejects(pending,/old connection/);assert.equal(t.worker,replacement);assert.equal(t.protocol,'h3');
});
test('idle H3 worker can be renewed without switching protocol or closing active streams',()=>{
 const {AdaptiveTunnel}=require('../src/lib/h3-tunnel.cjs');
 const t=new AdaptiveTunnel({transport:'auto'},()=>{},()=>{},'fixture');
 let stopped=0;const worker={sockets:new Set([{}]),stop:()=>stopped++};
 t.protocol='h3';t.worker=worker;assert.equal(t.retireSession(),false);
 worker.sockets.clear();assert.equal(t.retireSession(),true);assert.equal(stopped,1);
 assert.equal(t.worker,null);assert.equal(t.protocol,'h3');
});
test('a background network observation failure does not crash the monitor',async()=>{
 let fail=false;const f=fixture({fingerprint:()=>{if(fail)throw Error('fixture interface failure');return 'a'}});
 f.monitor.start();fail=true;f.monitor.backgroundTick();await new Promise(r=>setImmediate(r));
 assert.equal(f.monitor.status.state,'checking');fail=false;await f.monitor.tick();assert.equal(f.monitor.status.state,'verified');f.monitor.stop();
});

test('network revisions advance even without a running monitor probe, including return to original network',async()=>{
 const f=fixture();f.monitor.start();const revision=f.monitor.revision;
 f.network('b');await f.monitor.tick();assert.equal(f.monitor.revision,revision+1);
 f.network('a');await f.monitor.tick();assert.equal(f.monitor.revision,revision+2);
 f.monitor.stop();
});
test('optional address discovery does not refresh authentication and has a cancellation deadline',async()=>{
 const t=new Tunnel({},()=>{},()=>{assert.fail('unexpected authentication')});
 t.request=async(url,body,type,options)=>{
  assert.equal(options.retryAuth,false);assert(options.signal instanceof AbortSignal);
  assert(!options.signal.aborted);
  assert.match(url,/^https:\/\/\[2606:4700:4700::1111\]\/cdn-cgi\/trace$/);
  return Buffer.from('ip=2001:db8::1\nloc=DE\n');
 };
 const result=await t.addresses({ipv4:'192.0.2.1',country:'DE'});
 assert.equal(result.ipv6,'2001:db8::1');
});
