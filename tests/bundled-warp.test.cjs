// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {spawn}=require('node:child_process'),{once}=require('node:events');
const {BundledWarp,targetName,verifyPreparedEngine}=require('../src/lib/bundled-warp.cjs');
const fixtureFile=path.resolve('tests/fixtures/warp-process.cjs');
function fixture(t,mode='ready',onLost){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-warp-test-'));
 const controller=new BundledWarp({identityDirectory:dir,prepare:()=>process.execPath,onLost,
  spawnFn:(binary,args,options)=>spawn(binary,[fixtureFile,mode,...args],options)});
 t.after(async()=>{await controller.stop();fs.rmSync(dir,{recursive:true,force:true});});
 return controller;
}
test('bundled WARP uses only owned process, exact loopback listener and verified greeting',{timeout:8000},async t=>{
 const w=fixture(t),route=await w.start(undefined,3000);
 assert.equal(route.host,'127.0.0.1');assert.equal(route.type,'socks5');assert(w.ready&&w.child);
 await assert.rejects(w.start(undefined,3000),/cleanup/);
 await w.stop();assert.equal(w.child,null);assert.equal(w.ready,false);
});
test('startup cancellation, wrong readiness message and early exit never publish a route',{timeout:10000},async t=>{
 const w=fixture(t,'silent'),ctl=new AbortController();
 const starting=w.start(ctl.signal,3000);const rejected=assert.rejects(starting);
 setTimeout(()=>ctl.abort(),100);await rejected;assert.equal(w.child,null);
 const wrong=fixture(t,'wrong');await assert.rejects(wrong.start(undefined,500));assert.equal(wrong.child,null);
 const early=fixture(t,'exit');await assert.rejects(early.start(undefined,2000));assert.equal(early.child,null);
});
test('loss of engine readiness is observable; no direct fallback or external installation',{timeout:8000},async t=>{
 let notify;const lost=new Promise(r=>notify=r);
 const w=fixture(t,'loss',notify);await w.start(undefined,3000);await lost;
 assert.equal(w.ready,false);assert(w.child);await w.stop();assert.equal(w.child,null);
});
test('platform mapping and missing architecture fail closed',()=>{
 assert.equal(targetName('win32','x64'),'windows-x64');
 assert.equal(targetName('darwin','arm64'),'darwin-arm64');
 assert.throws(()=>verifyPreparedEngine('not-a-directory','unsupported-fixture-architecture'),/architecture/);
 assert.throws(()=>verifyPreparedEngine('not-a-directory','windows-arm64'),/Invalid bundled engine directory/);
});

test('owned WARP ignores ambient Rust log filters and rejects output overflow after ready',{timeout:8000},async t=>{
 const {childEnvironment}=require('../src/lib/bundled-warp.cjs');
 const old=process.env.RUST_LOG;process.env.RUST_LOG='off';
 try{assert.equal(childEnvironment('ignored').RUST_LOG,'info');}finally{if(old===undefined)delete process.env.RUST_LOG;else process.env.RUST_LOG=old;}
 let notify;const lost=new Promise(r=>notify=r);
 const w=fixture(t,'overflow',notify);await w.start(undefined,3000);await lost;
 assert.equal(w.ready,false);await w.stop();assert.equal(w.child,null);
});
