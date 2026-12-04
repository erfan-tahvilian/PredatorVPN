// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),{EventEmitter}=require('node:events');
const {WindowsEngine}=require('../src/lib/windows-engine.cjs');
const {supervisedCommand,confirmedExit}=require('../src/lib/windows-owned-process.cjs');
function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'predator-owned-fixture-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const supervisor=path.join(root,'predator-supervisor.exe'),executable=path.join(root,'sing-box.exe'),configPath=path.join(root,'tunnel.json');
 for(const p of [supervisor,executable,configPath])fs.writeFileSync(p,'fixture');
 const warp=path.join(root,'warp','predator-warp.exe');fs.mkdirSync(path.dirname(warp));fs.writeFileSync(warp,'fixture');
 return {root,supervisor,executable,configPath,warp};
}
function fake(){
 const child=new EventEmitter();child.pid=9876;child.stdout=new EventEmitter();child.stderr=new EventEmitter();child.stdin=new EventEmitter();
 let ends=0,kills=0;child.stdin.end=()=>{ends++;};child.kill=()=>{kills++;return true;};
 return {child,ends:()=>ends,kills:()=>kills};
}
test('Windows native supervisor command permits only fixed internal engine paths',t=>{
 const f=fixture(t),cfg=path.join(f.root,'aether.toml');
 assert.deepEqual(supervisedCommand(f.supervisor,f.executable,'tun',f.configPath),{file:f.supervisor,args:['tun',f.configPath]});
 assert.deepEqual(supervisedCommand(f.supervisor,f.warp,'warp',cfg,12345),{file:f.supervisor,args:['warp','12345',cfg]});
 for(const input of [[f.supervisor,f.warp,'tun',f.configPath],[f.supervisor,f.executable,'warp',cfg,12345],[f.supervisor,f.warp,'warp',cfg,0],[f.supervisor,f.executable,'tun','tunnel.json']])assert.throws(()=>supervisedCommand(...input));
 for(const code of [0,20,21])assert.equal(confirmedExit(code,null),true);
 for(const code of [22,1,null,137])assert.equal(confirmedExit(code,null),false);
 assert.equal(confirmedExit(0,'SIGKILL'),false);
});
test('supervised Windows shutdown closes lease and waits for verified job exit',async t=>{
 const f=fixture(t),p=fake();let args;
 const e=new WindowsEngine({...f,cwd:f.root,log:()=>{},onUnexpectedStop:()=>assert.fail('unexpected exit'),spawnFn:(...a)=>{args=a;return p.child;}});
 const start=e.start();p.child.stdout.emit('data',Buffer.from('sing-box started\n'));await start;
 assert.equal(args[0],f.supervisor);assert.deepEqual(args[1],['tun',f.configPath]);assert.equal(args[2].stdio[0],'pipe');
 const stop=e.stop();assert.equal(p.ends(),1);assert.equal(p.kills(),0);assert.equal(e.child,p.child);
 p.child.emit('exit',0,null);await stop;assert.equal(e.child,null);assert.equal(e.cleanupUncertain,false);
});
test('unverified native supervisor exit latches cleanup and forbids reconnect',async t=>{
 const f=fixture(t),p=fake();let stopped=0;
 const e=new WindowsEngine({...f,cwd:f.root,log:()=>{},onUnexpectedStop:()=>stopped++,spawnFn:()=>p.child});
 const start=e.start();p.child.stdout.emit('data',Buffer.from('sing-box started\n'));await start;
 p.child.emit('exit',22,null);assert.equal(stopped,1);assert.equal(e.cleanupUncertain,true);
 await assert.rejects(e.stop(),/cleanup requires recovery/);await assert.rejects(e.start(),/shutdown is not confirmed/);
});
test('missing native supervisor never falls back to unmanaged engine execution',async t=>{
 const f=fixture(t);fs.unlinkSync(f.supervisor);
 const e=new WindowsEngine({...f,cwd:f.root,log:()=>{},onUnexpectedStop:()=>{},spawnFn:()=>assert.fail('unmanaged launch')});
 await assert.rejects(e.start(),/Unable to start/);assert.equal(e.child,null);
});
