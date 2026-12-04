// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const {WindowsEngine}=require('../src/lib/windows-engine.cjs');
const {BundledWarp}=require('../src/lib/bundled-warp.cjs');
const {target,machine,engineRoot}=require('./windows-target.cjs');
async function run(){
 if(process.platform!=='win32')throw Error('Native Windows fixture requires Windows');
 const t=target();if(t.arch!==process.arch)throw Error('Run supervisor fixture on a matching native host');
 const compiled=path.resolve(process.argv[2]||path.join(engineRoot(),'predator-supervisor.exe'));
 assert.equal(machine(compiled),t.machine);
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'predator-supervisor-native-'));
 let engine,warp;
 try{
  const supervisor=path.join(root,'predator-supervisor.exe'),executable=path.join(root,'sing-box.exe'),configPath=path.join(root,'tunnel.json');
  fs.copyFileSync(compiled,supervisor,fs.constants.COPYFILE_EXCL);fs.writeFileSync(configPath,'{}',{flag:'wx'});
  const env={...process.env,GOOS:'windows',GOARCH:{x64:'amd64',ia32:'386',arm64:'arm64'}[t.arch],CGO_ENABLED:'0',GOPROXY:'off',GOSUMDB:'off',GOTOOLCHAIN:'local',GOENV:'off',GOFLAGS:''};
  execFileSync('go',['build','-mod=readonly','-trimpath','-o',executable,path.resolve('tests/fixtures/windows-supervisor-child.go')],{cwd:path.resolve('desktop/h3'),env,stdio:'inherit'});
  assert.equal(machine(executable),t.machine);
  let unexpected=0;
  engine=new WindowsEngine({executable,configPath,cwd:root,supervisor,log:()=>{},onUnexpectedStop:()=>unexpected++});
  await engine.start();assert(engine.child?.pid);await engine.stop();assert.equal(engine.child,null);assert.equal(engine.cleanupUncertain,false);assert.equal(unexpected,0);
  const directory=path.join(root,'warp'),identityDirectory=path.join(root,'identity');fs.mkdirSync(directory);
  const binary=path.join(directory,'predator-warp.exe');fs.copyFileSync(executable,binary,fs.constants.COPYFILE_EXCL);
  warp=new BundledWarp({directory,identityDirectory,supervisor,prepare:()=>binary});
  const route=await warp.start(undefined,5000);assert(warp.ready);assert.equal(route.host,'127.0.0.1');
  await warp.stop();assert.equal(warp.child,null);assert.equal(warp.cleanupUncertain,false);
  console.log('PASS actual Node -> native Windows supervisor -> harmless TUN and WARP fixtures; lease EOF and process-tree cleanup confirmed; no external traffic');
 }finally{
  await warp?.stop().catch(()=>{});await engine?.stop().catch(()=>{});
  fs.rmSync(root,{recursive:true,force:true});
 }
}
run().catch(e=>{console.error(e);process.exitCode=1;});
