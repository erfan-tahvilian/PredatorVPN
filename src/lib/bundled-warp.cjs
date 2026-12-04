// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// An app-owned companion executable, never a user-installed external proxy.
// The local candidate flag is internal only; packaging must independently
// satisfy the exact corresponding-source and notice obligations.
const fs=require('node:fs'),path=require('node:path'),net=require('node:net');
const {spawn}=require('node:child_process'),{createHash}=require('node:crypto');
const lock=require('../../licenses/aether-engine.lock.json');
const {waitFor}=require('./tunnel.cjs');
const {supervisedCommand,confirmedExit,endLease}=require('./windows-owned-process.cjs');
const sha=p=>createHash('sha256').update(fs.readFileSync(p)).digest('hex');
function targetName(platform=process.platform,arch=process.arch){return (platform==='win32'?'windows':platform)+'-'+arch;}
function verifyPreparedEngine(directory,target=targetName(),localCandidate=false){
 const spec=lock.targets[target];if(!spec)throw Error('Bundled WARP architecture is not available.');
 if(!path.isAbsolute(directory)||fs.lstatSync(directory).isSymbolicLink())throw Error('Invalid bundled engine directory.');
 const manifestPath=path.join(directory,'manifest.json'),manifestStat=fs.lstatSync(manifestPath);
 if(!manifestStat.isFile()||manifestStat.isSymbolicLink()||manifestStat.size>32768)throw Error('Invalid bundled engine manifest.');
 const manifest=JSON.parse(fs.readFileSync(manifestPath,'utf8'));
 const executable=target.startsWith('windows-')?'predator-warp.exe':'predator-warp';
 if(manifest.schema!==1||manifest.target!==target||manifest.sourceCommit!==lock.sourceCommit||
    manifest.archiveSha256!==spec.sha256||manifest.executable!==executable||
    (manifest.distributionApproved!==true&&!(localCandidate&&manifest.distributionApproved===false&&manifest.localPreviewApproved===true))||
    (manifest.distributionApproved===true&&manifest.localPreviewApproved===true))throw Error('Bundled WARP manifest is not qualified.');
 const files=manifest.files,required=[executable,'LICENSES/aether-LICENSE.txt','LICENSES/THIRD-PARTY-NOTICES.txt'];
 require('./warp-qualification.cjs').verifyQualifiedInventory(lock,target,files,manifest.distributionApproved!==true);
 if(!files||!required.every(p=>Object.hasOwn(files,p)))throw Error('Bundled WARP notices missing.');
 const entries=fs.readdirSync(directory).sort();
 if(entries.join('|')!==['LICENSES',executable,'manifest.json'].sort().join('|'))throw Error('Unexpected bundled engine files.');
 const licenseDir=path.join(directory,'LICENSES');
 if(fs.lstatSync(licenseDir).isSymbolicLink())throw Error('Invalid bundled engine notices directory.');
 const actual=[executable,...fs.readdirSync(licenseDir).map(n=>'LICENSES/'+n)].sort();
 if(actual.join('|')!==Object.keys(files).sort().join('|'))throw Error('Bundled WARP inventory mismatch.');
 let bytes=0;
 for(const [name,hash] of Object.entries(files)){
  if(name!==executable&&!/^LICENSES\/[A-Za-z0-9._-]+\.txt$/i.test(name))throw Error('Invalid bundled engine path.');
  const p=path.join(directory,name),s=fs.lstatSync(p);bytes+=s.size;
  if(!s.isFile()||s.isSymbolicLink()||bytes>64*1024*1024||sha(p)!==hash)throw Error('Bundled WARP integrity verification failed. File: '+name);
 }
 return path.join(directory,executable);
}
function pickPort(){
 return new Promise((resolve,reject)=>{
  const server=net.createServer();server.once('error',reject);
  server.listen(0,'127.0.0.1',()=>{const {port}=server.address();server.close(e=>e?reject(e):resolve(port));});
 });
}
function socksGreeting(port,signal){
 return new Promise((resolve,reject)=>{
  if(signal.aborted){reject(Error('WARP startup cancelled.'));return;}
  const socket=net.connect(port,'127.0.0.1');let bytes=Buffer.alloc(0),settled=false;
  const finish=e=>{if(settled)return;settled=true;clearTimeout(timer);signal.removeEventListener('abort',abort);socket.destroy();e?reject(e):resolve();};
  const timer=setTimeout(()=>finish(Error('WARP local listener did not answer.')),1500);
  const abort=()=>finish(Error('WARP startup cancelled.'));
  signal.addEventListener('abort',abort,{once:true});
  socket.on('error',finish);socket.once('close',()=>finish(Error('WARP listener closed.')));
  socket.once('connect',()=>socket.write(Buffer.from([5,1,0])));
  socket.on('data',data=>{bytes=Buffer.concat([bytes,data]);if(bytes.length>=2)finish(bytes.length===2&&bytes[0]===5&&bytes[1]===0?null:Error('Unexpected WARP SOCKS greeting.'));});
 });
}
function bounded(promise,ms,message){
 let timer;
 return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error(message)),ms);})]).finally(()=>clearTimeout(timer));
}
function childEnvironment(binary){
 const env={...process.env};
 for(const name of Object.keys(env))if(/^AETHER_/i.test(name)||/^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|RUST_LOG|RUST_LOG_STYLE|NO_COLOR)$/i.test(name))delete env[name];
 // The upstream logger is part of the readiness contract. A caller's Rust
 // logging variables must not silence readiness or loss notifications.
 Object.assign(env,{NO_COLOR:'1',RUST_LOG:'info',RUST_LOG_STYLE:'never'});
 // Do not import caller-configured gateways, credentials, or external proxies.
 delete env.LD_PRELOAD;delete env.DYLD_INSERT_LIBRARIES;
 if(process.platform!=='win32')delete env.LD_LIBRARY_PATH;
 return env;
}
class BundledWarp {
 constructor({directory,identityDirectory,localCandidate=false,onLost=()=>{},prepare,supervisor=null,spawnFn=spawn,portFactory=pickPort}){
  this.directory=directory;this.identityDirectory=identityDirectory;this.localCandidate=localCandidate;this.supervisor=supervisor;this.cleanupUncertain=false;
  this.prepare=prepare||(()=>verifyPreparedEngine(directory,targetName(),localCandidate));this.spawnFn=spawnFn;this.portFactory=portFactory;
  this.onLost=onLost;this.child=null;this.starting=null;this.stopping=null;this.abort=null;this.ready=false;this.port=null;
 }
 start(signal,timeoutMs=130000){
  if(this.child||this.starting||this.stopping||this.cleanupUncertain)return Promise.reject(Error('Previous WARP process requires cleanup.'));
  if(!Number.isInteger(timeoutMs)||timeoutMs<100||timeoutMs>130000)return Promise.reject(Error('Invalid WARP startup timeout.'));
  const ctl=new AbortController();this.abort=ctl;const cancel=()=>ctl.abort();
  signal?.addEventListener('abort',cancel,{once:true});if(signal?.aborted)cancel();
  const timer=setTimeout(cancel,timeoutMs);
  const flight=this.startOwned(ctl.signal).catch(async e=>{await this.stopChild();throw e;}).finally(()=>{
   clearTimeout(timer);signal?.removeEventListener('abort',cancel);if(this.abort===ctl)this.abort=null;if(this.starting===flight)this.starting=null;
  });
  this.starting=flight;return flight;
 }
 async startOwned(signal){
  signal.throwIfAborted();const binary=this.prepare();this.executable=binary;
  fs.mkdirSync(this.identityDirectory,{recursive:true,mode:0o700});
  if(fs.lstatSync(this.identityDirectory).isSymbolicLink())throw Error('Invalid WARP identity directory.');
  const port=await waitFor(this.portFactory(),signal);signal.throwIfAborted();
  if(!Number.isInteger(port)||port<1||port>65535)throw Error('Invalid WARP local port.');
  const address='127.0.0.1:'+port;
  const args=['--masque','--h2','--tls-verify','--quick-reconnect','--bind',address,'--config',path.join(this.identityDirectory,'aether.toml')];
  const cmd=this.supervisor?supervisedCommand(this.supervisor,binary,'warp',path.join(this.identityDirectory,'aether.toml'),port):{file:binary,args};
  const child=this.spawnFn(cmd.file,cmd.args,{cwd:this.identityDirectory,env:childEnvironment(binary),windowsHide:true,stdio:[this.supervisor?'pipe':'ignore','pipe','pipe']});
  child.stdin?.on('error',()=>{});
  this.child=child;this.port=port;
  let announce,fail,announced=false,lost=false;
  const lose=()=>{if(lost)return;lost=true;const wasReady=this.ready;this.ready=false;
    if(wasReady&&!this.stopping)this.notifyLost();
  };
  const listening=new Promise((resolve,reject)=>{announce=resolve;fail=reject;});
  this.closed=new Promise(resolve=>{
   child.once('close',(code,signal)=>{
    if(this.child===child){if(this.supervisor&&child.pid&&!confirmedExit(code,signal))this.cleanupUncertain=true;this.child=null;this.port=null;const wasReady=this.ready;this.ready=false;
     if(wasReady&&!this.stopping&&!lost){lost=true;this.notifyLost();}}
    fail(Error('Bundled WARP process exited.'));resolve();
   });
  });
  child.once('error',()=>{lose();fail(Error('Bundled WARP process error.'));});
  const consume=stream=>{
   let pending='';
   stream?.setEncoding('utf8');
   stream?.on('error',()=>{lose();fail(Error('WARP output channel failed.'));});
   stream?.on('data',data=>{
    if(lost)return;
    pending+=data;if(pending.length>131072){pending='';lose();fail(Error('WARP engine output limit exceeded.'));return;}
    const lines=pending.split(/\r?\n/);pending=lines.pop();
    for(const raw of lines){
     const line=raw.replace(/\x1b\[[0-9;]*m/g,'').trim();
     if(line.endsWith('socks5 server listening on '+address)){announced=true;announce();}
     if(announced&&/\btunnel (?:ended|closed)\b|\breconnecting\b/i.test(line)){
      lose();fail(Error('Bundled WARP lost its tunnel.'));break;
     }
    }
   });
  };
  consume(child.stdout);consume(child.stderr);
  await waitFor(listening,signal);
  await socksGreeting(port,signal);signal.throwIfAborted();
  if(this.child!==child||child.exitCode!==null||lost)throw Error('WARP process lost readiness.');
  this.ready=true;
  return Object.freeze({enabled:true,type:'socks5',host:'127.0.0.1',port,username:'',password:''});
 }
 notifyLost(){try{this.onLost();}catch{}}
 stopChild(){
  if(this.stopping)return this.stopping;
  const child=this.child;if(!child){this.ready=false;return this.cleanupUncertain?Promise.reject(Error('Bundled WARP cleanup requires recovery.')):Promise.resolve();}
  this.ready=false;
  const flight=Promise.resolve().then(async()=>{
   if(this.supervisor){
    try{endLease(child);await bounded(this.closed,5500,'WARP owned process shutdown was not confirmed.');}
    catch{this.cleanupUncertain=true;try{child.kill();}catch{}await bounded(this.closed,1500,'WARP supervisor shutdown was not confirmed.').catch(()=>{});}
    if(this.cleanupUncertain)throw Error('Bundled WARP cleanup requires recovery.');
   }else{child.kill();await bounded(this.closed,5000,'WARP engine shutdown was not confirmed.');}
  }).finally(()=>{if(this.stopping===flight)this.stopping=null;});
  this.stopping=flight;return flight;
 }
 async stop(){
  this.abort?.abort();
  const start=this.starting;
  await this.stopChild();
  if(start)await start.catch(()=>{});
  if(this.child)await this.stopChild();
 }
}
module.exports={BundledWarp,verifyPreparedEngine,targetName,childEnvironment};
