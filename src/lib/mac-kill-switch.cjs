// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// macOS PF lab implementation. The caller must be a trusted root-side helper
// on an isolated test host. This module never elevates itself, edits /etc/pf.conf,
// disables PF, flushes state, or installs a main-ruleset anchor.
const {spawn}=require('node:child_process');
const {macRules,policy}=require('./kill-switch-policy.cjs');
const {fingerprint}=require('./kill-switch-native.cjs');
const PARENT='anchor "com.predatorvpn/*" quick';
const commands=Object.freeze({
 info:['-s','info'],
 root:['-sr'],
 states:['-ss'],
 interfaces:['-v','-s','Interfaces'],
 anchors:['-a','com.predatorvpn','-s','Anchors']
});
const maxOutput=1024*1024;
function checkedPolicy(p){
 if(!p||p.platform!=='darwin'||typeof p.owner!=='string'||!/^[a-f0-9]{24}$/.test(p.owner))throw Error('Invalid native PF policy identity');
 return policy({platform:'darwin',mode:p.mode,owner:p.owner,interfaceName:p.interfaceName,peers:p.peers,stage:p.stage||'tunnel',
  settings:{proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false}});
}
// No shell, PATH lookup, arbitrary executable, or renderer-provided command.
function nativeRun(executable,args,input=''){
 if(process.platform!=='darwin'||typeof process.getuid!=='function'||process.getuid()!==0)return Promise.reject(Error('Requires macOS privileged lab helper'));
 if(executable!=='pfctl'&&executable!=='ifconfig')return Promise.reject(Error('Unknown native tool'));
 const binary=executable==='pfctl'?'/sbin/pfctl':'/sbin/ifconfig';
 return new Promise((resolve,reject)=>{
  const child=spawn(binary,args,{stdio:['pipe','pipe','pipe'],env:{PATH:'/usr/bin:/bin:/usr/sbin:/sbin',LANG:'C',LC_ALL:'C'},shell:false});
  let bytes=0,output='',done=false;
  const finish=(error,value)=>{if(done)return;done=true;clearTimeout(timer);if(error)reject(error);else resolve(value);};
  const timer=setTimeout(()=>{child.kill('SIGKILL');finish(Error('Native firewall inspection timed out'));},8000);
  child.stdout.on('data',data=>{bytes+=data.length;if(bytes>maxOutput){child.kill('SIGKILL');finish(Error('Native firewall output limit'));}else output+=data.toString('utf8');});
  child.stderr.resume();child.stdin.on('error',()=>{});child.once('error',()=>finish(Error('Native firewall process failed')));
  child.once('close',code=>code===0?finish(null,output):finish(Error('Native firewall operation failed')));
  child.stdin.end(input);
 });
}
function lines(value){
 if(typeof value!=='string'||value.length>maxOutput)throw Error('Invalid native firewall output');
 return value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
}
function parentReady(output){
 // An earlier quick pass or an unattached child can make an apparent kill
 // switch ineffective. Require a dedicated first, quick root rule.
 const list=lines(output);return list.length>0&&list[0]===PARENT;
}
function pfEnabled(output){return lines(output).some(l=>/^Status:\s+Enabled\b/.test(l));}
function skipped(output){
 return lines(output).filter(l=>/\bskip\b/i.test(l)).map(l=>l.split(/[\s(:]/)[0]);
}
function tunnelOwned(output,name){
 const l=lines(output);
 return l[0]?.startsWith(name+': flags=')&&
 l.some(x=>/^inet 172\.29\.0\.1(?:\s|$)/.test(x))&&
 l.some(x=>/^inet6 fdfe:dcba:9876::1(?:\s|%|$)/i.test(x));
}
function safeState(output){
 // No broad state flush, no unreliable inference from endpoint strings.
 // Refuse to arm in an environment with pre-existing state entries.
 return lines(output).length===0;
}
function rulesDigest(output){return fingerprint(lines(output));}
function samePolicy(entry,p){return !!entry&&JSON.stringify(entry.policy)===JSON.stringify(p);}
function expectedReadback(output,p){
 // Native PF formatting is not identical to the input. Check every rule's
 // ordered semantic shape conservatively, including final unconditional block.
 const list=lines(output),expected=lines(macRules(p).install);
 if(list.length!==expected.length)return false;
 const normalize=s=>s.replace(/\b(?:inet|inet6)\s+all\b/g,'all').replace(/\s+/g,' ').replace(/ from any to any(?= no state|$)/g,' all').replace(/\bport = /g,'port ').trim();
 return list.every((l,i)=>normalize(l)===normalize(expected[i]));
}
class MacGuardNative{
 constructor({run=nativeRun,journal,isolatedLab=false}={}){
  if(!journal||typeof journal.get!=='function'||typeof journal.save!=='function'||typeof journal.remove!=='function'||typeof journal.withLock!=='function')throw Error('Missing privileged ownership journal');
  this.run=run;this.journal=journal;this.isolatedLab=isolatedLab;
 }
 async pf(args,input=''){return this.run('pfctl',args,input);}
 async inspect(p){return this.#inspectOwnedSet(p,[]);}
 async #inspectOwnedSet(p,additionalOwners,ownershipOnly=false){
  const r=macRules(p);
  const [info,root,states,interfaces,ifconfig,children]=await Promise.all([
   this.pf(commands.info),this.pf(commands.root),this.pf(commands.states),this.pf(commands.interfaces),
   p.stage==='bootstrap'||ownershipOnly?Promise.resolve(''):this.run('ifconfig',[p.interfaceName],''),this.pf(commands.anchors)]);
  const childNames=lines(children).map(l=>l.replace(/^\s*/,'').replace(/^com\.predatorvpn\//,''));
  return {enabled:pfEnabled(info),parent:parentReady(root),noStates:safeState(states),
   noSkippedPhysical:skipped(interfaces).every(n=>n==='lo0'||n===p.interfaceName),
   interfaceOwned:p.stage==='bootstrap'||!!tunnelOwned(ifconfig,p.interfaceName),
   noForeignChildren:childNames.every(n=>[p.owner,...additionalOwners].some(owner=>n==='guard-'+owner)),
   anchor:r.anchor};
 }
 async discoverOwners(){
  const owners=[];
  for(const name of lines(await this.pf(commands.anchors))){
   const match=/^(?:com\.predatorvpn\/)?guard-([a-f0-9]{24})$/.exec(name);
   if(!match||owners.includes(match[1])||owners.length>=16)throw Error('Unknown PF namespace');
   owners.push(match[1]);
  }
  return owners.sort();
 }
 async read(p){return this.pf(['-a',macRules(p).anchor,'-sr']);}
 async status(input){
  try{return await this.journal.withLock(()=>this.#statusLocked(input));}catch{return 'unknown';}
 }
 async #statusLocked(input,additionalOwners=[],ownershipOnly=false){
  try{
   const p=checkedPolicy(input),current=await this.read(p),entry=await this.journal.get(p.owner);
   if(entry&&!samePolicy(entry,p))return 'unknown';
   if(!lines(current).length)return 'absent';
   if(!entry||entry.phase!=='installed'||entry.digest!==rulesDigest(current)||!expectedReadback(current,p))return 'unknown';
   const v=await this.#inspectOwnedSet(p,additionalOwners,ownershipOnly);
   return Object.entries(v).filter(([k])=>k!=='anchor'&&(!ownershipOnly||k!=='interfaceOwned')).every(([,value])=>value===true)?'present':'unknown';
  }catch{return 'unknown';}
 }
 async install(input){return this.journal.withLock(()=>this.#installLocked(input));}
 async #installLocked(input,additionalOwners=[]){
  const p=checkedPolicy(input),r=macRules(p);
  if(this.isolatedLab!==true)throw Error('PF enforcement requires isolated native validation');
  if(await this.journal.get(p.owner)||lines(await this.read(p)).length)throw Error('PF anchor ownership collision');
  const v=await this.#inspectOwnedSet(p,additionalOwners);
  if(!Object.entries(v).filter(([k])=>k!=='anchor').every(([,value])=>value===true))throw Error('PF prerequisites not established');
  await this.pf(['-n','-a',r.anchor,'-f','-'],r.install);
  // Persist the intent before any mutation. A crash cannot make an
  // unverified anchor look like one that may safely be deleted.
  await this.journal.save(p.owner,{phase:'pending',policy:p});
  await this.pf(['-a',r.anchor,'-f','-'],r.install);
  const current=await this.read(p);
  if(!expectedReadback(current,p))throw Error('PF rule readback did not match');
  await this.journal.save(p.owner,{phase:'installed',policy:p,digest:rulesDigest(current)});
  if(await this.#statusLocked(p,additionalOwners)!=='present')throw Error('PF protection not verified');
 }
 // Recover only an exact, previously journaled child after a crash.
 // No PF rules are edited, no foreign anchors adopted.
 async recover(input){return this.journal.withLock(()=>this.#recoverLocked(input));}
 async #recoverLocked(input,additionalOwners=[],ownershipOnly=false){
  if(this.isolatedLab!==true)throw Error('PF recovery requires isolated native validation');
  const p=checkedPolicy(input),entry=await this.journal.get(p.owner),current=await this.read(p);
  if(entry&&!samePolicy(entry,p))return 'unknown';
  if(!lines(current).length)return 'absent';
  if(!entry)return 'unknown';
  if(!expectedReadback(current,p))return 'unknown';
  const v=await this.#inspectOwnedSet(p,additionalOwners,ownershipOnly);
  if(!Object.entries(v).filter(([k])=>k!=='anchor'&&(!ownershipOnly||k!=='interfaceOwned')).every(([,value])=>value===true))return 'unknown';
  if(entry.phase==='pending')await this.journal.save(p.owner,{phase:'installed',policy:p,digest:rulesDigest(current)});
  return this.#statusLocked(p,additionalOwners,ownershipOnly);
 }
 // Under the root journal lock keep the previous verified anchor until
 // the successor is installed and read back. Overlap may temporarily
 // block tunnel traffic. First quick parent and state checks remain required.
 async transition(beforeInput,afterInput){
  return this.journal.withLock(async()=>{
   if(this.isolatedLab!==true)throw Error('PF transition requires isolated native validation');
   const before=checkedPolicy(beforeInput),after=checkedPolicy(afterInput);
   if(before.owner===after.owner||before.mode!==after.mode||
      JSON.stringify(before.peers)!==JSON.stringify(after.peers)||
      (before.stage==='bootstrap')===(after.stage==='bootstrap'))throw Error('Invalid PF stage transition');
   if(await this.#statusLocked(before,[],after.stage==='bootstrap')!=='present')throw Error('Previous PF stage is not verified');
   await this.#installLocked(after,[before.owner]);
   if(await this.#statusLocked(after,[before.owner])!=='present')throw Error('Successor PF stage is not verified');
   await this.#removeLocked(before);
   if(await this.#statusLocked(after)!=='present')throw Error('Successor PF readback failed after transition');
   return 'present';
  });
 }
 async reconcileTransition(beforeInput,afterInput){
  return this.journal.withLock(async()=>{
   if(this.isolatedLab!==true)throw Error('PF recovery requires isolated validation');
   const before=checkedPolicy(beforeInput),after=checkedPolicy(afterInput);
   if(before.owner===after.owner||before.mode!==after.mode||JSON.stringify(before.peers)!==JSON.stringify(after.peers)||(before.stage==='bootstrap')===(after.stage==='bootstrap'))throw Error('Invalid PF recovery transition');
   const allowed=[before.owner,after.owner];
   if((await this.discoverOwners()).some(o=>!allowed.includes(o)))throw Error('Foreign PF ownership');
   const boot=before.stage==='bootstrap'?before:after,tun=boot===before?after:before;
   const b=await this.#recoverLocked(boot,[tun.owner]),t=await this.#recoverLocked(tun,[boot.owner],true);
   if(b==='unknown'||t==='unknown')return 'unknown';
   if(b==='present'){
    await this.#removeLocked(tun);
    if(await this.#statusLocked(boot)!=='present')return 'unknown';
    return boot===before?'before':'after';
   }
   if(b==='absent'&&t==='present'){
    await this.#removeLocked(boot);
    return tun===before?'before':'after';
   }
   return 'unknown';
  });
 }
 async remove(input){return this.journal.withLock(()=>this.#removeLocked(input));}
 async #removeLocked(input){
  if(this.isolatedLab!==true)throw Error('PF removal requires isolated native validation');
  const p=checkedPolicy(input),r=macRules(p),entry=await this.journal.get(p.owner),current=await this.read(p);
  if(entry&&!samePolicy(entry,p))throw Error('PF policy identity mismatch');
  if(!lines(current).length){if(entry)await this.journal.remove(p.owner);return;}
  if(!entry||entry.phase!=='installed'||entry.digest!==rulesDigest(current)||!expectedReadback(current,p))throw Error('Cannot identify owned PF rules');
  // Ownership is distinct from protection: a parent or state change must
  // not prevent intentional removal of an exactly matching owned child.
  await this.pf(['-a',r.anchor,'-f','-'],'');
  if(lines(await this.read(p)).length)throw Error('PF removal not confirmed');
  await this.journal.remove(p.owner);
 }
}
module.exports={MacGuardNative,checkedPolicy,parentReady,pfEnabled,skipped,tunnelOwned,safeState,expectedReadback,PARENT};
