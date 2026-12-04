// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Isolated-host adapter for the lab WFP executable only. No production
// process or renderer can enable this adapter. Native privileges are supplied
// by the isolated operator, never acquired by this module.
const fs=require('node:fs'),path=require('node:path');
const {execFile}=require('node:child_process'),{createHash}=require('node:crypto');
const {policy}=require('./kill-switch-policy.cjs');
const ROOT_SETTINGS=Object.freeze({proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false});
function checked(input){
 if(input?.platform!=='win32'||!/^[a-f0-9]{24}$/.test(input.owner||''))throw Error('Invalid Windows guard owner');
 const stage=input.stage||'tunnel';
 const p=policy({platform:'win32',mode:input.mode,owner:input.owner,interfaceName:input.interfaceName,peers:input.peers,stage,settings:ROOT_SETTINGS});
 if(stage==='bootstrap'){
  if(input.tunnelGuid!==undefined||input.tunnelLuid!==undefined)throw Error('Unexpected bootstrap tunnel identity');
  return p;
 }
 const guid=String(input.tunnelGuid||'').toLowerCase();
 if(!/^\{[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\}$/.test(guid)||guid==='{00000000-0000-0000-0000-000000000000}')throw Error('Missing attested tunnel GUID');
 const luid=input.tunnelLuid;
 if(luid!==undefined&&(typeof luid!=='string'||!/^[1-9][0-9]{0,19}$/.test(luid)||BigInt(luid)>18446744073709551615n))throw Error('Invalid attested tunnel LUID');
 return Object.freeze({...p,tunnelGuid:guid,...(luid===undefined?{}:{tunnelLuid:luid})});
}
function installDirectory(value){
 if(typeof value!=='string'||!path.win32.isAbsolute(value)||! /^[A-Za-z]:/.test(value)||value.charCodeAt(2)!==92||/[\x00-\x1f]/.test(value)||value.includes('..'))throw Error('Invalid installed app path');
 return path.win32.normalize(value).replace(/[\\]+$/,'');
}
function helperRunner(executable,sha256){
 if(process.platform!=='win32'||typeof executable!=='string'||!path.win32.isAbsolute(executable)||!/^[a-f0-9]{64}$/.test(sha256||''))throw Error('Trusted isolated WFP executable required');
 return args=>new Promise((resolve,reject)=>{
  try{
   const st=fs.lstatSync(executable);
   if(!st.isFile()||st.isSymbolicLink()||st.size>16777216||createHash('sha256').update(fs.readFileSync(executable)).digest('hex')!==sha256)throw Error('WFP helper identity mismatch');
  }catch{reject(Error('WFP helper identity mismatch'));return;}
  execFile(executable,args,{shell:false,windowsHide:true,timeout:15000,maxBuffer:16384,encoding:'utf8'},(error,out)=>{
   if(error){reject(Error('Native WFP operation failed or not confirmed'));return;}
   resolve(String(out).trim());
  });
 });
}
class WindowsGuardLab{
 constructor({isolatedLab=false,appDirectory,executable,sha256,run,strictInventory=false}={}){
  if(isolatedLab!==true)throw Error('Requires isolated native WFP validation');
  this.directory=installDirectory(appDirectory);
  this.run=run||helperRunner(executable,sha256);
  if(typeof this.run!=='function')throw Error('Missing WFP runner');
  if(strictInventory===true)this.checkOwnership=async(current,pending=null)=>{
   const allowed=new Set([current,pending?.before,pending?.after].filter(Boolean).map(p=>checked(p).owner));
   const observed=await this.discoverOwners();
   if(observed.some(owner=>!allowed.has(owner)))throw Error('Unknown persistent WFP ownership; explicit recovery required');
   return observed;
  };
 }
 async discoverOwners(){
  const raw=await this.run(['inspect-owned']);
  if(typeof raw!=='string'||raw.length>1024)throw Error('Invalid WFP ownership inventory');
  const [header,...owners]=raw.split(/\r?\n/);
  if(header!=='PredatorGuardOwners1'||owners.length>16||owners.some(x=>!/^[a-f0-9]{24}$/.test(x))||
     new Set(owners).size!==owners.length||owners.join(',')!==[...owners].sort().join(','))throw Error('Invalid WFP ownership inventory');
  return owners;
 }
 args(action,input,guid){
  const p=checked(input);
  return [action,p.owner,'--isolated-host',p.interfaceName,guid||p.tunnelGuid||'-',this.directory,...(p.tunnelLuid?['--luid='+p.tunnelLuid]:[]),...p.peers.map(peer=>[peer.protocol,peer.ip,peer.port].join(','))];
 }
 async attestTunnel(input){
  const before=checked(input);
  if(before.stage!=='bootstrap')throw Error('Attestation requires a bootstrap policy');
  if(await this.status(before)!=='present')throw Error('WFP bootstrap not verified');
  const output=await this.run(['lab-identify',before.owner,'--isolated-host',before.interfaceName]);
  const parts=output.split(' ');
  if(parts.length!==2)throw Error('Invalid WFP tunnel identity response');
  return checked({...before,stage:'tunnel',tunnelGuid:parts[0],tunnelLuid:parts[1]});
 }
 async status(input){
  try{
   const p=checked(input);
   if(this.checkOwnership)await this.checkOwnership(p);
   const out=await this.run(this.args(p.stage==='bootstrap'?'lab-verify-bootstrap':'lab-verify',p));
   const state=out==='Requested policy matches; protection not certified'?'present':out==='Owned sublayer absent'?'absent':'unknown';
   if(this.checkOwnership){
    const owners=await this.checkOwnership(p);
    if(state==='present'&&owners.length!==1||state==='absent'&&owners.length!==0)return 'unknown';
   }
   return state;
  }catch{return 'unknown';}
 }
 async install(input){
  const p=checked(input);
  if(p.stage!=='bootstrap'||await this.status(p)!=='absent')throw Error('WFP bootstrap policy not installable');
  await this.run(this.args('lab-arm-bootstrap',p));
  if(await this.status(p)!=='present')throw Error('WFP bootstrap not verified');
 }
 async transition(beforeInput,afterInput){
  const before=checked(beforeInput),after=checked(afterInput),attaching=before.stage==='bootstrap';
  if(before.owner!==after.owner||before.mode!==after.mode||JSON.stringify(before.peers)!==JSON.stringify(after.peers)||attaching===(after.stage==='bootstrap'))throw Error('Invalid WFP stage transition');
  if(this.checkOwnership)await this.checkOwnership(before);
  const status=await this.status(before);
  const guid=attaching?after.tunnelGuid:before.tunnelGuid;
  if(status==='present'){
   await this.run(this.args(attaching?'lab-attach':'lab-detach',attaching?after:before,guid));
  }else{
   // A crashed TUN may no longer be present. Only a journalled LUID and
   // exact old manifest permit a transition to a stricter bootstrap policy.
   // The native helper independently rechecks it in the write transaction.
   if(attaching||!before.tunnelLuid||await this.run(this.args('lab-phase',before))!=='tunnel')throw Error('Previous WFP policy not verified');
   await this.run(this.args('lab-recover-bootstrap',before));
  }
  if(await this.status(after)!=='present')throw Error('WFP successor not verified');
  return 'present';
 }
 // One native transaction classifies the exact installed manifest. This
 // never mutates rules or guesses which phase a lost acknowledgement left.
 async reconcileTransition(beforeInput,afterInput){
  try{
   const before=checked(beforeInput),after=checked(afterInput);
   const oldBootstrap=before.stage==='bootstrap',newBootstrap=after.stage==='bootstrap';
   if(before.owner!==after.owner||before.mode!==after.mode||oldBootstrap===newBootstrap||JSON.stringify(before.peers)!==JSON.stringify(after.peers))return 'unknown';
   const bound=oldBootstrap?after:before;
   if(this.checkOwnership)await this.checkOwnership(bound);
   const phase=await this.run(this.args('lab-phase',bound));
   if(this.checkOwnership&&!(await this.checkOwnership(bound)).includes(bound.owner))return 'unknown';
   if(phase==='bootstrap')return oldBootstrap?'before':'after';
   if(phase==='tunnel')return oldBootstrap?'after':'before';
   return 'unknown';
  }catch{return 'unknown';}
 }
 async remove(input){
  const p=checked(input);
  if(this.checkOwnership)await this.checkOwnership(p);
  await this.run(this.args(p.stage==='bootstrap'?'lab-remove-bootstrap':'lab-remove-tunnel',p));
  if(await this.status(p)!=='absent')throw Error('WFP removal not confirmed');
 }
}
module.exports={WindowsGuardLab,checked};
