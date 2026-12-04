// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {randomBytes}=require('node:crypto');
const {DesktopGuardSession}=require('./desktop-guard-session.cjs');
const {GuardSessionJournal}=require('./guard-session-journal.cjs');
const {GuardJournal}=require('./mac-guard-journal.cjs');
const {checked:linuxPolicy,nativeAdapter,discoverNativeOwners}=require('./linux-kill-switch.cjs');
const {MacGuardNative,checkedPolicy:macPolicy}=require('./mac-kill-switch.cjs');
const {policy}=require('./kill-switch-policy.cjs');
const ROOT_SETTINGS=Object.freeze({proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false});
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function checked(platform,value){
 const canonical=platform==='linux'?linuxPolicy(value):platform==='darwin'?macPolicy(value):null;
 if(!canonical||!same(canonical,value))throw Error('Noncanonical Unix guard policy');
 return canonical;
}
function successor(p,stage,identity){
 const platform=p.platform;
 return policy({platform,mode:p.mode,owner:randomBytes(12).toString('hex'),peers:p.peers,stage,
  interfaceName:platform==='linux'?'foxvpn0':stage==='bootstrap'?null:identity,settings:ROOT_SETTINGS});
}
function ownershipCheck(platform,nativeOwners,journalOwners,known){
 const allowed=new Set(known.filter(Boolean).map(p=>checked(platform,p).owner));
 for(const list of [nativeOwners,journalOwners]){
  if(!Array.isArray(list)||list.length>16||new Set(list).size!==list.length||list.some(o=>!/^[a-f0-9]{24}$/.test(o)||!allowed.has(o)))throw Error('Unknown Unix firewall ownership; explicit isolated recovery required');
 }
}
// Root-side coordinator only. This adapter is not an IPC protocol; no
// renderer-supplied command, shell, executable or general-purpose input.
class UnixGuardAdapter{
 constructor({platform,ownerJournal,discover,make,isolatedLab=false}){
  if(isolatedLab!==true||!['linux','darwin'].includes(platform)||typeof discover!=='function'||typeof make!=='function'||typeof ownerJournal?.owners!=='function')throw Error('Isolated Unix guard adapter required');
  Object.assign(this,{platform,ownerJournal,discover,make});
 }
 async checkOwnership(current,pending=null){
  ownershipCheck(this.platform,await this.discover(),await this.ownerJournal.owners(),[current,pending?.before,pending?.after]);
 }
 native(p,q){return this.make(checked(this.platform,p),q?checked(this.platform,q):null);}
 async status(p){try{await this.checkOwnership(p);const state=await this.native(p).status(p);await this.checkOwnership(p);return state;}catch{return 'unknown';}}
 async recover(p){await this.checkOwnership(p);const result=await this.native(p).recover(p);await this.checkOwnership(p);return result;}
 async install(p){
  // No preexisting owner (including an orphaned owner journal) may be adopted.
  await this.checkOwnership(null);await this.native(p).install(p);await this.checkOwnership(p);
 }
 async transition(p,q){
  await this.checkOwnership(p);const result=await this.native(p,q).transition(p,q);
  await this.checkOwnership(q);return result;
 }
 async reconcileTransition(p,q){
  await this.checkOwnership(p,{before:p,after:q});
  const selected=await this.native(p,q).reconcileTransition(p,q);
  if(selected==='before'||selected==='after')await this.checkOwnership(selected==='before'?p:q);
  return selected;
 }
 async cleanupAbsent(p){
  if(await this.status(p)!=='absent')throw Error('Native guard absence not verified');
  await this.remove(p);
 }
 async remove(p){
  await this.checkOwnership(p);await this.native(p).remove(p);await this.checkOwnership(null);
 }
}
function requireLease(lease){if(lease?.held!==true)throw Error('Native Unix session lease lost');}
function leased(target,names,lease){
 const result={};
 for(const name of names)if(typeof target[name]==='function')result[name]=async(...args)=>{
  requireLease(lease);const value=await target[name](...args);requireLease(lease);return value;
 };
 return result;
}
function createUnixSession({platform,adapter,journal,lease,startTunnel,stopTunnel,changed=()=>{}}){
 if(!['linux','darwin'].includes(platform))throw Error('Invalid Unix session platform');
 requireLease(lease);
 return new DesktopGuardSession({adapter:leased(adapter,['status','checkOwnership','install','transition','recover','reconcileTransition','remove','cleanupAbsent'],lease),
  journal:leased(journal,['load','save'],lease),changed,
  startTunnel:async(...args)=>{requireLease(lease);const value=await startTunnel(...args);requireLease(lease);return value;},
  stopTunnel,
  // The native transition itself attests the new interface before any
  // tunnel permit is created; identity is the observed owned TUN name.
  bindPolicy:(p,identity)=>{requireLease(lease);if(platform==='linux'&&identity!=='foxvpn0')throw Error('Unverified Linux tunnel identity');return successor(p,'tunnel',identity);},
  bootstrapPolicy:p=>{requireLease(lease);return successor(p,'bootstrap',null);}
 });
}
function createNativeRecovery({isolatedLab=false,platform=process.platform,lease}={}){
 if(isolatedLab!==true||!['linux','darwin'].includes(platform)||process.platform!==platform||process.getuid?.()!==0)throw Error('Root-only isolated Unix recovery');
 requireLease(lease);
 const directory=platform==='linux'?'/var/lib/predatorvpn/guard':'/var/db/com.predatorvpn/guard';
 const ownerJournal=new GuardJournal(directory,{platform});
 const journal=new GuardSessionJournal(directory,{platform,validatePolicy:p=>checked(platform,p)});
 const mac=platform==='darwin'?new MacGuardNative({journal:ownerJournal,isolatedLab:true}):null;
 const adapter=new UnixGuardAdapter({platform,ownerJournal,isolatedLab:true,
  discover:mac?()=>mac.discoverOwners():discoverNativeOwners,
  make:(p,q)=>mac||nativeAdapter(p,{journal:ownerJournal,isolatedLab:true,successor:q}).guard});
 return createUnixSession({platform,adapter,journal,lease,
  startTunnel:async()=>{throw Error('Recovery must never start a tunnel');},
  stopTunnel:async()=>{throw Error('Recovery cannot stop an unrelated tunnel');}});
}
module.exports={UnixGuardAdapter,ownershipCheck,successor,checked,createUnixSession,createNativeRecovery};
