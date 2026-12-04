// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {DesktopGuardSession}=require('./desktop-guard-session.cjs');
const {WindowsGuardJournal}=require('./windows-guard-journal.cjs');
const {WindowsGuardLease}=require('./windows-guard-lease.cjs');
const {WindowsGuardLab,checked}=require('./windows-guard-lab.cjs');
// Native recovery coordinator. This remains an isolated validation
// candidate: the installer and main process must not expose it until
// the privileged executable chain and packet enforcement are qualified.
class WindowsGuardRuntime{
 constructor({lease,journal,adapter,startTunnel,stopTunnel,changed=()=>{},serviceCheck=async()=>true}){
  if(!lease||typeof lease.acquire!=='function'||typeof lease.release!=='function'||!journal||!adapter||typeof adapter.attestTunnel!=='function')throw Error('Missing Windows native guard runtime');
  Object.assign(this,{lease,journal,adapter,startTunnel,stopTunnel,changed,serviceCheck});this.session=null;this.tail=Promise.resolve();
 }
 serialize(fn){const next=this.tail.then(fn);this.tail=next.catch(()=>{});return next;}
 requireLease(){if(!this.lease.held)throw Error('Native guard session lease lost');}
 createSession(){
  this.requireLease();
  // Every privileged read or write must originate in the same held lease.
  const call=(target,method)=>async(...args)=>{this.requireLease();const value=await target[method](...args);this.requireLease();return value;};
  const guarded={};for(const name of ['status','install','transition','remove','reconcileTransition','checkOwnership','recover']){
   if(typeof this.adapter[name]==='function')guarded[name]=call(this.adapter,name);
  }
  const sessionJournal={load:call(this.journal,'load'),save:call(this.journal,'save')};
  const {startTunnel,stopTunnel}=this;
  this.session=new DesktopGuardSession({adapter:guarded,journal:sessionJournal,
   startTunnel:async(signal,context)=>{this.requireLease();const result=await startTunnel(signal,context);this.requireLease();return result;},
   stopTunnel,
   bindPolicy:async bootstrap=>{this.requireLease();const bound=await this.adapter.attestTunnel(bootstrap);this.requireLease();return bound;},
   bootstrapPolicy:p=>{const {tunnelGuid,tunnelLuid,...rest}=p;return checked({...rest,stage:'bootstrap'});},
   changed:this.changed});
  return this.session;
 }
 async acquire({tryOnly=false,allowUncertain=false}={}){
  if(this.session)throw Error('Guard session already exists');
  if(!tryOnly&&!await this.serviceCheck())throw Error('Native guard watchdog unavailable');
  if(!await this.lease.acquire({tryOnly}))return false;
  try{const session=this.createSession();await session.recoverBlocked();this.requireLease();return true;}
  catch(error){if(allowUncertain&&this.session&&this.lease.held){this.session.guard.state='uncertain';this.session.publish();return true;}this.session=null;try{await this.lease.release();}catch{}throw error;}
 }
 open(options={}){return this.serialize(()=>this.acquire(options));}
 snapshot(){return this.session?.snapshot()||{state:'unavailable',mode:'off',active:false,transitionPending:false,tunnelShutdownPending:false};}
 retainedBootstrap(){const s=this.session;if(!this.lease.held||s?.guard.state!=='blocked'||s.guard.pending||s.guard.current?.stage!=='bootstrap'||s.tunnelOwned||s.controller)return null;return s.guard.current;}
 recover(){return this.serialize(async()=>{
  this.requireLease();const previous=this.session;
  if(!previous||previous.active||previous.controller||previous.tunnelOwned)throw Error('Stop the owned tunnel before recovering native policy');
  // After a lost CAS acknowledgement the in-memory journal version is
  // unreliable. Reload from the protected store under the held native
  // lease, then reconcile the exact persisted intent. Never clear rules.
  const session=this.createSession();
  try{return await session.recoverBlocked();}
  catch(error){session.guard.state='uncertain';session.publish();throw error;}
 });}
 connect(plan,index,options={}){return this.serialize(async()=>{
  this.requireLease();options.signal?.throwIfAborted();if(!this.session||!await this.serviceCheck())throw Error('Restore native guard and watchdog before connecting');
  const current=this.session.guard.current;
  if(current&&JSON.stringify(current)!==JSON.stringify(plan.bootstrap))throw Error('Retained guard must use its exact recorded policy');
  return this.session.connectPlanned(plan,index,options);
 });}
 verify(){return this.serialize(async()=>{
  if(!this.session)throw Error('No guard session');
  if(!this.lease.held){await this.session.interrupted().catch(()=>{});throw Error('Native guard lease lost');}
  if(!await this.serviceCheck()){await this.session.interrupted().catch(()=>{});this.session.guard.state='uncertain';this.session.publish();throw Error('Native guard watchdog lost');}
  return this.session.verify();
 });}
 // Abort immediately, not behind a queued startup. Never mutate WFP
 // from the old controller after loss of the machine-wide mutex.
 leaseLost(){
  const session=this.session;if(!session)return Promise.resolve();
  session.controller?.abort();
  return this.serialize(async()=>{if(this.session===session){try{await session.interrupted();}catch{}session.active=false;session.guard.state='uncertain';session.publish();}});
 }
 stop(options={}){this.session?.controller?.abort();return this.serialize(async()=>{
  if(!this.session)return;
  this.requireLease();return this.session.stop(options);
 });}
 close(){this.session?.controller?.abort();return this.serialize(async()=>{
  if(this.session){
   // Normal process shutdown retains advanced policy and cannot drop
   // protection on ambiguous native shutdown.
   if(this.session.tunnelOwned||this.session.active)await this.session.stop({explicit:true});
   if(this.session.tunnelOwned)throw Error('Owned tunnel shutdown not confirmed');
  }
  await this.lease.release();this.session=null;
 });}
 // A watchdog uses this when the GUI process no longer holds the lease.
 // No network connection, new guard permit, or deletion is initiated.
 recoverIdle(){return this.serialize(async()=>{
  if(!await this.acquire({tryOnly:true}))return {busy:true};
  try{return {busy:false,...this.session.snapshot()};}
  finally{await this.lease.release();this.session=null;}
 });}
}
function isolatedRuntime({isolatedLab=false,appDirectory,wfpExecutable,wfpSHA256,journalExecutable,journalSHA256,startTunnel,stopTunnel,changed}={}){
 if(isolatedLab!==true)throw Error('Native guard runtime requires isolated validation');
 const journal=new WindowsGuardJournal({executable:journalExecutable,sha256:journalSHA256});
 const adapter=new WindowsGuardLab({isolatedLab:true,strictInventory:true,appDirectory,executable:wfpExecutable,sha256:wfpSHA256});
 let runtime;
 const lease=new WindowsGuardLease({executable:journalExecutable,sha256:journalSHA256,lost:()=>{void runtime?.leaseLost().catch(()=>{});}});
 runtime=new WindowsGuardRuntime({lease,journal,adapter,startTunnel,stopTunnel,changed});
 return runtime;
}
module.exports={WindowsGuardRuntime,isolatedRuntime};
