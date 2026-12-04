// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {GuardLifecycle}=require('./kill-switch-policy.cjs');
// Shared orchestration for native validation and later main-process wiring.
// Native adapters must be independently qualified before this is used by
// the production controller. No renderer-supplied executables or commands.
class DesktopGuardSession{
 constructor({adapter,journal=null,startTunnel,stopTunnel,bindPolicy,bootstrapPolicy,changed=()=>{}}){
  if(!adapter||typeof adapter.transition!=='function'||typeof startTunnel!=='function'||typeof stopTunnel!=='function'||typeof bindPolicy!=='function'||typeof bootstrapPolicy!=='function')throw Error('Native guard prerequisites missing');
  Object.assign(this,{guard:new GuardLifecycle(adapter,{journal}),startTunnel,stopTunnel,bindPolicy,bootstrapPolicy,changed});
  this.tail=Promise.resolve();this.active=false;this.controller=null;this.tunnelOwned=false;
 }
 serialize(fn){const next=this.tail.then(fn);this.tail=next.catch(()=>{});return next;}
 snapshot(){return {state:this.guard.state,mode:this.guard.current?.mode||'off',stage:this.guard.current?(this.guard.current.stage||'tunnel'):'off',transitionPending:!!this.guard.pending,active:this.active&&this.guard.state==='armed',tunnelShutdownPending:this.tunnelOwned&&!this.active};}
 publish(){try{this.changed(this.snapshot());}catch{}}
 // Trusted main-process connection plan; no renderer-provided native command.
 // The existing bootstrap must be armed before opening even the edge transport.
 connectPlanned(plan,index,{signal,sessionData=null}={}){
  if(!plan||typeof plan.settingsFor!=='function'||typeof plan.verifyTransport!=='function'||!plan.attempts?.[index])return Promise.reject(Error('Missing guarded connection plan'));
  let context;
  try{context=Object.freeze({candidate:plan.attempts[index].candidate,settings:plan.settingsFor(index),sessionData});}
  catch(error){return Promise.reject(error);}
  return this.connect(plan.bootstrap,{context,externalSignal:signal,verify:result=>{
   if(!result||!Object.hasOwn(result,'identity'))throw Error('Missing guarded tunnel identity');
   plan.verifyTransport(index,result.transport);
   return result.identity;
  }});
 }
 connect(bootstrap,{context=null,verify=null,externalSignal=null}={}){
  if(this.active||this.controller||this.tunnelOwned||bootstrap?.stage!=='bootstrap')return Promise.reject(Error('Guarded connection requires a bootstrap policy'));
  const controller=this.controller=new AbortController(),signal=controller.signal;
  const cancel=()=>controller.abort();externalSignal?.addEventListener('abort',cancel,{once:true});if(externalSignal?.aborted)cancel();
  return this.serialize(async()=>{
  try{
   signal.throwIfAborted();
   if(this.guard.current)await this.guard.resume(bootstrap);else await this.guard.arm(bootstrap);
   if(this.guard.state!=='blocked')throw Error('Bootstrap firewall not verified');
   this.publish();signal.throwIfAborted();
   // No transport or TUN startup before the pre-connect firewall exists.
   this.tunnelOwned=true;const started=await this.startTunnel(signal,context);signal.throwIfAborted();
   const identity=verify?verify(started):started;
   const bound=await this.bindPolicy(bootstrap,identity,signal);
   if(bound.stage==='bootstrap')throw Error('Tunnel identity not bound');
   await this.guard.transition(bound);signal.throwIfAborted();
   if(await this.guard.refresh({tunnelReady:true})!=='armed')throw Error('Tunnel guard not verified');
   this.active=true;return this.snapshot();
  }catch(error){
   // A partial startup retains the guard. If the transition already
   // succeeded, return to the bootstrap stage before stopping when safe.
   try{await this.blockBeforeStop();}catch{}
   try{await this.stopOwnedTunnel();}catch{}
   await this.guard.interrupted();this.active=false;if(this.tunnelOwned)this.guard.state='uncertain';throw error;
  }finally{externalSignal?.removeEventListener('abort',cancel);if(this.controller===controller)this.controller=null;this.publish();}
 });}
 verify(){return this.serialize(async()=>{
  const state=await this.guard.refresh({tunnelReady:this.active&&this.tunnelOwned});
  if(state!=='armed'){
   this.active=false;
   if(this.tunnelOwned){
    // Rule drift must not leave the owned engine running under an
    // apparently protective UI. Retain all firewall rules for recovery.
    // If the previous tunnel vanished but its native manifest is still exact,
    // a capable adapter can replace its stale permit with a bootstrap block.
    // Unknown or changed rules are never guessed or removed.
    try{await this.blockBeforeStop();}catch{this.guard.state='uncertain';}
    try{await this.stopOwnedTunnel();}catch{this.guard.state='uncertain';}
   }
  }
  this.publish();return this.snapshot();
 });}
 restore(){return this.serialize(async()=>{
  if(this.tunnelOwned||this.controller||this.active)throw Error('Stop the owned tunnel before restoring guard ownership');
  try{await this.guard.restoreJournal();}finally{this.publish();}return this.snapshot();
 });}
 // Crash recovery is deliberately separate from connect and never starts a
 // transport. A saved tunnel permit is not evidence of a current tunnel.
 recoverBlocked(){return this.serialize(async()=>{
  if(this.tunnelOwned||this.controller||this.active)throw Error('Stop the owned tunnel before recovering native policy');
  try{
   if(!this.guard.current&&!this.guard.pending)await this.guard.restoreJournal();
   if(this.guard.pending)await this.guard.reconcilePending();
   if(this.guard.pending)throw Error('Ambiguous native guard transition requires isolated recovery');
   if(this.guard.current)await this.blockBeforeStop();
   const state=await this.guard.refresh({tunnelReady:false});
   if(state!=='off'&&state!=='blocked')throw Error('Recovered firewall not verified');
   return this.snapshot();
  }finally{this.publish();}
 });}
 reconcile(){return this.serialize(async()=>{
  if(this.tunnelOwned||this.controller||this.active)throw Error('Stop the owned tunnel before reconciling firewall state');
  await this.guard.reconcilePending();this.publish();return this.snapshot();
 });}
 async stopOwnedTunnel(){if(this.tunnelOwned){await this.stopTunnel();this.tunnelOwned=false;}this.active=false;}
 async blockBeforeStop(){
  if(this.guard.pending)throw Error('Native guard transition requires isolated recovery');
  if(!this.guard.current||this.guard.current.stage==='bootstrap')return;
  const next=await this.bootstrapPolicy(this.guard.current);
  await this.guard.transition(next);
  if(this.guard.state!=='blocked')throw Error('Bootstrap guard not verified');
 }
 stop({explicit=false,disable=false}={}){
  this.controller?.abort();
  return this.serialize(async()=>{
   try{
    let failure;
    try{await this.blockBeforeStop();}catch(error){failure=error;}
    try{await this.stopOwnedTunnel();}catch(error){failure=failure||error;}
    if(failure)throw failure;
    await this.guard.disconnect({explicit,disable});
   }catch(error){
    this.active=false;await this.guard.interrupted();if(this.tunnelOwned)this.guard.state='uncertain';throw error;
   }finally{this.publish();}
   return this.snapshot();
  });
 }
 // An unexpected exit must never release the firewall or display protected
 // merely because the previous session had once been healthy.
 interrupted(){this.controller?.abort();return this.serialize(async()=>{
  this.active=false;
  try{await this.blockBeforeStop();}finally{try{await this.stopOwnedTunnel();}finally{await this.guard.interrupted();if(this.tunnelOwned)this.guard.state='uncertain';this.publish();}}
  return this.snapshot();
 });}
}
module.exports={DesktopGuardSession};
