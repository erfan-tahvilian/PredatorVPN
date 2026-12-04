// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {compatible}=require('./kill-switch-policy.cjs');
const {planGuardConnection}=require('./guard-connection-plan.cjs');
const {createHash}=require('node:crypto');
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const {checked}=require('./windows-guard-lab.cjs');
function settingsKey(s){
 // Only settings affecting the guarded transport/routing enter this key;
 // theme, language, statistics and recent locations must not invalidate it.
 const fields=['proxyOnly','bind','lanAccess','doh','customDns','upstream','warpMode','subscriptionsEnabled','splitTunnelingEnabled','splitMode','excludedApps','bypassDomains','bypassCidrs','transport','edge','serverId','preferredCountries','ipPreference','socksPort','httpProxyEnabled','httpProxyPort','mtu'];
 return createHash('sha256').update(JSON.stringify(fields.map(k=>[k,s[k]]))).digest('hex');
}
function validPass(pass,now){
 return typeof pass?.token==='string'&&pass.token.length>0&&pass.token.length<=65536&&Number.isFinite(pass.expiresAt)&&pass.expiresAt>now+15000;
}
// An already recovered native block is never opened to fetch credentials,
// DNS or server updates. The encrypted or in-memory plan may be reused
// while its pass remains valid and the native bootstrap is exact. An expired
// pass requires a qualified protected control plane; no silent direct fallback.
class GuardedConnectionController{
 constructor({runtime,platform='win32',now=Date.now,reconnectStore=null}){
  if(!runtime||typeof runtime.connect!=='function'||typeof runtime.snapshot!=='function')throw Error('Missing native guard runtime');
  if(reconnectStore&&(!['load','save','clear'].every(k=>typeof reconnectStore[k]==='function')))throw Error('Invalid encrypted reconnect store');
  Object.assign(this,{runtime,platform,now,reconnectStore});this.cache=null;this.flight=null;
 }
 snapshot(){return this.runtime.snapshot();}
 engaged(){return this.snapshot().state!=='off';}
 // The native journal is the source of authority. The encrypted profile may
 // only restore credentials and endpoint metadata for that exact block.
 // It cannot create, replace or widen a native policy.
 restoreCache({mode,settings,accountId}){
  if(this.platform!=='win32'||!this.reconnectStore||this.snapshot().state!=='blocked'||typeof this.runtime.retainedBootstrap!=='function')return false;
  try{
   const stored=this.reconnectStore.load(),retained=this.runtime.retainedBootstrap();
   if(!stored||stored.schema!==1||!retained||stored.accountId!==accountId||stored.mode!==mode||stored.key!==settingsKey(settings)||!validPass(stored.pass,this.now()))return false;
   if(!same(checked(stored.bootstrap),retained))return false;
   const plan=planGuardConnection({platform:this.platform,mode,settings,resolved:stored.resolved,owner:retained.owner});
   if(!same(plan.bootstrap,retained))return false;
   this.cache={plan,pass:stored.pass,accountId,key:stored.key,mode};
   return true;
  }catch{return false;}
 }
 persistCache(){
  if(!this.reconnectStore||!this.cache||this.platform!=='win32')return;
  const {plan,pass,accountId,key,mode}=this.cache;
  // Limit stored data to the existing VPN pass and exact resolved plan.
  // Never write a password, OAuth refresh token, raw provider response, or
  // credential to the native machine journal.
  const scoped={token:pass.token,expiresAt:pass.expiresAt,quotaLimit:pass.quotaLimit??null,quotaRemaining:pass.quotaRemaining??null,quotaReset:pass.quotaReset??null};
  this.reconnectStore.save({schema:1,accountId,key,mode,bootstrap:plan.bootstrap,pass:scoped,resolved:plan.attempts.map(({candidate,ip})=>({candidate:{id:candidate.id,host:candidate.host,port:candidate.port,country:candidate.country,city:candidate.city,code:candidate.code,cityCode:candidate.cityCode},ip}))});
 }
 clearCache(){this.cache=null;this.reconnectStore?.clear();}
 connect({mode,settings,accountId,prepare,signal,sessionData}){
  if(this.flight)throw Error('A guarded connection is already in progress');
  const flight=this.connectOwned({mode,settings,accountId,prepare,signal,sessionData});
  this.flight=flight;flight.finally(()=>{if(this.flight===flight)this.flight=null;}).catch(()=>{});
  return flight;
 }
 async connectOwned({mode,settings,accountId,prepare,signal,sessionData}){
  signal?.throwIfAborted();
  if(!['standard','advanced'].includes(mode)||!compatible(settings))throw Error('Kill Switch requires all-app VPN, loopback proxy, tunneled DNS, and no active bypass or WARP fallback.');
  const current=this.snapshot(),key=settingsKey(settings);
  if(current.state!=='off'&&current.state!=='blocked')throw Error('Native firewall recovery is required before connecting.');
  if(current.state==='off'){
   const fresh=await prepare(signal);signal?.throwIfAborted();
   if(!fresh?.accountId||!validPass(fresh.pass,this.now()))throw Error('A valid authenticated VPN pass is required.');
   const plan=planGuardConnection({platform:this.platform,mode,settings,resolved:fresh.resolved});
   this.cache={plan,pass:fresh.pass,accountId:fresh.accountId,key,mode};
   // Commit encrypted recovery credentials before the first persistent block.
   try{this.persistCache();}catch(e){this.cache=null;throw e;}
  }else{
   if(!this.cache)this.restoreCache({mode,settings,accountId});
   if(!this.cache||this.cache.accountId!==accountId||this.cache.key!==key||this.cache.mode!==mode||!validPass(this.cache.pass,this.now())){
   throw Error('Kill Switch remains blocked. A fresh authenticated connection cannot be prepared without a verified protected bootstrap.');
   }
  }
  const {plan,pass}=this.cache;
  let last;
  for(let i=0;i<plan.attempts.length;i++){
   signal?.throwIfAborted();if(!validPass(pass,this.now()))throw Error('Kill Switch retains its block; the VPN pass has expired.');
   try{
    const state=await this.runtime.connect(plan,i,{signal,sessionData:{...sessionData,pass}});
    signal?.throwIfAborted();
    if(state.state!=='armed'||state.active!==true)throw Error('Native tunnel protection not verified.');
    return {selected:plan.attempts[i].candidate,pass,state};
   }catch(e){
    last=e;signal?.throwIfAborted();
    const snapshot=this.snapshot();
    // A native ambiguity or failed cleanup is terminal, even if another
    // provider endpoint exists. Do not retry authorization rejections.
    if(snapshot.state!=='blocked'||snapshot.transitionPending||snapshot.tunnelShutdownPending||[401,403,429].includes(e?.status))throw e;
   }
  }
  throw last||Error('No guarded endpoint could be reached.');
 }
 updatePass(pass,accountId){if(this.cache?.accountId===accountId&&validPass(pass,this.now())){this.cache={...this.cache,pass};try{this.persistCache();}catch{/* The active protected connection can continue; an old cached pass expires normally. */}}}
 async stop(options={}){
  const result=await this.runtime.stop(options);
  if(result?.state==='off')this.clearCache();
  return result;
 }
 async disable(){
  const state=await this.stop({explicit:true,disable:true});
  if(state?.state!=='off')throw Error('Native firewall removal not confirmed.');
  return state;
 }
 recover(){return this.runtime.recover();}
 verify(){return this.runtime.verify();}
 close(){return this.runtime.close();}
}
module.exports={GuardedConnectionController,settingsKey,validPass};
