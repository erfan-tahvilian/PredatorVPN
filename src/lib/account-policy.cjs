// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const defaults={autoSwitch:true,backupOrder:'saved',quotaNotifications:false};
function accountPreferences(value={}){
 return {autoSwitch:value?.autoSwitch!==false,backupOrder:value?.backupOrder==='verified'?'verified':'saved',quotaNotifications:value?.quotaNotifications===true};
}
function updateAccountPreferences(current,change){
 const next=accountPreferences(current);
 if(typeof change==='boolean')return {...next,autoSwitch:change};
 if(!change||typeof change!=='object'||Array.isArray(change)||Object.keys(change).length!==1)throw Error('Invalid account preference.');
 const [key]=Object.keys(change),v=change[key];
 if(key==='backupOrder'&&['saved','verified'].includes(v)||key==='quotaNotifications'&&typeof v==='boolean')return {...next,[key]:v};
 throw Error('Invalid account preference.');
}
function amount(v){
 if(typeof v==='number')return Number.isFinite(v)&&v>=0?v:null;
 if(typeof v==='string'&&/^\d+(?:\.\d+)?$/.test(v.trim())){const n=Number(v);return Number.isFinite(n)?n:null;}
 return null;
}
function fresh(a,now){return Number.isFinite(a.checkedAt)&&a.checkedAt>0&&a.checkedAt<=now&&now-a.checkedAt<=15*60*1000;}
function orderedAccounts(accounts,active,prefs,exclude=[],now=Date.now()){
 const eligible=accounts.filter(a=>a.auth&&!exclude.includes(a.id));
 const primary=eligible.find(a=>a.id===active);
 const rest=eligible.filter(a=>a.id!==active);
 if(prefs.backupOrder==='verified')rest.sort((a,b)=>{
  const score=x=>fresh(x,now)&&x.status==='ready'&&(x.quota?.unlimited===true||(amount(x.quota?.remaining)??0)>0)?1:0;
  return score(b)-score(a);
 });
 return [...(primary?[primary]:[]),...(prefs.autoSwitch?rest:[])];
}
// Only aggregate public quota facts. Never put an email or token in a notification.
class QuotaAlerts{
 constructor(){this.seen=new Map();}
 observe(state,now=Date.now()){
  const accounts=state.accounts||[],ids=new Set(accounts.map(a=>a.id));
  for(const id of this.seen.keys())if(!ids.has(id))this.seen.delete(id);
  if(!state.accountPreferences?.quotaNotifications){this.seen.clear();return null;}
  const a=accounts.find(a=>a.active);
  if(!a||a.status==='sign-in-required'||!fresh(a,now))return null;
  const q=a.quota;
  if(q?.unlimited===true){this.seen.delete(a.id);return null;}
  const total=amount(q?.limit),remaining=amount(q?.remaining);
  if(total===null||total<=0||remaining===null||remaining>total)return null;
  const ratio=remaining/total;
  if(ratio>=.2){this.seen.delete(a.id);return null;}
  if(ratio>.1)return null;
  const level=remaining===0?2:1;
  if((this.seen.get(a.id)||0)>=level)return null;
  this.seen.set(a.id,level);
  return level===2?'The active account has no data remaining. Review your saved accounts.':'The active account has 10% or less of its data allowance remaining.';
 }
}
module.exports={amount,accountPreferences,updateAccountPreferences,orderedAccounts,QuotaAlerts};
