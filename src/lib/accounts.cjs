// SPDX-License-Identifier: GPL-3.0-or-later
const {orderedAccounts,amount}=require("./account-policy.cjs");
function knownEmpty(q){return q?.unlimited!==true&&amount(q?.remaining)===0;}
function quotaFromPass(pass){return {limit:pass.quotaLimit,remaining:pass.quotaRemaining,reset:pass.quotaReset};}
class AccountCoordinator {
  constructor(store,provider,options={}){this.store=store;this.provider=provider;this.obtainPass=options.obtainPass;}
  async refresh(id){const profile=this.store.accounts.find(a=>a.id===id);if(!profile?.auth)throw Error('Sign in to this account again.');const data=await this.provider(id).account();const quota={limit:data.quotaLimit||data.maxBytes,remaining:data.quotaRemaining,reset:data.quotaReset,unlimited:data.limited_bandwidth===false};if(this.store.accounts.some(a=>a.id===id))this.store.updateAccount(id,{quota,status:knownEmpty(quota)?'exhausted':'ready',checkedAt:Date.now()});return data;}
  async prepare({exclude=[],isCurrent=()=>true,signal}={}){const active=this.store.activeAccountId;const candidates=orderedAccounts(this.store.accounts,active,this.store.accountPreferences,exclude);let last;
    for(const profile of candidates){if(!isCurrent())throw Error("Connection cancelled");if(!this.store.accountPreferences.autoSwitch&&profile.id!==active)break;
      try{const g=this.provider(profile.id);const pass=this.obtainPass?await this.obtainPass(g,profile.id,signal):await g.pass(true,signal);if(!isCurrent())throw Error("Connection cancelled");const quota={...quotaFromPass(pass),unlimited:profile.quota?.unlimited===true&&!(Number(pass.quotaLimit)>0)};this.store.updateAccount(profile.id,{quota,status:knownEmpty(quota)?'exhausted':'ready',checkedAt:Date.now()});if(knownEmpty(quota)){last=Error('This account has no data remaining.');continue;}if(this.store.activeAccountId!==profile.id)this.store.selectAccount(profile.id);return {id:profile.id,pass};}
      catch(error){if(!isCurrent())throw Error("Connection cancelled");last=error;const exhausted=knownEmpty(error.quota);if(exhausted)this.store.updateAccount(profile.id,{quota:error.quota,status:'exhausted',checkedAt:Date.now()});if(!this.store.accountPreferences.autoSwitch||!exhausted)throw error;}
    }throw last||Error('No signed-in account has an available data allowance.');
  }
  async confirmExhausted(id,error){if(knownEmpty(error?.quota)){this.store.updateAccount(id,{quota:error.quota,status:'exhausted',checkedAt:Date.now()});return true;}try{await this.refresh(id);return knownEmpty(this.store.accounts.find(a=>a.id===id)?.quota);}catch{return false;}}
}
module.exports={AccountCoordinator,knownEmpty,quotaFromPass};
