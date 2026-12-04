// SPDX-License-Identifier: GPL-3.0-or-later
let addingAccount=false,accountListKey='',removeAccountId=null,accountSort='saved';
function hasAccountManager(s=currentState){return Array.isArray(s?.accounts)&&['win32','darwin','linux','android'].includes(s.platform);}
function openAccountSignIn(email=''){addingAccount=true;needsCode=false;navigate('account');$('email').value=email;$('password').value='';render(currentState);$('email').focus();}
function renderAccountManager(s){
  const enabled=hasAccountManager(s);$('accounts-panel').hidden=!enabled||!s.accounts.length;$('cancel-add-account').hidden=!enabled||!addingAccount||!s.accounts.length;
  $('total-traffic-card').hidden=!s.totalTraffic;$('traffic-metrics').classList.toggle('has-total',!!s.totalTraffic);
  if(s.totalTraffic){$('total-transferred').textContent=bytes(s.totalTraffic.totalUp+s.totalTraffic.totalDown);$('total-traffic-detail').textContent=`↓ ${bytes(s.totalTraffic.totalDown)} · ↑ ${bytes(s.totalTraffic.totalUp)}`;$('total-traffic-card').title=tr('Traffic on this device since ')+new Date(s.totalTraffic.since).toLocaleDateString('en-US');if(s.connection!=='connected'){$('download-speed').textContent=tr('Last session');$('upload-speed').textContent=tr('Last session');}}
  if(!enabled)return;
  $('signin-panel').hidden=!addingAccount&&s.accounts.length>0;$('signedin-panel').hidden=true;
  document.querySelector('#account .page-heading h1').textContent=tr('Your service accounts.');
  document.querySelector('#account .page-heading>p').textContent=tr('One place for your accounts, connection preference and automatic switching.');
  $('add-account').disabled=s.busy;$('cancel-add-account').disabled=s.busy;$('account-auto-switch').checked=s.accountPreferences?.autoSwitch!==false;$('account-auto-switch').disabled=s.busy;$('account-backup-order').value=s.accountPreferences?.backupOrder||'saved';$('account-backup-order').disabled=s.busy||!$('account-auto-switch').checked;$('quotaNotifications').checked=s.accountPreferences?.quotaNotifications===true;$('quotaNotifications').disabled=s.busy;syncSelects();
  const summaries=s.accounts.filter(a=>a.status!=='sign-in-required').map(a=>allowanceSummary(a.quota)),known=summaries.filter(a=>a.kind==='limited'),unlimited=summaries.some(a=>a.kind==='unlimited');
  $('allowance-pool').hidden=s.accounts.length<2;
  $('allowance-pool').textContent=unlimited?tr('An unlimited allowance is available across your saved accounts.'):known.length?tr('{bytes} remaining across {known} of {total} saved accounts',{bytes:bytes(known.reduce((sum,a)=>sum+a.remaining,0)),known:known.length,total:s.accounts.length}):tr('Additional account allowances have not been checked yet.');
  const key=JSON.stringify([s.accounts,s.busy,s.connection,accountSort]);if(key===accountListKey)return;accountListKey=key;
  $('accounts-list').replaceChildren();
  const ordered=[...s.accounts];
  const score=a=>{const q=allowanceSummary(a.quota);return a.status==='sign-in-required'?-2:q.kind==='unlimited'?Infinity:q.kind==='limited'?q.remaining:-1;};
  const health=a=>a.status==='ready'?0:a.status==='exhausted'?2:a.status==='sign-in-required'?3:1;
  if(accountSort==='email')ordered.sort((a,b)=>a.email.localeCompare(b.email));
  if(accountSort==='allowance')ordered.sort((a,b)=>score(a)===score(b)?0:score(a)>score(b)?-1:1);
  if(accountSort==='health')ordered.sort((a,b)=>health(a)-health(b));
  for(const account of ordered){
    const card=document.createElement('article');card.className='saved-account'+(account.active?' is-active':'');card.setAttribute('role','listitem');
    const avatar=document.createElement('span');avatar.className='account-avatar';avatar.textContent=Array.from(account.email)[0]?.toUpperCase()||'?';
    const copy=document.createElement('div');copy.className='saved-account-copy';const email=document.createElement('strong');email.textContent=account.email||tr('service account');const detail=document.createElement('p');const q=allowanceSummary(account.quota);
    detail.textContent=account.status==='sign-in-required'?tr('Sign in again to use this account'):account.status==='exhausted'?tr('No data remaining'):q.kind==='limited'?tr('{bytes} remaining',{bytes:bytes(q.remaining)}):q.kind==='unlimited'?tr('Unlimited allowance'):tr('Allowance not yet available');copy.append(email,detail);
    if(q.kind==='limited'){const note=document.createElement('small');note.className='account-quota-note';note.textContent=(q.remaining/q.limit<=.1?tr('Low allowance. '):'')+(q.reset?tr('Resets {date}',{date:q.reset.toLocaleDateString()}):tr('Reset date unavailable'));copy.append(note);}
    if(account.checkedAt){const checked=new Date(account.checkedAt);if(Number.isFinite(checked.getTime())){const note=document.createElement('small');note.className='account-quota-note';note.textContent=(Date.now()-checked.getTime()>15*60*1000?tr('Cached allowance - checked: '):tr('Last checked: '))+checked.toLocaleString();copy.append(note);}}
    if(account.active){const badge=document.createElement('span');badge.className='account-active-badge';badge.textContent=tr('ACTIVE');copy.append(badge);}
    const actions=document.createElement('div');actions.className='saved-account-actions';const choose=document.createElement('button');choose.className=account.active?'secondary':'primary';choose.type='button';choose.textContent=account.status==='sign-in-required'?tr('Sign in again'):account.active?tr('Active account'):s.connection==='connected'?tr('Switch and reconnect'):tr('Use account');choose.disabled=s.busy||account.active&&account.status!=='sign-in-required';choose.addEventListener('click',action(async()=>{if(account.status==='sign-in-required')openAccountSignIn(account.email);else await call('selectAccount',account.id);}));
    const remove=document.createElement('button');remove.className='subtle danger';remove.type='button';remove.textContent=tr('Remove');remove.disabled=s.busy||account.active&&s.connection!=='disconnected';remove.title=remove.disabled&&account.active?tr('Disconnect before removing the active account'):tr('Remove account from this device');remove.addEventListener('click',()=>{removeAccountId=account.id;$('remove-account-email').textContent=account.email;$('remove-account-dialog').showModal();});actions.append(choose,remove);card.append(avatar,copy,actions);$('accounts-list').append(card);
  }
}
function setupAccountManager(){
  $('account-sort').addEventListener('change',()=>{accountSort=$('account-sort').value;if(currentState)renderAccountManager(currentState);});
  $('add-account').addEventListener('click',()=>openAccountSignIn());
  $('cancel-add-account').addEventListener('click',action(async()=>{await call('cancelAccountLogin');addingAccount=false;needsCode=false;$('password').value='';$('code').value='';render(currentState);}));
  $('account-auto-switch').addEventListener('change',action(async()=>{await call('accountPreferences',$('account-auto-switch').checked);render(await call('state'));}));
  $('account-backup-order').addEventListener('change',action(async()=>{await call('accountPreferences',{backupOrder:$('account-backup-order').value});render(await call('state'));}));
  $('quotaNotifications').addEventListener('change',action(async()=>{await call('accountPreferences',{quotaNotifications:$('quotaNotifications').checked});render(await call('state'));}));
  $('keep-account').addEventListener('click',()=>$('remove-account-dialog').close());
  $('confirm-remove-account').addEventListener('click',action(async()=>{const id=removeAccountId;$('remove-account-dialog').close();if(id)await call('removeAccount',id);}));
}
