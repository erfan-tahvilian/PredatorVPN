// SPDX-License-Identifier: GPL-3.0-or-later
(() => {
  const dialog=document.createElement('dialog');dialog.className='update-dialog';dialog.id='update-dialog';dialog.setAttribute('aria-labelledby','update-title');
  const badge=document.createElement('div');badge.className='eyebrow';badge.textContent=tr('PREDATOR VPN UPDATE');
  const title=document.createElement('h2');title.id='update-title';title.textContent=tr('A new version is ready');
  const message=document.createElement('p');message.className='muted';
  const version=document.createElement('p');version.className='update-version';
  const details=document.createElement('p');details.className='muted update-package';
  const actions=document.createElement('div');actions.className='button-row';
  const later=document.createElement('button');later.type='button';later.className='secondary';later.textContent=tr('Later');later.addEventListener('click',()=>dialog.close());
  const download=document.createElement('a');download.className='primary update-download';download.textContent=tr('Download update');
  download.addEventListener('click',async event=>{event.preventDefault();if(download.getAttribute('aria-disabled')==='true')return;download.setAttribute('aria-disabled','true');try{await call('downloadUpdate');dialog.close();}catch(error){toast(error.message);}finally{download.removeAttribute('aria-disabled');}});
  const verify=document.createElement('button');verify.type='button';verify.className='secondary';verify.id='verify-update-file';verify.textContent=tr('Verify downloaded file');verify.hidden=true;
  const integrity=document.createElement('p');integrity.className='muted';integrity.setAttribute('role','status');integrity.id='update-integrity';
  verify.addEventListener('click',async()=>{verify.disabled=true;integrity.textContent=tr('Checking package against the official release SHA-256...');try{const result=await call('verifyUpdate');integrity.textContent=result.cancelled?tr('Verification cancelled.'):tr('SHA-256 verified for {name}. {detail} No installation was started.',{name:result.name,detail:tr(result.certificateMatched?'APK identity and signing certificate match the installed app.':'This checks file integrity, not a publisher signature.')});}catch(error){integrity.textContent=error.message;}finally{verify.disabled=false;}});
  actions.append(later,download,verify);dialog.append(badge,title,message,version,details,actions,integrity);document.body.append(dialog);
  let checking=false,offered=null,pending=null,highlightsLoading=true;
  function localizeControls(){badge.textContent=tr('PREDATOR VPN UPDATE');title.textContent=tr('A new version is ready');later.textContent=tr('Later');download.textContent=tr('Download update');verify.textContent=tr('Verify downloaded file');const control=document.getElementById('check-updates');if(control)control.textContent=tr(checking?'Checking\u2026':'Check for updates');}
  document.addEventListener('predator-language-changed',localizeControls);
  function presentPending(){
    if(pending&&!pending.manual&&currentState?.settings?.automaticUpdates===false)pending=null;
    if(!pending||highlightsLoading||currentState?.busy||needsCode||document.querySelector('dialog[open]'))return;
    const {update,manual}=pending;pending=null;localizeControls();
    if(!manual&&offered===update.latestVersion)return;
    offered=update.latestVersion;message.textContent=tr('Get the latest improvements for your device.');version.textContent=`${update.currentVersion} → ${update.latestVersion}`;
    details.textContent=tr('{size} download',{size:bytes(update.size)});download.href=update.url;verify.hidden=!['win32','darwin','linux','android'].includes(currentState?.platform)||!update.sha256;integrity.textContent='';dialog.showModal();
  }
  async function check(manual,fresh=false){
    if(checking||!currentState||(!manual&&currentState.settings.automaticUpdates===false))return;checking=true;
    const control=document.getElementById('check-updates');if(control){control.disabled=true;control.textContent=tr('Checking…');}
    try{
      const update=await call('checkUpdates',manual||fresh);
      if(update.available&&(manual||offered!==update.latestVersion)){
        pending={update,manual};presentPending();
      }else if(manual)toast('You are using the latest version.');
    }catch(error){if(manual)toast(error.message);}finally{checking=false;if(control){control.disabled=false;control.textContent=tr('Check for updates');}}
  }
  const setup=()=>{
    let about=document.querySelector('[data-app-about]');
    if(!about)throw Error('Missing About and license section');
    const button=document.createElement('button');button.id='check-updates';button.type='button';button.className='secondary';button.textContent=tr('Check for updates');button.addEventListener('click',()=>check(true));
    document.getElementById('about-actions').prepend(button);
    // Start conditional network revalidation immediately, even with a disk cache.
    let started=false;
    const begin=state=>{if(started||!state)return;started=true;void check(false,true);showReleaseNotes().finally(()=>{highlightsLoading=false;presentPending();});};
    begin(currentState);
    document.addEventListener('close',presentPending,true);
    document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')check(false,true);});
    window.addEventListener('online',()=>{if(document.visibilityState==='visible')check(false,true);});
    const syncVersion=state=>{if(state?.version)for(const label of document.querySelectorAll('[data-app-version]'))label.textContent=tr(label.dataset.versionPrefix||'v')+state.version;};
    syncVersion(currentState);
    window.fox.onState(state=>{syncVersion(state);begin(state);presentPending();});
    // Initial state can arrive as an IPC response rather than a pushed event.
    void call('state').then(state=>{if(!currentState)render(state);syncVersion(state);begin(state);}).catch(()=>{});
  };
  if(document.readyState==='loading')window.addEventListener('DOMContentLoaded',setup);else setup();
  async function showReleaseNotes(){
    try{
      const notes=await call('releaseNotes');if(notes.seen||!notes.items?.length)return;
      const welcome=document.createElement('dialog');welcome.id='release-highlights';welcome.className='update-dialog';welcome.setAttribute('aria-labelledby','highlights-title');
      const title=document.createElement('h2');title.id='highlights-title';title.textContent=tr('What’s new in Predator VPN {version}',{version:notes.version});
      welcome.append(title);
      for(const item of notes.items){const article=document.createElement('article'),heading=document.createElement('h3'),description=document.createElement('p');heading.textContent=tr(item.title);description.textContent=tr(item.description);description.className='muted';article.append(heading,description);welcome.append(article);}
      const done=document.createElement('button');done.className='primary';done.textContent=tr('Continue');done.addEventListener('click',()=>welcome.close());welcome.append(done);
      let finished=false;const afterClose=()=>{if(finished)return;finished=true;observer.disconnect();call('ackReleaseNotes').catch(()=>{});welcome.remove();queueMicrotask(presentPending);};
      const observer=new MutationObserver(()=>{if(!welcome.open)afterClose();});observer.observe(welcome,{attributes:true,attributeFilter:['open']});
      welcome.addEventListener('close',afterClose,{once:true});document.body.append(welcome);welcome.showModal();
    }catch{/* Release highlights must never prevent starting the app. */}
  }
})();
