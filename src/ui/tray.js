// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
function render(state){
  window.predatorI18n.setLocale(state.language);
  const verified=state.connection==='connected'&&state.health==='verified';
  document.body.classList.toggle('light',state.light);document.body.classList.toggle('connected',verified);
  const allowed=new Set(['orange','gold','blue','teal','emerald','red','purple','pink','indigo','cyan']);
  document.body.dataset.accent=allowed.has(state.accent)?state.accent:'orange';
  document.getElementById('logo').src=`../../assets/${state.light?'logo':'logo-light'}.png`;
  document.getElementById('status').textContent=tr(state.cleanupPending?'Tunnel cleanup required':state.connection==='connected'&&!verified?({offline:'Network offline',degraded:'Connection interrupted'}[state.health]||'Checking connection'):state.connection[0].toUpperCase()+state.connection.slice(1));
  document.getElementById('location').textContent=state.location||tr('Your connection. Your control.');
  document.getElementById('version').textContent='v'+state.version;
  document.getElementById('toggle-label').textContent=tr(state.cleanupPending?'Retry tunnel cleanup':state.connection==='connected'?'Disconnect':state.connection==='connecting'?'Cancel connection':state.connection==='disconnecting'?'Disconnecting…':'Connect');
  document.getElementById('toggle').disabled=state.connection==='disconnecting'||state.busy&&state.connection!=='connecting'||(!state.signedIn&&!state.cleanupPending);
}
window.trayUI.onState(render);window.trayUI.call('state').then(render);
for(const action of ['toggle','open','quit'])document.getElementById(action).addEventListener('click',()=>window.trayUI.call(action).catch(error=>{const label=document.getElementById('error');label.textContent=error.message;label.hidden=false;}));
document.addEventListener('keydown',event=>{
  if(event.key==='Escape')window.trayUI.call('dismiss');
  if(event.key==='ArrowDown'||event.key==='ArrowUp'){event.preventDefault();const items=[...document.querySelectorAll('button:not(:disabled)')],i=items.indexOf(document.activeElement);items[(i+(event.key==='ArrowDown'?1:-1)+items.length)%items.length]?.focus();}
});
