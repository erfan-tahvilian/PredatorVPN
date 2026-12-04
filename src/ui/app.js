// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
const $=id=>document.getElementById(id);
let exitChecking=false;
let currentState=null, page='home', initialized=false, needsCode=false, lastLogs='',lastServers='',lastUp=0,lastDown=0,lastTick=Date.now(),toastTimer;
const labels={home:'Overview',locations:'Locations',account:'My account',settings:'Settings',logs:'Activity log'};
function toast(message) { $('toast').textContent=tr(message);$('toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').hidden=true,6500); }
async function call(channel,...args) {
  if(channel!=='state'&&!currentState)throw Error('Predator VPN is starting. Please try again shortly.');
  const result=await window.fox.call(channel,...args);
  if(!result.ok)throw Error(result.error);
  return result.data;
}
function action(fn) {return async event=>{try{if(!currentState){event?.preventDefault();throw Error('Predator VPN is starting. Please try again shortly.');}await fn(event);}catch(e){toast(e.message);}};}
function navigate(next) {page=next;document.querySelectorAll('.page').forEach(el=>el.classList.toggle('active',el.id===page));

document.querySelectorAll('[data-page]').forEach(el=>{const active=el.dataset.page===page;el.classList.toggle('active',active);if(active)el.setAttribute('aria-current','page');else el.removeAttribute('aria-current');});$('page-label').textContent=tr(labels[page]);if(page==='locations')renderServers();if(page==='logs')renderLogs();window.scrollTo({top:0,left:0,behavior:'instant'});}
function showSplitSettings(){$('settings-search').value='';filterSettings();navigate('settings');const section=$('split-tunneling');section?.scrollIntoView({behavior:'auto',block:'start'});$('choose-apps')?.focus({preventScroll:true});}
function bytes(n) {n=Number(n)||0;const units=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<units.length-1){n/=1024;i++;}return `${n.toFixed(i&&n<10?1:0)} ${units[i]}`;}
function time(n) {const s=Math.max(0,Math.floor(n/1000));return [Math.floor(s/3600),Math.floor(s/60)%60,s%60].map(v=>String(v).padStart(2,'0')).join(':');}
const ACCENTS={
orange:['#ff8b3d','#d95812'],gold:['#ffc43d','#9b6800'],blue:['#5aa6ff','#126fc9'],teal:['#42d0c2','#087c73'],emerald:['#4bd68b','#16824f'],red:['#fa7575','#c53a38'],purple:['#bb87ff','#823cc9'],pink:['#ff79b5','#bf267c'],indigo:['#9c9bff','#514ac5'],cyan:['#4ad9ee','#007f9e']
};
function setAccent(color,light){const name=Object.prototype.hasOwnProperty.call(ACCENTS,color)?color:'orange';
document.body.dataset.accent=name;for(const button of document.querySelectorAll('[data-accent]'))button.setAttribute('aria-pressed',String(button.dataset.accent===name));}
for(const button of document.querySelectorAll('[data-accent]'))button.addEventListener('click',()=>{
const selector=$('accentColor');selector.value=button.dataset.accent;setAccent(selector.value,document.body.classList.contains('light'));selector.dispatchEvent(new Event('change',{bubbles:true}));});
function applyTheme(s) {
  const light=s.settings.theme==='light'||s.settings.theme==='system'&&!s.systemDark;
  document.body.classList.toggle('light',light);
  setAccent(s.settings.accentColor||'orange',light);
  $('theme-toggle').replaceChildren(icon(light?'moon':'sun'));
  $('theme-toggle').title=light?tr('Switch to dark theme'):tr('Switch to light theme');
  $('theme-toggle').setAttribute('aria-label',$('theme-toggle').title);
  document.querySelectorAll('[data-theme-logo]').forEach(img=>{const src=`../../assets/${light?'logo':'logo-light'}.png`;if(img.getAttribute('src')!==src)img.src=src;});
}
function countryName(code,fallback='') {const region=String(code||'').toUpperCase(),key='region:'+region,locale=window.predatorI18n.locale;if(locale!=='en'){const local=tr(key);if(local!==key)return local;}if(fallback)return fallback;try{return new Intl.DisplayNames([locale],{type:'region',fallback:'none'}).of(region)||region;}catch{return region;}}
function locationCountry(server){return countryName(server?.code,server?.country||'');}
function locationCity(server) {const city=(server?.city||'').trim();return city&&city.toLowerCase()!==(server?.country||'').trim().toLowerCase()?city:'';}
function locationLabel(server) {return [locationCountry(server),locationCity(server)].filter(Boolean).join(window.predatorI18n.locale==='fa'?'\u060c ':', ');}
function renderLatency(element,server,s) {
  const result=server?s.latencies?.[server.id]:null;
  const pending=server&&!result&&(s.pinging||(s.pingingIds||[]).includes(server.id));
  element.className='latency';element.setAttribute('aria-live','polite');element.textContent=pending?tr('Checking…'):result?(result.ms==null?(result.reason==='timeout'?tr('Timed out'):tr('Unreachable')):`${result.ms} ms`):'- ms';
  if(!pending&&result?.ms!=null)element.classList.add(result.ms<150?'fast':result.ms<350?'moderate':'slow');
  element.title=result?.ms==null&&result?.reason==='timeout'?(result.phase==='setup'?tr('The VPN transport did not connect before the timeout.'):tr('The HTTPS delay check timed out through this location.')):tr('Real delay: HTTPS response through the authenticated VPN tunnel');
}
function automaticServer(server) {return /recom+end|anycast/i.test(server.country+' '+server.city)||server.code==='REC';}
function readBootstrapSources(){
  return [...document.querySelectorAll("#bootstrap-source-list input[data-bootstrap-url]")]
    .map(input=>input.value.trim()).filter(Boolean);
}
function renderBootstrapSources(urls){
  const container=$("bootstrap-source-list");if(!container)return;
  container.replaceChildren();
  const list=Array.isArray(urls)?urls:[];
  list.forEach((value,index)=>{
    const row=document.createElement("div");row.className="bootstrap-source-row";
    const label=document.createElement("label");label.textContent=tr('Source {count}',{count:index+1});
    const input=document.createElement("input");input.type="url";input.dataset.bootstrapUrl="true";
    input.placeholder="https://example.com/subscription.txt";input.value=value;
    input.setAttribute('aria-label',tr('Subscription source {count}',{count:index+1}));
    label.append(input);
    const controls=document.createElement("div");controls.className="bootstrap-source-actions";
    for(const [caption,action] of [["Up","up"],["Down","down"],["Remove","remove"]]){
      const button=document.createElement("button");button.type="button";button.textContent=tr(caption);
      button.className="bootstrap-source-action";button.dataset.action=action;
      button.disabled=(action==="up"&&index===0)||(action==="down"&&index===list.length-1);
      button.addEventListener("click",()=>{
        // Read unsaved input before reordering or removing rows.
        const current=[...container.querySelectorAll("input[data-bootstrap-url]")].map(x=>x.value);
        if(action==="remove")current.splice(index,1);
        else if(action==="up") [current[index-1],current[index]]=[current[index],current[index-1]];
        else if(action==="down") [current[index],current[index+1]]=[current[index+1],current[index]];
        renderBootstrapSources(current);
      });
      controls.append(button);
    }
    row.append(label,controls);container.append(row);
  });
}
$("bootstrap-add-source").addEventListener("click",()=>{
  renderBootstrapSources([...document.querySelectorAll("#bootstrap-source-list input[data-bootstrap-url]")].map(x=>x.value).concat(""));
  const inputs=[...document.querySelectorAll("#bootstrap-source-list input[data-bootstrap-url]")];
  inputs[inputs.length-1]?.focus();
});

function fillSettings(s) {
  if($('transport'))$('transport').value=s.transport||'auto';
  $('warp-enabled').checked=s.warpMode==='auto';
  $('httpProxyEnabled').checked=s.httpProxyEnabled===true;$('httpProxyPort').value=s.httpProxyPort??1081;
  $('ipPreference').value=s.ipPreference||'auto';
  $('mtu').value=s.mtu??1500;
  $('lanAccess').checked=s.lanAccess!==false;$('bypassDomains').value=(s.bypassDomains||[]).join('\n');$('bypassCidrs').value=(s.bypassCidrs||[]).join('\n');
  for(const key of ['theme','bind','socksPort','doh','customDns','edge'])$(key).value=s[key];
  $('accentColor').value=s.accentColor||'orange';
  for(const key of ['proxyOnly','splitTunnelingEnabled']){const control=$(key);if(control)control.checked=key==='splitTunnelingEnabled'?s[key]!==false:s[key]===true;}
  $('excludedApps').value=s.excludedApps.join('\n');
  $('upstreamEnabled').checked=s.upstream.enabled;
  $('subscriptionsEnabled').checked=s.subscriptionsEnabled===true;
  const accountRecovery=$('accountRecoveryEnabled');
  if(accountRecovery)accountRecovery.checked=s.accountRecoveryEnabled===true;
  renderBootstrapSources(s.bootstrapSubUrls||[s.bootstrapSubUrl].filter(Boolean));
  for(const key of ['type','host','port','username'])$('upstream'+key[0].toUpperCase()+key.slice(1)).value=s.upstream[key];
  $('upstreamPassword').value='';
}
let allowanceData=null,allowanceEmail=null,allowanceRequested=false,allowanceLoading=false,lastAllowanceQuota='';
function renderAllowance(s){
  if(!s.signedIn||allowanceEmail!==s.email){allowanceData=null;allowanceEmail=s.signedIn?s.email:null;allowanceRequested=false;lastAllowanceQuota='';}
  const key=JSON.stringify(s.quota);if(s.signedIn&&key!==lastAllowanceQuota){lastAllowanceQuota=key;if(s.quota)allowanceData=s.quota;}
  const summary=allowanceSummary(s.signedIn?allowanceData:null),ring=$('allowance-ring');
  ring.closest('.allowance-card').dataset.status=summary.kind;
  ring.style.setProperty('--usage',(summary.percent||0)+'%');
  ring.setAttribute('aria-valuemin','0');ring.setAttribute('aria-valuemax','100');
  if(summary.kind==='limited')ring.setAttribute('aria-valuenow',summary.percent);else ring.removeAttribute('aria-valuenow');
  $('allowance-percent').textContent=summary.kind==='limited'?summary.percent+'%':summary.kind==='unlimited'?'∞':'-';
  $('allowance-used').textContent=summary.kind==='limited'?tr('{used} used',{used:bytes(summary.used)}):summary.kind==='unlimited'?tr('Unlimited data'):tr('Your data allowance');
  $('allowance-detail').textContent=!s.signedIn?tr('Sign in to view your usage.'):summary.kind==='limited'?tr('{remaining} remaining of {limit}',{remaining:bytes(summary.remaining),limit:bytes(summary.limit)})+(summary.reset?tr(' · Resets {date}',{date:summary.reset.toLocaleDateString(window.predatorI18n.locale==='en'?'en-US':window.predatorI18n.locale==='fa'?'fa-IR-u-ca-gregory':'ja',{month:'short',day:'numeric'})}):''):summary.kind==='unlimited'?tr('No monthly data limit reported.'):allowanceLoading?tr('Checking your allowance…'):tr('Refresh to view your data allowance.');
  $('allowance-progress').style.width=(summary.percent||0)+'%';
  $('refresh-allowance').disabled=!s.signedIn||allowanceLoading;
  $('refresh-allowance').setAttribute('aria-busy',String(allowanceLoading));
  if(s.signedIn&&!allowanceRequested){allowanceRequested=true;queueMicrotask(()=>refreshAllowance(false));}
}
async function refreshAllowance(announce){
  if(allowanceLoading||!currentState?.signedIn)return;
  const email=currentState.email;allowanceLoading=true;renderAllowance(currentState);
  try{const data=await call('account');if(currentState?.signedIn&&currentState.email===email)accountInfo(data);}
  catch(e){if(announce)toast(e.message);}
  finally{allowanceLoading=false;if(currentState.email!==email)allowanceRequested=false;renderAllowance(currentState);}
}
$('refresh-allowance').addEventListener('click',()=>refreshAllowance(true));
$('allowance-account').addEventListener('click',()=>navigate('account'));
function renderVpnSecurity(s){
 const android=s.platform==='android',desktop=['win32','linux','darwin'].includes(s.platform),security=s.vpnSecurity||{};
 $('android-vpn-security').hidden=!android;$('desktop-vpn-security').hidden=!desktop;$('settings-security').hidden=!(android||desktop);$('security-settings-jump').hidden=!(android||desktop);
 const settings=s.settings||{},scope=[];
 if(settings.proxyOnly)scope.push('Proxy-only: only applications configured to use the local proxy are tunneled.');
 else{
  if(settings.lanAccess!==false)scope.push('LAN traffic can bypass the tunnel.');
  if(settings.splitTunnelingEnabled!==false){
   if(settings.splitMode==='include')scope.push('Only selected applications use the tunnel.');
   else if(settings.excludedApps?.length||settings.bypassDomains?.length||settings.bypassCidrs?.length)scope.push('Configured app or destination exceptions can bypass the tunnel.');
  }
  if(settings.doh==='off'&&!settings.customDns)scope.push('Network DNS uses the regular connection.');
 }
 $('vpn-routing-scope').textContent=scope.length?scope.map(v=>tr(v)).join(' '):tr('No optional routing exceptions are active. VPN control connections are separate. This does not establish leak protection.');
 if(desktop){
  const guard=s.desktopSecurity||{},state=guard.nativeGuard||'unavailable';
  const labels={off:'Desktop kill switch is not active.',unavailable:'Desktop kill switch is not active.',arming:'Checking native firewall rules.',armed:'Native Kill Switch is active.',blocked:'Kill Switch retains a firewall block.',uncertain:'Native firewall state requires recovery.'};
  $('desktop-guard-state').textContent=tr(labels[state]||labels.uncertain);
  const detail=s.cleanupPending?'The previous tunnel engine has not confirmed shutdown. Resolve any system authorization prompt, then retry cleanup.':
   state==='blocked'?'The firewall remains blocked. Only a protected VPN connection or explicit disable is allowed.':
   state==='uncertain'?'Protection is not verified. Connection is blocked until native recovery succeeds.':
   guard.available&&state==='off'&&guard.compatible===false?'Use all-app VPN, loopback-only proxy, tunneled DNS, and disable LAN, bypass and WARP first.':
   state==='armed'?'Native firewall policy matches the active tunnel.':'System VPN routing and an encrypted connection do not establish kill switch protection.';
  $('desktop-guard-detail').textContent=tr(detail);
  $('desktop-guard-controls').hidden=guard.available!==true;
  const disabled=s.busy||s.connection!=='disconnected';
  $('desktop-guard-mode').value=guard.mode||'off';$('desktop-guard-mode').disabled=disabled||!guard.available;
  $('disable-desktop-guard').hidden=!(guard.available&&['blocked','uncertain'].includes(state));$('disable-desktop-guard').disabled=disabled;
  $('recover-desktop-guard').hidden=!(guard.recoveryAvailable&&state==='uncertain');$('recover-desktop-guard').disabled=disabled;
  $('retry-tunnel-cleanup').hidden=!s.cleanupPending;$('retry-tunnel-cleanup').disabled=s.busy||s.connection==='disconnecting';
 }
 if(!android)return;
 const label=v=>v===true?'On (Android reports)':v===false?'Off (Android reports)':'Check Android settings';
 $('vpn-security-state').textContent=tr('Always-on VPN: {always} · Block connections without VPN: {lockdown}',{always:tr(label(security.alwaysOn)),lockdown:tr(label(security.lockdown))});
 $('vpn-security-compatibility').textContent=security.compatible===true?tr('Routing preferences are compatible with system-managed VPN.'):security.compatible===false?tr('Current preferences are not compatible. Use system VPN mode, loopback-only proxy and tunneled DNS, and disable LAN and active split-routing exceptions first.'):tr('Check routing preferences before enabling Always-on.');
}
$('open-vpn-settings').addEventListener('click',action(()=>call('openVpnSettings')));
$('retry-tunnel-cleanup').addEventListener('click',action(()=>call('disconnect')));
$('desktop-guard-mode').addEventListener('change',action(async event=>{try{await call('desktopGuardMode',event.target.value);}finally{event.target.value=currentState?.desktopSecurity?.mode||'off';}}));
$('disable-desktop-guard').addEventListener('click',action(()=>call('desktopGuardMode','off')));
$('recover-desktop-guard').addEventListener('click',action(()=>call('recoverDesktopGuard')));
// Power color represents an established, previously verified tunnel. A brief
// recheck is not a disconnect; real degradation/offline and new sessions are.
// The independent health text and verified indicator still show uncertainty.
let lastVisualSession=null,visualWasVerified=false;
function connectionVisualState(s){
 if(s.connection!=='connected'){
  lastVisualSession=null;visualWasVerified=false;return s.cleanupPending?'checking':s.connection;
 }
 const session=Number.isFinite(s.startedAt)&&s.startedAt>0?s.startedAt:null;
 if(session!==lastVisualSession||session===null)visualWasVerified=false;
 lastVisualSession=session;
 const health=s.health?.state;
 if(health==='verified'){visualWasVerified=true;return 'connected';}
 if(health==='checking'&&visualWasVerified&&session!==null)return 'connected';
 visualWasVerified=false;return 'checking';
}
function render(s) {
  if(!s||typeof s.connection!=='string'||!s.settings)return;
  if(!initialized)window.predatorI18n.capture();
  currentState=s;const languageChanged=window.predatorI18n.setLocale(s.settings.language);if(languageChanged){lastServers="";lastLogs="";accountListKey="";historyRenderKey="";$("page-label").textContent=tr(labels[page]);if(initialized){const inputs=[...document.querySelectorAll("#bootstrap-source-list input[data-bootstrap-url]")];for(const [index,input] of inputs.entries()){input.closest("label").firstChild.nodeValue=tr("Source {count}",{count:index+1});input.setAttribute("aria-label",tr("Subscription source {count}",{count:index+1}));for(const control of input.closest(".bootstrap-source-row").querySelectorAll("[data-action]"))control.textContent=tr({up:"Up",down:"Down",remove:"Remove"}[control.dataset.action]);}}}applyTheme(s);renderVpnSecurity(s);
  const udpSummary=$('udp-summary'),udp=s.udp;const candidateUDP=s.connection==='connected'&&udp?.mode==='candidate-relay';
  $('udp-capability').textContent=tr(candidateUDP?(udp.portPolicy==='provider-limited'?'Limited CONNECT-UDP: ports 80, 443, 3478, 8080, 8443 and 49152-65534, subject to provider acceptance. Other UDP is rejected except DNS and configured bypasses.':'Experimental CONNECT-UDP relay is active. General UDP reliability and leak protection are not certified.'):'UDP support: DNS only. General UDP, online games and browser QUIC are not supported by the current tunnel. Unsupported UDP is not forwarded through the VPN. LAN and split-routing exceptions remain outside this restriction.');
  udpSummary.hidden=s.connection!=='connected'||!['dns-only','candidate-relay'].includes(udp?.mode);
  if(candidateUDP){const count=k=>Number.isSafeInteger(udp[k])&&udp[k]>=0?udp[k]:0;udpSummary.textContent=tr('Experimental UDP: {flows} flows, {sent} sent, {received} received, {failed} failed, {dropped} dropped. Not a packet-loss measurement.',{flows:count('flows'),sent:count('sent'),received:count('received'),failed:count('failed'),dropped:count('dropped')});}
  else if(!udpSummary.hidden){const count=k=>Number.isSafeInteger(udp[k])&&udp[k]>=0?udp[k]:0;udpSummary.textContent=tr('DNS relay this session: {active} associations, {completed} answered, {failed} failed, {dropped} rejected or rate-limited datagrams. These are not general UDP loss measurements.',{active:count('active'),completed:count('completed'),failed:count('failed'),dropped:count('dropped')});}
  const unhealthy=s.connection==='connected'&&s.health?.state!=='verified';
  const visualConnection=connectionVisualState(s);
  renderAllowance(s);updateConnectionHealth(s);renderRecentEvents(s);$('transport-field').hidden=!['win32','darwin','linux','android'].includes(s.platform);document.querySelector('#transport option[value=auto]').textContent=tr('Automatic · Compare HTTP/3 and HTTP/2');$('protocol-name').textContent=s.connection==='connected'?((s.protocol==='h3'?'HTTP/3 over QUIC':s.protocol==='h1'?'HTTP/1.1 over TLS':'HTTP/2 over TLS')+(s.warpActive?' / WARP':'')):'-';$('protocol-secure').hidden=s.connection!=='connected'||unhealthy;
  if(!initialized){fillSettings(s.settings);initialized=true;}
  syncSelects();
  const connected=s.connection==='connected', transitional=['connecting','disconnecting'].includes(s.connection);
  $('warp-enabled').disabled=connected||transitional||s.busy||s.cleanupPending||s.vpnSecurity?.managed||(!s.warpAvailable&&!$('warp-enabled').checked);
  $('warp-capability').textContent=tr(s.warpAvailable?'Optional encrypted backup through the bundled engine. Uses the same service account. WARP HTTP/2 is TCP-only; compatible routing settings are required.':'Bundled WARP is not available in this build.');
  $('status-label').className='status '+s.connection;
  $('status-label').replaceChildren(Object.assign(document.createElement('i'),{}),document.createTextNode(tr(s.connection[0].toUpperCase()+s.connection.slice(1))));
  $('connect').closest('.orbital').dataset.connection=visualConnection;
  $('connect').className='power-button '+visualConnection;$('connect').disabled=s.connection==='disconnecting'||s.busy&&s.connection!=='connecting';
  if(unhealthy){$('status-label').className='status connecting';$('protocol-secure').hidden=true;$('status-label').replaceChildren(Object.assign(document.createElement('i'),{}),document.createTextNode(tr(s.health?.state==='offline'?'Network offline':s.health?.state==='degraded'?'Connection interrupted':'Checking connection')));}
  $('connect').setAttribute('aria-label',tr(s.vpnSecurity?.managed?'Open Android VPN settings':connected?'Disconnect VPN':s.connection==='connecting'?'Cancel connection':'Connect VPN'));
  $('connection-title').textContent=connected?tr('You’re connected.'):s.connection==='connecting'?tr('Finding your private path…'):s.connection==='disconnecting'?tr('Closing your connection…'):tr('Ready when you are.');
  $('connection-description').textContent=connected?(s.settings.proxyOnly?tr('Your local SOCKS5 proxy is ready.'):tr('Traffic covered by VPN routing is using the tunnel.')):s.connection==='connecting'?(s.vpnSecurity?.managed?tr('Connection is managed by Android VPN settings.'):tr('Click again to cancel.')):tr(s.vpnSecurity?.managed?'Connection is managed by Android VPN settings.':'One click to a more private connection.');
  if(unhealthy){$('connection-title').textContent=tr('Checking your connection');$('connection-description').textContent=tr('The tunnel remains configured. Internet access through it is not currently verified.');}
  if(s.cleanupPending){
   $('status-label').className='status connecting';$('status-label').replaceChildren(Object.assign(document.createElement('i'),{}),document.createTextNode(tr('Tunnel cleanup required')));
   $('connect').setAttribute('aria-label',tr('Retry tunnel cleanup'));
   $('connection-title').textContent=tr('Tunnel cleanup required');$('connection-description').textContent=tr('The previous tunnel engine has not confirmed shutdown. Resolve any system authorization prompt, then retry cleanup.');
   $('protocol-secure').hidden=true;
  }
  renderConnectionMode(s);
  $('connection-footnote').textContent=s.settings.proxyOnly?`SOCKS5 · ${s.settings.bind}:${s.settings.socksPort}`:tr('Encrypted tunnel · {dns}',{dns:tr(s.settings.doh==='off'&&!s.settings.customDns?'System DNS':'Private DNS')});
  const selected=s.activeServer||s.servers.find(server=>server.id===s.settings.serverId)||s.servers.find(server=>!automaticServer(server)&&locationGroup(server)===String(s.settings.serverId).split('/').slice(0,2).join('/'));
  const exitCountry=connected&&s.exit?.country?countryName(s.exit.country):null;
  $('selected-symbol').replaceChildren(exitCountry?flag(s.exit.country,exitCountry):selected?flag(selected.code,locationCountry(selected)):icon('globe'));
  const shown=exitCountry&&selected?.code!==s.exit.country?{country:exitCountry,city:''}:selected;
  $('selected-location').textContent=shown?locationLabel(shown):tr('Recommended location');
  $('selected-detail').textContent=connected&&selected?(s.settings.serverId==='REC'?tr('Recommended')+' · ':'')+tr('Connected to {location}',{location:locationLabel(shown)}):selected?(s.settings.transport==='h3'?tr('HTTP/3 endpoint'):s.settings.transport==='h2'?tr('HTTP/2 endpoint'):s.settings.transport==='h1'?'HTTP/1.1':tr('Automatic protocol')):tr('Automatically choose an available server');
  renderLatency($('selected-latency'),selected,s);
  $('ping-selected').disabled=!selected||s.pinging||(s.pingingIds||[]).includes(selected.id);
  $('ping-selected').title=selected?tr('Ping {location}',{location:locationLabel(selected)}):tr('Connect to identify the recommended endpoint, or choose a location');
  const legacy=s.exit?.ip||'';
  $('exit-ipv4').textContent=s.exit?.ipv4||(!legacy.includes(':')&&legacy)|| (connected?(s.exit?.pending?tr('Checking…'):tr('Not available')):tr('Not connected'));
  $('exit-ipv6').textContent=s.exit?.ipv6||(legacy.includes(':')&&legacy)|| (connected?(s.exit?.pending?tr('Checking…'):tr('Not available')):tr('Not connected'));
  $('exit-country').textContent=exitCountry||s.exit?.country||'-';
  $('verify-exit').disabled=!connected||exitChecking;
  $('verify-exit').textContent=exitChecking?tr('Checking connection'):tr('Connection test');
  $('downloaded').textContent=bytes(s.down);$('uploaded').textContent=bytes(s.up);
  const now=Date.now(), elapsed=(now-lastTick)/1000;
  if(elapsed>.5){$('download-speed').textContent=bytes(Math.max(0,s.down-lastDown)/elapsed)+'/s';$('upload-speed').textContent=bytes(Math.max(0,s.up-lastUp)/elapsed)+'/s';lastUp=s.up;lastDown=s.down;lastTick=now;}
  $('session-time').textContent=time(s.sessionDuration??(s.startedAt?now-s.startedAt:0));
  $('location-count').textContent=new Set(s.servers.filter(c=>!automaticServer(c)).map(c=>c.code)).size || '-';
  $('account-name').textContent=s.signedIn?s.email.split('@')[0]:tr('Sign in');$('account-shortcut').setAttribute('aria-label',tr(s.signedIn?'Open my account':'Sign in'));
  document.querySelector('#account-shortcut .avatar').textContent=s.signedIn?(Array.from((s.email||'').trim())[0]?.toUpperCase()||'?'):'P';
  $('signin-panel').hidden=s.signedIn;$('signedin-panel').hidden=!s.signedIn;$('signedin-email').textContent=s.email;
  const captchaActive=!!s.signinCaptcha;
   $('login-form').hidden=needsCode||captchaActive;
   $('code-form').hidden=!needsCode||captchaActive;
   $('captcha-form').hidden=!captchaActive;
   if(captchaActive&&$('captcha-image').getAttribute('src')!==s.signinCaptcha)$('captcha-image').src=s.signinCaptcha;
   if(!captchaActive)$('captcha-image').removeAttribute('src');
  $('login-button').disabled=s.busy;renderAccountManager(s);renderTrafficHistory(s);renderSpeedHistory(s,now);
  $('home-info').textContent=s.cleanupPending?tr('Tunnel cleanup required'):s.lastError||(s.signedIn?(s.quota?.remaining?tr('{bytes} remaining in your current service allowance.',{bytes:bytes(s.quota.remaining)}):tr('Your service account is ready. Choose a location and connect.')):tr('Sign in with your service account to get started.'));
  $('import-app-list').disabled=!!s.cleanupPending||s.connection!=='disconnected'||s.busy;
  $('mtu').disabled=!!s.cleanupPending||s.connection!=='disconnected'||s.settings.proxyOnly===true;$('reset-mtu').disabled=$('mtu').disabled;
  $('settings-notice').textContent=s.cleanupPending?tr('Tunnel cleanup required'):s.connection==='disconnected'?tr('Credentials are encrypted on this device.'):tr('Disconnect before saving network preferences.');
  $('ping-servers').disabled=!!s.cleanupPending||s.pinging||(s.pingingIds||[]).length>0;
  $('cancel-ping').hidden=!(s.pinging||(s.pingingIds||[]).length>0);$('cancel-ping').disabled=s.pingCancelling===true;$('cancel-ping').textContent=s.pingCancelling?tr('Cancelling...'):tr('Cancel check');
  $('ping-servers').textContent=s.pinging?tr('Checking latency…'):tr('Ping all locations');
  const measured=Object.keys(s.latencies||{}).length;
  $('ping-status').textContent=s.pinging?tr('Checking endpoints · {done} / {total}',{done:measured,total:s.servers.length}):measured?tr('Real delay · current network path · Refresh after changing networks or protocols.'):tr('Real delay through each VPN location. Sign in, then run a check to compare locations.');
  const serverKey=JSON.stringify([s.servers,s.latencies,s.pinging,s.pingingIds])+JSON.stringify([s.settings.serverId,s.settings.favoriteLocations,s.settings.recentLocations,s.settings.preferredCountries,s.connection]);if(serverKey!==lastServers){lastServers=serverKey;renderServers();}
  const logKey=JSON.stringify(s.logs);if(logKey!==lastLogs){lastLogs=logKey;renderLogs();}
  renderLanProxy(s);
  $('desktop-http-proxy').hidden=false;$('desktop-upstream-test').hidden=false;$('test-upstream').disabled=upstreamTesting||s.cleanupPending||s.busy||s.connection!=='disconnected'||s.pinging||(s.pingingIds||[]).length>0;
  window.desktopUI?.state(s);renderAppPreferences(s);renderBackupControls(s);renderQuickSettings(s);
  $('interface-language').value=window.predatorI18n.locale;$('interface-language').disabled=languageSaving;syncSelects();if(languageChanged){filterSettings();document.dispatchEvent(new Event('predator-language-changed'));}
  document.querySelector('main').inert=false;
}
function icon(name) {const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');const use=document.createElementNS('http://www.w3.org/2000/svg','use');use.setAttribute('href','#glyph-'+name);svg.append(use);return svg;}
function flag(code,country) {
  if(!/^[a-z]{2}$/i.test(code))return icon('globe');
  const img=document.createElement('img');img.className='country-flag';img.src=`../../assets/flags/${code.toLowerCase()}.svg`;img.alt=tr('{country} flag',{country});
  img.addEventListener('error',()=>img.replaceWith(icon('globe')),{once:true});return img;
}
let locationFilter='all';
function locationGroup(server){return String(server?.code||'').toUpperCase()+'/'+String(server?.cityCode||'');}
function renderServers() {
  if(!currentState)return;
  const favorites=currentState.settings.favoriteLocations||[],recent=currentState.settings.recentLocations||[],preferred=currentState.settings.preferredCountries||[];
  for(const button of document.querySelectorAll('[data-location-filter]'))button.setAttribute('aria-pressed',String(button.dataset.locationFilter===locationFilter));
  $('clear-recent-locations').hidden=locationFilter!=='recent'||!recent.length;
  $('preferred-countries').disabled=currentState.connection!=='disconnected';
  $('location-preferences-note').textContent=locationFilter==='recent'?'Recently verified country/city connections. Automatic anycast is not recorded.':preferred.length?(window.predatorI18n.locale==='en'?'Automatic location is limited to '+preferred.length+' preferred '+(preferred.length===1?'country.':'countries.'):tr('Automatic location is limited to {count} preferred countries.',{count:preferred.length})):tr('Automatic location uses the available recommended edge.');
  const query=$('server-search').value.toLowerCase(),seen=new Set();
  const servers=currentState.servers.filter(s=>{if(automaticServer(s))return false;const key=locationGroup(s);if(seen.has(key))return false;seen.add(key);if(locationFilter==='favorites'&&!favorites.includes(key)||locationFilter==='recent'&&!recent.includes(key))return false;return `${s.country} ${s.city} ${s.code} ${locationCountry(s)}`.toLowerCase().includes(query);}).sort((a,b)=>{
    if(locationFilter==='recent')return recent.indexOf(locationGroup(a))-recent.indexOf(locationGroup(b));
    const mode=$('server-sort').value,byName=locationCountry(a).localeCompare(locationCountry(b),window.predatorI18n.locale)||a.city.localeCompare(b.city,window.predatorI18n.locale);
    if(mode.startsWith('name'))return mode==='name-desc'?-byName:byName;
    const left=currentState.latencies?.[a.id]?.ms,right=currentState.latencies?.[b.id]?.ms;
    const leftKnown=Number.isFinite(left),rightKnown=Number.isFinite(right);
    if(leftKnown!==rightKnown)return leftKnown?-1:1;
    return leftKnown&&left!==right?(mode==='ping-desc'?right-left:left-right):byName;
  });
  $('server-list').replaceChildren();
  for(const server of servers) {
    const row=document.createElement('div');row.className='server-row'+(currentState.settings.serverId.startsWith(server.code+'/'+server.cityCode+'/')?' selected':'');
    const button=document.createElement('button');button.className='server-choice';button.dataset.serverId=server.id;
    const code=document.createElement('span');code.className='country-code';code.append(flag(server.code,locationCountry(server)));
    const text=document.createElement('div'),strong=document.createElement('strong'),small=document.createElement('small');strong.textContent=locationCountry(server);text.className='server-location-copy';small.dir='auto';small.textContent=locationCity(server);small.hidden=!small.textContent;text.append(strong,small);
    const latency=document.createElement('span');latency.className='latency';
    renderLatency(latency,server,currentState);
    button.append(code,text,latency);button.addEventListener('click',action(async()=>{await call('select',server.id);navigate('home');toast(tr('Selected {location}',{location:locationLabel(server)}));}));const ping=document.createElement('button');ping.className='server-ping icon-button';ping.type='button';ping.setAttribute('aria-label',tr('Ping {location}',{location:locationLabel(server)}));ping.title=tr('Ping {location}',{location:locationCountry(server)});ping.append(icon('ping'));
    ping.disabled=currentState.pinging||(currentState.pingingIds||[]).includes(server.id);
    ping.addEventListener('click',action(async()=>{await call('ping',server.id);}));const choose=document.createElement('button');choose.type='button';choose.className='server-select icon-button';choose.setAttribute('aria-label',tr('Select {location}',{location:locationLabel(server)}));choose.title=tr('Select {location}',{location:locationCountry(server)});const arrow=icon('arrow');arrow.classList.add('directional-arrow');choose.append(arrow);choose.addEventListener('click',()=>button.click());const favorite=document.createElement('button');favorite.type='button';favorite.className='server-favorite icon-button';const saved=favorites.includes(locationGroup(server));favorite.textContent=saved?'\u2605':'\u2606';favorite.setAttribute('aria-pressed',String(saved));favorite.setAttribute('aria-label',tr(saved?'Remove from favorites: {location}':'Add to favorites: {location}',{location:locationLabel(server)}));favorite.title=favorite.getAttribute('aria-label');favorite.addEventListener('click',action(async()=>{favorite.disabled=true;try{await call('locationPreferences','favorite',locationGroup(server));}finally{favorite.disabled=false;}}));row.append(button,ping,choose,favorite);$('server-list').append(row);
  }
  $('server-empty').hidden=servers.length>0;$('server-empty').textContent=query?tr('No matching locations.'):locationFilter==='favorites'?tr('No available favorites. Select the star beside a location to save it.'):locationFilter==='recent'?tr('No recent verified locations.'):tr('No locations loaded. Refresh to fetch the live server list.');
}
function renderRecentEvents(s){
 const list=$('recent-activity-list');if(!list)return;
 const recent=(s.logs||[]).slice(-3).reverse();list.replaceChildren();
 if(!recent.length){const empty=document.createElement('p');empty.className='recent-empty';empty.textContent=tr('No connection events yet. Diagnostics will appear here.');list.append(empty);return;}
 for(const item of recent){const row=document.createElement('div');row.className='recent-row';
 const timestamp=document.createElement('time');timestamp.dir='ltr';timestamp.textContent=new Date(item.time).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'});
 const level=document.createElement('span');level.className='recent-severity log-level '+item.level;level.textContent=window.predatorI18n.locale==='en'?item.level.toUpperCase():tr(item.level);
 const message=document.createElement('span');message.className='diagnostic-message';message.dir='auto';message.setAttribute('data-no-translate','');message.textContent=item.message;row.append(timestamp,level,message);list.append(row);}
}
function updateConnectionHealth(s){const root=$('connection-health');if(!root)return;root.dataset.status=s.connection;
 const label={connected:'Connected',connecting:'Connecting…',disconnecting:'Disconnecting…',disconnected:'Not connected'};
 $('health-title').textContent=tr(label[s.connection]||'Connection status unavailable');
 if(s.connection==='connected'&&s.health?.state!=='verified'){
   root.dataset.status='connecting';$('health-title').textContent=s.health?.state==='offline'?tr('Network offline'):s.health?.state==='degraded'?tr('Connection interrupted'):tr('Checking connection');
   $('health-subtitle').textContent=s.settings.proxyOnly?tr('Local proxy remains configured; tunnel connectivity is not verified.'):tr('VPN routes remain configured; tunnel connectivity is not verified.');return;
 }
 $('health-subtitle').textContent=s.connection==='connected'?(s.settings.proxyOnly?tr('Local SOCKS5 proxy is active.'):tr('System VPN tunnel is active.')):s.connection==='connecting'?tr('Establishing the connection…'):s.connection==='disconnecting'?tr('Closing the active connection…'):tr('Choose a location and connect when you are ready.');
}
function renderLogs() {
  if(!currentState)return;
  const filter=$('log-filter').value,query=$('log-search').value.trim().toLowerCase(),logs=currentState.logs.filter(l=>(filter==='all'||l.level===filter)&&(!query||String(l.message).toLowerCase().includes(query))).slice().reverse();
  $('log-list').replaceChildren();
  if(!logs.length){const empty=document.createElement('div');empty.className='empty-state';empty.textContent=tr('No events to show. Your connection activity will appear here.');$('log-list').append(empty);return;}
  for(const log of logs){const row=document.createElement('div');row.className='log-row';const time=document.createElement('span');time.className='log-time';time.dir='ltr';time.textContent=new Date(log.time).toLocaleTimeString('en-GB');const level=document.createElement('span');level.className='log-level '+log.level;level.textContent=tr(log.level);const message=document.createElement('span');message.className='diagnostic-message';message.dir='auto';message.setAttribute('data-no-translate','');message.textContent=log.message;row.append(time,level,message);$('log-list').append(row);}
}
const selectControls=[];
function syncSelects(){for(const control of selectControls)control.sync();}
function setupSelects() {
  for(const select of document.querySelectorAll('select')) {
    const wrapper=document.createElement('div');wrapper.className='select-control';
    select.before(wrapper);wrapper.append(select);select.hidden=true;
    const trigger=document.createElement('button');trigger.type='button';trigger.className='select-trigger';
    trigger.id=select.id+'-trigger';trigger.setAttribute('role','combobox');trigger.setAttribute('aria-haspopup','listbox');trigger.setAttribute('aria-expanded','false');
    const label=select.getAttribute('aria-label')||document.querySelector(`label[for="${select.id}"]`)?.textContent||select.closest('label')?.childNodes[0]?.textContent||'Select option';
    trigger.setAttribute('aria-label',label.trim());
    const value=document.createElement('span');trigger.append(value,icon('arrow'));
    const menu=document.createElement('div');menu.className='select-menu';menu.id=select.id+'-menu';menu.setAttribute('role','listbox');menu.setAttribute('aria-label',label.trim());menu.hidden=true;
    trigger.setAttribute('aria-controls',menu.id);
    const options=[...select.options].map((option,index)=>{
      const button=document.createElement('button');button.type='button';button.className='select-option';button.id=select.id+'-option-'+index;button.setAttribute('role','option');button.textContent=option.textContent;button.disabled=option.disabled;
      button.addEventListener('click',()=>choose(index));menu.append(button);return button;
    });
    function sync(){value.textContent=tr(select.selectedOptions[0]?.textContent||'');options.forEach((button,i)=>{button.textContent=tr(select.options[i].textContent);button.setAttribute('aria-selected',String(i===select.selectedIndex));});trigger.setAttribute('aria-label',tr(label.trim()));menu.setAttribute('aria-label',tr(label.trim()));trigger.disabled=select.disabled;}
    function close(){menu.hidden=true;trigger.setAttribute('aria-expanded','false');}
    function open(){document.dispatchEvent(new Event('close-selects'));menu.hidden=false;trigger.setAttribute('aria-expanded','true');options[select.selectedIndex]?.focus();}
    function choose(index){select.selectedIndex=index;sync();close();trigger.focus();select.dispatchEvent(new Event('change',{bubbles:true}));}
    trigger.addEventListener('click',()=>menu.hidden?open():close());
    wrapper.addEventListener('keydown',event=>{
      const index=options.indexOf(document.activeElement);
      if(event.key==='Escape'){event.preventDefault();close();trigger.focus();}
      else if(event.key==='ArrowDown'||event.key==='ArrowUp'){event.preventDefault();if(menu.hidden)open();else options[(index+(event.key==='ArrowDown'?1:-1)+options.length)%options.length].focus();}
      else if(event.key==='Home'||event.key==='End'){if(!menu.hidden){event.preventDefault();options[event.key==='Home'?0:options.length-1].focus();}}
      else if(event.key==='Tab')close();
      else if(event.key.length===1&&!event.ctrlKey&&!event.altKey&&!menu.hidden){const match=options.find(b=>b.textContent.toLowerCase().startsWith(event.key.toLowerCase()));match?.focus();}
    });
    document.addEventListener('pointerdown',event=>{if(!wrapper.contains(event.target))close();});
    document.addEventListener('close-selects',close);
    const externalLabel=document.querySelector(`label[for="${select.id}"]`);if(externalLabel)externalLabel.htmlFor=trigger.id;
    select.addEventListener('change',sync);wrapper.append(trigger,menu);selectControls.push({sync});sync();
  }
}
setupSelects();
document.querySelectorAll('[data-page]').forEach(el=>el.addEventListener('click',()=>navigate(el.dataset.page)));
document.addEventListener('keydown',event=>{
 if(!currentState||!['win32','darwin','linux'].includes(currentState.platform)||event.defaultPrevented||event.repeat||event.isComposing||event.altKey||event.shiftKey||document.querySelector('dialog[open]')||event.target?.closest?.('input,textarea,select,[contenteditable=true]'))return;
 const modifier=currentState.platform==='darwin'?event.metaKey&&!event.ctrlKey:event.ctrlKey&&!event.metaKey;if(!modifier)return;
 const destination={'1':'home','2':'locations','3':'account','4':'settings','5':'logs',',':'settings'}[event.key];if(!destination)return;
 event.preventDefault();navigate(destination);document.querySelector('[data-page='+destination+']')?.focus({preventScroll:true});
});
for(const id of ['account-shortcut','home-account'])$(id).addEventListener('click',()=>navigate('account'));
for(const id of ['choose-location','choose-location-arrow'])$(id).addEventListener('click',()=>navigate('locations'));
$('choose-recommended-home').addEventListener('click',()=> $('recommended').click());
for(const item of document.querySelectorAll('[data-settings-jump]'))item.addEventListener('click',()=>{
 const section=document.getElementById(item.dataset.settingsJump);
 if(section)section.scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth',block:'start'});
});
$('ping-selected').addEventListener('click',action(async()=>{const selected=currentState.activeServer||currentState.servers.find(s=>s.id===currentState.settings.serverId);if(selected)await call('ping',selected.id);}));
$('connect').addEventListener('click',action(async()=>{if(currentState.cleanupPending){await call('disconnect');return;}if(currentState.platform==='android'&&currentState.vpnSecurity?.managed){await call('openVpnSettings');return;}if(currentState.connection==='disconnected')await window.flushSettings?.();if(!currentState.signedIn){navigate('account');return;}if(currentState.connection==='disconnected'&&!currentState.settings.proxyOnly&&currentState.settings.splitTunnelingEnabled!==false&&currentState.settings.splitMode==='include'&&!currentState.settings.excludedApps.length){toast('No apps selected. Choose at least one app in Settings > Split tunneling before connecting.');showSplitSettings();return;}await call(currentState.connection==='connected'?'disconnect':currentState.connection==='connecting'?'cancel':'connect');}));
$('theme-toggle').addEventListener('click',action(async()=>{const theme=document.body.classList.contains('light')?'dark':'light';await call('theme',theme);$('theme').value=theme;syncSelects();}));
let pingNoticeEpoch=0;
$('ping-servers').addEventListener('click',action(async()=>{const epoch=++pingNoticeEpoch,result=await call('ping');if(epoch===pingNoticeEpoch&&!result?.cancelled)toast('Location latency check complete.');}));
$('cancel-ping').addEventListener('click',action(async()=>{pingNoticeEpoch++;await call('cancelPing');toast('Latency check cancellation requested.');}));
$('source').addEventListener('click',action(()=>call('openLink','source')));
$('view-license').addEventListener('click',action(()=>call('openLink','license')));
$('create-firefox-account').addEventListener('click',action(()=>call('openLink','firefox-account')));
$('refresh-servers').addEventListener('click',action(async()=>{$('refresh-servers').disabled=true;try{await call('servers');toast('Locations updated.');}finally{$('refresh-servers').disabled=false;}}));
for(const button of document.querySelectorAll('[data-location-filter]'))button.addEventListener('click',()=>{locationFilter=button.dataset.locationFilter;renderServers();});
$('clear-recent-locations').addEventListener('click',action(()=>call('locationPreferences','clearRecent')));
$('preferred-countries').addEventListener('click',action(()=>{
 const preferred=currentState.settings.preferredCountries||[],countries=new Map();
 for(const server of currentState.servers)if(/^[A-Z]{2}$/.test(server.code))countries.set(server.code,locationCountry(server));
 for(const code of preferred)if(!countries.has(code))countries.set(code,tr('{country} (currently unavailable)',{country:countryName(code)}));
 const list=$('preferred-country-list');list.replaceChildren();
 for(const [code,name] of [...countries.entries()].sort((a,b)=>a[1].localeCompare(b[1],window.predatorI18n.locale))){const label=document.createElement('label'),check=document.createElement('input'),text=document.createElement('span');check.type='checkbox';check.value=code;check.checked=preferred.includes(code);text.textContent=name;label.append(check,text);list.append(label);}
 if(!countries.size)list.textContent=tr('Refresh locations to load the available countries.');
 $('preferred-countries-dialog').showModal();
}));
$('cancel-preferred-countries').addEventListener('click',()=>$('preferred-countries-dialog').close());
$('save-preferred-countries').addEventListener('click',action(async()=>{const values=[...$('preferred-country-list').querySelectorAll('input:checked')].map(e=>e.value);await call('locationPreferences','countries',values);$('preferred-countries-dialog').close();}));
$('server-search').addEventListener('input',renderServers);
$('server-sort').addEventListener('change',renderServers);
$('recommended').addEventListener('click',action(async()=>{await call('select','REC');navigate('home');}));
$('verify-exit').addEventListener('click',action(async()=>{if(exitChecking||currentState.connection!=='connected')return;const startedAt=currentState.startedAt;exitChecking=true;$('verify-exit').disabled=true;$('verify-exit').textContent=tr('Checking connection');try{const result=await call('exit');if(currentState?.connection!=='connected'||currentState.startedAt!==startedAt)throw Error('Connection changed while checking.');if(result?.scope!=='tunnel-https'||!Number.isSafeInteger(result.elapsedMs)||result.elapsedMs<0)throw Error('Tunnel HTTPS verification failed.');toast(tr('Tunnel HTTPS verified in {ms} ms. Exit: {ip}. Not a leak test.',{ms:result.elapsedMs,ip:result.ip}));}finally{exitChecking=false;$('verify-exit').disabled=currentState?.connection!=='connected';$('verify-exit').textContent=tr('Connection test');}}));
function configureVerification(method){
  needsCode=true;
  const isUnblock=method==='unblock-code',isTotp=method==='totp-2fa',isLink=method==='email';
  $('code-label').hidden=isLink;
  $('code').required=!isLink;$('code').disabled=isLink;$('code').value='';
  $('code').placeholder=isUnblock?'Unblock code from email':isTotp?'Code from authenticator app':'Code from email';
  $('code-instructions').textContent=isUnblock?tr('The account provider flagged this sign-in and emailed an unblock code. Enter that code to continue.'):isTotp?tr('Enter the current code from your authenticator app.'):isLink?tr('Open the confirmation link emailed by the provider, then return here.'):tr('Enter the verification code sent to your email.');
  $('verify-button').textContent=isLink?'I confirmed my email':tr('Verify and continue');
  render(currentState);
  if(!isLink)$('code').focus();
}
function signInMessage(error){
  const message=String(error?.message||'Sign-in failed. Try again.');
  if(/\bunknown account\b|\baccount not found\b/i.test(message))return 'The provider could not find this account. Check your email address and make sure you have an existing service account.';
  if(/\bincorrect password\b|\binvalid password\b/i.test(message))return 'The provider rejected the password. Check your existing account credentials and try again.';
  return message;
}
$('login-form').addEventListener('submit',action(async e=>{
  e.preventDefault();
  const email=$('email').value.trim(),password=$('password').value;
  $('password').value='';
  let result;try{result=await call('login',{email,password});}catch(error){throw Error(signInMessage(error));}
  if(result.needsCode){configureVerification(result.verificationMethod);return;}
  needsCode=false;addingAccount=false;render(await call('state'));
  toast('Your account is ready.');navigate(hasAccountManager()?'account':'home');
}));
$('code-form').addEventListener('submit',action(async e=>{
  e.preventDefault();
  const result=await call('verify',$('code').value);
  $('code').value='';
  if(result.needsCode){configureVerification(result.verificationMethod);return;}
  needsCode=false;addingAccount=false;render(await call('state'));
  toast('Your account is ready.');navigate(hasAccountManager()?'account':'home');
}));
$('captcha-form').addEventListener('submit',action(async e=>{
  e.preventDefault();
  await call('answerCaptcha',$('captcha-answer').value);
  $('captcha-answer').value='';
}));
$('cancel-captcha').addEventListener('click',action(async()=>{
  await call('cancelCaptcha');$('captcha-answer').value='';
}));
$('restart-login').addEventListener('click',action(async()=>{
  if(hasAccountManager())await call('cancelAccountLogin');
  needsCode=false;$('code').value='';render(currentState);
}));
$('logout').addEventListener('click',action(async()=>{await call('logout');needsCode=false;$('account-stats').textContent=tr('Refresh to view your account details and data allowance.');toast('Signed out.');}));
function accountInfo(data) {
  allowanceData={limit:data.quotaLimit!=null&&String(data.quotaLimit).trim()!==''?data.quotaLimit:data.maxBytes,remaining:data.quotaRemaining,reset:data.quotaReset??allowanceData?.reset,unlimited:data.limited_bandwidth===false};
  if(currentState)renderAllowance(currentState);
  const parts=[`Account ID: ${data.uid||'Not reported'}`,`Monthly allowance: ${data.maxBytes==null?'Not reported':bytes(data.maxBytes)}`,`Data remaining: ${!data.limited_bandwidth?'Unlimited':data.quotaRemaining==null?'Not reported':bytes(data.quotaRemaining)}`];
  $('account-stats').replaceChildren(...parts.map(text=>{const p=document.createElement('div');p.textContent=text;return p;}));
}
$('refresh-account').addEventListener('click',action(async()=>accountInfo(await call('account'))));
function readSettings(){
  if(!currentState)throw Error('Predator VPN is starting. Please try again shortly.');
  const settings={...currentState.settings};if(['win32','darwin','linux','android'].includes(currentState.platform))settings.transport=$('transport').value;
  settings.warpMode=$('warp-enabled').checked?'auto':'off';
  for(const key of ['theme','accentColor','bind','doh','customDns','edge'])settings[key]=$(key).value.trim();
  settings.httpProxyEnabled=$('httpProxyEnabled').checked;settings.httpProxyPort=Number($('httpProxyPort').value);
  settings.lanAccess=$('lanAccess').checked;for(const key of ['bypassDomains','bypassCidrs'])settings[key]=$(key).value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
  settings.ipPreference=$('ipPreference').value;
  settings.mtu=Number($('mtu').value);settings.socksPort=Number($('socksPort').value);for(const key of ['proxyOnly','splitTunnelingEnabled']){const control=$(key);if(control)settings[key]=control.checked;}
  settings.excludedApps=[...new Set($('excludedApps').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean))];
  settings.subscriptionsEnabled=$('subscriptionsEnabled').checked;
  if($('accountRecoveryEnabled'))settings.accountRecoveryEnabled=$('accountRecoveryEnabled').checked;
  settings.bootstrapSubUrls=readBootstrapSources();
  settings.upstream={enabled:$('upstreamEnabled').checked,type:$('upstreamType').value,host:$('upstreamHost').value.trim(),port:Number($('upstreamPort').value),username:$('upstreamUsername').value,password:$('upstreamPassword').value};
  settings.clearUpstreamPassword=$('clearUpstreamPassword').checked;
  return settings;
}
if(!window.desktopUI)$('settings-form').addEventListener('submit',action(async e=>{
  e.preventDefault();const settings=readSettings();
  await call('settings',settings);$('upstreamPassword').value='';$('clearUpstreamPassword').checked=false;toast('Preferences saved.');
}));
let prefSaving=false;
let lanPasswordSaving=false;
function renderLanProxy(s){const ready=s.settings.hasLanProxyPassword===true,disabled=s.cleanupPending||s.connection!=='disconnected'||s.busy||lanPasswordSaving||s.pinging||(s.pingingIds||[]).length>0;$('lan-proxy-password').disabled=disabled;$('save-lan-proxy-password').disabled=disabled;$('clear-lan-proxy-password').disabled=disabled||!ready;$('lan-proxy-password-status').textContent=ready?tr('LAN proxy password is saved securely.'):tr('No LAN proxy password is set. All interfaces cannot start until a password is set.');}
async function saveLanPassword(password){lanPasswordSaving=true;renderLanProxy(currentState);$('lan-proxy-password').value='';try{await call('setLanProxyPassword',password);render(await call('state'));toast(password?'LAN proxy password saved.':'LAN proxy password removed.');}finally{lanPasswordSaving=false;renderLanProxy(currentState);}}
$('save-lan-proxy-password').addEventListener('click',action(async()=>{const password=$('lan-proxy-password').value,n=new TextEncoder().encode(password).length;if(n<12||n>255||/[\u0000-\u001f\u007f]/.test(password))throw Error('Use 12 to 255 UTF-8 bytes without control characters.');await saveLanPassword(password);}));
$('clear-lan-proxy-password').addEventListener('click',action(()=>saveLanPassword('')));
let upstreamTesting=false;
$('test-upstream').addEventListener('click',action(async()=>{if(upstreamTesting)return;upstreamTesting=true;$('test-upstream').disabled=true;$('upstream-test-result').textContent=tr('Checking upstream proxy and TLS...');try{await window.flushSettings?.();const result=await call('testUpstream');$('upstream-test-result').textContent=result.ok?tr('Proxy CONNECT and verified HTTP/2 TLS succeeded in {ms} ms. This is not a full VPN connection test.',{ms:result.ms}):result.phase==='proxy'?tr('Proxy connection failed or CONNECT was rejected. Check host, port and credentials.'):tr('Proxy connected, but TLS verification or HTTP/2 negotiation failed.');if(!result.ok&&result.reason==='timeout')$('upstream-test-result').textContent+=' Timed out.';}catch(e){$('upstream-test-result').textContent=e.message;}finally{upstreamTesting=false;$('test-upstream').disabled=currentState.busy||currentState.connection!=='disconnected';}}));
let pendingConnectionMode=null;
function currentConnectionMode(s){if(s.proxyOnly)return 'proxy';if(s.splitTunnelingEnabled===false)return 'all';return s.splitMode==='include'?'selected':(s.excludedApps?.length||s.bypassDomains?.length||s.bypassCidrs?.length)?'exclude':'all';}
function renderConnectionMode(s){const labels={all:'ALL APPS',selected:'SELECTED APPS',exclude:'APP EXCLUSIONS',proxy:'PROXY ONLY'};$('mode-label').textContent=tr(labels[currentConnectionMode(s.settings)]);$('mode-label').disabled=!!s.cleanupPending||s.connection!=='disconnected'||s.busy||s.pinging||(s.pingingIds||[]).length>0;}
function previewConnectionMode(){for(const b of document.querySelectorAll('[data-connection-mode]'))b.setAttribute('aria-pressed',String(b.dataset.connectionMode===pendingConnectionMode));const count=currentState.settings.excludedApps.length;$('connection-mode-note').textContent=pendingConnectionMode==='selected'?tr('Only {count} saved app(s) will use the VPN. {note}',{count,note:tr(!count?'Choose apps in Settings before connecting.':'Review your saved list before connecting.')}):pendingConnectionMode==='exclude'?tr('{count} saved app(s) and any configured destination exceptions will bypass the VPN. Review the lists before connecting.',{count}):pendingConnectionMode==='proxy'?tr('Apps not configured to use the proxy remain outside the VPN.'):tr('App split tunneling is disabled. Local network and engine control traffic follow their existing rules.');}
$('mode-label').addEventListener('click',action(async()=>{await window.flushSettings?.();pendingConnectionMode=currentConnectionMode(currentState.settings);previewConnectionMode();$('connection-mode-dialog').showModal();}));
for(const b of document.querySelectorAll('[data-connection-mode]'))b.addEventListener('click',()=>{pendingConnectionMode=b.dataset.connectionMode;previewConnectionMode();});
$('connection-mode-close').addEventListener('click',()=>$('connection-mode-dialog').close());
$('connection-mode-apply').addEventListener('click',action(async()=>{const mode=pendingConnectionMode;$('connection-mode-apply').disabled=true;try{await call('connectionMode',mode);const s=await call('state');fillSettings(s.settings);if($('split-mode'))$('split-mode').value=s.settings.splitMode||'exclude';render(s);syncSelects();$('connection-mode-dialog').close();if(mode==='selected'||mode==='exclude')showSplitSettings();else toast('Connection mode updated.');}finally{$('connection-mode-apply').disabled=false;}}));
let languageSaving=false;
$("interface-language").addEventListener("change",action(async()=>{if(languageSaving)return;const value=$("interface-language").value;languageSaving=true;try{await window.flushSettings?.();await call("appPreference","language",value);render(await call("state"));}finally{languageSaving=false;$("interface-language").value=window.predatorI18n.locale;$("interface-language").disabled=false;syncSelects();}}));
let quickSaving=false;
function renderQuickSettings(s){const desktop=["win32","darwin","linux"].includes(s.platform);document.body.classList.toggle("compact-desktop",desktop&&s.settings.compactDesktop===true);const locked=quickSaving||s.cleanupPending||s.connection!=="disconnected"||s.busy||s.pinging||(s.pingingIds||[]).length>0||s.vpnSecurity?.managed; $("quick-transport").value=s.settings.transport||"auto";$("quick-theme").value=s.settings.theme||"system";$("quick-transport").disabled=!!locked;$("quick-mode").disabled=!!locked;$("quick-theme").disabled=quickSaving;$("quick-close").disabled=quickSaving;$("quick-full").disabled=quickSaving;$("quick-settings-note").textContent=locked?tr("Disconnect and finish current operations to change connection options."):tr("Connection changes apply to your next connection.");syncSelects();}
$("quick-settings").addEventListener("click",action(async()=>{if(document.querySelector("dialog[open]"))return;await window.flushSettings?.();if(document.querySelector("dialog[open]"))return;$("quick-settings-dialog").showModal();renderQuickSettings(currentState);}));
$("quick-close").addEventListener("click",()=>$("quick-settings-dialog").close());
$("quick-settings-dialog").addEventListener("cancel",e=>{if(quickSaving)e.preventDefault();});
$("quick-full").addEventListener("click",()=>{$("quick-settings-dialog").close();navigate("settings");});
$("quick-mode").addEventListener("click",()=>{$("quick-settings-dialog").close();$("mode-label").click();});
for(const [id,key,channel] of [["quick-transport","transport","quickTransport"],["quick-theme","theme","theme"]])$(id).addEventListener("change",action(async()=>{if(quickSaving)return;const value=$(id).value;quickSaving=true;renderQuickSettings(currentState);try{await window.flushSettings?.();await call(channel,value);const s=await call("state");$(key).value=s.settings[key];render(s);}finally{quickSaving=false;renderQuickSettings(currentState);}}));
function renderAppPreferences(s){
 const p=s.appPreferences||s.settings,desktop=['win32','darwin','linux'].includes(s.platform);$('desktop-preferences').hidden=!desktop;
 for(const field of document.querySelectorAll('[data-app-preference]')){field.checked=field.id==='closeBehavior'?p.closeBehavior!=='quit':field.id==='automaticUpdates'?p.automaticUpdates!==false:field.id==='launchAtStartup'&&p.actualLaunch!==null&&p.actualLaunch!==undefined?p.actualLaunch:p[field.id]===true;field.disabled=prefSaving||(field.id==='launchAtStartup'&&p.launchSupported!==true)||(field.id==='startMinimized'&&p.minimizedSupported!==true);}
 $('startup-support').textContent=p.launchSupported?tr('Launch the installed app when you sign in to your computer.'):tr('Unavailable in this build or on this platform.');
}
for(const field of document.querySelectorAll('[data-app-preference]'))field.addEventListener('change',action(async event=>{event.stopPropagation();const value=field.id==='closeBehavior'?(field.checked?'tray':'quit'):field.checked;prefSaving=true;try{await call('appPreference',field.id,value);render(await call('state'));}finally{prefSaving=false;renderAppPreferences(currentState);}}));
let backupMode='export',backupWorking=false;
function renderBackupControls(s){const supported=['win32','darwin','linux','android'].includes(s.platform);$('settings-backup').hidden=!supported;$('backup-settings-jump').hidden=!supported;for(const id of ['export-backup','restore-backup'])$(id).disabled=backupWorking||s.cleanupPending||s.vpnSecurity?.managed||s.busy||s.connection!=='disconnected'||s.pinging||(s.pingingIds||[]).length>0;}
function openBackup(mode){backupMode=mode;const exporting=mode==='export';$('backup-title').textContent=exporting?tr('Create encrypted backup'):tr('Restore encrypted backup');$('backup-description').textContent=exporting?tr('Choose a strong passphrase. Without it the backup cannot be recovered.'):tr('Enter the passphrase used when the backup was created. You will review the restore before changes are applied.');$('backup-confirm-label').hidden=!exporting;$('backup-confirm').hidden=!exporting;$('backup-accounts-label').hidden=!exporting;$('backup-password').value='';$('backup-confirm').value='';$('backup-status').textContent='';$('backup-accounts').checked=true;$('backup-dialog').showModal();$('backup-password').focus();}
$('export-backup').addEventListener('click',action(()=>openBackup('export')));$('restore-backup').addEventListener('click',action(()=>openBackup('restore')));
function clearBackupPassword(){$('backup-password').value='';$('backup-confirm').value='';}
$('backup-close').addEventListener('click',()=>{if(!backupWorking){clearBackupPassword();$('backup-dialog').close();}});$('backup-dialog').addEventListener('cancel',e=>{if(backupWorking)e.preventDefault();else clearBackupPassword();});$('backup-dialog').addEventListener('close',clearBackupPassword);
$('backup-apply').addEventListener('click',action(async()=>{if(backupWorking)return;const password=$('backup-password').value;if(password.length<12||new TextEncoder().encode(password).length>1024){$('backup-status').textContent=tr('Use at least 12 characters (maximum 1024 bytes).');return;}if(backupMode==='export'&&password!==$('backup-confirm').value){$('backup-status').textContent=tr('Passphrases do not match.');return;}const include=$('backup-accounts').checked;$('backup-password').value='';$('backup-confirm').value='';backupWorking=true;for(const id of ['backup-apply','backup-close','backup-password','backup-confirm','backup-accounts'])$(id).disabled=true;$('backup-status').textContent=tr('Working with the encrypted backup...');try{await window.flushSettings?.();const result=backupMode==='export'?await call('exportBackup',password,include):await call('restoreBackup',password);if(!result?.cancelled){const s=await call('state');if(backupMode==='restore'){fillSettings(s.settings);$('server-sort').value=s.settings.locationSort;syncSelects();}render(s);toast(backupMode==='export'?tr('Encrypted backup saved.'):tr('Backup restored. {count} account addresses added.',{count:result.added}));}$('backup-dialog').close();}catch(error){$('backup-status').textContent=error.message;}finally{backupWorking=false;for(const id of ['backup-apply','backup-close','backup-password','backup-confirm','backup-accounts'])$(id).disabled=false;renderBackupControls(currentState);}}));
function filterSettings(){
 const query=$('settings-search').value.trim().toLowerCase(),terms=query.split(/\s+/).filter(Boolean);let count=0;
 for(const card of document.querySelectorAll('#settings .settings-card')){
  const text=[card.textContent,...[...card.querySelectorAll('[aria-label],[placeholder]')].map(e=>[e.getAttribute('aria-label'),e.getAttribute('placeholder')].filter(Boolean).join(' '))].join(' ').toLowerCase();
  const match=terms.every(term=>text.includes(term));card.classList.toggle('settings-filtered-out',!match);if(match)count++;
 }
 for(const item of document.querySelectorAll('[data-settings-jump]'))item.classList.toggle('settings-filtered-out',!!$(item.dataset.settingsJump)?.classList.contains('settings-filtered-out'));
 $('clear-settings-search').hidden=!query;$('settings-search-results').hidden=!query;$('settings-search-results').textContent=count?(window.predatorI18n.locale==='en'?count+' matching '+(count===1?'section':'sections'):tr('{count} matching sections',{count})):tr('No matching settings. Try a different search.');
}
$('settings-search').addEventListener('input',filterSettings);
$('clear-settings-search').addEventListener('click',()=>{$('settings-search').value='';filterSettings();$('settings-search').focus();});
let appListMode='export';
function previewAppList(){
 if(appListMode!=='import')return null;
 try{const incoming=window.appListTransfer.decodeApps($('app-list-data').value,currentState.platform);const result=window.appListTransfer.mergeApps(currentState.settings.excludedApps,incoming,currentState.platform,$('app-list-mode').value);if(currentState.settings.splitTunnelingEnabled!==false&&currentState.settings.splitMode==='include'&&!result.length)throw Error('Selected-app mode needs at least one app.');$('app-list-preview').textContent=tr('{count} apps after import. Routing mode and other settings stay unchanged.',{count:result.length});$('app-list-apply').disabled=false;return result;}catch(error){$('app-list-preview').textContent=$('app-list-data').value.trim()?error.message:tr('Paste an exported app list.');$('app-list-apply').disabled=true;return null;}
}
async function openAppList(mode){
 await window.flushSettings?.();appListMode=mode;const exporting=mode==='export';
 $('app-list-title').textContent=exporting?tr('Export app list'):tr('Import app list');$('app-list-description').textContent=exporting?tr('Copy this text into a file or transfer it privately to another device with the same OS. App names may reveal which software you use.'):tr('Paste an app list exported from Predator VPN on the same operating system. Review the count before applying.');
 $('app-list-data').readOnly=exporting;$('app-list-data').value=exporting?window.appListTransfer.encodeApps(currentState.settings.excludedApps,currentState.platform):'';
 $('app-list-mode-field').hidden=exporting;$('app-list-mode').value='merge';$('app-list-apply').hidden=exporting;$('app-list-select').hidden=!exporting;$('app-list-preview').textContent='';$('app-list-dialog').showModal();if(!exporting)previewAppList();
}
$('export-app-list').addEventListener('click',action(()=>openAppList('export')));
$('import-app-list').addEventListener('click',action(()=>openAppList('import')));
$('app-list-data').addEventListener('input',previewAppList);$('app-list-mode').addEventListener('change',previewAppList);
$('app-list-select').addEventListener('click',()=>{$('app-list-data').focus();$('app-list-data').select();});
$('app-list-close').addEventListener('click',()=>$('app-list-dialog').close());
$('app-list-dialog').addEventListener('close',()=>{$('app-list-data').value='';});
$('app-list-apply').addEventListener('click',action(async()=>{if(currentState.connection!=='disconnected'||currentState.busy)throw Error('Disconnect before importing apps.');const result=previewAppList();if(!result)return;$('app-list-apply').disabled=true;try{await window.flushSettings?.();const updated=await call('splitApps',result);$('excludedApps').value=updated.join('\n');render(await call('state'));$('app-list-dialog').close();toast('App list imported.');}finally{$('app-list-apply').disabled=false;}}));
const speedHistory=new window.trafficHistory.SpeedHistory();
function renderSpeedHistory(s,now){
 if(!speedHistory.observe(s,now))return;
 const chart=$('speed-history-chart'),samples=speedHistory.samples;chart.replaceChildren();const latest=samples[samples.length-1];
 $('speed-history-note').textContent=latest?tr('Download {down}/s ',{down:bytes(latest.down)})+'| '+tr('Upload {up}/s',{up:bytes(latest.up)}):s.connection==='connected'?'Collecting transfer samples...':tr('Connect to view measured transfer rates.');
 if(!latest)return;
 $('download-speed').textContent=bytes(latest.down)+'/s';$('upload-speed').textContent=bytes(latest.up)+'/s';
 const peak=Math.max(1,...samples.flatMap(x=>[x.up,x.down]));
 for(const sample of samples){const bar=document.createElement('span'),down=document.createElement('i'),up=document.createElement('i');bar.className='speed-sample';down.style.height=(100*sample.down/peak)+'%';up.style.height=(100*sample.up/peak)+'%';bar.append(down,up);chart.append(bar);}
}
let historyDays=7,historyRenderKey='';
function renderTrafficHistory(s){
 const total=s?.totalTraffic;$('usage-history').hidden=!total?.historySince;if(!total?.historySince)return;
 const summary=window.trafficHistory.periodSummary(total.history,historyDays),key=JSON.stringify([summary,historyDays,total.historySince]);if(key===historyRenderKey)return;historyRenderKey=key;
 for(const button of document.querySelectorAll('[data-history-days]'))button.setAttribute('aria-pressed',String(Number(button.dataset.historyDays)===historyDays));
 $('history-summary').textContent=window.predatorI18n.locale==='en'?'Downloaded '+bytes(summary.down)+' | Uploaded '+bytes(summary.up):tr('Downloaded {down} / Uploaded {up}',{down:bytes(summary.down),up:bytes(summary.up)});
 const peak=Math.max(1,...summary.days.map(d=>d.up+d.down)),chart=$('history-chart');chart.replaceChildren();
 chart.setAttribute('aria-label',summary.days.map(d=>d.date+': '+(d.recorded?bytes(d.up+d.down):'not recorded')).join('; '));
 for(const d of summary.days){const column=document.createElement('div'),bar=document.createElement('div'),down=document.createElement('span'),up=document.createElement('span'),label=document.createElement('small');column.className='history-column';bar.className='history-bar';down.className='history-down';up.className='history-up';bar.style.height=(100*(d.up+d.down)/peak)+'%';down.style.flex=String(d.down);up.style.flex=String(d.up);bar.append(down,up);column.title=d.date+' UTC: '+(d.recorded?'Downloaded '+bytes(d.down)+', uploaded '+bytes(d.up):tr('Not recorded'));label.textContent=historyDays===30?'':d.date.slice(5);column.append(bar,label);chart.append(column);}
 $('history-note').textContent=tr('UTC days. History started {date}. Missing days are not recorded; prior total traffic is preserved.',{date:new Date(total.historySince).toLocaleDateString()});
}
for(const button of document.querySelectorAll('[data-history-days]'))button.addEventListener('click',()=>{historyDays=Number(button.dataset.historyDays);if(currentState)renderTrafficHistory(currentState);});
$('view-all-activity').addEventListener('click',()=>navigate('logs'));
$('log-filter').addEventListener('change',renderLogs);
$('log-search').addEventListener('input',renderLogs);
$('reset-mtu').addEventListener('click',action(()=>{if(currentState.connection!=='disconnected')throw Error('Disconnect before changing the tunnel MTU.');$('mtu').value='1500';$('mtu').dispatchEvent(new Event('change',{bubbles:true}));}));

$('clear-logs').addEventListener('click',action(()=>call('clearLogs')));
$('export-logs').addEventListener('click',action(()=>call('exportLogs')));
setupAccountManager();
window.fox.onState(render);
document.querySelector('main').inert=true;
$('connect').disabled=true;
async function initializeState(){
  for(let attempt=0;attempt<3&&!currentState;attempt++){
    try{const snapshot=await call('state');if(!currentState)render(snapshot);}catch{}
    if(!currentState&&attempt<2)await new Promise(resolve=>setTimeout(resolve,300*(attempt+1)));
  }
  if(!currentState)toast('Predator VPN could not initialize. Restart the application.');
}
void initializeState();
