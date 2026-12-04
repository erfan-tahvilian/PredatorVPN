// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
const {app,BrowserWindow,ipcMain,safeStorage,nativeTheme,dialog,Tray,Menu,shell,screen,powerMonitor,Notification}=require('electron');
const {nativeImage}=require('electron');
const {net:electronNet}=require('electron');
const fs=require('node:fs');
const path=require('node:path');
const dns=require('node:dns').promises;
const net=require('node:net');
const {spawn,execFile}=require('node:child_process');
const {Store}=require('./lib/store.cjs');
const {TrafficLedger}=require('./lib/traffic.cjs');
const {AccountCoordinator,knownEmpty,quotaFromPass}=require('./lib/accounts.cjs');
const {Control,Guardian}=require('./lib/control.cjs');
const {profileMigration,verifyMigratedProfile,NEW_DIR}=require('./lib/profile-migration.cjs');
// Chromium uses the operating system's network/proxy stack consistently for
// account verification, sign-in and token renewal. Do not mix it with Node fetch.
const {session}=require('electron');
const {createAccountTransport}=require('./lib/account-transport.cjs');
const {oauthTokenFromPage}=require('./lib/oauth-page.cjs');
const {prepareFxARecovery}=require('./lib/fxa-account-recovery.cjs');
let authSessionSequence=0,captchaPrompt=null;
function makeControl({interactive=false}={}){
  const createTransport=()=>createAccountTransport({
    createSession:()=>session.fromPartition('predator-auth-'+(++authSessionSequence)),
    systemFetch:(...args)=>electronNet.fetch(...args),
    guardianDirectFetch:process.platform==='win32'?(...args)=>fetch(...args):null,
    fxaProxyMode:process.platform==='win32'?'system':'direct'
  });
  const transport=createTransport();
  const control=new Control({
    transport,
    createTransport,
    captchaSolver:interactive?image=>captchaPrompt.ask(image):null,
  });
  // /oauth/token is Fastly-blocked for session.fetch even after challenge; page context works.
  control.oauthTokenFromPage=(args)=>oauthTokenFromPage(transport.session,args);
  control.accountRecoveryEnabled=store?.settings?.accountRecoveryEnabled===true&&store?.settings?.subscriptionsEnabled===true;
  control.prepareAccountRecovery=async()=>{
    if(!control.accountRecoveryEnabled)return;
    if(control.recoveryCancelled)throw Error('Account sign-in was cancelled.');
    const route=await prepareFxARecovery({transport,options:bootstrapOptions()});
    if(control.recoveryCancelled){await route.stop?.();return;}
    control.accountRoute=route;
  };
  control.stopAccountRecovery=async()=>{control.recoveryCancelled=true;const route=control.accountRoute;control.accountRoute=null;await route?.stop?.();};
  return control;
}
const {Auth}=require('./lib/auth.cjs');
const {CaptchaPrompt}=require('./lib/captcha-prompt.cjs');
const APP_VERSION=require('../package.json').version;
// Adopt the new product name for all new Electron profile directories.
// Preserve explicit test/CLI overrides and migrate the legacy profile atomically
// before Chromium can write to either location. No accounts are decrypted here.
const configuredUserData=app.getPath('userData');
const appDataRoot=app.getPath('appData');
const standardProfile=path.resolve(configuredUserData)===path.resolve(path.join(appDataRoot,app.getName()));
let profileMove=null;
if(standardProfile)profileMove=profileMigration(appDataRoot);
app.setName('Predator VPN');
if(standardProfile)app.setPath('userData',path.join(appDataRoot,NEW_DIR));
const {Updates,verifyUpdateFile}=require('./lib/updates.cjs');
const {updateTarget}=require('./lib/update-target.cjs');
const {ReleaseNotes}=require('./lib/release-notes.cjs');
const {Tunnel,waitFor}=require('./lib/tunnel.cjs');
let connectionAbort=null;
const {ConnectionHealth,networkFingerprint}=require('./lib/connection-health.cjs');
const {ConnectionCheck}=require('./lib/connection-check.cjs');
let manualCheck=null;
const {preferences,startupSupported,startupPlan,closeAction,trayStatus}=require('./lib/app-preferences.cjs');
let startupPending=false,loginItemCache=null,loginItemCheckedAt=0;
function loginOptions(openAtLogin){return {openAtLogin,...(process.platform==='win32'?{path:process.execPath,args:[]}: {})};}
function actualLoginItem(force=false){if(!standardProfile||!startupSupported(process.platform,app.isPackaged))return null;if(!force&&Date.now()-loginItemCheckedAt<5000)return loginItemCache;loginItemCheckedAt=Date.now();try{loginItemCache=app.getLoginItemSettings(loginOptions(false)).openAtLogin===true;}catch{loginItemCache=null;}return loginItemCache;}
function appPreferences(){return {...preferences(store.settings),launchSupported:standardProfile&&startupSupported(process.platform,app.isPackaged),actualLaunch:actualLoginItem(),minimizedSupported:process.platform==='win32'&&app.isPackaged&&standardProfile};}
function tryAutoConnect(){if(!startupPending||quitting||!backendReady||busy||cleanupPending||connection!=='disconnected'||pinging||pingingIds.size||!electronNet.isOnline())return;startupPending=false;if(!store.auth||store.loadError)return;busy=true;emit();void connect().catch(()=>log('warn','Automatic connection could not complete. Connect manually to retry.')).finally(()=>{busy=false;emit();});}
const {normalizeApps}=require('./ui/app-list-transfer.js');
const {setConnectionMode}=require('./lib/connection-mode.cjs');
const {testUpstream}=require('./lib/upstream-test.cjs');
const {validLanPassword,requireLanPassword}=require('./lib/lan-proxy-auth.cjs');
const {locationPreferences,changeLocationPreferences,recordLocation,expectedCountry}=require('./lib/locations.cjs');
const {diagnosticReport}=require('./lib/diagnostics.cjs');
const {makeBackup,encryptBackup,decryptBackup,readBackupFile,writeBackupFile,applyBackup}=require('./lib/secure-backup.cjs');
const {AdaptiveTunnel}=require('./lib/h3-tunnel.cjs');
const {BundledWarp,verifyPreparedEngine}=require('./lib/bundled-warp.cjs');
const {mayTryWarp,ownedSettings}=require('./lib/warp-route.cjs');
let warpEngine=null,warpAvailability=null;
function bundledWarpAvailable(){
 if(warpAvailability!==null)return warpAvailability;
 try{verifyPreparedEngine(path.join(engineDir(),'warp'),undefined,true);warpAvailability=true;}catch{warpAvailability=false;}
 return warpAvailability;
}
const {PassRenewer}=require('./lib/pass-renewal.cjs');
const {ProxyPassRecovery}=require('./lib/proxy-pass-recovery.cjs');
const {WindowsEngine}=require('./lib/windows-engine.cjs');
const {GuardedConnectionController}=require('./lib/guarded-connection-controller.cjs');
const {createQualifiedWindowsRuntime}=require('./lib/qualified-windows-guard.cjs');
const {compatible:guardCompatible}=require('./lib/kill-switch-policy.cjs');
let desktopGuard=null,guardInitFailed=false,guardVerification=null,guardProvisionRuntime=null;
function guardEngaged(){return !!desktopGuard&&(desktopGuard.engaged()||!!desktopGuard.flight);}
function desktopGuardState(){
 const native=desktopGuard?.snapshot();
 return {nativeGuard:native?.state||(guardInitFailed?'uncertain':guardProvisionRuntime?'off':'unavailable'),available:!!desktopGuard||!!guardProvisionRuntime,recoveryAvailable:!!desktopGuard||guardInitFailed,
  mode:store?.settings?.killSwitchMode||'off',active:native?.active===true,
  retainedMode:native?.mode||'off',compatible:guardCompatible(store?.settings),cleanupPending:cleanupPending||native?.tunnelShutdownPending===true};
}
async function initializeDesktopGuard(){
 if(process.platform!=='win32'||!app.isPackaged||!standardProfile)return;
 try{
  const runtime=createQualifiedWindowsRuntime({directory:engineDir(),appDirectory:path.dirname(app.getPath('exe')),
   startTunnel:startGuardedTransport,stopTunnel:stopGuardedTransport,changed:native=>{emit();if(connection==='connected'&&desktopGuard&&native.state==='uncertain')queueMicrotask(()=>{if(connection==='connected'&&desktopGuard?.snapshot().state==='uncertain')void fail(Error('Native firewall protection no longer verified.'));});}});
  if(!runtime)return;
  try{await runtime.open({allowUncertain:true});}catch(error){
   // A missing service must not be interpreted as absence of retained rules.
   // The independently pinned native helper proves an empty machine state.
   await runtime.checkUnprovisioned();guardProvisionRuntime=runtime;guardInitFailed=false;return;
  }
  attachDesktopGuard(runtime);
 }catch{guardInitFailed=true;log('warn','Native firewall initialization failed; connection requires recovery.');}
}
function attachDesktopGuard(runtime){
 desktopGuard=new GuardedConnectionController({runtime,reconnectStore:{load:()=>store.guardReconnect,save:value=>store.setGuardReconnect(value),clear:()=>{if(store.guardReconnect!==null)store.setGuardReconnect(null);}}});
 guardProvisionRuntime=null;guardInitFailed=false;
}
async function provisionDesktopGuard(){
 const runtime=guardProvisionRuntime;if(!runtime)throw Error('Native guard provisioning is unavailable.');
 guardProvisionRuntime=null;guardInitFailed=true;
 await runtime.checkUnprovisioned();await runtime.provision();await runtime.open({allowUncertain:true});
 attachDesktopGuard(runtime);
 if(desktopGuard.snapshot().state!=='off')throw Error('Native firewall requires recovery.');
}
async function removeDesktopGuardService(){
 const controller=desktopGuard;if(!controller)throw Error('Native guard service unavailable.');
 await controller.disable();
 const runtime=controller.runtime;
 await controller.close();desktopGuard=null;guardInitFailed=true;
 await runtime.unprovision();
 // The service removal and empty ownership must be independently confirmed.
 await runtime.checkUnprovisioned();
 guardProvisionRuntime=runtime;guardInitFailed=false;
}
async function verifyDesktopGuard(){
 if(!desktopGuard||guardVerification||connection!=='connected'||!guardEngaged())return;
 const epoch=generation;
 const flight=desktopGuard.verify();guardVerification=flight;
 try{
  const checked=await flight;
  if(generation===epoch&&connection==='connected'&&(checked.state!=='armed'||!checked.active))await fail(Error('Native firewall protection no longer verified.'));
 }catch{if(generation===epoch&&connection==='connected')await fail(Error('Native firewall protection no longer verified.'));}
 finally{if(guardVerification===flight)guardVerification=null;}
}
function makeTunnel(settings,log,onFatal,internal){return new AdaptiveTunnel(settings,log,onFatal,path.join(engineDir(),process.platform==='win32'?'fox-h3.exe':'fox-h3'),internal);}
const {measure,measureAll,prepareLatencyPass}=require('./lib/latency.cjs');
const {engineConfig}=require('./lib/settings.cjs');
const {MacEngine,networkDns:macNetworkDns}=require('./lib/mac-engine.cjs');
const {LinuxEngine,networkDns:linuxNetworkDns}=require('./lib/linux-engine.cjs');
const {ApplicationCatalog}=require('./lib/applications.cjs');
const {TrayPopup,bindTrayActions,bindLinuxTray}=require('./tray.cjs');
const applications=new ApplicationCatalog(app);
const mac=process.platform==='darwin',linux=process.platform==='linux';
const osName=mac?'macOS':linux?'Linux':'Windows';
const multiAccount=true;
let accountCoordinator,traffic,loginGuardian,loginAccountId,switchingAccount=false,trafficSaveWarning=false;const accountGuardians=new Map();
function createGuardian(http,auth){
  const g=new Guardian(http,auth);
  g.getBootstrapOptions=()=>bootstrapOptions(g);
  return g;
}
function accountGuardian(id){
  if(!accountGuardians.has(id)){
    const http=makeControl();
    accountGuardians.set(id,createGuardian(http,new Auth(http,store.accountStore(id))));
  }
  return accountGuardians.get(id);
}
function syncGuardian(){if(multiAccount&&store.activeAccountId)guardian=accountGuardian(store.activeAccountId);}
function observeTraffic(){if(multiAccount&&traffic&&tunnel)traffic.observe(tunnel.up,tunnel.down);}
async function refreshAccount(id){const data=await accountCoordinator.refresh(id);if(store.activeAccountId===id)quota=store.activeAccount?.quota||null;emit();return data;}
function bootstrapOptions(g){
  if(!store.settings.subscriptionsEnabled)return null;
  return {
    log,
    enginePath:path.join(engineDir(),process.platform==="win32"?"sing-box.exe":"sing-box"),
    engineCwd:engineDir(),
    subUrls:store.settings.bootstrapSubUrls,
    localPaths:[
      path.join(app.getAppPath(),"assets","bootstrap-nodes.txt"),
      path.join(__dirname,"..","assets","bootstrap-nodes.txt"),
      path.join(engineDir(),"..","assets","bootstrap-nodes.txt")
    ],
    applyUpstream:async upstream=>{
      const setProxy=g?.http?.transport?.setBootstrapProxy;
      if(typeof setProxy!=="function")throw Error("Guardian account proxy is unavailable");
      if(!upstream?.enabled)throw Error("Bootstrap returned no upstream");
      await setProxy("socks5://"+upstream.host+":"+upstream.port);
    },
    clearUpstream:async()=>{
      const setProxy=g?.http?.transport?.setBootstrapProxy;
      if(typeof setProxy==="function")await setProxy(null);
    }
  };
}
// All Guardian API calls, including this pass, handle HTTP 451 in Guardian.request.
function obtainBootstrapPass(targetGuardian,signal){return (targetGuardian||guardian).pass(true,signal);}
function beginLogin(){loginAccountId=null;const http=makeControl({interactive:true}),sink={auth:null,setAuth(auth){if(!auth)return;loginAccountId=store.addAccount(auth,connection==='disconnected');this.auth=auth;}};loginGuardian=createGuardian(http,new Auth(http,sink));return loginGuardian.auth;}
function completeLogin(result){if(loginAccountId){void loginGuardian?.http?.stopAccountRecovery?.().catch(()=>{});syncGuardian();if(connection==='disconnected')quota=store.activeAccount?.quota||null;const id=loginAccountId;loginGuardian=null;loginAccountId=null;if(store.activeAccountId!==id)void refreshAccount(id).catch(()=>{});}return result;}
let macEngine,connectionHealth,disconnectFlight,cleanupPending=false,disconnectIntent;
let healthStatus={state:'unknown',checkedAt:null};
function stopHealth(){manualCheck?.cancel();connectionHealth?.stop();connectionHealth=null;healthStatus={state:'unknown',checkedAt:null};}
function startHealth(active,epoch,expected){
  stopHealth();
  const monitor=new ConnectionHealth({
    online:()=>electronNet.isOnline(),
    probe:()=>active.exit(expected,{retryAuth:false,signal:AbortSignal.timeout(20000)}),
    retire:()=>active.active&&active.retireSession(),
    changed:status=>{if(connectionHealth===monitor&&generation===epoch&&tunnel===active&&connection==='connected'){healthStatus=status;emit();}},
    log:(level,message)=>{if(connectionHealth===monitor&&generation===epoch)log(level,message);}
  });
  connectionHealth=monitor;monitor.start();
}
let window,tray,trayPopup,refreshLinuxTray,store,guardian,tunnel,pendingTunnel,engine,passRenewer,recoveryController,busy=false,quitting=false,generation=0,backendReady=false;
let latencies={},pinging=false,pingCancellation=null;const pingingIds=new Set();
let servers=[],logs=[],connection='disconnected',startedAt=null,exit=null,quota=null,lastError=null;
const icon=path.join(__dirname,linux?'../assets/linux-icon.png':mac?'../assets/logo-light.png':'../assets/icon.ico');
function log(level,message) {
  // Do not write service responses, tokens, credentials or destination traffic to logs.
  const entry={time:new Date().toISOString(),level,message:String(message).slice(0,1000)};
  logs.push(entry);if(logs.length>1000)logs.shift();emit();
}
function state() {observeTraffic();return {...(multiAccount?{accounts:store.publicAccounts(),activeAccountId:store.activeAccountId,accountPreferences:store.accountPreferences,totalTraffic:traffic?.snapshot(),sessionDuration:traffic?.session.duration||0}:{}),version:APP_VERSION,platform:process.platform,appPreferences:appPreferences(),cleanupPending,desktopSecurity:desktopGuardState(),warpAvailable:bundledWarpAvailable(),warpActive:connection==='connected'&&tunnel?.viaBundledWarp===true&&warpEngine?.ready===true,health:healthStatus,udp:connection==='connected'?tunnel?.udpAssociations.snapshot():null,settings:store.publicSettings(),signedIn:!!store.auth,email:store.auth?.email || '',servers,latencies,pinging,pingCancelling:!!pingCancellation?.signal.aborted,pingingIds:[...pingingIds],activeServer:connection==='connected'?tunnel?.candidate:null,logs,connection,startedAt,exit,quota,protocol:connection==='connected'?(tunnel?.protocol||'h2'):null,lastError,up:multiAccount?traffic?.session.up||0:tunnel?.up||0,down:multiAccount?traffic?.session.down||0:tunnel?.down||0,systemDark:nativeTheme.shouldUseDarkColors,signinCaptcha:captchaPrompt?.image||null,busy};}
const {nativeText}=require("./lib/native-i18n.cjs");
const nativeLabel=(key,values)=>nativeText(store?.settings?.language,key,values);
let displayedTrayStatus=null;const trayImages=new Map();
function refreshTrayStatus(){
 if(!tray||tray.isDestroyed())return;const status=cleanupPending?'checking':trayStatus(connection,healthStatus.state);const signature=status+"/"+cleanupPending+"/"+(store?.settings?.language||"en");if(signature===displayedTrayStatus)return;
 try{let image=trayImages.get(status);if(!image){image=nativeImage.createFromPath(path.join(__dirname,'../assets/tray-state',status+'.png'));if(image.isEmpty())return;if(mac||linux)image=image.resize({width:22,height:22});trayImages.set(status,image);}tray.setImage(image);tray.setToolTip('Predator VPN - '+nativeLabel(cleanupPending?'Tunnel cleanup required':({connected:'Connected',checking:'Checking connection',disconnected:'Disconnected'})[status]));displayedTrayStatus=signature;}catch{/* Keep the original icon on unsupported tray hosts. */}
}
const {QuotaAlerts}=require("./lib/account-policy.cjs");
const quotaAlerts=new QuotaAlerts();
function notifyQuota(){if(!store||!multiAccount||!Notification?.isSupported?.())return;try{const message=quotaAlerts.observe({accounts:store.publicAccounts(),accountPreferences:store.accountPreferences});if(message)new Notification({title:"Predator VPN",body:nativeLabel(message)}).show();}catch{/* Notification delivery must never interrupt the connection. */}}
function emit() {if(quitting)return;notifyQuota();if(store&&nativeTheme.themeSource!==store.settings.theme)nativeTheme.themeSource=store.settings.theme;if(window&&!window.isDestroyed())window.webContents.send('fox:state',state());trayPopup?.update();refreshTrayStatus();if(refreshLinuxTray){try{refreshLinuxTray();}catch{refreshLinuxTray=null;}}}
function trayState(){
  const server=tunnel?.candidate;
  const country=exit?.country?new Intl.DisplayNames(['en'],{type:'region'}).of(exit.country):server?.country;
  const city=server&&(!exit?.country||exit.country===server.code)?server.city:'';
  return {version:APP_VERSION,connection,cleanupPending,language:store.settings.language||'en',health:healthStatus.state,signedIn:!!store.auth,busy,light:!nativeTheme.shouldUseDarkColors,accent:store.settings.accentColor||'orange',location:[country,city].filter((v,i,a)=>v&&a.indexOf(v)===i).join(', ')};
}
async function trayCommand(action){
  if(action==='toggle')startupPending=false;
  if(action==='open'){showWindow();return;}
  if(action==='quit'){app.quit();return;}
  if(cleanupPending){if(!busy)await disconnect();return;}
  if(connection==='connecting'){await disconnect();return;}
  if(busy||connection==='disconnecting')return;
  if(connection==='connected'){await disconnect({guardExplicit:true});return;}
  busy=true;emit();try{await connect();}finally{busy=false;emit();}
}

function showWindow() {
  if(quitting||!backendReady)return;
  if(!window||window.isDestroyed())createWindow();
  if(window.isMinimized())window.restore();
  window.show();window.focus();
}
function engineDir() {return app.isPackaged?path.join(process.resourcesPath,'engine'):path.join(__dirname,mac?'../engine/darwin':linux?'../engine/linux':'../engine',process.arch);}
async function admin() {
  return new Promise(resolve=>execFile('powershell.exe',['-NoProfile','-NonInteractive','-Command','([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'],{windowsHide:true},(e,out)=>resolve(!e&&out.trim()==='True')));
}
async function refreshServers(signal) {const next=await guardian.servers(true,signal);signal?.throwIfAborted();store.setServers(next);servers=store.servers;log('info',`Updated server list · ${servers.length} available endpoints`);return servers;}
async function launchEngine(candidate, epoch, signal,{settings=store.settings,guarded=false}={}) {
  const executable=path.join(engineDir(),mac||linux?'sing-box':'sing-box.exe');
  if(!fs.existsSync(executable)||(!mac&&!linux&&!fs.existsSync(path.join(engineDir(),'wintun.dll'))))throw Error('The tunnel engine is missing. Reinstall Predator VPN.');
  if(!mac&&!linux&&!await waitFor(admin(),signal))throw Error('System VPN mode requires Administrator access. Close Predator VPN and run it as administrator, or enable proxy-only mode.');
  const edgeHost=settings.edge||candidate.host;
  const warpPath=tunnel?.viaBundledWarp===true&&warpEngine?.ready?warpEngine.executable:null;
  if(tunnel?.viaBundledWarp&&!warpPath)throw Error('Bundled WARP lost readiness.');
  const edgeIP=warpPath?null:tunnel?.edgeIP||(guarded&&net.isIP(edgeHost)?edgeHost:(await waitFor(dns.lookup(edgeHost),signal)).address);
  const proxyIP=settings.upstream.enabled?(await waitFor(dns.lookup(settings.upstream.host),signal)).address:null;
  let networkDns;
  if(settings.doh==='off'&&!settings.customDns){
    networkDns=await waitFor(mac?macNetworkDns():linux?linuxNetworkDns():new Promise((resolve,reject)=>execFile('powershell.exe',['-NoProfile','-NonInteractive','-Command',"Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -or $_.IPv6DefaultGateway } | ForEach-Object { $_.DNSServer.ServerAddresses } | Select-Object -First 1"],{windowsHide:true,timeout:10000},(e,out)=>{const ip=out.trim();if(e||!net.isIP(ip))reject(Error('Cannot identify the network DNS resolver. Choose a DoH provider or custom DNS.'));else resolve(ip);})),signal);
  }
  if(epoch!==generation)throw Error('Connection cancelled');
  const expanded=await waitFor(applications.expand(settings.excludedApps),signal);
  if(epoch!==generation||signal?.aborted)throw Error('Connection cancelled');
  const config=engineConfig({...settings,excludedApps:expanded},edgeIP,proxyIP,networkDns,process.platform,{generalUDPCandidate:tunnel?.generalUDPCandidate()===true,ownedWarpPath:warpPath,guarded});
  if(mac||linux){
    const Controller=linux?LinuxEngine:MacEngine;
    const controller=new Controller(app.getPath('userData'),executable,()=>{if(macEngine===controller&&connection==='connected')fail(Error(`The ${osName} tunnel engine stopped unexpectedly.`));});
    macEngine=controller;await controller.start(config);
    if(controller.ended||controller.stopping)throw Error("Tunnel engine stopped during startup.");
    if(epoch!==generation){await controller.stop();throw Error('Connection cancelled');}
    log('info',`${osName} tunnel adapter ready · system traffic routed through Predator VPN`);return;
  }
  const configPath=path.join(app.getPath('userData'),'tunnel.json');
  fs.writeFileSync(configPath,JSON.stringify(config,null,2));
  const controller=new WindowsEngine({executable,configPath,cwd:engineDir(),supervisor:path.join(engineDir(),'predator-supervisor.exe'),log,onUnexpectedStop:()=>{
    if(engine===controller&&connection==='connected'){
      // A guarded engine exit must preserve the native block first; the
      // ordinary reconnect path must not prepare a direct control request.
      if(guarded)void fail(Error('The guarded Windows tunnel stopped unexpectedly.'));
      else void recoverWindowsEngine();
    }
  }});
  engine=controller;
  await controller.start();
  if(!controller.child)throw Error('Windows tunnel engine stopped during startup.');
  if(epoch!==generation)throw Error('Connection cancelled');
  log('info','Windows TUN adapter ready · system traffic routed through Predator VPN');
}
async function stopEngine() {
  const controller=macEngine;
  if(controller){await controller.stop();if(macEngine===controller)macEngine=null;}
  const windowsController=engine;
  if(windowsController){await windowsController.stop();if(engine===windowsController)engine=null;}
}
async function stopGuardedTransport(){
 let failure;
 try{await stopEngine();}catch(e){failure=e;}
 try{pendingTunnel?.stop();pendingTunnel=null;tunnel?.stop();tunnel=null;}catch(e){failure=failure||e;}
 if(warpEngine){try{await warpEngine.stop();warpEngine=null;}catch(e){failure=failure||e;}}
 if(failure)throw failure;
}
async function startGuardedTransport(signal,{candidate,settings,sessionData}){
 const {pass,epoch}=sessionData||{};
 const check=()=>{signal.throwIfAborted();if(epoch!==generation)throw Error('Connection cancelled');};
 check();
 // No account/DNS retries outside the guarded transport during bootstrap.
 const attempt=makeTunnel(settings,log,error=>connection==='connected'?handleProxyRejection(error):false,{providerUDP:true});
 pendingTunnel=attempt;
 await waitFor(attempt.start(candidate,pass),signal);check();
 const verifiedExit=await attempt.exit(expectedCountry(candidate),{signal,retryAuth:false});check();
 exit=verifiedExit;tunnel=attempt;pendingTunnel=null;
 await launchEngine(candidate,epoch,signal,{settings,guarded:true});check();
 await waitFor(attempt.startHttpProxy(),signal);check();
 if(!engine?.child||engine.stopping)throw Error('Guarded tunnel engine stopped during startup.');
 return {identity:'FoxVPN',transport:{protocol:attempt.protocol,edgeIP:attempt.edgeIP,candidate:attempt.candidate}};
}
async function recoverWindowsEngine() {
  if(recoveryController||quitting)return;
  const controller=new AbortController();
  recoveryController=controller;
  try {
    for(let attempt=1;attempt<=3;attempt++){
      if(controller.signal.aborted||quitting)return;
      log('warn','Windows VPN engine stopped. Reconnecting automatically ('+attempt+'/3).');
      await disconnect({keepSession:true,preserveRecovery:true});
      if(controller.signal.aborted||quitting||cleanupPending)return;
      await connect({resumeTraffic:true,automaticRecovery:true});
      if(controller.signal.aborted||quitting)return;
      if(connection==='connected'){
        log('info','Windows VPN connection recovered.');
        return;
      }
      if(attempt<3)await new Promise(resolve=>{
        const timer=setTimeout(resolve,2000*attempt);
        controller.signal.addEventListener('abort',()=>{clearTimeout(timer);resolve();},{once:true});
      });
    }
    if(!controller.signal.aborted){
      lastError='The Windows tunnel engine could not be recovered. Check your network adapter and try connecting again.';
      log('error',lastError);
      if(multiAccount&&traffic)traffic.finish();
      emit();
    }
  } finally {
    if(recoveryController===controller)recoveryController=null;
  }
}
function disconnect({keepSession=false,preserveRecovery=false,guardExplicit=false}={}) {
  if(!preserveRecovery){recoveryController?.abort();recoveryController=null;}
  if(disconnectFlight){if(!keepSession&&disconnectIntent)disconnectIntent.keepSession=false;return disconnectFlight;}
  const intent={keepSession,preserveRecovery,guardExplicit};disconnectIntent=intent;
  const flight=disconnectOwned(intent);
  disconnectFlight=flight;
  flight.finally(()=>{if(disconnectFlight===flight){disconnectFlight=null;disconnectIntent=null;}}).catch(()=>{});
  return flight;
}
async function disconnectOwned(intent) {
  const {preserveRecovery}=intent;
  stopHealth();
  if(!preserveRecovery){recoveryController?.abort();recoveryController=null;}
  generation++;connectionAbort?.abort();
  const guarded=guardEngaged();
  if(!guarded){pendingTunnel?.stop();pendingTunnel=null;}
  passRenewer?.stop();passRenewer=null;
  connection='disconnecting';emit();
  observeTraffic();
  const wasPending=cleanupPending;
  let stopped=false;
  try{
   if(guarded){const result=await desktopGuard.stop({explicit:intent.guardExplicit===true});if(!['off','blocked'].includes(result?.state)||engine||macEngine||warpEngine||tunnel||pendingTunnel)throw Error('Guarded transport shutdown not confirmed');}
   else await stopGuardedTransport();
   stopped=true;
  }catch{lastError=guarded?'Native firewall or guarded tunnel cleanup could not be confirmed.':'Tunnel engine shutdown could not be confirmed.';}
  observeTraffic();
  cleanupPending=!stopped;
  if(stopped&&wasPending)lastError=null;
  if(multiAccount&&traffic){if(intent.keepSession&&stopped)traffic.suspended=true;else traffic.finish();}
  connection='disconnected';startedAt=null;exit=null;
  log(stopped?'info':'warn',stopped?'Disconnected - tunnel engine stopped':lastError);
}
async function fail(error) {
  if(switchingAccount)return;
  if(connection==='disconnecting'||connection==='disconnected')return;
  const failedEpoch=generation;
  if(!guardEngaged()&&multiAccount&&connection==='connected'&&store.accountPreferences.autoSwitch&&!switchingAccount&&[401,403,429].includes(error.status)){
    switchingAccount=true;const id=store.activeAccountId,epoch=generation;let recoveryEpoch=null;busy=true;emit();
    try{if(await accountCoordinator.confirmExhausted(id,error)&&generation===epoch&&connection==='connected'){
      log('info','Account data allowance exhausted. Switching to another saved account.');await disconnect({keepSession:true});
      if(cleanupPending)return;
      recoveryEpoch=generation;const prepared=await accountCoordinator.prepare({exclude:[id],isCurrent:()=>generation===recoveryEpoch});if(generation!==recoveryEpoch)return;syncGuardian();await connect({resumeTraffic:true,prepared});return;
    }}catch(e){if(generation===epoch||generation===recoveryEpoch){lastError=e.message;log('error',e.message);await disconnect();}return;}
    finally{switchingAccount=false;busy=false;emit();}
  }
  if(generation!==failedEpoch)return;
  lastError=error.message;log('error',error.message);await disconnect();
}
let sessionPassFlight=null;
function fetchSessionPass(source){
 if(!source)throw Error('No active account');
 if(sessionPassFlight?.source===source)return sessionPassFlight.promise;
 const promise=Promise.resolve().then(()=>source.pass());
 sessionPassFlight={source,promise};
 promise.finally(()=>{if(sessionPassFlight?.promise===promise)sessionPassFlight=null;}).catch(()=>{});
 return promise;
}
let proxyPassRecovery=null;
async function handleProxyRejection(error){
  const current=tunnel||pendingTunnel,epoch=generation,id=store.activeAccountId,source=guardian;
  if(!current||!source)return false;
  if(!proxyPassRecovery||proxyPassRecovery.current!==current){
    const controller=new ProxyPassRecovery({
      getPass:()=>fetchSessionPass(source),
      canApply:()=>generation===epoch&&store.activeAccountId===id&&(tunnel===current||pendingTunnel===current),
      applyPass:fresh=>{current.token=fresh.token;desktopGuard?.updatePass(fresh,id);if(connection==="connected"){if(multiAccount)store.updateAccount(id,{quota:quotaFromPass(fresh),status:"ready",checkedAt:Date.now()});renew(fresh);quota=quotaFromPass(fresh);emit();}},
      onExhausted:err=>fail(err),log
    });
    proxyPassRecovery={current,controller};
  }
  return proxyPassRecovery.controller.handle(error);
}
function renew(pass) {
  passRenewer?.stop();
  const epoch=generation,accountId=store.activeAccountId,source=guardian;
  const controller=new PassRenewer({getPass:()=>fetchSessionPass(source),log,
    applyPass:fresh=>{
      if(epoch!==generation||connection!=='connected'||store.activeAccountId!==accountId)return;
      if(multiAccount)store.updateAccount(accountId,{quota:quotaFromPass(fresh),status:'ready',checkedAt:Date.now()});
      tunnel.token=fresh.token;desktopGuard?.updatePass(fresh,accountId);
      quota={limit:fresh.quotaLimit,remaining:fresh.quotaRemaining,reset:fresh.quotaReset};emit();
    },
    onRejected:error=>{if(epoch===generation&&connection==='connected')return fail(error);}
  });
  passRenewer=controller;controller.start(pass);
}
async function connect({resumeTraffic=false,prepared=null,automaticRecovery=false}={}) {
  if(connection!=='disconnected'||cleanupPending||disconnectFlight)return;
  const epoch=++generation,controller=new AbortController(),signal=controller.signal;connectionAbort=controller;
  const check=()=>{if(epoch!==generation||signal.aborted)throw Error('Connection cancelled');};
  connection='connecting';lastError=null;exit=null;emit();
  try {
    // Never start a new engine while a previous owned process is unconfirmed.
    if(macEngine||engine||warpEngine)throw Error('Previous tunnel engine requires cleanup.');
    check();
    if(!store.auth)throw Error('Sign in to your service account first.');
    requireLanPassword(store.settings);
    if(!store.settings.proxyOnly&&store.settings.splitTunnelingEnabled!==false&&store.settings.splitMode==='include'&&!store.settings.excludedApps.length)throw Error('Select at least one app in Split tunneling before connecting.');
    if(!mac&&!linux&&!store.settings.proxyOnly&&!await waitFor(admin(),signal))throw Error('Run Predator VPN as administrator for system VPN, or enable proxy-only mode in Settings.');
    check();
    if(guardInitFailed)throw Error('Native firewall initialization failed; recovery required.');
    const requestedGuard=store.settings.killSwitchMode||'off';
    if(requestedGuard!=='off'&&!desktopGuard)throw Error('Native Kill Switch is unavailable or requires service setup.');
    let pass,selected;
    if(requestedGuard!=='off'||guardEngaged()){
      const result=await desktopGuard.connect({mode:requestedGuard,settings:structuredClone(store.settings),accountId:store.activeAccountId,
       signal,sessionData:{epoch},prepare:async()=>{
        if(!servers.length)await refreshServers(signal);check();
        const list=require('./lib/h3-tunnel.cjs').connectionCandidates(servers,store.settings.serverId,process.platform,{settings:store.settings,latencies});
        if(!list.length)throw Error('No guarded VPN endpoint is available.');
        const resolved=[];
        for(const candidate of list.slice(0,5)){
          const host=store.settings.edge||candidate.host;
          const ip=net.isIP(host)?host:(await waitFor(dns.lookup(host),signal)).address;
          check();resolved.push({candidate,ip});
        }
        // Account preparation is allowed only before the first block; retained
        // sessions use an in-memory still-valid pass, never direct bootstrap.
        const fresh=multiAccount?(prepared||await accountCoordinator.prepare({isCurrent:()=>generation===epoch&&!signal.aborted,signal})).pass:await obtainBootstrapPass(guardian,signal);
        check();syncGuardian();
        return {pass:fresh,accountId:store.activeAccountId,resolved};
       }});
      pass=result.pass;selected=result.selected;check();
      quota={limit:pass.quotaLimit,remaining:pass.quotaRemaining,reset:pass.quotaReset};
    }else{
    if(!servers.length)await refreshServers(signal);
    check();
    const id=store.settings.serverId;
    const list=require('./lib/h3-tunnel.cjs').connectionCandidates(servers,id,process.platform,{settings:store.settings,latencies});
    if(!list.length)throw Error(id==='REC'&&store.settings.preferredCountries.length?'No preferred country is available. Update your preferred countries or choose a location manually.':'This server is no longer available. Choose another location.');
    // The official REC edge provides anycast selection on Windows.
    // Prefer normal pass; on HTTP 451 try a temporary SOCKS5 bootstrap upstream once.
    if(multiAccount) pass=(prepared||await accountCoordinator.prepare({isCurrent:()=>generation===epoch&&!signal.aborted,signal})).pass;
    else pass=await obtainBootstrapPass(guardian,signal);
    check();syncGuardian();quota={limit:pass.quotaLimit,remaining:pass.quotaRemaining,reset:pass.quotaReset};
    check();
    const directFailures=[];
    for(const candidate of list.slice(0,5)) {
      const attempt=makeTunnel(structuredClone(store.settings),log,handleProxyRejection,{providerUDP:true});
      pendingTunnel=attempt;
      try{await waitFor(attempt.start(candidate,pass),signal);check();const verifiedExit=await attempt.exit(expectedCountry(candidate),{signal});check();exit=verifiedExit;tunnel=attempt;pendingTunnel=null;selected=candidate;break;}
      catch(e){attempt.stop();if(pendingTunnel===attempt)pendingTunnel=null;check();directFailures.push(e);lastError=e.message;log('warn',`Could not connect to ${[candidate.country,candidate.city].filter((v,i,a)=>v&&a.indexOf(v)===i).join(', ')}. ${e.message}`);}
    }
    if(!selected&&mayTryWarp(store.settings,directFailures,signal)){
      // An independently pinned app-bundled executable is required. Local
      // preview builds remain separate from release-qualified packaging.
      // No saved host/port, external installation, or quota bypass.
      const directory=path.join(engineDir(),'warp');
      let binary;
      try{binary=verifyPreparedEngine(directory,undefined,true);}catch{/* Missing/unqualified build stays on the ordinary path. */}
      if(binary){
        const owned=new BundledWarp({directory,localCandidate:true,supervisor:process.platform==='win32'?path.join(engineDir(),'predator-supervisor.exe'):null,identityDirectory:path.join(app.getPath('userData'),'warp-identity'),
          onLost:()=>{if(warpEngine===owned&&connection==='connected')void fail(Error('Bundled WARP lost its tunnel.'));}});
        warpEngine=owned;
        log('info','Trying bundled WARP after a network-path failure.');
        const route=await owned.start(signal);check();
        if(!owned.ready)throw Error('Bundled WARP lost readiness.');
        for(const candidate of list.slice(0,2)){
          const attempt=makeTunnel(ownedSettings(store.settings,route),log,handleProxyRejection,{providerUDP:true});
          attempt.viaBundledWarp=true;pendingTunnel=attempt;
          try{
            await waitFor(attempt.start(candidate,pass),signal);check();
            const verifiedExit=await attempt.exit(expectedCountry(candidate),{signal});check();
            if(!owned.ready)throw Error('Bundled WARP lost readiness.');
            exit=verifiedExit;tunnel=attempt;pendingTunnel=null;selected=candidate;break;
          }catch(e){attempt.stop();if(pendingTunnel===attempt)pendingTunnel=null;check();lastError=e.message;
            if(!mayTryWarp(store.settings,[e],signal))throw e;
          }
        }
      }
    }
    if(!selected)throw Error(lastError || 'No server could be reached.');
    if(!store.settings.proxyOnly)await launchEngine(selected,epoch,signal);
    check();
    await waitFor(tunnel.startHttpProxy(),signal);check();
    if(tunnel.viaBundledWarp&&!warpEngine?.ready)throw Error('Bundled WARP lost readiness.');
    }
    if(!store.settings.proxyOnly&&((mac||linux)?(!macEngine||macEngine.ended||macEngine.stopping):(!engine?.child||engine.stopping)))throw Error('Tunnel engine exited before connection completed.');
    if(multiAccount)traffic.begin(resumeTraffic);connection='connected';startedAt=multiAccount?traffic.startedAt:Date.now();lastError=null;renew(pass);startHealth(tunnel,epoch,expectedCountry(selected));
    try{const preferences=recordLocation(store.settings,selected);if(JSON.stringify(preferences.recentLocations)!==JSON.stringify(store.settings.recentLocations))store.setSettings({...store.settings,...preferences});}catch{log('warn','Recent locations could not be saved.');}void refreshAddresses(tunnel,epoch);
    log('info',store.settings.proxyOnly?'Proxy-only mode active · configure your application to use the local SOCKS5 proxy':`Connected · ${osName} system VPN active`);
  }catch(e){if(epoch===generation){lastError=e.message;log('error',e.message);await disconnect({keepSession:automaticRecovery,preserveRecovery:automaticRecovery});}}finally{if(connectionAbort===controller)connectionAbort=null;}
}
async function refreshAddresses(active,epoch) {
  if(tunnel!==active||connection!=='connected')return;
  const base=exit?.ip?{...exit}:null;exit={...exit,pending:true};emit();
  let result=base;
  try{result=await active.addresses(base||await active.exit(null,{retryAuth:false,signal:AbortSignal.timeout(8000)}));}catch{/* No optional probe can invalidate an established tunnel. */}
  if(tunnel===active&&generation===epoch&&connection==='connected'){exit={...result,pending:false};emit();}
}
function handle(channel, fn) {
  ipcMain.handle('fox:'+channel,async(event,...args)=>{
    if(!backendReady||!window||window.isDestroyed()||event.sender!==window.webContents || event.senderFrame!==window.webContents.mainFrame)throw Error('Invalid sender');
    try{
      if((guardEngaged()||guardInitFailed)&&connection==='disconnected'&&new Set(['login','verify','logout','servers','ping','account','activate','selectAccount','removeAccount','settings','quickTransport','connectionMode','splitApps','select','setLanProxyPassword','testUpstream','restoreBackup','checkUpdates','downloadUpdate']).has(channel))throw Error('Kill Switch retains its firewall block. Disable it explicitly before changing connection settings or requesting a new sign-in.');
      if(cleanupPending&&new Set(['connect','settings','quickTransport','connectionMode','splitApps','select','selectAccount','removeAccount','logout','setLanProxyPassword','testUpstream','ping','restoreBackup','exportBackup']).has(channel))throw Error('Tunnel cleanup required');
      return {ok:true,data:await fn(...args)};
    }catch(e){return {ok:false,error:e.message || 'Operation failed'};}
  });
}
function applyWindowDensity(){if(!window||window.isDestroyed())return;const compact=store.settings.compactDesktop===true;window.setMinimumSize(compact?720:960,compact?560:700);if(window.isMaximized()||window.isFullScreen())return;const area=screen.getDisplayMatching(window.getBounds()).workArea;const width=Math.min(area.width,compact?800:1180),height=Math.min(area.height,compact?650:800);window.setSize(Math.max(compact?720:960,width),Math.max(compact?560:700,height));}
function createWindow(hidden=false) {
  window=new BrowserWindow({show:!hidden,width:store.settings.compactDesktop?800:1180,height:store.settings.compactDesktop?650:800,minWidth:store.settings.compactDesktop?720:960,minHeight:store.settings.compactDesktop?560:700,backgroundColor:'#101117',title:'Predator VPN',icon,autoHideMenuBar:true,webPreferences:{preload:path.join(__dirname,'preload.cjs'),nodeIntegration:false,contextIsolation:true,sandbox:true}});
  window.webContents.setWindowOpenHandler(()=>({action:'deny'}));
  window.webContents.on('will-navigate',event=>event.preventDefault());
  window.loadFile(path.join(__dirname,'ui/index.html')).catch(()=>{if(!quitting){dialog.showErrorBox('Predator VPN',nativeLabel('The interface could not be loaded. Restart the application.'));app.quit();}});
  window.on('closed',()=>{window=null;});
  window.on('close',event=>{if(!quitting){event.preventDefault();if(closeAction(store.settings,!!tray&&!tray.isDestroyed())==='hide')window.hide();else app.quit();}});
}
if(!app.requestSingleInstanceLock())app.quit();
else {
  app.on('second-instance',()=>{showWindow();});
  app.whenReady().then(async()=>{
    if(mac)Menu.setApplicationMenu(Menu.buildFromTemplate([{label:'Predator VPN',submenu:[{role:'about'},{type:'separator'},{role:'hide'},{role:'hideOthers'},{role:'unhide'},{type:'separator'},{role:'quit'}]},{label:'File',submenu:[{label:'Close Window',accelerator:'Command+W',click:()=>{if(window&&!window.isDestroyed())window.close();}}]},{role:'editMenu'},{role:'windowMenu'}]));
    // Verify OS-bound encrypted data at the new profile path before opening a
    // mutable Store. A failed verification cannot silently sign accounts out.
    if(profileMove)verifyMigratedProfile(profileMove,safeStorage);
    fs.rmSync(path.join(app.getPath('userData'),'oauth-client.json'),{force:true});
    store=new Store(app.getPath('userData'),safeStorage);
    if(profileMove&&store.loadError)throw Error('Migrated account data could not be read. No account files were deleted.');
    captchaPrompt=new CaptchaPrompt(()=>emit());
    servers=store.servers;if(multiAccount){traffic=new TrafficLedger(store.traffic,value=>store.setTraffic(value));accountCoordinator=new AccountCoordinator(store,accountGuardian,{obtainPass:(g,id,signal)=>obtainBootstrapPass(g,signal)});quota=store.activeAccount?.quota||null;}
    const control=makeControl({interactive:true});guardian=createGuardian(control,new Auth(control,store));
    const updates=new Updates({version:APP_VERSION,target:updateTarget(process.platform,process.arch,app.getPath('exe')),fetch:(...args)=>electronNet.fetch(...args),cacheFile:path.join(app.getPath('userData'),'release-cache.json')});
    syncGuardian();
    await initializeDesktopGuard();
    handle('state',()=>state());
    handle('desktopGuardMode',async mode=>{
      if(!['off','standard','advanced'].includes(mode)||(!desktopGuard&&!guardProvisionRuntime)||busy||connection!=='disconnected'||pinging||pingingIds.size||engine||macEngine||warpEngine)throw Error('Desktop Kill Switch mode cannot be changed.');
      busy=true;emit();try{
      const epoch=generation;
      if(mode==='off'){
        if(desktopGuard?.engaged()){
          const consent=await dialog.showMessageBox(window,{type:'warning',message:nativeLabel('Disable Kill Switch and unblock traffic?'),detail:nativeLabel('Normal network traffic may leave the device without VPN protection.'),buttons:[nativeLabel('Cancel'),nativeLabel('Disable Kill Switch')],defaultId:0,cancelId:0,noLink:true});
          if(consent.response!==1)return desktopGuardState();
          if(generation!==epoch||connection!=='disconnected'||engine||macEngine||warpEngine)throw Error('Connection state changed during confirmation.');
        }
        if(desktopGuard)await removeDesktopGuardService();cleanupPending=false;
      }else{
        if(desktopGuard?.engaged())throw Error('Disable the retained firewall explicitly before changing mode.');
        if(!guardCompatible(store.settings))throw Error('Use all-app VPN, loopback-only proxy, tunneled DNS, and disable LAN, bypass and WARP first.');
        if(!desktopGuard)await provisionDesktopGuard();
      }
      store.setSettings({...store.settings,killSwitchMode:mode});return desktopGuardState();
      }finally{busy=false;emit();}
    });
    handle('recoverDesktopGuard',async()=>{
      if(busy||connection!=='disconnected'||engine||macEngine||warpEngine)throw Error('Native firewall recovery unavailable.');
      busy=true;emit();try{
      if(!desktopGuard&&guardInitFailed)await initializeDesktopGuard();
      if(!desktopGuard)throw Error('Native firewall recovery unavailable.');
      const recovered=await desktopGuard.recover();if(!['off','blocked'].includes(recovered?.state))throw Error('Native firewall recovery not confirmed.');cleanupPending=false;return desktopGuardState();
      }finally{busy=false;emit();}
    });
    handle('checkUpdates',force=>updates.check(force===true));
    const releaseNotes=new ReleaseNotes({notes:require('../release-notes.json'),version:APP_VERSION,platform:process.platform,stateFile:path.join(app.getPath('userData'),'release-highlights.json')});
    handle('releaseNotes',()=>releaseNotes.read());
    handle('ackReleaseNotes',()=>releaseNotes.acknowledge());
    let verifyingUpdate=false;
    handle('verifyUpdate',async()=>{if(verifyingUpdate)throw Error('A package verification is already running.');verifyingUpdate=true;try{const update=await updates.check(true);if(!update.available)throw Error('No newer matching release is available to verify.');const result=await dialog.showOpenDialog(window,{title:nativeLabel('Select downloaded Predator VPN update'),properties:['openFile'],filters:[{name:nativeLabel('Update package'),extensions:[path.extname(update.name).slice(1)]}]});if(result.canceled)return {cancelled:true};return await verifyUpdateFile(result.filePaths[0],update);}finally{verifyingUpdate=false;}});
    handle('downloadUpdate',async()=>{const update=await updates.check();if(!update.available)throw Error('No newer update is available.');await shell.openExternal(update.url);});
    handle('login',async({email,password})=>{if(busy)throw Error('An operation is already running.');busy=true;emit();try{if(multiAccount){await loginGuardian?.http?.stopAccountRecovery?.();return completeLogin(await beginLogin().login(email,password));}return await guardian.auth.login(email,password);}catch(error){if(multiAccount&&!loginGuardian?.auth.pending)await loginGuardian?.http?.stopAccountRecovery?.();throw error;}finally{busy=false;emit();}});
    handle('answerCaptcha',answer=>captchaPrompt.submit(answer));
    handle('cancelCaptcha',()=>captchaPrompt.cancel());
    handle('verify',async code=>{if(busy)throw Error('An operation is already running.');busy=true;emit();try{if(multiAccount&&!loginGuardian)throw Error('Start account sign-in again.');return multiAccount?completeLogin(await loginGuardian.auth.verify(code)):await guardian.auth.verify(code);}catch(error){if(multiAccount&&!loginGuardian?.auth.pending)await loginGuardian?.http?.stopAccountRecovery?.();throw error;}finally{busy=false;emit();}});
    handle('logout',async()=>{startupPending=false;if(busy)throw Error('Wait for the current operation to finish.');await disconnect();if(cleanupPending)throw Error('Tunnel cleanup required');if(multiAccount){if(store.activeAccountId)store.removeAccount(store.activeAccountId);syncGuardian();}else{store.setAuth(null);guardian.auth.pending=null;}quota=multiAccount?store.activeAccount?.quota||null:null;emit();});
    handle('servers',refreshServers);
    handle('cancelPing',()=>{pingCancellation?.abort();emit();});
    handle('ping',async id=>{
      if(!store.auth)throw Error('Sign in before checking real delay.');
      if(busy||connection==='connecting'||connection==='disconnecting')throw Error('Wait for the current connection operation.');
      if(pinging||pingingIds.size)throw Error('A latency check is already running.');
      const controller=new AbortController();pingCancellation=controller;
      if(id===undefined)pinging=true;
      else {pingingIds.add(id);delete latencies[id];}
      emit();
      try{
        if(!servers.length)await refreshServers();
        if(controller.signal.aborted)return {cancelled:true};
        const server=id===undefined?null:servers.find(s=>s.id===id);
        if(id!==undefined&&!server)throw Error('Unknown location.');
        // A first-time Ping must acquire a pass through exactly the Connect bootstrap path.
        const pass=await prepareLatencyPass({coordinator:multiAccount?accountCoordinator:null,guardian,bootstrap:obtainBootstrapPass});
        if(controller.signal.aborted)return {cancelled:true};
        syncGuardian();
        const pingSettings=structuredClone(store.settings);
        const probe=entry=>measure(entry,structuredClone(pingSettings),pass,5000,makeTunnel,{signal:controller.signal});
        if(server){
          const result=await probe(server);
          if(controller.signal.aborted)return {cancelled:true};
          if(store.settings.transport===pingSettings.transport)latencies[id]=result;
          return result;
        }
        latencies={};
        await measureAll([...servers],(serverId,result)=>{
          if(store.settings.transport===pingSettings.transport)latencies[serverId]=result;
          emit();
        },3,probe,controller.signal);
        return controller.signal.aborted?{cancelled:true}:latencies;
      }catch(error){if(controller.signal.aborted)return {cancelled:true};throw error;}
      finally{
        pingCancellation=null;
        if(id===undefined)pinging=false;else pingingIds.delete(id);
        emit();
      }
    });
    handle('account',()=>multiAccount?refreshAccount(store.activeAccountId):guardian.account());
    if(multiAccount){
      handle('cancelAccountLogin',async()=>{captchaPrompt?.cancel();const previous=loginGuardian;previous?.auth.cancel();loginGuardian=null;loginAccountId=null;await previous?.http?.stopAccountRecovery?.();});
      handle('accountPreferences',auto=>{store.setAccountPreferences(auto);emit();});
      handle('selectAccount',async id=>{if(busy)throw Error('Wait for the current operation.');const chosen=store.accounts.find(a=>a.id===id);if(!chosen?.auth)throw Error('Sign in to this account again.');busy=true;emit();try{const reconnect=connection==='connected';if(connection!=='disconnected')await disconnect();if(cleanupPending)throw Error('Tunnel cleanup required');store.selectAccount(id);syncGuardian();quota=store.activeAccount?.quota||null;if(reconnect)await connect();}finally{busy=false;emit();}});
      handle('removeAccount',async id=>{if(busy)throw Error('Wait for the current operation.');if(id===store.activeAccountId&&connection!=='disconnected')throw Error('Disconnect before removing the active account.');store.removeAccount(id);accountGuardians.delete(id);syncGuardian();quota=store.activeAccount?.quota||null;emit();});
    }
    handle('activate',async()=>{const data=await guardian.request('activate','POST');return data.data;});
    handle('appPreference',(key,value)=>{const previous=preferences(store.settings);if(!Object.hasOwn(previous,key))throw Error('Unknown application preference.');const next=preferences({...previous,[key]:value});if(key==='startMinimized'&&!(process.platform==='win32'&&app.isPackaged&&standardProfile)&&value)throw Error('Start minimized is not supported on this platform.');if(key==='launchAtStartup'){if(!standardProfile||!startupSupported(process.platform,app.isPackaged))throw Error('Launch at startup requires an installed Windows or macOS build.');const before=actualLoginItem(true);if(before===null)throw Error('Could not read the operating system startup setting.');try{app.setLoginItemSettings(loginOptions(value));if(actualLoginItem(true)!==value)throw Error('Operating system did not apply the startup setting.');store.setSettings({...store.settings,...next});}catch(error){try{app.setLoginItemSettings(loginOptions(before));actualLoginItem(true);}catch{}throw error;}}else store.setSettings({...store.settings,...next});if(key==='autoConnect'&&!value)startupPending=false;if(key==='compactDesktop')applyWindowDensity();emit();return appPreferences();});
    handle('settings',async settings=>{if(connection!=='disconnected')throw Error('Disconnect before changing connection settings.');if(settings.clearUpstreamPassword&&settings.upstream)settings.upstream.password='';else if(settings.upstream?.password==='')settings.upstream.password=store.settings.upstream.password;delete settings.clearUpstreamPassword;delete settings.hasLanProxyPassword;settings.lanProxyPassword=store.settings.lanProxyPassword;const changedProtocol=settings.transport!==store.settings.transport;store.setSettings({...settings,...locationPreferences(store.settings),...preferences(store.settings),locationSort:store.settings.locationSort,killSwitchMode:store.settings.killSwitchMode});if(changedProtocol)latencies={};emit();});
    handle('quickTransport',value=>{if(connection!=='disconnected'||busy||pinging||pingingIds.size)throw Error('Disconnect and wait for current operations before changing transport.');if(!['auto','h2','h3'].includes(value))throw Error('Invalid transport.');if(store.settings.transport!==value){store.setSettings({...store.settings,transport:value});latencies={};}emit();});
    handle('locationPreferences',(action,value)=>{if(action==='countries'&&connection!=='disconnected')throw Error('Disconnect before changing preferred countries.');const preferences=changeLocationPreferences(store.settings,servers,action,value);store.setSettings({...store.settings,...preferences});emit();return preferences;});
    handle('setLanProxyPassword',password=>{if(connection!=='disconnected'||busy||pinging||pingingIds.size)throw Error('Disconnect before changing LAN proxy credentials.');if(!validLanPassword(password))throw Error('LAN proxy password must be 12 to 255 UTF-8 bytes with no control characters.');store.setSettings({...store.settings,lanProxyPassword:password});emit();});
    handle('testUpstream',async()=>{if(connection!=='disconnected'||busy||pinging||pingingIds.size)throw Error('Disconnect and wait for other operations before testing the proxy.');busy=true;startupPending=false;emit();try{const settings=structuredClone(store.settings);const candidate=require('./lib/h3-tunnel.cjs').connectionCandidates(servers,settings.serverId,process.platform,{settings,latencies})[0];return await testUpstream(settings,candidate);}finally{busy=false;emit();}});
    handle('connectionMode',mode=>{if(connection!=='disconnected'||busy||pinging||pingingIds.size)throw Error('Disconnect and wait for current operations before changing the connection mode.');store.setSettings(setConnectionMode(store.settings,mode));emit();});
    handle('splitApps',apps=>{if(connection!=='disconnected'||busy)throw Error('Disconnect and wait for the current operation before importing apps.');const excludedApps=normalizeApps(apps,process.platform);if(store.settings.splitTunnelingEnabled!==false&&store.settings.splitMode==='include'&&!excludedApps.length)throw Error('Select at least one app in selected-app mode.');store.setSettings({...store.settings,excludedApps});emit();return excludedApps;});
    handle('locationSort',locationSort=>{store.setSettings({...store.settings,locationSort});emit();});
    handle('apps',()=>applications.list());
    handle('appIcon',id=>applications.icon(id));
    handle('select',id=>{if(connection!=='disconnected')throw Error('Disconnect before choosing another server.');if(id!=='REC'&&!servers.some(s=>s.id===id))throw Error('Unknown server.');store.setSettings({...store.settings,serverId:id});emit();});
    handle('theme',theme=>{store.setSettings({...store.settings,theme});emit();});
    handle('accentColor',accentColor=>{store.setSettings({...store.settings,accentColor});emit();});
    handle('connect',async()=>{startupPending=false;if(busy||pinging||pingingIds.size)throw Error('Wait for the current operation or latency check.');busy=true;emit();try{await connect();}finally{busy=false;emit();}});
    handle('disconnect',async()=>{startupPending=false;if(busy&&!switchingAccount)throw Error('Wait for the current operation.');await disconnect({guardExplicit:true});});
    handle('cancel',async()=>{startupPending=false;if(connection==='connecting')await disconnect();});
    handle('exit',async()=>{if(connection!=='connected'||!tunnel)throw Error('Connect before verifying your connection.');if(manualCheck)throw Error('A connection test is already in progress.');const active=tunnel,epoch=generation,monitor=connectionHealth,revision=monitor?.revision,network=networkFingerprint();const check=new ConnectionCheck({probe:signal=>active.exit(expectedCountry(active.candidate),{retryAuth:false,signal}),current:()=>connection==='connected'&&tunnel===active&&generation===epoch&&connectionHealth===monitor&&monitor?.revision===revision&&!monitor?.suspended&&networkFingerprint()===network,online:()=>electronNet.isOnline()});manualCheck=check;try{return await check.run();}finally{if(manualCheck===check)manualCheck=null;}});
    const backupReady=()=>{if(busy||connection!=='disconnected'||pinging||pingingIds.size||store.loadError||!store.encrypted())throw Error('Disconnect and unlock the secure profile before using backups.');};
    handle('exportBackup',async(password,includeAccounts)=>{backupReady();if(typeof includeAccounts!=='boolean')throw Error('Invalid backup preference.');busy=true;startupPending=false;emit();try{const result=await dialog.showSaveDialog(window,{title:nativeLabel('Save encrypted Predator VPN backup'),defaultPath:'PredatorVPN-backup.pvbackup',filters:[{name:nativeLabel('Encrypted backup'),extensions:['pvbackup']}]});if(result.canceled)return {cancelled:true};const data=await encryptBackup(makeBackup(store,includeAccounts),password);if(quitting)return {cancelled:true};writeBackupFile(result.filePath,data);return {saved:true};}finally{busy=false;emit();}});
    handle('restoreBackup',async password=>{backupReady();busy=true;startupPending=false;emit();try{const result=await dialog.showOpenDialog(window,{title:nativeLabel('Open encrypted Predator VPN backup'),properties:['openFile'],filters:[{name:nativeLabel('Encrypted backup'),extensions:['pvbackup']}]});if(result.canceled)return {cancelled:true};const payload=await decryptBackup(readBackupFile(result.filePaths[0]),password);if(quitting)return {cancelled:true};const confirm=await dialog.showMessageBox(window,{type:'question',title:nativeLabel('Restore preferences and accounts'),message:nativeLabel('Restore this encrypted backup?'),detail:nativeLabel('The backup contains {count} saved account address(es) and portable preferences. Appearance, protocol, MTU, location preferences and update checks will be restored. Existing sign-ins, traffic history, routing, proxy and startup security settings stay unchanged. New accounts require sign-in.',{count:payload.accounts.length}),buttons:[nativeLabel('Cancel'),nativeLabel('Restore')],defaultId:0,cancelId:0,noLink:true});if(confirm.response!==1||quitting)return {cancelled:true};if(connection!=='disconnected'||pinging||pingingIds.size||store.loadError)throw Error('The connection state changed. Try restoring again.');const restored=applyBackup(store,payload);latencies={};syncGuardian();emit();return restored;}finally{busy=false;emit();}});
    handle('clearLogs',()=>{logs=[];emit();});
    handle('exportLogs',async()=>{const result=await dialog.showSaveDialog(window,{defaultPath:'PredatorVPN-diagnostics.txt',filters:[{name:nativeLabel('Text files'),extensions:['txt']}]});if(!result.canceled)fs.writeFileSync(result.filePath,diagnosticReport({version:APP_VERSION,platform:process.platform,connection,protocol:tunnel?.protocol,health:healthStatus,cleanupPending,udp:tunnel?.udpAssociations.snapshot(),settings:store.settings,logs}));});
    handle('quit',()=>{app.quit();});
    handle('openLink',id=>{const urls={source:'https://github.com/erfan-tahvilian/PredatorVPN','firefox-account':'https://accounts.firefox.com',license:'https://github.com/erfan-tahvilian/PredatorVPN/blob/main/LICENSE'};if(typeof id!=='string'||!Object.hasOwn(urls,id))throw Error('Unknown link');return shell.openExternal(urls[id]);});
    // Expose the UI only after every required IPC handler is registered.
    backendReady=true;
    createWindow(store.settings.startMinimized&&process.platform==='win32'&&app.isPackaged&&standardProfile);
    try {
      tray=new Tray(mac||linux?nativeImage.createFromPath(icon).resize({width:22,height:22}):icon);tray.setToolTip('Predator VPN');
      if(linux){refreshLinuxTray=bindLinuxTray(tray,trayState,trayCommand,()=>log('warn','Tray action failed.'),items=>Menu.buildFromTemplate(items));}
      else {trayPopup=new TrayPopup({state:trayState,command:trayCommand,bounds:()=>{const bounds=tray.getBounds();if(mac)return bounds;const point=screen.getCursorScreenPoint();return point.x>=bounds.x-8&&point.x<=bounds.x+bounds.width+8&&point.y>=bounds.y-8&&point.y<=bounds.y+bounds.height+8?bounds:{...point,width:0,height:0};}});
      bindTrayActions(tray,trayPopup,showWindow,error=>log('warn',error.message));}
    } catch {
      refreshLinuxTray=null;try{trayPopup?.destroy();}catch{}trayPopup=null;
      try{if(tray&&!tray.isDestroyed())tray.destroy();}catch{}tray=null;
      window?.show();log('warn','System tray unavailable. Closing the window will exit the application.');
    }
    const startup=startupPlan(store.settings,{platform:process.platform,packaged:app.isPackaged&&standardProfile,hasTray:!!tray,signedIn:!!store.auth,loadError:store.loadError,online:true});
    startupPending=startup.connect;
    if(!startup.hidden)window?.show();
    if(startupPending)tryAutoConnect();
    emit();
    powerMonitor.on('suspend',()=>{connectionHealth?.suspend();manualCheck?.cancel();});
    powerMonitor.on('resume',()=>{connectionHealth?.resume();tryAutoConnect();});
    nativeTheme.on('updated',emit);setInterval(()=>{void verifyDesktopGuard();},15000).unref();setInterval(()=>{tryAutoConnect();if(multiAccount&&traffic){observeTraffic();try{traffic.checkpoint();trafficSaveWarning=false;}catch{if(!trafficSaveWarning){logs.push({time:new Date().toISOString(),level:'warn',message:'Traffic statistics could not be saved.'});trafficSaveWarning=true;}}}emit();},1000).unref();
    if(store.loadError)log('warn',store.loadError);
    if(!busy&&!guardEngaged()&&!guardInitFailed)refreshServers().catch(()=>log('warn','Locations could not be refreshed. Saved locations remain available; try Refresh again later.'));
  }).catch(()=>{backendReady=false;dialog.showErrorBox('Predator VPN','The application could not initialize securely. Restart the application. Your saved accounts have not been intentionally reset.');app.quit();});
  app.on('before-quit',event=>{
    event.preventDefault();if(quitting)return;quitting=true;
    captchaPrompt?.cancel();loginGuardian?.auth.cancel();void loginGuardian?.http?.stopAccountRecovery?.().catch(()=>{});
    // Never force exit while an owned native process is unconfirmed.
    // Keep recovery controls reachable and permit a subsequent explicit retry.
    Promise.resolve().then(()=>disconnect({guardExplicit:true})).then(async()=>{
      if(cleanupPending||engine||macEngine||warpEngine)throw Error('Tunnel cleanup required');
      await desktopGuard?.close();
      try{if(window&&!window.isDestroyed()){window.removeAllListeners('close');window.destroy();}}catch{}
      window=null;try{trayPopup?.destroy();}catch{}trayPopup=null;
      try{if(tray&&!tray.isDestroyed())tray.destroy();}catch{}tray=null;app.exit(0);
    }).catch(()=>{
      quitting=false;cleanupPending=true;
      try{showWindow();emit();}catch{}
      dialog.showErrorBox('Predator VPN',nativeLabel('Tunnel engine shutdown could not be confirmed.'));
    });
  });
  app.on('activate',()=>{showWindow();});
  app.on('window-all-closed',()=>{});
}
