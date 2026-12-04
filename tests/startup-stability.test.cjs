// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const {EventEmitter}=require('node:events');
const {bindLinuxTray}=require('../src/tray.cjs');
const {preflight,classifyDiagnostic,linuxStartMessage}=require('../src/lib/linux-engine.cjs');
const {supervisor}=require('../src/lib/mac-engine.cjs');
const source=file=>fs.readFileSync(file,'utf8').replace(/\r\n/g,'\n');
test('desktop IPC registration precedes the first window and tray, and activation cannot bypass readiness',()=>{
 const code=source('src/main.cjs'),startup=code.slice(code.indexOf('app.whenReady().then('));
 assert(startup.indexOf("handle('state'")<startup.indexOf('backendReady=true;'));
 assert(startup.indexOf("handle('login'")<startup.indexOf('backendReady=true;'));
 assert(startup.lastIndexOf("handle('openLink'")<startup.indexOf('backendReady=true;'));
 assert(startup.indexOf('backendReady=true;')<startup.indexOf('createWindow(store.settings.startMinimized'));
 assert(startup.indexOf('createWindow(store.settings.startMinimized')<startup.indexOf('new Tray('));
 assert(code.includes('if(quitting||!backendReady)return;'));
 assert(code.includes("if(closeAction(store.settings,!!tray&&!tray.isDestroyed())==='hide')window.hide();else app.quit();"));
});
test('early clicks and IPC requests cannot access a null state or submit account mutations',async()=>{
 const code=source('src/ui/app.js');
 const start=code.indexOf('async function call('),end=code.indexOf('function navigate(',start);
 let calls=0,actions=0,prevented=0,lastToast='';
 const sandbox={currentState:null,window:{fox:{call:async()=>{calls++;return {ok:true,data:{connection:'disconnected'}}}}},toast:msg=>lastToast=msg};
 vm.runInNewContext(code.slice(start,end),sandbox);
 await sandbox.action(()=>{actions++;})({preventDefault:()=>{prevented++;}});
 assert.equal(actions,0);assert.equal(prevented,1);assert.match(lastToast,/starting/);
 await assert.rejects(sandbox.call('login'),/starting/);assert.equal(calls,0);
 assert.equal((await sandbox.call('state')).connection,'disconnected');assert.equal(calls,1);
 sandbox.currentState={connection:'disconnected'};
 await sandbox.action(()=>{actions++;})({preventDefault(){}});
 assert.equal(actions,1);
});
test('Linux native context menu supports open, connect/disconnect and quit without a right-click event',async()=>{
 const tray=new EventEmitter();let menu,updates=0;const actions=[],errors=[];
 tray.setContextMenu=m=>{menu=m;updates++;};
 let snapshot={connection:'disconnected',location:'',busy:false,signedIn:true};
 const refresh=bindLinuxTray(tray,()=>snapshot,action=>actions.push(action),error=>errors.push(error),x=>x);
 assert.equal(tray.listenerCount('right-click'),0);
 assert.equal(menu.find(x=>x.label==='Connect').enabled,true);
 await menu.find(x=>x.label==='Connect').click();
 await menu.find(x=>x.label==='Quit Predator VPN').click();
 tray.emit('click');await Promise.resolve();assert.deepEqual(actions,['toggle','quit','open']);
 refresh();assert.equal(updates,1);
 snapshot={...snapshot,connection:'connected',location:'United Kingdom'};refresh();
 assert.equal(menu.find(x=>x.label==='Disconnect').enabled,true);assert.equal(updates,2);
 assert.deepEqual(errors,[]);
});
test('Linux engine preflight distinguishes missing TUN, pkexec and executable',()=>{
 assert.throws(()=>preflight({stat:()=>{throw Error('missing');}}),/\/dev\/net\/tun/);
 const stat=()=>({isCharacterDevice:()=>true});
 assert.throws(()=>preflight({stat,access:()=>{throw Error('missing');}}),/pkexec/);
 assert.throws(()=>preflight({stat,checkAuthorization:false,executable:'/safe/test',access:()=>{throw Error('missing');}}),/engine is missing/);
 assert.doesNotThrow(()=>preflight({stat,access:()=>{},executable:'/safe/test'}));
});
test('Linux diagnostics produce categories rather than exposing engine output',()=>{
 assert.equal(classifyDiagnostic('No authentication agent found'), 'agent');
 assert.equal(classifyDiagnostic('open /dev/net/tun: no such file or directory'),'tun');
 assert.equal(classifyDiagnostic('bind: address already in use'),'conflict');
 assert.equal(classifyDiagnostic('decode config: secret=private'),'config');
 assert.equal(classifyDiagnostic('unrecognized sensitive response'),null);
 assert.match(linuxStartMessage({exitCode:126}),/cancelled/);
 assert.match(linuxStartMessage({category:'config'}),/configuration/);
 assert(!linuxStartMessage({category:'config'}).includes('secret'));
 assert(supervisor('/engine','/cfg','/stop',2).includes('>/dev/null 2>&1 &'));
 assert(supervisor('/engine','/cfg','/stop',2,true).includes('>/dev/null &'));
});
test('Linux app id, launcher class and icon sizes remain synchronized',()=>{
 const pkg=require('../package.json'),build=source('scripts/build-linux.cjs');
 assert.equal(pkg.desktopName,'predator-vpn.desktop');
 assert(build.includes("executableName:'predator-vpn'"));
 assert(build.includes("StartupWMClass:'predator-vpn'"));
 assert(build.includes("syncDesktopName:true"));
 assert(build.includes("icon:'packaging/linux/icons'"));
 for(const n of [16,24,32,48,64,128,256,512]){
  const buf=fs.readFileSync('packaging/linux/icons/'+n+'x'+n+'.png');
  assert.equal(buf.readUInt32BE(16),n);assert.equal(buf.readUInt32BE(20),n);
 }
});


test('login guidance distinguishes an unknown account without modifying authentication or retrying credentials',()=>{
 const code=source('src/ui/app.js'),start=code.indexOf('function signInMessage('),end=code.indexOf("$('login-form').addEventListener",start);
 const sandbox={};vm.runInNewContext(code.slice(start,end),sandbox);
 assert.match(sandbox.signInMessage({message:'Unknown account'}),/existing service account/);
 assert.match(sandbox.signInMessage({message:'Incorrect password'}),/rejected the password/);
 assert.equal(sandbox.signInMessage({message:'HTTP 406'}),'HTTP 406');
});
