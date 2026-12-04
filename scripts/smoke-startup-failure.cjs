// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const Module=require('node:module');
const {app,BrowserWindow}=require('electron');
fs.mkdirSync('test-results',{recursive:true});
app.setPath('userData',path.resolve('test-results/startup-failure-profile'));
app.setPath('sessionData',path.resolve('test-results/startup-failure-profile'));
app.disableHardwareAcceleration();
const load=Module._load;
Module._load=function(id,parent,isMain){
 const exports=load.apply(this,arguments);
 if(id==='electron'&&parent?.filename.endsWith(path.join('src','main.cjs'))){
  return new Proxy(exports,{get(target,key){if(key==='Tray')return class {constructor(){throw Error('Simulated unavailable desktop tray');}};return Reflect.get(target,key);}});
 }
 return exports;
};
require('../src/main.cjs');
Module._load=load;
async function run(){
 const win=BrowserWindow.getAllWindows()[0];
 if(!win){setTimeout(run,100);return;}
 win.hide();
 try{
  if(win.webContents.isLoading())await new Promise(resolve=>win.webContents.once('did-finish-load',resolve));
  const result=await win.webContents.executeJavaScript("window.fox.call('state')");
  assert(result.ok);assert.equal(result.data.connection,'disconnected');
  assert(result.data.logs.some(l=>l.message.includes('System tray unavailable')));
  const login=await win.webContents.executeJavaScript("window.fox.call('login',{email:'',password:''})");
  assert.equal(login.ok,false);assert.match(login.error,/email and password/);
  const connect=await win.webContents.executeJavaScript("window.fox.call('connect')");
  assert.equal(connect.ok,true);
  fs.writeFileSync('test-results/startup-failure-smoke-status.txt','PASS: real Electron main remains usable after tray creation failure; login IPC registered; safe no-account connect');
  win.close(); // Must quit, rather than hide an unrecoverable window.
 }catch(error){fs.writeFileSync('test-results/startup-failure-smoke-status.txt','FAIL: '+error.stack);app.quit();}
}
app.whenReady().then(()=>setTimeout(run,250));
