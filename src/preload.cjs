// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
const {contextBridge,ipcRenderer}=require('electron');
const channels=['releaseNotes','ackReleaseNotes','checkUpdates','verifyUpdate','downloadUpdate','cancelAccountLogin','accountPreferences','selectAccount','removeAccount','state','desktopGuardMode','recoverDesktopGuard','login','verify','answerCaptcha','cancelCaptcha','logout','servers','ping','cancelPing','account','activate','settings','theme','accentColor','locationSort','locationPreferences','appPreference','quickTransport','connectionMode','testUpstream','setLanProxyPassword','splitApps','apps','appIcon','select','connect','cancel','disconnect','exit','exportBackup','restoreBackup','clearLogs','exportLogs','openLink','quit'];
contextBridge.exposeInMainWorld('fox',{
  call:(channel,...args)=>{if(!channels.includes(channel))throw Error('Unsupported action');return ipcRenderer.invoke('fox:'+channel,...args);},
  onState:callback=>{const listener=(_event,state)=>callback(state);ipcRenderer.on('fox:state',listener);return ()=>ipcRenderer.removeListener('fox:state',listener);}
});
