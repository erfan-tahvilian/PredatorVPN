// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const platforms=['win32','darwin','linux','android'];
const format='predatorvpn-app-list-v1';
function normalizeApps(apps,platform){
 if(!platforms.includes(platform)||!Array.isArray(apps)||apps.length>100)throw Error('Invalid app list (maximum 100 apps).');
 const pattern=platform==='android'?/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/:platform==='win32'?/^[-\p{L}\p{N}_ .()+]+\.exe$/iu:/^[-\p{L}\p{N}_ .()+]+$/u;
 const seen=new Set(),out=[];
 for(const raw of apps){
  if(typeof raw!=='string'||raw.length>255||raw!==raw.trim()||!pattern.test(raw))throw Error('Invalid app identifier for this platform.');
  const key=platform==='win32'?raw.toLowerCase():raw;
  if(!seen.has(key)){seen.add(key);out.push(raw);}
 }
 return out;
}
function encodeApps(apps,platform){return JSON.stringify({format,platform,apps:normalizeApps(apps,platform)},null,2);}
function decodeApps(text,platform){
 if(typeof text!=='string'||text.length>65536)throw Error('App list is too large.');
 let value;try{value=JSON.parse(text);}catch{throw Error('Invalid app list JSON.');}
 if(!value||value.format!==format||value.platform!==platform||Object.keys(value).some(k=>!['format','platform','apps'].includes(k)))throw Error('Choose a Predator VPN app list exported from the same platform.');
 return normalizeApps(value.apps,platform);
}
function mergeApps(previous,incoming,platform,mode){
 if(!['merge','replace'].includes(mode))throw Error('Invalid import mode.');
 return normalizeApps(mode==='merge'?[...normalizeApps(previous,platform),...normalizeApps(incoming,platform)].filter((v,i,a)=>a.findIndex(x=>platform==='win32'?x.toLowerCase()===v.toLowerCase():x===v)===i):incoming,platform);
}
const api={normalizeApps,encodeApps,decodeApps,mergeApps};
if(typeof module!=='undefined'&&module.exports)module.exports=api;
else window.appListTransfer=api;
