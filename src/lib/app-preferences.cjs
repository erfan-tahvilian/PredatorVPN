// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const defaults={launchAtStartup:false,startMinimized:false,autoConnect:false,closeBehavior:'tray',automaticUpdates:true,compactDesktop:false,language:'en'};
function preferences(value={}){
 const out={};
 for(const [key,fallback] of Object.entries(defaults)){
  const v=value[key]===undefined?fallback:value[key];
  if(typeof fallback==='boolean'?typeof v!=='boolean':!(key==='language'?['en','fa','ja']:['tray','quit']).includes(v))throw Error('Invalid application preference: '+key);
  out[key]=v;
 }
 return out;
}
function startupSupported(platform,packaged){return packaged&&['win32','darwin'].includes(platform);}
function startupPlan(settings,{platform,packaged,hasTray,signedIn,loadError,online}){
 const p=preferences(settings);
 return {hidden:p.startMinimized&&packaged&&hasTray&&platform==='win32',connect:p.autoConnect&&signedIn&&!loadError&&online&&packaged};
}
function closeAction(settings,hasTray){return preferences(settings).closeBehavior==='tray'&&hasTray?'hide':'quit';}
function trayStatus(connection,health){if(connection==='connected')return health==='verified'?'connected':'checking';if(connection==='connecting'||connection==='disconnecting')return 'checking';return 'disconnected';}
module.exports={preferences,startupSupported,startupPlan,closeAction,trayStatus,defaults};
