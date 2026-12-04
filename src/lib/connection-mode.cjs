// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
function connectionMode(s){
 if(s.proxyOnly)return 'proxy';
 if(s.splitTunnelingEnabled===false)return 'all';
 return s.splitMode==='include'?'selected':(s.excludedApps?.length||s.bypassDomains?.length||s.bypassCidrs?.length)?'exclude':'all';
}
function setConnectionMode(s,mode){
 if(!['all','selected','exclude','proxy'].includes(mode))throw Error('Unknown connection mode.');
 return {...s,proxyOnly:mode==='proxy',splitTunnelingEnabled:mode==='all'?false:mode==='proxy'?s.splitTunnelingEnabled:true,splitMode:mode==='selected'?'include':mode==='exclude'?'exclude':s.splitMode};
}
module.exports={connectionMode,setConnectionMode};
