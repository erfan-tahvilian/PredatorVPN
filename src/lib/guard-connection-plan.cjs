// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const net=require('node:net');
const {policy,compatible}=require('./kill-switch-policy.cjs');
function canonicalIP(value){
 const family=net.isIP(value);
 if(family===4)return value;
 if(family===6&&!value.includes('%'))return new URL('http://['+value+']/').hostname.slice(1,-1);
 return null;
}
// Construct a narrowly scoped pre-connect permit from already resolved
// provider endpoints. The caller must use the existing trusted resolver
// before arming, never resolve a new address through the guarded path.
function planGuardConnection({platform,mode,settings,resolved,owner}){
 if(!compatible(settings)||!Array.isArray(resolved)||!resolved.length||resolved.length>5)throw Error('Guarded connection prerequisites unavailable');
 if(!['auto','h1','h2','h3'].includes(settings.transport))throw Error('Unsupported guarded transport');
 const protocols=settings.transport==='auto'?['tcp','udp']:settings.transport==='h3'?['udp']:['tcp'];
 const peers=[],attempts=[];
 for(const item of resolved){
  const candidate=item?.candidate,ip=item?.ip;
  if(!candidate||typeof candidate.host!=='string'||candidate.host.length>253||
     !(net.isIP(candidate.host)||/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(candidate.host))||
     !Number.isInteger(candidate.port)||candidate.port<1||candidate.port>65535||
     !net.isIP(ip)||ip.includes('%'))throw Error('Invalid guarded provider endpoint');
  for(const protocol of protocols)peers.push({ip,port:candidate.port,protocol});
  attempts.push(Object.freeze({candidate:Object.freeze({...candidate}),ip}));
 }
 const bootstrap=policy({platform,mode,stage:'bootstrap',interfaceName:platform==='darwin'?null:platform==='linux'?'foxvpn0':'FoxVPN',settings,peers,owner});
 const base=structuredClone(settings);
 function selected(index){if(!Number.isInteger(index)||!attempts[index])throw Error('Unplanned guard endpoint');return attempts[index];}
 return Object.freeze({bootstrap,attempts:Object.freeze(attempts),settingsFor(index){
  // Preserve the original catalog hostname for TLS identity checking.
  return {...structuredClone(base),edge:selected(index).ip};
 },verifyTransport(index,transport){
  const chosen=selected(index),proto=transport?.protocol;
  const wire=proto==='h3'?'udp':proto==='h1'||proto==='h2'?'tcp':null;
  if(!wire||!protocols.includes(wire)||(base.transport!=='auto'&&proto!==base.transport)||
     canonicalIP(transport.edgeIP)!==canonicalIP(chosen.ip)||transport.candidate?.host!==chosen.candidate.host||
     transport.candidate?.port!==chosen.candidate.port)throw Error('Guarded transport differs from pre-authorized endpoint');
  return true;
 }});
}
module.exports={planGuardConnection};
