// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Export categories instead of raw provider responses, URLs, paths or account data.
const rules=[
  [/authentication agent|polkit|pkexec|authorization was cancelled/i,'Linux authorization / Polkit'],
  [/\/dev\/net\/tun|tunnel adapter|TUN adapter|tunnel permissions/i,'System TUN adapter'],
  [/configuration rejected|rejected its configuration|invalid config/i,'Tunnel configuration'],
  [/already in use|conflicting VPN|resource busy/i,'Local interface or port conflict'],
  [/engine shutdown could not be confirmed|tunnel cleanup required/i,'Tunnel cleanup unconfirmed'],
  [/engine is missing|engine is incompatible|could not start|engine stopped/i,'Tunnel engine startup or exit'],
  [/TLS|certificate|handshake/i,'TLS connection or validation'],
  [/DNS|resolve|ENOTFOUND|EAI_AGAIN/i,'DNS resolution'],
  [/quota|allowance|pass was rejected|token|authentication|sign.in|account/i,'Account or session'],
  [/CONNECT rejected|CONNECT timed out|CONNECT closed/i,'Proxy CONNECT'],
  [/connectivity check failed|connection interrupted|network offline/i,'Connectivity interruption'],
  [/connectivity verified again|connection recovered/i,'Connectivity recovery'],
  [/retired the unhealthy transport session/i,'Transport session retired'],
  [/HTTP\/[23].*tunnel ready|automatic selected HTTP\/[23]/i,'Transport established'],
  [/updated server list|locations could not be refreshed/i,'Location catalog'],
  [/routes restored|^Disconnected/i,'Tunnel disconnected'],
  [/system VPN active|Proxy-only mode active/i,'Tunnel connected'],
  [/timeout|timed out|deadline/i,'Network timeout']
];
function category(message){
  const found=rules.find(([re])=>re.test(String(message||'').slice(0,2000)));
  return found?found[1]:'Other event (details omitted)';
}
function pick(value,allowed){return allowed.includes(value)?value:'unknown';}
function time(value){const n=typeof value==='number'?value:typeof value==='string'?Date.parse(value):NaN;return Number.isFinite(n)&&Math.abs(n)<=8640000000000000?new Date(n).toISOString():'unknown time';}
function diagnosticReport({version,platform,connection,protocol,health,udp,cleanupPending=false,settings={},logs=[]}={}){
 const safeVersion=typeof version==='string'&&/^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(version)?version:'unknown';
 const lines=['Predator VPN - privacy-filtered diagnostics','Version: '+safeVersion,'Platform: '+pick(platform,['win32','linux','darwin','android']),
 'Connection: '+pick(connection,['connected','connecting','disconnecting','disconnected']),
 'Transport: '+pick(protocol,['h1','h2','h3']),'Health: '+pick(health?.state,['verified','checking','offline','degraded','unknown']),
 'Last verified: '+time(health?.checkedAt),'Verification scope: tunnel HTTPS only; not a leak or kill switch test','Desktop kill switch: unavailable','Engine cleanup: '+(cleanupPending===true?'unconfirmed':'no pending cleanup reported'),'Mode: '+(settings.proxyOnly===true?'proxy only':'system VPN'),
 'MTU: '+(Number.isInteger(settings.mtu)&&settings.mtu>=1280&&settings.mtu<=1500?settings.mtu:'unknown'),
 'DNS preference: '+pick(settings.doh,['automatic','cloudflare','google','quad9','off']),
 udp?.mode==='candidate-relay'?'UDP relay: experimental CONNECT-UDP; not certified':'UDP relay: DNS only; general UDP unavailable',
 ...(udp?.mode==='candidate-relay'?['Candidate UDP aggregate counts: '+['flows','sent','received','failed','dropped'].map(k=>k+'='+((Number.isSafeInteger(udp[k])&&udp[k]>=0)?udp[k]:'unknown')).join(', ')]:[]),
 ...(udp?.mode==='dns-only'?['DNS relay session counts: '+['active','pending','completed','failed','dropped'].map(k=>k+'='+((Number.isSafeInteger(udp[k])&&udp[k]>=0)?udp[k]:'unknown')).join(', ')]:[]),
 'Split tunneling: '+(settings.splitTunnelingEnabled===false?'off':'on'),'Upstream proxy: '+(settings.upstream?.enabled===true?'on':'off'),
 'LAN access: '+(settings.lanAccess===false?'off':'on'),'IP preference: '+pick(settings.ipPreference,['auto','ipv4','ipv6','dual']),
 'App routing: '+(settings.splitTunnelingEnabled===false?'all apps':pick(settings.splitMode,['include','exclude'])),
 'Custom DNS configured: '+(typeof settings.customDns==='string'&&settings.customDns.length>0?'yes':'no'),
 'Destination exceptions configured: '+([settings.bypassDomains,settings.bypassCidrs].some(v=>Array.isArray(v)&&v.length>0)?'yes':'no'),
 '','Event categories (raw messages and personal/network identifiers excluded):'];
 for(const log of (Array.isArray(logs)?logs:[]).slice(-1000)){
  lines.push(time(log?.time)+' ['+pick(log?.level,['info','warn','error','debug'])+'] '+category(log?.message));
 }
 return lines.join('\n')+'\n';
}
module.exports={diagnosticReport,category};
