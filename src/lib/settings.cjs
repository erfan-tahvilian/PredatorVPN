// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
const net = require('node:net');
const {locationPreferences}=require('./locations.cjs');
const {routingPreferences,bypassRules,lanRules,ipPreference,dnsStrategy,ipFamilyRules}=require('./routing-preferences.cjs');
const {validLanPassword}=require('./lan-proxy-auth.cjs');
const {preferences,defaults:appDefaults}=require('./app-preferences.cjs');
const DEFAULT_BOOTSTRAP_URLS=['https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt'];
const RETIRED_BOOTSTRAP_URLS=new Set(['https://raw.githubusercontent.com/erfan-tahvilian/PredatorVPN/main/docs/bootstrap/working-nodes.txt','https://cdn.jsdelivr.net/gh/erfan-tahvilian/PredatorVPN@main/docs/bootstrap/working-nodes.txt']);
const DEFAULTS={...appDefaults,killSwitchMode:'off',lanAccess:true,bypassDomains:[],bypassCidrs:[],transport:'auto',warpMode:'off',ipPreference:'auto',theme:'system',accentColor:'orange',locationSort:'ping-asc',favoriteLocations:[],recentLocations:[],preferredCountries:[],splitMode:'exclude',splitTunnelingEnabled:true,accountRecoveryEnabled:false,proxyOnly:false,bind:'127.0.0.1',lanProxyPassword:'',socksPort:1080,httpProxyEnabled:false,httpProxyPort:1081,mtu:1500,doh:'automatic',customDns:'',edge:'',exitCheck:true,excludedApps:[],upstream:{enabled:false,type:'socks5',host:'',port:1080,username:'',password:''},serverId:'REC',bootstrapSubUrl:'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt',bootstrapSubUrls:[...DEFAULT_BOOTSTRAP_URLS],subscriptionsEnabled:false};
function host(value) {return typeof value==='string' && value.length<=253 && (net.isIP(value)>0 || /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(value));}
function port(value) {return Number.isInteger(value)&&value>0&&value<=65535;}
function validate(input, platform=process.platform) {
  const normalized={...input};
  // Retire the experimental external WARP settings from older local builds.
  delete normalized.warpBackupEnabled;delete normalized.warpBackupPort;
  // Remove the deprecated in-repository feed from saved and new settings.
  // Preserve intentionally empty lists and users' custom subscriptions.
  if(!Array.isArray(normalized.bootstrapSubUrls)){
    const legacy=typeof normalized.bootstrapSubUrl==='string'?normalized.bootstrapSubUrl.trim():'';
    normalized.bootstrapSubUrls=legacy&&!RETIRED_BOOTSTRAP_URLS.has(legacy)?[legacy]:[...DEFAULT_BOOTSTRAP_URLS];
  }else{
    const previous=normalized.bootstrapSubUrls;
    const remaining=previous.filter(u=>typeof u!=='string'||!RETIRED_BOOTSTRAP_URLS.has(u.trim()));
    normalized.bootstrapSubUrls=previous.length&&!remaining.length?[...DEFAULT_BOOTSTRAP_URLS]:remaining;
  }
  if(!Array.isArray(normalized.bootstrapSubUrls))throw Error("Invalid Bootstrap URL list.");
  const seen=new Set();
  normalized.bootstrapSubUrls=normalized.bootstrapSubUrls.map(u=>{
    if(typeof u!=="string")throw Error("Bootstrap subscriptions must be links.");
    const value=u.trim();
    if(!value)return "";
    if(value.length>2048)throw Error("Bootstrap URL is too long.");
    let parsed;try{parsed=new URL(value);}catch{throw Error("Invalid Bootstrap URL.");}
    if(!["https:","http:"].includes(parsed.protocol)||parsed.username||parsed.password)
      throw Error("Bootstrap subscription must be an http(s) URL without embedded credentials.");
    if(seen.has(value))return "";
    seen.add(value);return value;
  }).filter(Boolean);
  normalized.bootstrapSubUrl=normalized.bootstrapSubUrls[0]||"";
  if(normalized.subscriptionsEnabled===undefined)normalized.subscriptionsEnabled=false;
  const s={...DEFAULTS,...normalized,...locationPreferences(normalized),...preferences(normalized),...routingPreferences(normalized),ipPreference:ipPreference(normalized),exitCheck:true,upstream:{...DEFAULTS.upstream,...input.upstream}};
  if(JSON.stringify(s.bootstrapSubUrls).length>1024*1024)throw Error("Bootstrap subscriptions are too large.");
  if(!['off','standard','advanced'].includes(s.killSwitchMode))throw Error('Invalid desktop Kill Switch mode.');
  if(!['auto','off'].includes(s.warpMode))throw Error('Invalid WARP preference.');
  if(!['auto','h2','h3','h1'].includes(s.transport))throw Error('Choose a valid connection protocol.');
  if(!['dark','light','system'].includes(s.theme))throw Error('Choose a valid theme.');
  if(!['orange','gold','blue','teal','emerald','red','purple','pink','indigo','cyan'].includes(s.accentColor))throw Error('Choose a valid accent color.');
  if(!['ping-asc','ping-desc','name-asc','name-desc'].includes(s.locationSort))throw Error('Choose a valid location order.');
  if(!['exclude','include'].includes(s.splitMode))throw Error('Choose a valid VPN routing mode.');
  if(!validLanPassword(s.lanProxyPassword))throw Error('LAN proxy password must be 12 to 255 UTF-8 bytes with no control characters.');
  if(!['127.0.0.1','0.0.0.0'].includes(s.bind))throw Error('Invalid SOCKS bind address.');
  if(!Number.isInteger(s.mtu)||s.mtu<1280||s.mtu>1500)throw Error('MTU must be an integer between 1280 and 1500 bytes.');
  if(typeof s.httpProxyEnabled!=='boolean'||!port(s.httpProxyPort)||s.httpProxyEnabled&&s.httpProxyPort===s.socksPort)throw Error('HTTP proxy needs a valid port different from SOCKS5.');
  if(!port(s.socksPort))throw Error('SOCKS port must be between 1 and 65535.');
  if(!['automatic','cloudflare','google','quad9','off'].includes(s.doh))throw Error('Invalid DNS provider.');
  if(s.customDns && !net.isIP(s.customDns))throw Error('Custom DNS must be an IP address.');
  if(s.edge && !host(s.edge))throw Error('Custom edge must be a hostname or IP address.');
  if(!['socks5','http'].includes(s.upstream.type)||!port(s.upstream.port))throw Error('Invalid upstream proxy type or port.');
  if(s.upstream.enabled&&!host(s.upstream.host))throw Error('Enter a valid upstream proxy hostname.');
  if(!Array.isArray(s.excludedApps)||s.excludedApps.length>100||s.excludedApps.some(p=>typeof p!=='string'||!(platform!=='win32'?/^[-\p{L}\p{N}_ .()+]+$/u:/^[-\p{L}\p{N}_ .()+]+\.exe$/iu).test(p)))throw Error('One or more selected apps have an unsupported process name.');
  for(const key of ['proxyOnly','exitCheck','subscriptionsEnabled','splitTunnelingEnabled','accountRecoveryEnabled'])if(typeof s[key]!=='boolean')throw Error('Invalid setting.');
  if(typeof s.upstream.enabled!=='boolean'||typeof s.upstream.username!=='string'||typeof s.upstream.password!=='string')throw Error('Invalid upstream credentials.');
  if(typeof s.serverId!=='string'||s.serverId.length>512)throw Error('Invalid server selection.');
  return s;
}
function engineConfig(s, edgeIP, proxyIP, networkDns, platform=process.platform, {generalUDPCandidate=false,ownedWarpPath=null,guarded=false}={}) {
  const paths=require('node:path');
  if(guarded&&(!require('./kill-switch-policy.cjs').compatible(s)||!net.isIP(edgeIP)||proxyIP||ownedWarpPath))throw Error('Invalid guarded tunnel routing.');
  if(ownedWarpPath!==null&&(!paths[platform==='win32'?'win32':'posix'].isAbsolute(ownedWarpPath)||paths[platform==='win32'?'win32':'posix'].basename(ownedWarpPath)!==(platform==='win32'?'predator-warp.exe':'predator-warp')))throw Error('Invalid owned WARP executable path.');
  const providers={automatic:'1.1.1.1',cloudflare:'1.1.1.1',google:'8.8.8.8',quad9:'9.9.9.9'};
  const dns=s.customDns ? {type:'tcp',server:s.customDns} : s.doh==='off' ? (networkDns?{type:'tcp',server:networkDns,detour:'direct'}:{type:'local'}) : s.doh==='automatic' ? {type:'udp',server:'1.1.1.1'} : {type:'https',server:providers[s.doh],path:'/dns-query'};
  if(dns.type!=='local'&&!dns.detour)dns.detour='fox';
  const excluded=[edgeIP,proxyIP].filter(Boolean).map(ip=>ip+(net.isIP(ip)===6?'/128':'/32'));
  const own=guarded?[platform==='win32'?'sing-box.exe':'sing-box']:platform==='linux'?['predator-vpn','Predator VPN','fox-vpn','Fox VPN','electron','sing-box','fox-h3']:platform==='darwin'?['Predator VPN','Predator VPN Helper','Fox VPN','Fox VPN Helper','Electron','sing-box','fox-h3']:['Predator VPN.exe','Fox VPN.exe','electron.exe','sing-box.exe','fox-h3.exe'];
  const selected=s.splitTunnelingEnabled===false?[]:[...new Set(s.excludedApps.map(name=>platform==='darwin'?name.replace(/\.app$/i,''):name))];
  const only=s.splitTunnelingEnabled!==false&&s.splitMode==='include';
  return {
    log:{level:'info',timestamp:true},
    dns:{servers:[{tag:'private',...dns}],final:'private',disable_cache:false,disable_expire:false,cache_capacity:4096,...(dnsStrategy(s)?{strategy:dnsStrategy(s)}:{})},
    inbounds:[{type:'tun',tag:'tun',...(platform==='darwin'?{}:{interface_name:platform==='linux'?'foxvpn0':'FoxVPN'}),address:['172.29.0.1/30','fdfe:dcba:9876::1/126'],mtu:s.mtu??1500,auto_route:true,strict_route:true,stack:platform==='linux'?'gvisor':'mixed',...(excluded.length?{route_exclude_address:excluded}:{})}],
    outbounds:[{type:'socks',tag:'fox',server:'127.0.0.1',server_port:s.socksPort,version:'5'},{type:'direct',tag:'direct'}],
    route:{auto_detect_interface:true,final:only?'direct':'fox',rules:[
      ...(ownedWarpPath?[{process_path:[ownedWarpPath],action:'route',outbound:'direct'}]:[]),
      {action:'sniff'}, {protocol:'dns',action:'hijack-dns'},
      {process_name:[...own,...(only?[]:selected)],action:'route',outbound:'direct'},
      ...lanRules(s,only,selected),
      ...bypassRules(s,only),
      ...ipFamilyRules(s,only,selected),
      ...(only?(selected.length?[...(generalUDPCandidate===true?[]:[{process_name:selected,network:'udp',action:'reject'}]),{process_name:selected,action:'route',outbound:'fox'}]:[]):generalUDPCandidate===true?[]:[{network:'udp',action:'reject'}])
    ]}
  };
}
module.exports={DEFAULTS,validate,engineConfig,host,port};
