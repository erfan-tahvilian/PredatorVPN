// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const net=require('node:net');
function domainList(values){
 if(!Array.isArray(values)||values.length>100)throw Error('Use at most 100 domain suffixes.');
 const result=[];
 for(const raw of values){
  if(typeof raw!=='string')throw Error('Invalid domain suffix.');
  const value=raw.trim().toLowerCase().replace(/\.$/,'');
  if(value.length>253||net.isIP(value)||!value.includes('.')||!value.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))||/^\d+$/.test(value.split('.').at(-1)))throw Error('Use a domain such as example.com, without wildcards, URLs or ports.');
  if(!result.includes(value))result.push(value);
 }
 return result;
}
function cidrList(values){
 if(!Array.isArray(values)||values.length>100)throw Error('Use at most 100 IP ranges.');
 const result=[];
 for(const raw of values){
  if(typeof raw!=='string')throw Error('Invalid IP range.');
  const value=raw.trim().toLowerCase(),parts=value.split('/');
  const family=net.isIP(parts[0]),max=family===4?32:128;
  if(parts.length!==2||!family||!/^(0|[1-9]\d{0,2})$/.test(parts[1])||Number(parts[1])<1||Number(parts[1])>max)throw Error('Use IPv4 or IPv6 CIDR notation. Default routes are not allowed.');
  if(!result.includes(value))result.push(value);
 }
 return result;
}
function routingPreferences(s){
 const lanAccess=s.lanAccess??true;
 if(typeof lanAccess!=='boolean')throw Error('Invalid LAN access preference.');
 return {lanAccess,bypassDomains:domainList(s.bypassDomains??[]),bypassCidrs:cidrList(s.bypassCidrs??[])};
}
function bypassRules(s,only){
 if(s.proxyOnly||only||s.splitTunnelingEnabled===false)return [];
 const p=routingPreferences(s),rules=[];
 if(p.bypassDomains.length)rules.push({domain_suffix:p.bypassDomains,action:'route',outbound:'direct'});
 if(p.bypassCidrs.length)rules.push({ip_cidr:p.bypassCidrs,action:'route',outbound:'direct'});
 return rules;
}
function lanRules(s,only,selected){
 if(s.lanAccess!==false)return [{ip_is_private:true,action:'route',outbound:'direct'}];
 if(only)return selected.length?[{process_name:selected,ip_is_private:true,action:'reject'}]:[];
 return [{ip_is_private:true,action:'reject'}];
}
function ipPreference(s){const value=s.ipPreference??'auto';if(!['auto','ipv4','ipv6','dual'].includes(value))throw Error('Invalid IP family preference.');return value;}
function dnsStrategy(s){return {auto:'prefer_ipv4',ipv4:'ipv4_only',ipv6:'ipv6_only',dual:''}[ipPreference(s)];}
function ipFamilyRules(s,only,selected){if(s.proxyOnly)return [];const pref=ipPreference(s);if(pref==='auto'||pref==='dual'||only&&!selected.length)return [];return [{...(only?{process_name:selected}:{}),ip_version:pref==='ipv4'?6:4,action:'reject'}];}
module.exports={routingPreferences,bypassRules,lanRules,ipPreference,dnsStrategy,ipFamilyRules};
