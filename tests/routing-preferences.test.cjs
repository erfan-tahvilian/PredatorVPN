// SPDX-License-Identifier: GPL-3.0-or-later
const {test}=require('node:test'),assert=require('node:assert/strict');
const {DEFAULTS,validate,engineConfig}=require('../src/lib/settings.cjs');
const {routingPreferences}=require('../src/lib/routing-preferences.cjs');
test('legacy routing retains LAN access and no destination exceptions',()=>{
 assert.deepEqual(routingPreferences({}),{lanAccess:true,bypassDomains:[],bypassCidrs:[]});
 assert.deepEqual(routingPreferences({bypassDomains:['Example.COM.','example.com'],bypassCidrs:['192.0.2.0/24','2001:DB8::/32']}),{lanAccess:true,bypassDomains:['example.com'],bypassCidrs:['192.0.2.0/24','2001:db8::/32']});
});
test('malformed domains, non-CIDR ranges and default routes are rejected',()=>{
 for(const value of ['https://example.com','*.example.com','example.com:443','127.0.0.1','com','a..com','a-.com'])assert.throws(()=>routingPreferences({bypassDomains:[value]}),/domain/);
 for(const value of ['0.0.0.0/0','::/0','192.0.2.0/33','2001:db8::/129','192.0.2.1','example.com/24'])assert.throws(()=>routingPreferences({bypassCidrs:[value]}),/CIDR/);
 assert.throws(()=>routingPreferences({lanAccess:'false'}),/LAN/);
});
test('destination exceptions are explicit, precede UDP rejection, and never override the LAN block',()=>{
 for(const platform of ['win32','linux','darwin']){
  const s=validate({...DEFAULTS,lanAccess:false,bypassDomains:['example.com'],bypassCidrs:['192.0.2.0/24']},platform);
  const rules=engineConfig(s,null,null,null,platform).route.rules;
  const lan=rules.findIndex(r=>r.ip_is_private),domain=rules.findIndex(r=>r.domain_suffix),cidr=rules.findIndex(r=>r.ip_cidr),udp=rules.findIndex(r=>r.network==='udp');
  assert.equal(rules[lan].action,'reject');assert(lan<domain&&domain<cidr&&cidr<udp);assert.equal(rules[domain].outbound,'direct');
  assert.equal(rules[cidr].outbound,'direct');
  for(const override of [{splitTunnelingEnabled:false},{splitMode:'include'},{proxyOnly:true}]){
   const next=engineConfig({...s,...override},null,null,null,platform).route.rules;assert(!next.some(r=>r.domain_suffix||r.ip_cidr));
  }
 }
});
test('LAN block in selected-app mode is scoped to selected apps',()=>{
 const s=validate({...DEFAULTS,lanAccess:false,splitMode:'include',excludedApps:['chrome.exe']},'win32');
 const rules=engineConfig(s,null,null,null,'win32').route.rules;
 assert.deepEqual(rules.find(r=>r.ip_is_private),{process_name:['chrome.exe'],ip_is_private:true,action:'reject'});
 assert.equal(engineConfig(s,null,null,null,'win32').route.final,'direct');
});


test('IP family preference retains both TUN routes and rejects the opposite captured family',()=>{
 for(const platform of ['win32','darwin','linux'])for(const [ipPreference,strategy,blocked] of [['auto','prefer_ipv4',null],['dual',undefined,null],['ipv4','ipv4_only',6],['ipv6','ipv6_only',4]]){
  const settings=validate({...DEFAULTS,ipPreference},platform),config=engineConfig(settings,null,null,null,platform);
  assert.deepEqual(config.inbounds[0].address,['172.29.0.1/30','fdfe:dcba:9876::1/126']);
  assert.equal(config.dns.strategy,strategy);
  assert.deepEqual(config.route.rules.filter(r=>r.ip_version),blocked?[{ip_version:blocked,action:'reject'}]:[]);
  assert.equal(config.route.final,'fox');
  const app=platform==='win32'?'chrome.exe':'chrome';
  const selected=engineConfig({...settings,splitMode:'include',excludedApps:[app]},null,null,null,platform);
  assert.deepEqual(selected.route.rules.filter(r=>r.ip_version),blocked?[{process_name:[app],ip_version:blocked,action:'reject'}]:[]);
 }
 assert.throws(()=>validate({...DEFAULTS,ipPreference:'invalid'}),/IP family/);
});


test('all-app profiles retain dual-family strict routes, reject private and general UDP, and keep configured encrypted DNS inside SOCKS',()=>{
 for(const platform of ['win32','darwin','linux'])for(const family of ['auto','ipv4','ipv6','dual'])for(const doh of ['automatic','cloudflare','google','quad9']){
  const s=validate({...DEFAULTS,lanAccess:false,splitTunnelingEnabled:false,excludedApps:[platform==='win32'?'chrome.exe':'chrome'],bypassDomains:['example.test'],bypassCidrs:['192.0.2.0/24'],ipPreference:family,doh},platform);
  const c=engineConfig(s,'203.0.113.1',null,null,platform),tun=c.inbounds[0],rules=c.route.rules;
  assert.equal(tun.strict_route,true);assert.equal(tun.auto_route,true);assert.equal(tun.address.length,2);
  assert.equal(c.dns.servers[0].detour,'fox');assert.equal(c.route.final,'fox');
  assert.equal(rules.find(r=>r.ip_is_private).action,'reject');assert.equal(rules.at(-1).network,'udp');assert.equal(rules.at(-1).action,'reject');
  assert(!rules.some(r=>r.domain_suffix||r.ip_cidr));
  // Known control plane exclusions remain; this is a config check, not a live leak test.
  assert.deepEqual(tun.route_exclude_address,['203.0.113.1/32']);
  assert.equal(rules.filter(r=>r.outbound==='direct').length,1);
 }
});
