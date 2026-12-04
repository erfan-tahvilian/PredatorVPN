// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Native firewall candidate, not enabled in the public connection controller
// until enforcement, startup recovery and rollback pass OS-specific tests.
const net=require('node:net'),path=require('node:path');
const {randomBytes}=require('node:crypto');
function compatible(s={}){
 return !s.proxyOnly&&s.bind==='127.0.0.1'&&s.lanAccess===false&&s.doh!=='off'&&
 !s.upstream?.enabled&&s.warpMode!=='auto'&&!s.subscriptionsEnabled&&(s.splitTunnelingEnabled===false||
 (s.splitMode!=='include'&&['excludedApps','bypassDomains','bypassCidrs'].every(k=>Array.isArray(s[k])&&s[k].length===0)));
}
function policy({platform,mode,interfaceName,peers=[],settings,owner=randomBytes(12).toString('hex'),stage='tunnel'}){
 if(!['win32','linux','darwin'].includes(platform)||!['standard','advanced'].includes(mode))throw Error('Invalid firewall policy');
 if(!compatible(settings))throw Error('Firewall protection requires all-app VPN, local proxy, tunneled DNS and no active bypass or upstream routes.');
 if(!['bootstrap','tunnel'].includes(stage))throw Error('Invalid firewall stage');
 if(!/^[a-f0-9]{24}$/.test(owner))throw Error('Invalid policy owner');
 if(stage==='bootstrap'&&platform==='darwin'){if(interfaceName!==null)throw Error('Bootstrap PF policy has no tunnel interface');}
 else if(typeof interfaceName!=='string'||(platform==='linux'?interfaceName!=='foxvpn0':platform==='darwin'?!/^utun(?:0|[1-9]\d{0,3})$/.test(interfaceName):interfaceName!=='FoxVPN'))throw Error('Invalid tunnel interface identity');
 if(!Array.isArray(peers)||peers.length<1||peers.length>16)throw Error('Invalid firewall peer list');
 const unique=new Map();
 for(const p of peers){
  const family=net.isIP(p?.ip);
  if(!family||p.ip.includes('%')||!['tcp','udp'].includes(p.protocol)||!Number.isInteger(p.port)||p.port<1||p.port>65535)throw Error('Invalid firewall peer');
  if(family===4){const a=p.ip.split('.').map(Number);if(a[0]===0||a[0]===10||a[0]===127||a[0]>=224||a[0]===169&&a[1]===254||a[0]===172&&a[1]>=16&&a[1]<=31||a[0]===192&&a[1]===168||a[0]===100&&a[1]>=64&&a[1]<=127)throw Error('Nonpublic firewall peer');}
  else if(!/^[23][0-9a-f]{3}:/i.test(p.ip))throw Error('Nonpublic firewall peer');
  const item=Object.freeze({ip:p.ip,protocol:p.protocol,port:p.port,family});unique.set([p.ip,p.protocol,p.port].join('|'),item);
 }
 return Object.freeze({platform,mode,interfaceName,owner,peers:Object.freeze([...unique.values()]),...(stage==='bootstrap'?{stage}: {})});
}
function linuxRules(p){
 if(p.platform!=='linux')throw Error('Wrong firewall platform');
 const table='predatorvpn_'+p.owner;
 const lines=['table inet '+table+' {',' chain guard_output {','  type filter hook output priority -5; policy drop;','  oifname "lo" accept'];
 if(p.stage!=='bootstrap')lines.push('  oifname "'+p.interfaceName+'" accept');
 for(const peer of p.peers)lines.push('  '+(peer.family===4?'ip':'ip6')+' daddr '+peer.ip+' '+peer.protocol+' dport '+peer.port+' accept');
 lines.push('  ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept','  ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept','  ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept','  counter drop',' }','}');
 return Object.freeze({table,install:lines.join('\n')+'\n',remove:'delete table inet '+table+'\n'});
}
function macRules(p){
 if(p.platform!=='darwin')throw Error('Wrong firewall platform');
 // A verified parent anchor and native state handling are prerequisites.
 const lines=['pass out quick on lo0 all no state','pass in quick on lo0 all no state'];
 if(p.stage!=='bootstrap')lines.push('pass out quick on '+p.interfaceName+' all no state','pass in quick on '+p.interfaceName+' all no state');
 for(const peer of p.peers){
  const family=peer.family===4?'inet':'inet6';
  lines.push('pass out quick '+family+' proto '+peer.protocol+' from any to '+peer.ip+' port '+peer.port+' no state');
  lines.push('pass in quick '+family+' proto '+peer.protocol+' from '+peer.ip+' port '+peer.port+' to any no state');
 }
 // Block inbound too: later stateful pass rules must not establish an
 // inbound flow whose reverse packets escape the output guard.
 lines.push('pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 no state',
 'pass in quick inet proto udp from any port 67 to any port 68 no state',
 'pass out quick inet6 proto udp from any port 546 to ff02::1:2 port 547 no state',
 'pass in quick inet6 proto udp from fe80::/10 port 547 to any port 546 no state',
 'pass out quick inet6 proto icmp6 icmp6-type { routersol, neighbrsol, neighbradv } no state',
 'pass in quick inet6 proto icmp6 from fe80::/10 to any icmp6-type { routeradv, neighbrsol, neighbradv } no state',
 'block drop in quick all','block drop out quick all');
 return Object.freeze({anchor:'com.predatorvpn/guard-'+p.owner,install:lines.join('\n')+'\n',remove:''});
}
function windowsArguments(p,appDirectory,operation='check'){
 if(p.platform!=='win32'||p.stage==='bootstrap'||operation!=='check'||typeof appDirectory!=='string'||!path.win32.isAbsolute(appDirectory)||! /^[A-Za-z]:/.test(appDirectory)||appDirectory.charCodeAt(2)!==92||/[\x00-\x1f]/.test(appDirectory))throw Error('Invalid Windows firewall operation');
 return [operation,p.interfaceName,appDirectory,...p.peers.map(v=>v.protocol+','+v.ip+','+v.port)];
}
class GuardLifecycle{
 constructor(adapter,{journal=null}={}){this.adapter=adapter;this.journal=journal;this.state='off';this.current=null;this.pending=null;this.tail=Promise.resolve();
  if(journal&&(typeof journal.load!=='function'||typeof journal.save!=='function'))throw Error('Invalid guard session journal');
 }
 // Write ownership intent before a native mutation. A missing acknowledgement
 // is never treated as proof of absence after a restart.
 async checkpoint(current=this.current,pending=this.pending){if(this.journal)await this.journal.save({schema:1,current,pending});}
 restoreJournal(){return this.run(async()=>{
  if(!this.journal||this.current||this.pending)throw Error('Guard session recovery unavailable');
  this.state='uncertain';
  const record=await this.journal.load();
  // Empty storage is not evidence that persistent native rules are absent.
  // An adapter with an independent namespace inventory must reconcile it
  // before the controller is permitted to report off or attempt a new arm.
  this.current=record?.current||null;this.pending=record?.pending||null;
  if(typeof this.adapter.checkOwnership==='function')await this.adapter.checkOwnership(this.current,this.pending);
  if(!this.current){this.state='off';return this.state;}
  // A journal records ownership, never active tunnel or protection status.
  if(!this.pending){
   let status;
   try{status=typeof this.adapter.recover==='function'?await this.adapter.recover(this.current):await this.observe(this.current);}catch{status='unknown';}
   if(status==='present'&&this.current.stage==='bootstrap')this.state='blocked';
  }
  return this.state;
 });}
 run(fn){const next=this.tail.then(fn);this.tail=next.catch(()=>{});return next;}
 arm(p){return this.run(async()=>{
  if(this.current||this.pending||this.state!=='off')throw Error('An existing or uncertain firewall policy requires explicit recovery');
  this.state='arming';this.current=p;
  try{await this.checkpoint();await this.adapter.install(p);if(await this.adapter.status(p)!=="present")throw Error('Native firewall verification failed');this.state=p.stage==='bootstrap'?'blocked':'armed';}
  catch(e){this.state='uncertain';throw e;}
 });}
 // Restore ownership without assuming a live tunnel. A known policy
 // remains blocked/uncertain until explicitly removed or revalidated.
 restore(p){return this.run(async()=>{
  if(this.current||this.pending)throw Error('An existing firewall policy requires explicit recovery');
  this.current=p;this.state='uncertain';
  await this.checkpoint();
  const status=typeof this.adapter.recover==='function'?await this.adapter.recover(p):await this.observe(p);
  if(status==='present'&&p.stage==='bootstrap')this.state='blocked';
  // Even absent does not authorize implicit unblocking or rearming.
  return this.state;
 });}
 async observe(p){try{return await this.adapter.status(p);}catch{return 'unknown';}}
 // Re-use a blocked policy only after the native adapter proves the exact
 // requested interface/peer policy. Never silently remove or replace it.
 resume(p){return this.run(async()=>{
  if(this.pending||!this.current||JSON.stringify(this.current)!==JSON.stringify(p))throw Error('Firewall policy change requires explicit recovery');
  this.state='uncertain';
  if(await this.observe(this.current)!=='present')throw Error('Native firewall policy no longer verified');
  this.state=p.stage==='bootstrap'?'blocked':'armed';return this.state;
 });}
 transition(p){return this.run(async()=>{
  const before=this.current;
  if(this.pending||!before||typeof this.adapter.transition!=='function'||before.platform!==p.platform||before.mode!==p.mode||JSON.stringify(before.peers)!==JSON.stringify(p.peers)||(before.stage==='bootstrap')===(p.stage==='bootstrap'))throw Error('Native stage transition unavailable or requires recovery');
  this.pending=Object.freeze({before,after:p});this.state='arming';
  try{
   await this.checkpoint();
   if(await this.adapter.transition(before,p)!=='present'||await this.observe(p)!=='present')throw Error('Native stage transition unverified');
   await this.checkpoint(p,null);this.current=p;this.pending=null;this.state=p.stage==='bootstrap'?'blocked':'armed';return this.state;
  }catch(e){this.state='uncertain';throw e;}
 });}
 refresh({tunnelReady=false}={}){return this.run(async()=>{
  if(this.pending){this.state='uncertain';return this.state;}
  if(!this.current)return this.state;
  const status=await this.observe(this.current);
  this.state=status==='present'?(this.current.stage==='bootstrap'?'blocked':tunnelReady?'armed':'uncertain'):'uncertain';
  return this.state;
 });}
 // Rules permitting an old TUN are not proof that the disconnected host
 // is blocked. Only a verified bootstrap policy warrants that state.
 interrupted(){return this.run(async()=>{
  if(this.pending){this.state='uncertain';return;}
  if(this.current)this.state=this.current.stage==='bootstrap'&&await this.observe(this.current)==='present'?'blocked':'uncertain';
 });}
 // Explicit reconciliation after an ambiguous transition. The native adapter
 // may preserve a verified bootstrap by removing an exact redundant tunnel
 // permit; without that contract, use independent readback only.
 reconcilePending(){return this.run(async()=>{
  const pending=this.pending;if(!pending)return this.state;
  this.state='uncertain';
  const {before,after}=pending;
  if(before.owner===after.owner||typeof this.adapter.reconcileTransition==='function'){
   if(typeof this.adapter.reconcileTransition!=='function')return this.state;
   let selected;
   try{selected=await this.adapter.reconcileTransition(before,after);}catch{return this.state;}
   if(selected==='before'||selected==='after'){
    const resolved=selected==='before'?before:after;
    await this.checkpoint(resolved,null);this.current=resolved;this.pending=null;
    if(this.current.stage==='bootstrap')this.state='blocked';
   }
   return this.state;
  }
  const previous=await this.observe(before),successor=await this.observe(after);
  if(previous==='present'&&successor==='absent'&&await this.observe(before)==='present'){
   await this.checkpoint(before,null);this.current=before;this.pending=null;
  }else if(previous==='absent'&&successor==='present'&&await this.observe(after)==='present'){
   await this.checkpoint(after,null);this.current=after;this.pending=null;
  }
  if(!this.pending&&this.current.stage==='bootstrap')this.state='blocked';
  return this.state;
 });}
 disconnect({explicit=false,disable=false}={}){return this.run(async()=>{
  if(this.pending)throw Error('Ambiguous native guard transition requires isolated recovery');
  const p=this.current;if(!p)return;
  if(!explicit||p.mode==='advanced'&&!disable){this.state=p.stage==='bootstrap'&&await this.observe(p)==="present"?'blocked':'uncertain';return;}
  try{await this.checkpoint();const prior=await this.observe(p);if(prior==='unknown')throw Error('Firewall removal ownership unknown');if(prior==='present')await this.adapter.remove(p);else if(typeof this.adapter.cleanupAbsent==='function')await this.adapter.cleanupAbsent(p);if(await this.adapter.status(p)!=="absent")throw Error('Firewall removal unconfirmed');await this.checkpoint(null,null);this.current=null;this.state='off';}
  catch(e){this.state='uncertain';throw e;}
 });}
}
module.exports={compatible,policy,linuxRules,macRules,windowsArguments,GuardLifecycle};
