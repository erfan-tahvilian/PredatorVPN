// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {linuxRules,macRules,policy}=require('./kill-switch-policy.cjs');
const {createHash}=require('node:crypto');
// runner is provided by a trusted, privileged, platform-specific lab harness.
// Never invoke an elevated shell with arbitrary renderer input. No production
// main-process or IPC route calls this module yet.
function normalized(value,inCounter=false){
 if(Array.isArray(value))return value.map(v=>normalized(v));
 if(value&&typeof value==='object')return Object.fromEntries(Object.keys(value).sort().filter(k=>k!=='handle'&&!(inCounter&&['packets','bytes'].includes(k))).map(k=>[k,normalized(value[k],k==='counter')]));
 return value;
}
function fingerprint(table){return createHash('sha256').update(JSON.stringify(normalized(table))).digest('hex');}
function checkedLinuxPolicy(p){
 if(!p||p.platform!=='linux'||typeof p.owner!=='string'||!/^[a-f0-9]{24}$/.test(p.owner))throw Error('Invalid native nft policy identity');
 return policy({platform:'linux',mode:p.mode,owner:p.owner,interfaceName:p.interfaceName,peers:p.peers,stage:p.stage||'tunnel',
  settings:{proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false}});
}
function samePolicy(entry,p){return !!entry&&JSON.stringify(entry.policy)===JSON.stringify(p);}
const meta=(key)=>({meta:{key}}),payload=(protocol,field)=>({payload:{protocol,field}});
const match=(left,right)=>({match:{op:'==',left,right}});
const accept={accept:null};
// Strict fixture model for the dedicated output table. Native nft JSON
// normalization must be validated on the isolated Linux host; unexpected
// formats fail closed (unknown), never become implicit approval.
function expectedNftTable(p){
 const {table}=linuxRules(p),base={family:'inet',table,chain:'guard_output'};
 const rule=(...expr)=>({rule:{...base,expr}});
 return [{table:{family:'inet',name:table}},
  {chain:{family:'inet',table,name:'guard_output',type:'filter',hook:'output',prio:-5,policy:'drop'}},
  rule(match(meta('oifname'),'lo'),accept),
  ...(p.stage==='bootstrap'?[]:[rule(match(meta('oifname'),p.interfaceName),accept)]),
  ...p.peers.map(peer=>rule(match(payload(peer.family===4?'ip':'ip6','daddr'),peer.ip),match(payload(peer.protocol,'dport'),peer.port),accept)),
  rule(match(payload('ip','daddr'),'255.255.255.255'),match(payload('udp','sport'),68),match(payload('udp','dport'),67),accept),
  rule(match(payload('ip6','daddr'),'ff02::1:2'),match(payload('udp','sport'),546),match(payload('udp','dport'),547),accept),
  rule(match(payload('ip6','hoplimit'),255),match(payload('icmpv6','type'),{set:['nd-router-solicit','nd-neighbor-solicit','nd-neighbor-advert']}),accept),
  rule({counter:{packets:0,bytes:0}},{drop:null})];
}
function parseNftOwners(raw){
  const list=JSON.parse(raw);
  if(!Array.isArray(list.nftables)||list.nftables.length>8192)throw Error('Invalid nft inventory');
  const owners=[];
  for(const entry of list.nftables){
   const t=entry.table;if(!t||typeof t.name!=='string'||!t.name.startsWith('predatorvpn_'))continue;
   const owner=t.name.slice('predatorvpn_'.length);
   if(t.family!=='inet'||!/^[a-f0-9]{24}$/.test(owner)||owners.includes(owner)||owners.length>=16)throw Error('Unknown nft namespace');
   owners.push(owner);
  }
  return owners.sort();
}
class NftGuard{
 constructor(run,{journal,attest,isolatedLab=false}={}){
  if(typeof run!=='function'||typeof attest!=='function'||!journal||typeof journal.get!=='function'||typeof journal.save!=='function'||typeof journal.remove!=='function'||typeof journal.withLock!=='function')throw Error('Missing privileged nft lab prerequisites');
  this.run=run;this.journal=journal;this.attest=attest;this.isolatedLab=isolatedLab;
 }
 async discoverOwners(){
  return parseNftOwners(await this.run('nft',['-j','list','tables'],''));
 }
 async table(p){
  const r=linuxRules(p);
  const list=JSON.parse(await this.run('nft',['-j','list','tables'],''));
  if(!Array.isArray(list.nftables))throw Error('Firewall inspection failed');
  if(!list.nftables.some(x=>x.table?.family==='inet'&&x.table.name===r.table))return null;
  const raw=JSON.parse(await this.run('nft',['-j','list','table','inet',r.table],''));
  if(!Array.isArray(raw.nftables))throw Error('Firewall inspection failed');
  return raw.nftables.filter(x=>!x.metainfo);
 }
 async check(input){const p=checkedLinuxPolicy(input),r=linuxRules(p);await this.run('nft',['--check','--file','-'],r.install);}
 async install(input){return this.journal.withLock(()=>this.#installLocked(input));}
 async #installLocked(input){
  if(this.isolatedLab!==true)throw Error('nft enforcement requires isolated native validation');
  const p=checkedLinuxPolicy(input),r=linuxRules(p);
  if(await this.journal.get(p.owner)||await this.table(p)!==null)throw Error('Firewall owner collision');
  // The trusted lab helper must attest the exact interface and packet scope;
  // no GUI input or ordinary users may provide this callback.
  if(await this.attest(p)!==true)throw Error('Native nft prerequisites not established');
  await this.check(p);
  await this.journal.save(p.owner,{phase:'pending',policy:p});
  await this.run('nft',['--file','-'],r.install);
  const current=await this.table(p);
  if(!current||fingerprint(current)!==fingerprint(expectedNftTable(p)))throw Error('Native nft rule readback did not match');
  await this.journal.save(p.owner,{phase:'installed',policy:p,digest:fingerprint(current)});
  if(await this.#statusLocked(p)!=='present')throw Error('Native nft protection not verified');
 }
 async status(input){
  try{return await this.journal.withLock(()=>this.#statusLocked(input));}catch{return 'unknown';}
 }
 async #statusLocked(input,{ownershipOnly=false}={}){
  try{
   const p=checkedLinuxPolicy(input),entry=await this.journal.get(p.owner),current=await this.table(p);
   if(entry&&!samePolicy(entry,p))return 'unknown';
   if(current===null)return 'absent';
   if(!entry||entry.phase!=='installed'||entry.digest!==fingerprint(current)||entry.digest!==fingerprint(expectedNftTable(p)))return 'unknown';
   return ownershipOnly||await this.attest(p)===true?'present':'unknown';
  }catch{return 'unknown';}
 }
 // Recover a crash between native installation and journal confirmation.
 // Do not mutate the firewall or adopt an unjournaled/modified table.
 async recover(input){return this.journal.withLock(()=>this.#recoverLocked(input));}
 async #recoverLocked(input,{ownershipOnly=false}={}){
  if(this.isolatedLab!==true)throw Error('nft recovery requires isolated native validation');
  const p=checkedLinuxPolicy(input),entry=await this.journal.get(p.owner),current=await this.table(p);
  if(entry&&!samePolicy(entry,p))return 'unknown';
  if(current===null)return 'absent';
  if(!entry)return 'unknown';
  if(fingerprint(current)!==fingerprint(expectedNftTable(p)))return 'unknown';
  if(!ownershipOnly&&await this.attest(p)!==true)return 'unknown';
  if(entry.phase==='pending')await this.journal.save(p.owner,{phase:'installed',policy:p,digest:fingerprint(current)});
  return this.#statusLocked(p,{ownershipOnly});
 }
 // Install the successor first, confirm exact readback, and only then
 // remove the predecessor. Both tables coexist under the same journal lock:
 // a failure or crash can leave blocking too much, never remove both guards.
 async transition(beforeInput,afterInput){
  return this.journal.withLock(async()=>{
   if(this.isolatedLab!==true)throw Error('nft transition requires isolated native validation');
   const before=checkedLinuxPolicy(beforeInput),after=checkedLinuxPolicy(afterInput);
   if(before.owner===after.owner||before.mode!==after.mode||
      before.interfaceName!==after.interfaceName||JSON.stringify(before.peers)!==JSON.stringify(after.peers)||
      (before.stage==='bootstrap')===(after.stage==='bootstrap'))throw Error('Invalid firewall stage transition');
   // Downgrade to a bootstrap block after a vanished TUN requires exact
   // ownership, not a still-live interface. Never relax a rule on this path.
   if(await this.#statusLocked(before,{ownershipOnly:after.stage==='bootstrap'})!=='present')throw Error('Previous firewall stage is not verified');
   await this.#installLocked(after);
   if(await this.#statusLocked(after)!=='present')throw Error('Successor firewall stage is not verified');
   await this.#removeLocked(before);
   if(await this.#statusLocked(after)!=='present')throw Error('Successor firewall readback failed after transition');
   return 'present';
  });
 }
 // Crash reconciliation may only preserve a verified bootstrap or
 // report an exact old tunnel manifest. Never restore a tunnel permit.
 async reconcileTransition(beforeInput,afterInput){
  return this.journal.withLock(async()=>{
   if(this.isolatedLab!==true)throw Error('nft recovery requires isolated validation');
   const before=checkedLinuxPolicy(beforeInput),after=checkedLinuxPolicy(afterInput);
   if(before.owner===after.owner||before.mode!==after.mode||JSON.stringify(before.peers)!==JSON.stringify(after.peers)||(before.stage==='bootstrap')===(after.stage==='bootstrap'))throw Error('Invalid nft recovery transition');
   const allowed=[before.owner,after.owner];
   if((await this.discoverOwners()).some(o=>!allowed.includes(o)))throw Error('Foreign nft ownership');
   const boot=before.stage==='bootstrap'?before:after,tun=boot===before?after:before;
   const b=await this.#recoverLocked(boot),t=await this.#recoverLocked(tun,{ownershipOnly:true});
   if(b==='unknown'||t==='unknown')return 'unknown';
   if(b==='present'){
    // Exact successor block must exist before deleting the old permit.
    if(t==='present'||t==='absent')await this.#removeLocked(tun);
    if(await this.#statusLocked(boot)!=='present')return 'unknown';
    return boot===before?'before':'after';
   }
   if(b==='absent'&&t==='present'){
    await this.#removeLocked(boot); // only absent owner metadata
    return tun===before?'before':'after';
   }
   return 'unknown';
  });
 }
 async remove(input){return this.journal.withLock(()=>this.#removeLocked(input));}
 async #removeLocked(input){
  if(this.isolatedLab!==true)throw Error('nft removal requires isolated native validation');
  const p=checkedLinuxPolicy(input),entry=await this.journal.get(p.owner),current=await this.table(p);
  if(entry&&!samePolicy(entry,p))throw Error('nft policy identity mismatch');
  if(current===null){if(entry)await this.journal.remove(p.owner);return;}
  if(!entry||entry.phase!=='installed'||entry.digest!==fingerprint(current)||entry.digest!==fingerprint(expectedNftTable(p)))throw Error('Cannot safely identify owned firewall rules');
  const r=linuxRules(p);await this.run('nft',['--file','-'],r.remove);
  if(await this.table(p)!==null)throw Error('Firewall removal unconfirmed');
  await this.journal.remove(p.owner);
 }
}
class PfGuardCheck{
 constructor(run){this.run=run;}
 async check(p){
  const r=macRules(p);
  // Parse only. Loading a child anchor is not enough: the parent must be
  // attached and existing PF states must be handled without global flushes.
  await this.run('pfctl',['-n','-a',r.anchor,'-f','-'],r.install);
 }
}

class PfGuardLab extends PfGuardCheck{
 // The lab host, not renderer input, supplies an attestation that the
 // parent anchor is first in the ruleset and no pre-existing states can bypass it.
 // This is intentionally not a production macOS adapter.
 constructor(run,isolatedLab){super(run);this.isolatedLab=isolatedLab;this.owned=new Map();}
 async read(p){
  const r=macRules(p);
  const output=await this.run('pfctl',['-a',r.anchor,'-sr'],'');
  if(typeof output!=='string')throw Error('PF readback failed');
  return output.trim();
 }
 async status(p){
  try{const current=await this.read(p);if(!current)return 'absent';return this.owned.get(p.owner)===fingerprint(current)?'present':'unknown';}
  catch{return 'unknown';}
 }
 async install(p){
  const r=macRules(p);
  if(await this.isolatedLab(p)!==true)throw Error('PF lab prerequisites not established');
  if(await this.status(p)!=='absent')throw Error('PF anchor ownership collision');
  await this.check(p);await this.run('pfctl',['-a',r.anchor,'-f','-'],r.install);
  const current=await this.read(p);
  if(!current||!current.includes('block drop out quick'))throw Error('PF anchor readback failed');
  this.owned.set(p.owner,fingerprint(current));
 }
 async remove(p){
  const state=await this.status(p);
  if(state==='absent')return;
  if(state!=='present')throw Error('Cannot safely identify owned PF anchor');
  const r=macRules(p);
  // Replace only our child anchor with an empty ruleset. Never disable PF,
  // reload the global ruleset, or flush unrelated states/anchors.
  await this.run('pfctl',['-a',r.anchor,'-f','-'],'');
  if(await this.status(p)!=='absent')throw Error('PF removal unconfirmed');
  this.owned.delete(p.owner);
 }
}
module.exports={NftGuard,parseNftOwners,PfGuardCheck,PfGuardLab,fingerprint,expectedNftTable};
