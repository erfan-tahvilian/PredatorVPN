// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Isolated native lab only. No Electron IPC, auto-elevation or PATH lookup.
const fs=require('node:fs'),{spawn}=require('node:child_process');
const {NftGuard,parseNftOwners}=require('./kill-switch-native.cjs');
const {linuxRules,policy}=require('./kill-switch-policy.cjs');
const ROOT_SETTINGS=Object.freeze({proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false});
function checked(p){
 if(p?.platform!=='linux'||!/^[a-f0-9]{24}$/.test(p.owner||''))throw Error('Invalid Linux guard identity');
 return policy({platform:'linux',mode:p.mode,owner:p.owner,interfaceName:p.interfaceName,peers:p.peers,stage:p.stage||'tunnel',settings:ROOT_SETTINGS});
}
function rootBinary(paths){
 for(const path of paths){
  try{const real=fs.realpathSync(path),st=fs.statSync(real);if(st.isFile()&&st.uid===0&&!(st.mode&0o022)&&(st.mode&0o111))return real;}catch{}
 }
 throw Error('Root-owned native tool unavailable');
}
function execute(executable,args,input=''){
 if(process.platform!=='linux'||process.getuid?.()!==0)return Promise.reject(Error('Requires isolated Linux root helper'));
 return new Promise((resolve,reject)=>{
  const child=spawn(executable,args,{shell:false,stdio:['pipe','pipe','pipe'],env:{PATH:'/usr/sbin:/usr/bin:/sbin:/bin',LANG:'C',LC_ALL:'C'}});
  let bytes=0,output='',done=false;
  const finish=(err,value)=>{if(done)return;done=true;clearTimeout(timer);err?reject(err):resolve(value);};
  const timer=setTimeout(()=>{child.kill('SIGKILL');finish(Error('Native firewall command timeout'));},8000);
  child.stdout.on('data',data=>{bytes+=data.length;if(bytes>1048576){child.kill('SIGKILL');finish(Error('Native output limit'));}else output+=data.toString('utf8');});
  child.stderr.resume();child.stdin.on('error',()=>{});
  child.once('error',()=>finish(Error('Native command unavailable')));
  child.once('close',code=>code===0?finish(null,output):finish(Error('Native command failed')));
  child.stdin.end(input);
 });
}
function inspectTunnel(link,address,tunFlags){
 const l=JSON.parse(link),a=JSON.parse(address);
 if(!Array.isArray(l)||l.length!==1||!Array.isArray(a)||a.length!==1)return false;
 const dev=l[0],addr=a[0];
 return !!(dev.ifname==='foxvpn0'&&addr.ifname===dev.ifname&&dev.ifindex===addr.ifindex&&Number.isInteger(dev.ifindex)&&
  dev.flags?.includes('UP')&&dev.linkinfo?.info_kind==='tun'&&
  Number.isInteger(tunFlags)&&(tunFlags&3)===1&&
  addr.addr_info?.some(x=>x.family==='inet'&&x.local==='172.29.0.1'&&x.prefixlen===30)&&
  addr.addr_info?.some(x=>x.family==='inet6'&&String(x.local).toLowerCase()==='fdfe:dcba:9876::1'&&x.prefixlen===126&&!x.tentative&&!x.dadfailed));
}
function nativeAdapter(input,{journal,isolatedLab=false,successor=null}={}){
 if(isolatedLab!==true||process.platform!=='linux'||process.getuid?.()!==0)throw Error('Only isolated native Linux root helper may create adapter');
 const p=checked(input),policies=[p,...(successor?[checked(successor)]:[])],ruleSets=policies.map(linuxRules);
 const nft=rootBinary(['/usr/sbin/nft','/sbin/nft','/usr/bin/nft']);
 const ip=rootBinary(['/usr/sbin/ip','/sbin/ip','/usr/bin/ip','/bin/ip']);
 const run=(exe,args,body)=>{
  const key=JSON.stringify(args);
  const reads=[['-j','list','tables'],...ruleSets.map(r=>['-j','list','table','inet',r.table])].map(x=>JSON.stringify(x));
  const check=key===JSON.stringify(['--check','--file','-'])&&ruleSets.some(r=>body===r.install);
  const mutate=key===JSON.stringify(['--file','-'])&&ruleSets.some(r=>body===r.install||body===r.remove);
  if(exe!=='nft'||!(reads.includes(key)&&body===''||check||mutate))return Promise.reject(Error('Unapproved native firewall command'));
  return execute(nft,args,body);
 };
 const attest=async target=>{
  if(!policies.some(x=>JSON.stringify(target)===JSON.stringify(x)))return false;
  if(target.stage==='bootstrap')return true; // No TUN permit exists in this stage. Isolated host only.
  const [link,address]=await Promise.all([execute(ip,['-j','-details','link','show','dev','foxvpn0']),execute(ip,['-j','address','show','dev','foxvpn0'])]);
  const raw=fs.readFileSync('/sys/class/net/foxvpn0/tun_flags','utf8').trim();
  return /^0x[0-9a-f]+$/i.test(raw)&&inspectTunnel(link,address,Number(raw));
 };
 return {guard:new NftGuard(run,{journal,attest,isolatedLab:true}),policy:p,successor:policies[1],inspect:()=>attest(p)};
}
async function discoverNativeOwners(){
 if(process.platform!=='linux'||process.getuid?.()!==0)throw Error('Root native inventory required');
 const nft=rootBinary(['/usr/sbin/nft','/sbin/nft','/usr/bin/nft']);
 const raw=await execute(nft,['-j','list','tables']);
 return parseNftOwners(raw);
}
module.exports={checked,inspectTunnel,nativeAdapter,discoverNativeOwners};
