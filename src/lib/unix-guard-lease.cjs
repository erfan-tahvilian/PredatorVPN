// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path');
const {spawn}=require('node:child_process');
const {ProcessGuardLease}=require('./windows-guard-lease.cjs');
// Reuse the bounded READY/EOF process protocol. Only the isolated root
// recovery harness may instantiate the real native lease; it has no IPC.
function isolatedUnixLease(platform=process.platform,lost=()=>{}){
 if(!['linux','darwin'].includes(platform)||process.platform!==platform||process.getuid?.()!==0)throw Error('Root Unix lease required');
 const executable=platform==='linux'?'/usr/libexec/predatorvpn/unix-guard-lease':'/Library/PrivilegedHelperTools/com.predatorvpn.guard-lease';
 function trusted(){
  for(let p=executable;;p=path.dirname(p)){
   const s=fs.lstatSync(p);
   if(s.isSymbolicLink()||s.uid!==0||(s.mode&0o022)|| (p===executable?(!s.isFile()||s.nlink!==1||!(s.mode&0o111)):!s.isDirectory()))throw Error('Unsafe Unix guard lease installation');
   if(path.dirname(p)===p)break;
  }
 }
 // The shared process protocol is platform-independent; production Windows
 // executable/hash verification remains in its existing constructor.
 return new ProcessGuardLease({lost,launch:tryOnly=>{
  trusted();
  return spawn(executable,[tryOnly?'lease-try':'lease'],{shell:false,stdio:['pipe','pipe','pipe'],env:{PATH:'/usr/sbin:/usr/bin:/sbin:/bin',LANG:'C',LC_ALL:'C'}});
 }});
}
async function withIsolatedUnixLease(fn,{platform=process.platform}={}){
 let lost=false;
 const lease=isolatedUnixLease(platform,()=>{lost=true;});
 if(!await lease.acquire())throw Error('Unix guard lease unavailable');
 try{const result=await fn(lease);if(lost||!lease.held)throw Error('Native Unix session lease lost');return result;}
 finally{await lease.release();if(lost)throw Error('Native Unix session lease lost');}
}
module.exports={isolatedUnixLease,withIsolatedUnixLease};
