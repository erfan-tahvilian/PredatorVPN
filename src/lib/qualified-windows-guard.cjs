// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path');
const {createHash}=require('node:crypto'),{execFile}=require('node:child_process');
const lock=require('../../licenses/native-guard.lock.json');
const {WindowsGuardRuntime}=require('./windows-guard-runtime.cjs');
const {WindowsGuardJournal}=require('./windows-guard-journal.cjs');
const {WindowsGuardLease}=require('./windows-guard-lease.cjs');
const {WindowsGuardLab}=require('./windows-guard-lab.cjs');
const names=['guard-journal.exe','guard-worker.exe','predator-guard-watchdog.exe'];
const proofNames=['packetIPv4','packetIPv6','existingFlows','dns','unexpectedExit','boot','suspendResume','serviceACL','installUpgradeUninstall','explicitRecovery','protectedBootstrap'];
const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function qualification(arch=process.arch,pins=lock){
 if(pins?.schema!==1||pins.version!==require('../../package.json').version)throw Error('Invalid native firewall qualification inventory');
 const spec=pins.windows?.[arch];
 if(spec===null||spec===undefined)return null;
 if(spec.approved!==true||!digest(spec.evidenceSha256)||Object.keys(spec.files||{}).sort().join('|')!==[...names].sort().join('|')||
   !names.every(n=>digest(spec.files[n]))||!proofNames.every(n=>spec.acceptance?.[n]===true))throw Error('Native firewall qualification incomplete');
 return spec;
}
function verifyFiles(directory,spec){
 if(!path.isAbsolute(directory)||path.resolve(directory)!==directory)throw Error('Invalid native guard directory');
 for(let p=directory;;p=path.dirname(p)){
  const s=fs.lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink())throw Error('Unsafe native guard directory');
  if(path.dirname(p)===p)break;
 }
 for(const name of names){
  const file=path.join(directory,name),s=fs.lstatSync(file);
  if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1||s.size<=0||s.size>16777216||
    createHash('sha256').update(fs.readFileSync(file)).digest('hex')!==spec.files[name])throw Error('Native guard integrity check failed');
 }
}
function createQualifiedWindowsRuntime({directory,appDirectory,startTunnel,stopTunnel,changed}={}){
 if(process.platform!=='win32')return null;
 const spec=qualification();if(!spec)return null;
 verifyFiles(directory,spec);
 const journalPath=path.join(directory,names[0]),workerPath=path.join(directory,names[1]);
 const watchdogPath=path.join(directory,names[2]);
 const maintenance=async(action,expected)=>{
  verifyFiles(directory,spec);
  return new Promise((resolve,reject)=>execFile(watchdogPath,[action],{shell:false,windowsHide:true,timeout:65000,maxBuffer:4096,encoding:'utf8'},(error,out)=>error||expected&&out.trim()!==expected?reject(Error('Native guard service maintenance not confirmed')):resolve(true)));
 };
 const journal=new WindowsGuardJournal({executable:journalPath,sha256:spec.files[names[0]]});
 const adapter=new WindowsGuardLab({isolatedLab:true,strictInventory:true,appDirectory,executable:workerPath,sha256:spec.files[names[1]]});
 const serviceCheck=async()=>{
  try{verifyFiles(directory,spec);}catch{return false;}
  return new Promise(resolve=>execFile(journalPath,['service-check'],{shell:false,windowsHide:true,timeout:10000,maxBuffer:4096,encoding:'utf8'},(error,out)=>resolve(!error&&out.trim()==='PredatorGuardService1')));
 };
 let runtime;
 const lease=new WindowsGuardLease({executable:journalPath,sha256:spec.files[names[0]],lost:()=>{void runtime?.leaseLost().catch(()=>{});}});
 runtime=new WindowsGuardRuntime({lease,journal,adapter,startTunnel,stopTunnel,changed,serviceCheck});
 // These commands are fixed main-process operations, never renderer input.
 runtime.checkUnprovisioned=()=>maintenance('--check-unprovisioned','PredatorGuardUnprovisioned1');
 runtime.provision=()=>maintenance('--register-isolated');
 runtime.unprovision=()=>maintenance('--unregister-isolated');
 return runtime;
}
module.exports={qualification,verifyFiles,createQualifiedWindowsRuntime,names,proofNames};
