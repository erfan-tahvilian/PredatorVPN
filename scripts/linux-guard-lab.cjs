// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Explicit isolated Linux operator entrypoint. Never invoked by the GUI.
const fs=require('node:fs');
const {GuardJournal}=require('../src/lib/mac-guard-journal.cjs');
const {checked,nativeAdapter}=require('../src/lib/linux-kill-switch.cjs');
function load(transition){
 const chunks=[];let total=0;const buffer=Buffer.alloc(1024);
 for(;;){const n=fs.readSync(0,buffer,0,buffer.length,null);if(!n)break;total+=n;if(total>16384)throw Error('Policy input too large');chunks.push(Buffer.from(buffer.subarray(0,n)));}
 const value=JSON.parse(Buffer.concat(chunks).toString('utf8'));
 return transition?{before:checked(value.before),after:checked(value.after)}:{before:checked(value),after:null};
}
async function main(){
 const {withIsolatedUnixLease}=require('../src/lib/unix-guard-lease.cjs');
 return withIsolatedUnixLease(lease=>runLab(lease));
}
async function runLab(lease){
 if(!lease.held)throw Error('Native guard lease not held');
 if(process.platform!=='linux'||process.getuid?.()!==0)throw Error('Requires isolated Linux root helper');
 const [action,confirmation,...extra]=process.argv.slice(2);
 if(!['inspect','check','status','install','recover','remove','transition'].includes(action)||extra.length||confirmation!=='--isolated-host')throw Error('Invalid lab action');
 const journal=new GuardJournal('/var/lib/predatorvpn/guard',{platform:'linux'});
 const request=load(action==='transition');
 const {guard,policy:p,successor,inspect}=nativeAdapter(request.before,{journal,isolatedLab:true,successor:request.after});
 if(action==='transition'){console.log(JSON.stringify({status:await guard.transition(p,successor),certified:false}));return;}
 if(action==='inspect'){console.log(JSON.stringify({interfaceMatched:await inspect(),certified:false}));return;}
 if(action==='check'){await guard.check(p);console.log(JSON.stringify({syntaxAccepted:true,certified:false}));return;}
 if(action==='recover'){console.log(JSON.stringify({status:await guard.recover(p),certified:false}));return;}
 if(action==='install')await guard.install(p);
 if(action==='remove')await guard.remove(p);
 console.log(JSON.stringify({status:await guard.status(p),certified:false}));
}
if(require.main===module)main().catch(()=>{console.error('Linux guard lab operation failed; no automatic firewall reset');process.exitCode=1;});
