// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Dedicated, offline lab entrypoint. This is not a release installer and is
// never invoked by Electron. The root-owned helper and first PF anchor must
// already be provisioned on the isolated macOS test host.
const fs=require('node:fs');
const {MacGuardNative}=require('../src/lib/mac-kill-switch.cjs');
const {GuardJournal}=require('../src/lib/mac-guard-journal.cjs');
const {policy}=require('../src/lib/kill-switch-policy.cjs');
function load(transition){
 const chunks=[];let total=0;const buffer=Buffer.alloc(1024);
 for(;;){const n=fs.readSync(0,buffer,0,buffer.length,null);if(!n)break;total+=n;if(total>16384)throw Error('Policy input too large');chunks.push(Buffer.from(buffer.subarray(0,n)));}
 const request=JSON.parse(Buffer.concat(chunks).toString('utf8'));
 const checked=p=>{
 if(!p||p.platform!=='darwin'||typeof p.owner!=='string'||!/^[a-f0-9]{24}$/.test(p.owner))throw Error('Invalid native PF policy identity');
 return policy({platform:'darwin',mode:p.mode,owner:p.owner,interfaceName:p.interfaceName,peers:p.peers,stage:p.stage||'tunnel',
 settings:{proxyOnly:false,bind:'127.0.0.1',lanAccess:false,doh:'automatic',splitTunnelingEnabled:false}});
 };
 return transition?{before:checked(request.before),after:checked(request.after)}:{before:checked(request),after:null};
}
async function main(){
 const {withIsolatedUnixLease}=require('../src/lib/unix-guard-lease.cjs');
 return withIsolatedUnixLease(lease=>runLab(lease));
}
async function runLab(lease){
 if(!lease.held)throw Error('Native guard lease not held');
 if(process.platform!=='darwin'||process.getuid?.()!==0)throw Error('Only root on an isolated macOS lab host may run this helper');
 const [action,confirmation,...extra]=process.argv.slice(2);
 if(!['inspect','status','install','remove','recover','transition'].includes(action)||extra.length||confirmation!=='--isolated-host')throw Error('Invalid lab action');
 const request=load(action==='transition'),p=request.before;
 const journal=new GuardJournal('/var/db/com.predatorvpn/guard');
 const guard=new MacGuardNative({journal,isolatedLab:true});
 if(action==='transition'){console.log(JSON.stringify({status:await guard.transition(p,request.after),certified:false}));return;}
 if(action==='inspect'){const v=await guard.inspect(p);delete v.anchor;console.log(JSON.stringify(v));return;}
 if(action==='recover'){console.log(JSON.stringify({status:await guard.recover(p)}));return;}
 if(action==='install')await guard.install(p);
 if(action==='remove')await guard.remove(p);
 console.log(JSON.stringify({status:await guard.status(p)}));
}
if(require.main===module)main().catch(()=>{console.error('macOS guard lab action failed; no automatic firewall reset');process.exitCode=1;});
