// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Internal operator qualification only. Results describe one authorized test
// session; they never change public settings or create a global provider grant.
const {randomBytes,timingSafeEqual}=require('node:crypto');
const {host,port}=require('./settings.cjs');
const {waitFor}=require('./tunnel.cjs');
const {STANDARD_TEMPLATE}=require('./connect-udp-candidate.cjs');
function candidateContract(candidate,protocol){
 if(!host(candidate?.host)||!port(candidate.port)||!['h2','h3'].includes(protocol))throw Error('Invalid candidate qualification');
 const authority=(require('node:net').isIP(candidate.host)===6?'['+candidate.host+']':candidate.host)+':'+candidate.port;
 return Object.freeze({authority,protocol,template:STANDARD_TEMPLATE});
}
function targetsChecked(targets){
 if(!Array.isArray(targets)||targets.length!==2)throw Error('Two operator-controlled UDP echo targets are required');
 const result=targets.map(t=>{
  if(!host(t?.host)||!port(t.port)||t.port===53)throw Error('Invalid non-DNS echo target');
  return {host:t.host,port:t.port};
 });
 if(result[0].host===result[1].host&&result[0].port===result[1].port)throw Error('Distinct UDP targets required');
 return result;
}
async function qualifyProvider({makeTunnel,settings,candidate,pass,protocol,httpsURL,expectedBody,udpTargets,signal}){
 if(typeof makeTunnel!=='function'||!['h1','h2','h3'].includes(protocol)||!host(candidate?.host)||!port(candidate.port))throw Error('Invalid provider qualification');
 const url=new URL(httpsURL);
 if(url.protocol!=='https:'||url.username||url.password||url.hash||!Buffer.isBuffer(expectedBody)||!expectedBody.length||expectedBody.length>256)throw Error('A controlled HTTPS response is required');
 const targets=protocol==='h1'?[]:targetsChecked(udpTargets);
 const ctl=new AbortController(),abort=()=>ctl.abort();
 signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
 const timer=setTimeout(abort,25000);
 let tunnel;
 try{
  ctl.signal.throwIfAborted();
  const isolated={...structuredClone(settings),transport:protocol,bind:'127.0.0.1',socksPort:0,httpProxyEnabled:false,lanAccess:false,proxyOnly:true};
  const contract=protocol==='h1'?null:candidateContract(candidate,protocol);
  tunnel=makeTunnel(isolated,{udpContract:contract});
  await waitFor(tunnel.start(candidate,pass,{qualificationOnly:true}),ctl.signal);
  if(tunnel.server)throw Error('Qualification must not publish a local listener');
  const bytes=await waitFor(tunnel.request(url.href,undefined,undefined,{signal:ctl.signal,retryAuth:false}),ctl.signal);
  if(!Buffer.isBuffer(bytes)||bytes.length!==expectedBody.length||!timingSafeEqual(bytes,expectedBody))throw Error('HTTPS qualification response mismatch');
  let echoes=0;
  if(contract){
   const open=tunnel.candidateUDPOpener();
   if(typeof open!=='function')throw Error('UDP qualification path unavailable');
   for(const target of targets){
    const per=AbortSignal.any([ctl.signal,AbortSignal.timeout(6000)]);
    let flow;
    try{
     flow=await waitFor(open(target.host,target.port,per),per);
     const challenge=randomBytes(32),responses=flow.datagrams();
     await waitFor(flow.send(challenge),per);
     const result=await waitFor(responses.next(),per);
     if(result.done||!Buffer.isBuffer(result.value)||result.value.length!==challenge.length||!timingSafeEqual(result.value,challenge))throw Error('UDP echo challenge mismatch');
     echoes++;
    }finally{flow?.close();}
   }
  }
  ctl.signal.throwIfAborted();
  return Object.freeze({protocol,httpsVerified:true,udpEchoes:echoes,scope:'single authorized session; not a provider-wide grant or leak test'});
 }finally{
  clearTimeout(timer);signal?.removeEventListener('abort',abort);ctl.abort();tunnel?.stop();
 }
}
module.exports={qualifyProvider,candidateContract,targetsChecked};
