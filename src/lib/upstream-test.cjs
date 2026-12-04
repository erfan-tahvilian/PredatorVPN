// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const tls=require('node:tls'),net=require('node:net');
const {rawSocket}=require('./tunnel.cjs');
async function testUpstream(settings,candidate,{dial=rawSocket,tlsConnect=tls.connect,timeout=15000}={}){
 if(!settings.upstream?.enabled)throw Error('Enable and save the upstream proxy first.');
 if(!candidate?.host||!Number.isInteger(candidate.port))throw Error('Refresh the location catalog before testing the upstream proxy.');
 const ctl=new AbortController(),started=Date.now();let socket,secured,phase='proxy';
 const timer=setTimeout(()=>ctl.abort(),timeout);
 try{
  socket=await dial(settings.edge||candidate.host,candidate.port,settings.upstream,ctl.signal);
  if(ctl.signal.aborted)throw Error('Timed out');
  phase='tls';
  secured=tlsConnect({socket,servername:net.isIP(candidate.host)?undefined:candidate.host,ALPNProtocols:['h2'],rejectUnauthorized:true,checkServerIdentity:(_host,cert)=>tls.checkServerIdentity(candidate.host,cert)});
  await new Promise((resolve,reject)=>{
   let finished=false;
   const finish=error=>{if(finished)return;finished=true;ctl.signal.removeEventListener('abort',abort);if(error)reject(error);else resolve();};
   const abort=()=>finish(Error('Timed out'));
   secured.once('error',finish);secured.once('close',()=>finish(Error('TLS closed')));secured.once('secureConnect',()=>finish(secured.alpnProtocol==='h2'?null:Error('HTTP/2 was not negotiated')));
   ctl.signal.addEventListener('abort',abort,{once:true});if(ctl.signal.aborted)abort();
  });
  return {ok:true,phase:'tls',ms:Date.now()-started,protocol:'h2'};
 }catch(error){return {ok:false,phase,reason:ctl.signal.aborted?'timeout':phase==='proxy'?'proxy-unreachable-or-rejected':'tls-or-alpn-failed'};}
 finally{clearTimeout(timer);secured?.destroy();socket?.destroy();}
}
module.exports={testUpstream};
