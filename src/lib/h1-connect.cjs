// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Internal candidate transport. Not enabled in public protocol selection until
// the provider's authenticated CONNECT capability is verified.
const http=require('node:http'),tls=require('node:tls'),net=require('node:net');
const {host,port}=require('./settings.cjs');
function authority(name,number){
 if(!host(name)||!port(number))throw Error('Invalid CONNECT destination.');
 return (net.isIP(name)===6?'['+name+']':name)+':'+number;
}
function validateToken(token){
 if(typeof token!=='string'||!token||token.length>8192||!/^[\x21-\x7e]+$/.test(token))throw Error('Invalid proxy pass.');
}
async function openH1({edge,identity,edgePort,host:destination,port:destinationPort,token,dial,signal,timeout=15000,ca}){
 const target=authority(destination,destinationPort);
 authority(edge,edgePort);if(!host(identity))throw Error('Invalid edge identity.');
 validateToken(token);
 const controller=new AbortController();
 const cancel=()=>controller.abort();
 signal?.addEventListener('abort',cancel,{once:true});if(signal?.aborted)cancel();
 const timer=setTimeout(cancel,timeout);
 let raw,secure,agent,request,success=false;
 try{
  if(controller.signal.aborted)throw Error('HTTP/1.1 CONNECT cancelled.');
  raw=await dial(edge,edgePort,controller.signal);
  if(controller.signal.aborted)throw Error('HTTP/1.1 CONNECT cancelled.');
  secure=tls.connect({socket:raw,servername:net.isIP(identity)?undefined:identity,ALPNProtocols:['http/1.1'],minVersion:'TLSv1.2',rejectUnauthorized:true,checkServerIdentity:(_host,cert)=>tls.checkServerIdentity(identity,cert),...(ca?{ca}:{})});
  secure.on('error',()=>{});
  await new Promise((resolve,reject)=>{
   let settled=false;
   const finish=err=>{if(settled)return;settled=true;controller.signal.removeEventListener('abort',abort);secure.removeListener('close',closed);secure.removeListener('error',finish);if(err)reject(err);else resolve();};
   const abort=()=>finish(Error('HTTP/1.1 TLS cancelled or timed out.'));
   const closed=()=>finish(Error('HTTP/1.1 TLS closed.'));
   secure.once('secureConnect',()=>finish(secure.alpnProtocol&&secure.alpnProtocol!=='http/1.1'?Error('Unexpected HTTP/1.1 ALPN.'):null));secure.once('close',closed);secure.once('error',finish);
   controller.signal.addEventListener('abort',abort,{once:true});if(controller.signal.aborted)abort();
  });
  const result=await new Promise((resolve,reject)=>{
   let settled=false;
   const finish=(err,socket)=>{if(settled){socket?.destroy();return;}settled=true;controller.signal.removeEventListener('abort',abort);if(err)reject(err);else resolve(socket);};
   const abort=()=>{request?.destroy();finish(Error('HTTP/1.1 CONNECT cancelled or timed out.'));};
   agent=new http.Agent({keepAlive:false,maxSockets:1});
   // The supplied connection is already TLS-authenticated. Node's HTTP parser
   // handles CONNECT response framing and any bytes following the headers.
   agent.createConnection=()=>secure;
   request=http.request({host:identity,port:edgePort,method:'CONNECT',path:target,agent,maxHeaderSize:16384,headers:{Host:target,'Proxy-Authorization':'Bearer '+token}});
   request.once('error',finish);
   request.once('close',()=>finish(Error('HTTP/1.1 CONNECT closed.')));
   request.once('connect',(response,socket,head)=>{
    const status=response.statusCode;
    if(status<200||status>=300){socket.destroy();finish(Object.assign(Error('HTTP/1.1 CONNECT rejected ('+status+').'),{status,quota:{limit:response.headers['x-quota-limit'],remaining:response.headers['x-quota-remaining'],reset:response.headers['x-quota-reset']}}));return;}
    socket.pause();if(head.length)socket.unshift(head);finish(null,socket);
   });
   controller.signal.addEventListener('abort',abort,{once:true});if(controller.signal.aborted)abort();else request.end();
  });
  if(controller.signal.aborted)throw Error('HTTP/1.1 CONNECT cancelled.');
  success=true;return result;
 }finally{
  clearTimeout(timer);signal?.removeEventListener('abort',cancel);
  if(!success){request?.destroy();agent?.destroy();secure?.destroy();raw?.destroy();}
 }
}
module.exports={openH1};
