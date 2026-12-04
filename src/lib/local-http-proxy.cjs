// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const http=require('node:http'),net=require('node:net');
const {host,port}=require('./settings.cjs');
function target(authority){
 if(typeof authority!=='string'||authority.length>320)throw Error('Invalid CONNECT target.');
 const match=/^(\[[^\]]+\]|[^:[\]\/?#@\s]+):([0-9]{1,5})$/.exec(authority);
 if(!match)throw Error('CONNECT requires host:port.');
 const name=match[1].replace(/^\[|\]$/g,''),number=Number(match[2]);
 if(!host(name)||!port(number)||(match[1].startsWith('[')&&net.isIP(name)!==6))throw Error('Invalid CONNECT target.');
 return {host:name,port:number};
}
function stripHeaders(headers){
 const remove=new Set(['connection','proxy-connection','proxy-authorization','proxy-authenticate','keep-alive','upgrade','te','trailer','transfer-encoding']);
 for(const token of String(headers.connection||'').split(','))remove.add(token.trim().toLowerCase());
 return Object.fromEntries(Object.entries(headers).filter(([key])=>!remove.has(key.toLowerCase())));
}
class LocalHttpProxy{
 constructor(dial){this.dial=dial;this.clients=new Set();this.peers=new Set();this.pending=new Set();this.stopped=false;}
 async start(port){
  if(this.server||this.stopped)throw Error('HTTP proxy is not available.');
  const server=this.server=http.createServer({maxHeaderSize:16384,headersTimeout:10000,requestTimeout:30000,keepAliveTimeout:5000},(req,res)=>this.forward(req,res));
  server.maxConnections=128;server.maxRequestsPerSocket=100;
  server.on('connection',s=>{this.clients.add(s);s.on('error',()=>{});s.once('close',()=>this.clients.delete(s));});
  server.on('connect',(req,client,head)=>{void this.connect(req,client,head);});
  server.on('upgrade',(_req,socket)=>socket.destroy());
  server.on('clientError',(_error,socket)=>socket.destroy());
  server.on('error',()=>{});
  await new Promise((resolve,reject)=>{const fail=e=>reject(e),closed=()=>reject(Error('HTTP proxy stopped.'));server.once('error',fail);server.once('close',closed);server.listen(port,'127.0.0.1',()=>{server.removeListener('error',fail);server.removeListener('close',closed);resolve();});});
  if(this.stopped){server.close();throw Error('HTTP proxy stopped.');}
 }
 async open(host,port,signal){
  if(this.stopped||signal.aborted)throw Error('HTTP proxy stopped.');
  const peer=await this.dial(host,port,signal);
  if(this.stopped||signal.aborted){peer.destroy();throw Error('HTTP proxy stopped.');}
  this.peers.add(peer);peer.on('error',()=>{});peer.once('close',()=>this.peers.delete(peer));return peer;
 }
 async connect(req,client,head){
  let peer,connected=false;
  const controller=new AbortController();this.pending.add(controller);
  const close=()=>{controller.abort();peer?.destroy();};
  client.once('close',close);
  client.pause();
  try{
   if(req.headers['transfer-encoding']||Number(req.headers['content-length']||0)!==0)throw Error('Invalid CONNECT request body.');
   const destination=target(req.url);
   peer=await this.open(destination.host,destination.port,controller.signal);
   if(client.destroyed)throw Error('Client closed.');
   client.write('HTTP/1.1 200 Connection Established\r\n\r\n');connected=true;
   if(head.length)peer.write(head);
   peer.once('error',()=>client.destroy());peer.once('close',()=>client.destroy());
   client.pipe(peer);peer.pipe(client);client.resume();
  }catch{peer?.destroy();if(!client.destroyed){if(connected)client.destroy();else client.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');}}
  finally{this.pending.delete(controller);}
 }
 forward(req,res){
  let destination;
  try{
   const url=new URL(req.url);
   if(url.protocol!=='http:'||url.username||url.password||url.hash||!host(url.hostname.replace(/^\[|\]$/g,''))||!port(Number(url.port||80)))throw Error();
   destination=url;
  }catch{res.writeHead(400,{'connection':'close'});res.end('Use an absolute HTTP URL or CONNECT.');return;}
  const controller=new AbortController();this.pending.add(controller);
  const agent=new http.Agent({keepAlive:false,maxSockets:1});
  let outgoing,finished=false;
  const clean=()=>{if(finished)return;finished=true;this.pending.delete(controller);controller.abort();agent.destroy();};
  res.once('close',()=>{outgoing?.destroy();clean();});req.once('aborted',()=>{outgoing?.destroy();clean();});
  agent.createConnection=(_options,callback)=>{this.open(destination.hostname.replace(/^\[|\]$/g,''),Number(destination.port||80),controller.signal).then(socket=>callback(null,socket),callback);};
  try{
   outgoing=http.request(destination,{method:req.method,headers:{...stripHeaders(req.headers),host:destination.host},agent},response=>{
    res.writeHead(response.statusCode,stripHeaders(response.headers));response.pipe(res);response.once('error',()=>res.destroy());response.once('end',clean);
   });
   outgoing.setTimeout(30000,()=>outgoing.destroy(Error('HTTP request timed out.')));
   outgoing.on('error',()=>{if(!res.headersSent){res.writeHead(502,{'connection':'close'});res.end('VPN proxy connection failed.');}else res.destroy();clean();});
   req.pipe(outgoing);
  }catch{if(!res.headersSent){res.writeHead(502);res.end('VPN proxy connection failed.');}else res.destroy();clean();}
 }
 stop(){this.stopped=true;for(const c of this.pending)c.abort();this.pending.clear();for(const socket of [...this.clients,...this.peers])socket.destroy();this.clients.clear();this.peers.clear();if(this.server){this.server.close();this.server=null;}}
}
module.exports={LocalHttpProxy,target,stripHeaders};
