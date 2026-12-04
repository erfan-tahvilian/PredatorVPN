// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const dgram=require('node:dgram'),net=require('node:net');
const {isLoopback}=require('./lan-proxy-auth.cjs');
const {validDNSQuery}=require('./dns-response.cjs');
const {UDPFlowRelay,decodeUDPDatagram,FLOW_LIMITS}=require('./udp-flow-relay.cjs');
const {providerUDPPort}=require('./connect-udp-candidate.cjs');
const LIMITS=Object.freeze({associations:64,requests:128,perAssociation:16,idleMs:120000,queryMs:18000});
const normalize=ip=>String(ip||'').replace(/^::ffff:/,'');
function sourceAllowed(host,peer){
 return host==='0.0.0.0'||host==='::'||host==='0:0:0:0:0:0:0:0'||normalize(host)===normalize(peer);
}
function decodeDNSDatagram(data){
 if(!Buffer.isBuffer(data)||data.length<10||data.length>4352||data[0]||data[1]||data[2])return null;
 let offset,host;
 if(data[3]===1){host=[...data.subarray(4,8)].join('.');offset=8;}
 else if(data[3]===4&&data.length>=22){host=Array.from({length:8},(_,i)=>data.readUInt16BE(4+2*i).toString(16)).join(':');offset=20;}
 else if(data[3]===3&&data[4]&&data.length>=7+data[4]){
  host=data.subarray(5,5+data[4]).toString('ascii');offset=5+data[4];
  if(!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(host)||host.length>253||!data.subarray(5,offset).equals(Buffer.from(host,'ascii')))return null;
 }else return null;
 if(data.readUInt16BE(offset)!==53)return null;
 offset+=2;const query=data.subarray(offset);
 if(!validDNSQuery(query))return null;
 return {host,offset,query};
}
class UDPAssociations{
 constructor(exchange,limits=LIMITS,{openFlow=null,flowLimits=FLOW_LIMITS,providerLimited=false}={}){
  this.exchange=exchange;this.limits=limits;this.sessions=new Set();this.inflight=0;this.closed=false;
  this.completed=0;this.failed=0;this.dropped=0;
  this.providerLimited=providerLimited===true;this.openFlow=typeof openFlow==='function'?openFlow:null;this.flowLimits={...FLOW_LIMITS,...flowLimits};this.flowCount=0;this.sent=0;this.received=0;
 }
 snapshot(){return {mode:this.openFlow?'candidate-relay':'dns-only',active:this.sessions.size,pending:this.inflight,completed:this.completed,failed:this.failed,dropped:this.dropped,...(this.openFlow?{flows:this.flowCount,sent:this.sent,received:this.received,...(this.providerLimited?{portPolicy:'provider-limited'}:{})}:{})};}
 async attach(socket,requestedHost,requestedPort){
  const peer=normalize(socket.remoteAddress);
  if(this.closed||!isLoopback(peer)||net.isIP(peer)!==4||!sourceAllowed(requestedHost,peer)||this.sessions.size>=this.limits.associations){
   socket.end(Buffer.from([5,2,0,1,0,0,0,0,0,0]));return;
  }
  const udp=dgram.createSocket('udp4'),controller=new AbortController();
  let active=0,clientPort=requestedPort,closed=false,timer,flows;
  const close=()=>{if(closed)return;closed=true;clearTimeout(timer);controller.abort();flows?.close();this.sessions.delete(close);socket.removeListener('close',close);try{udp.close();}catch{}socket.destroy();};
  const touch=()=>{clearTimeout(timer);timer=setTimeout(close,this.limits.idleMs);timer.unref?.();};
  this.sessions.add(close);socket.once('close',close);udp.on('error',close);
  try{
   await new Promise((resolve,reject)=>{
    const failed=error=>{udp.removeListener('listening',ready);reject(error);};
    const ready=()=>{udp.removeListener('error',failed);udp.removeListener('close',closedBeforeBind);resolve();};
    const closedBeforeBind=()=>failed(Error('UDP association closed before bind'));
    udp.once('error',failed);udp.once('close',closedBeforeBind);udp.once('listening',ready);udp.bind(0,'127.0.0.1');
   });
   if(closed||socket.destroyed){close();return;}
   const response=Buffer.from([5,0,0,1,127,0,0,1,0,0]);response.writeUInt16BE(udp.address().port,8);
   socket.setTimeout(0);socket.write(response);touch();
   // The TCP control channel is not a data stream; EOF ends the association.
   socket.once('end',close);socket.on('data',close);socket.resume();
   if(this.openFlow)flows=new UDPFlowRelay({
    open:this.openFlow,signal:controller.signal,limits:this.flowLimits,
    reserve:()=>{if(this.flowCount>=this.flowLimits.flows)return false;this.flowCount++;return true;},
    release:()=>{this.flowCount--;},
    count:key=>{this[key]++;},
    reply:bytes=>new Promise((resolve,reject)=>{
     if(closed||!clientPort){reject(Error('UDP association closed'));return;}
     udp.send(bytes,clientPort,peer,error=>error?reject(error):resolve());
    })
   });
   udp.on('message',async(data,remote)=>{
    if(closed)return;
    if(remote.address!==peer||(clientPort&&clientPort!==remote.port)){this.dropped++;return;}
    const packet=decodeDNSDatagram(data);
    if(!packet){
     const general=flows&&decodeUDPDatagram(data);
     if(!general||general.port===53||this.providerLimited&&!providerUDPPort(general.port)){this.dropped++;return;}
     if(!clientPort)clientPort=remote.port;
     if(flows.enqueue(general,data.subarray(0,general.offset)))touch();
     return;
    }
    if(active>=this.limits.perAssociation||this.inflight>=this.limits.requests){this.dropped++;return;}
    if(!clientPort)clientPort=remote.port;
    active++;this.inflight++;touch();
    const signal=AbortSignal.any([controller.signal,AbortSignal.timeout(this.limits.queryMs)]);
    try{
     const answer=await this.exchange(packet.query,packet.host,signal);
     if(!closed&&!signal.aborted&&Buffer.isBuffer(answer)&&answer.length<=4096){
      await new Promise((resolve,reject)=>udp.send(Buffer.concat([data.subarray(0,packet.offset),answer]),remote.port,remote.address,error=>error?reject(error):resolve()));
      if(!closed)this.completed++;
     }else if(!closed)this.failed++;
    }catch{if(!closed)this.failed++;}
    finally{active--;this.inflight--;}
   });
  }catch{close();}
 }
 stop(){this.closed=true;for(const close of [...this.sessions])close();}
}
module.exports={UDPAssociations,decodeDNSDatagram,sourceAllowed,LIMITS};
