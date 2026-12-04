// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Transport-independent loopback SOCKS data plane. Only a trusted tunneled
// datagram opener may be supplied. Never dial the packet destination.
const {host,port}=require('./settings.cjs');
const MAX_PACKET=65507;
const FLOW_LIMITS=Object.freeze({flows:128,perAssociationFlows:8,queuedPackets:16,queuedBytes:131072,flowIdleMs:30000});
function decodeUDPDatagram(data){
 if(!Buffer.isBuffer(data)||data.length<7||data.length>MAX_PACKET||data[0]||data[1]||data[2])return null;
 let offset,destination;
 if(data[3]===1&&data.length>=10){destination=[...data.subarray(4,8)].join('.');offset=8;}
 else if(data[3]===4&&data.length>=22){destination=Array.from({length:8},(_,i)=>data.readUInt16BE(4+2*i).toString(16)).join(':');offset=20;}
 else if(data[3]===3&&data[4]&&data.length>=7+data[4]){
  offset=5+data[4];destination=data.subarray(5,offset).toString('ascii');
  if(!data.subarray(5,offset).equals(Buffer.from(destination,'ascii'))||!host(destination))return null;
 }else return null;
 const number=data.readUInt16BE(offset);if(!port(number))return null;
 offset+=2;return {host:destination,port:number,offset,payload:data.subarray(offset)};
}
// One stream per destination; ordered send and independent receive pumps.
// No replay of sent packets, no direct UDP fallback.
class UDPFlowRelay{
 constructor({open,signal,reply,reserve,release,count,limits=FLOW_LIMITS}){
  if(typeof open!=='function'||typeof reply!=='function')throw Error('Missing tunneled UDP transport');
  Object.assign(this,{open,signal,reply,reserve,release,count,limits});
  this.flows=new Map();this.closed=false;
  this.abort=()=>this.close();signal.addEventListener('abort',this.abort,{once:true});if(signal.aborted)this.close();
 }
 enqueue(packet,header){
  if(this.closed||this.signal.aborted||packet.port===53){this.count('dropped');return false;}
  const key=JSON.stringify([packet.host.toLowerCase(),packet.port]);
  let f=this.flows.get(key);
  if(!f){
   if(this.flows.size>=this.limits.perAssociationFlows||!this.reserve()){this.count('dropped');return false;}
   f={key,controller:new AbortController(),queue:[],bytes:0,closed:false,header:Buffer.from(header),wake:null};
   this.flows.set(key,f);this.touch(f);
   // Reserve until both pumps terminate, including cancelled negotiation.
   void this.run(f,packet.host,packet.port);
  }
  if(f.closed||f.queue.length>=this.limits.queuedPackets||f.bytes+packet.payload.length>this.limits.queuedBytes){this.count('dropped');return false;}
  const payload=Buffer.from(packet.payload);f.queue.push(payload);f.bytes+=payload.length;this.touch(f);f.wake?.();return true;
 }
 touch(f){clearTimeout(f.timer);f.timer=setTimeout(()=>this.stopFlow(f),this.limits.flowIdleMs);f.timer.unref?.();}
 stopFlow(f){if(f.closed)return;f.closed=true;clearTimeout(f.timer);f.controller.abort();f.queue=[];f.bytes=0;f.wake?.();try{f.transport?.close();}catch{}}
 async send(f){
  while(!f.closed){
   if(!f.queue.length){await new Promise(resolve=>{f.wake=resolve;});f.wake=null;continue;}
   const payload=f.queue.shift();f.bytes-=payload.length;
   await f.transport.send(payload);if(!f.closed)this.count('sent');
  }
 }
 async receive(f){
  for await(const data of f.transport.datagrams()){
   if(f.closed||this.closed)return;
   if(!Buffer.isBuffer(data)||f.header.length+data.length>MAX_PACKET){this.count('dropped');continue;}
   this.touch(f);await this.reply(Buffer.concat([f.header,data]));if(!f.closed)this.count('received');
  }
 }
 async run(f,destination,number){
  try{
   const transport=await this.open(destination,number,f.controller.signal);f.transport=transport;
   if(f.closed||this.closed){try{transport.close();}catch{}return;}
   if(typeof transport.send!=='function'||typeof transport.datagrams!=='function'||typeof transport.close!=='function')throw Error('Invalid tunneled UDP flow');
   const pump=fn=>Promise.resolve().then(fn).catch(()=>{if(!f.closed)this.count('failed');}).finally(()=>this.stopFlow(f));
   await Promise.allSettled([pump(()=>this.send(f)),pump(()=>this.receive(f))]);
  }catch{if(!f.closed)this.count('failed');}
  finally{this.stopFlow(f);if(this.flows.get(f.key)===f)this.flows.delete(f.key);this.release();}
 }
 close(){
  if(this.closed)return;this.closed=true;this.signal.removeEventListener('abort',this.abort);
  for(const f of this.flows.values())this.stopFlow(f);
 }
}
module.exports={UDPFlowRelay,decodeUDPDatagram,FLOW_LIMITS,MAX_PACKET};
