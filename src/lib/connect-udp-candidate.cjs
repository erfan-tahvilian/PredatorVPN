// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Experimental CONNECT-UDP over an authenticated HTTP/2 session.
// Never selected by public settings; requires peer negotiation and a verified
// provider URI template before use outside a controlled fixture.
const {host,port}=require('./settings.cjs');
const MAX_DATAGRAM=65507,MAX_CAPSULE=65536;
function varint(value){
 const n=BigInt(value);
 if(n<0n||n>0x3fffffffffffffffn)throw Error('Invalid capsule integer');
 const size=n<64n?1:n<16384n?2:n<1073741824n?4:8;
 const out=Buffer.alloc(size);let v=n;
 for(let i=size-1;i>=0;i--){out[i]=Number(v&255n);v>>=8n;}
 out[0]|={1:0,2:0x40,4:0x80,8:0xc0}[size];return out;
}
function readVarint(data,offset=0){
 if(offset>=data.length)return null;
 const size=1<<(data[offset]>>6);
 if(data.length-offset<size)return null;
 let value=BigInt(data[offset]&63);
 for(let i=1;i<size;i++)value=value*256n+BigInt(data[offset+i]);
 return {value,next:offset+size};
}
function encodeDatagram(payload){
 if(!Buffer.isBuffer(payload)||payload.length>MAX_DATAGRAM)throw Error('UDP datagram exceeds limit');
 return Buffer.concat([varint(0),varint(payload.length+1),varint(0),payload]);
}
class CapsuleDecoder{
 constructor(){this.pending=Buffer.alloc(0);}
 *push(chunk){
  if(!Buffer.isBuffer(chunk))chunk=Buffer.from(chunk);
  // Feed large chunks in bounded pieces so coalesced capsules are supported.
  for(let offset=0;offset<chunk.length;offset+=16384){
   this.pending=Buffer.concat([this.pending,chunk.subarray(offset,offset+16384)]);
   while(this.pending.length){
    const type=readVarint(this.pending);if(!type)break;
    const length=readVarint(this.pending,type.next);if(!length)break;
    if(length.value>BigInt(MAX_CAPSULE))throw Error('Capsule exceeds limit');
    const end=length.next+Number(length.value);if(end>this.pending.length)break;
    const body=this.pending.subarray(length.next,end);this.pending=this.pending.subarray(end);
    if(type.value!==0n)continue; // Unknown capsules are skipped, not sent anywhere.
    const context=readVarint(body);
    if(!context)throw Error('Invalid datagram context');
    if(context.value!==0n)continue;
    const payload=body.subarray(context.next);
    if(payload.length>MAX_DATAGRAM)throw Error('UDP datagram exceeds limit');
    yield Buffer.from(payload);
   }
  }
 }
 finish(){if(this.pending.length)throw Error('Truncated capsule');}
}
function connectUDPPath(destination,number){
 if(!host(destination)||!port(number))throw Error('Invalid UDP destination');
 return '/.well-known/masque/udp/'+encodeURIComponent(destination)+'/'+number+'/';
}
function edgeIdentity(authority){
 if(typeof authority!=='string')throw Error('Invalid edge authority');
 const match=/^(\[[^\]]+\]|[A-Za-z0-9.-]+):([0-9]+)$/.exec(authority);const identity=match?.[1].replace(/^\[|\]$/g,'');
 if(!match||!host(identity)||!port(Number(match[2])))throw Error('Invalid edge authority');return identity;
}
const settingsObserved=new WeakMap();
function observeExtendedConnect(session){
 if(settingsObserved.has(session))return;
 settingsObserved.set(session,false);
 session.on('remoteSettings',()=>settingsObserved.set(session,true));
}
function waitForExtendedConnect(session,signal,timeout=10000){
 if(signal?.aborted)return Promise.reject(Error('UDP candidate cancelled'));
 if(session.remoteSettings?.enableConnectProtocol===true)return Promise.resolve();
 if(settingsObserved.get(session)!==false)return Promise.reject(Error('Peer has not negotiated Extended CONNECT'));
 return new Promise((resolve,reject)=>{
  let done=false;
  const finish=error=>{
   if(done)return;done=true;clearTimeout(timer);
   session.removeListener('remoteSettings',settings);session.removeListener('close',closed);session.removeListener('error',closed);
   signal?.removeEventListener('abort',cancel);
   if(error)reject(error);else resolve();
  };
  const settings=value=>finish(value.enableConnectProtocol===true?null:Error('Peer has not negotiated Extended CONNECT'));
  const closed=()=>finish(Error('UDP candidate session closed'));
  const cancel=()=>finish(Error('UDP candidate cancelled'));
  const timer=setTimeout(()=>finish(Error('Peer has not negotiated Extended CONNECT')),Math.min(10000,timeout));
  session.on('remoteSettings',settings);session.once('close',closed);session.once('error',closed);
  signal?.addEventListener('abort',cancel,{once:true});
  if(signal?.aborted)cancel();
  else if(session.closed||session.destroyed)closed();
  else if(session.remoteSettings?.enableConnectProtocol===true)finish();
 });
}
async function openConnectUDP(session,{authority,destination,port:number,token,signal,timeout=10000}){
 if(signal?.aborted)throw Error('UDP candidate cancelled');
 if(!session||session.closed||session.destroyed)throw Error('Peer has not negotiated Extended CONNECT');
 await waitForExtendedConnect(session,signal,timeout);
 if(signal?.aborted||session.closed||session.destroyed)throw Error('UDP candidate cancelled or session closed');
 const identity=edgeIdentity(authority);
 const socket=session.socket;
 if(!socket?.encrypted||!socket.authorized||require('node:tls').checkServerIdentity(identity,socket.getPeerCertificate()))throw Error('UDP candidate requires an authenticated TLS edge');
 if(typeof token!=='string'||!token||token.length>8192||!/^[\x21-\x7e]+$/.test(token))throw Error('Invalid proxy pass');
 const path=connectUDPPath(destination,number);
 const stream=session.request({':method':'CONNECT',':protocol':'connect-udp',':scheme':'https',':authority':authority,':path':path,'capsule-protocol':'?1','proxy-authorization':'Bearer '+token},{endStream:false});
 stream.on('error',()=>{});
 const abort=()=>stream.destroy(Error('UDP candidate cancelled'));
 signal?.addEventListener('abort',abort,{once:true});stream.once('close',()=>signal?.removeEventListener('abort',abort));
 try{
  await new Promise((resolve,reject)=>{
   let settled=false;
   const done=err=>{if(settled)return;settled=true;clearTimeout(timer);stream.removeListener('error',done);stream.removeListener('close',closed);if(err)reject(err);else resolve();};
   const closed=()=>done(Error('UDP candidate closed'));
   const timer=setTimeout(()=>done(Error('UDP candidate negotiation timed out')),timeout);
   stream.once('error',done);stream.once('close',closed);
   stream.once('response',headers=>{
    if(!Number.isInteger(Number(headers[':status']))||Number(headers[':status'])<200||Number(headers[':status'])>=300){done(Object.assign(Error('CONNECT-UDP rejected'),{status:Number(headers[':status'])}));return;}
    if(headers['capsule-protocol']!=='?1'){done(Error('Peer did not confirm Capsule Protocol'));return;}
    done();
   });
   if(signal?.aborted)abort();
  });
  let reading=false;
  return {
   send(payload){
    if(stream.destroyed||stream.closed||stream.writableLength>2*MAX_CAPSULE)return Promise.reject(Error('UDP candidate unavailable or backpressured'));
    const bytes=encodeDatagram(payload);
    return new Promise((resolve,reject)=>stream.write(bytes,err=>err?reject(err):resolve()));
   },
   async *datagrams(){
    if(reading)throw Error('UDP candidate already has a reader');reading=true;
    const decoder=new CapsuleDecoder();
    try{for await(const chunk of stream)yield* decoder.push(chunk);decoder.finish();}
    finally{stream.destroy();}
   },
   close(){stream.destroy();}
  };
 }catch(error){stream.destroy();throw error;}
}
// Limited, destination-specific provider policy; acceptance still requires
// authenticated Extended CONNECT and an affirmative capsule response.
function providerUDPPort(p){return Number.isInteger(p)&&([80,443,3478,8080,8443].includes(p)||p>=49152&&p<=65534);}
const STANDARD_TEMPLATE='/.well-known/masque/udp/{target_host}/{target_port}/';
function createVerifiedUDPFlowOpener({verifiedContract,session,authority,token}){
 if(verifiedContract?.template!==STANDARD_TEMPLATE||verifiedContract.authority!==authority||verifiedContract.protocol!=='h2'||typeof session!=='function'||typeof token!=='function')throw Error('Unverified UDP provider contract');
 edgeIdentity(authority);
 return async(destination,number,signal)=>{
  if(signal.aborted)throw Error('UDP candidate cancelled');
  const current=await session(signal);
  if(signal.aborted)throw Error('UDP candidate cancelled');
  return openConnectUDP(current,{authority,destination,port:number,token:token(),signal});
 };
}
module.exports={edgeIdentity,varint,readVarint,encodeDatagram,CapsuleDecoder,connectUDPPath,openConnectUDP,observeExtendedConnect,createVerifiedUDPFlowOpener,STANDARD_TEMPLATE,MAX_DATAGRAM,providerUDPPort};
