// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {performance}=require('node:perf_hooks');
class ConnectionCheck{
 constructor({probe,current,online=()=>true,now=()=>performance.now(),timeout=20000}){
  Object.assign(this,{probe,current,online,now,timeout});this.running=false;
 }
 async run(){
  if(this.running)throw Error('A connection test is already in progress.');
  if(!this.current())throw Error('Connect before verifying your connection.');
  if(!this.online())throw Error('Network offline');
  this.running=true;
  const controller=new AbortController();const start=this.now();
  const timer=setTimeout(()=>controller.abort(),this.timeout);
  this.controller=controller;
  try{
   const stopped=new Promise((_,reject)=>controller.signal.addEventListener("abort",()=>reject(Error("Connection test cancelled.")),{once:true}));
   const result=await Promise.race([Promise.resolve().then(()=>this.probe(controller.signal)),stopped]);
   if(controller.signal.aborted||!this.current()||!this.online())throw Error('Connection changed while checking.');
   return {...result,elapsedMs:Math.max(0,Math.round(this.now()-start)),scope:'tunnel-https'};
  }catch(error){
   if(!this.current()||!this.online())throw Error('Connection changed while checking.');
   if(controller.signal.aborted)throw Error('Connection test timed out.');
   throw Error('Tunnel HTTPS verification failed.');
  }finally{clearTimeout(timer);this.running=false;this.controller=null;}
 }
 cancel(){this.controller?.abort();}
}
module.exports={ConnectionCheck};
