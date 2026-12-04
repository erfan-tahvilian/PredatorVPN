// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const os=require('node:os');
// Used only in memory. Never log interface names or addresses.
function networkFingerprint(interfaces=os.networkInterfaces()){
  return JSON.stringify(Object.entries(interfaces).flatMap(([name,entries])=>
    (entries||[]).filter(a=>!a.internal).map(a=>[name,a.family,a.address])
  ).map(JSON.stringify).sort());
}
class ConnectionHealth{
  constructor({probe,online=()=>true,fingerprint=networkFingerprint,retire=()=>false,changed=()=>{},log=()=>{},now=Date.now,setTimer=setTimeout,clearTimer=clearTimeout,interval=30000,poll=5000}){
    Object.assign(this,{probe,online,fingerprint,retire,changed,log,now,setTimer,clearTimer,interval,poll});
    this.status={state:'unknown',checkedAt:null};this.active=false;this.running=false;this.failures=0;this.revision=0;
  }
  publish(state,verified=false){
    const previous=this.status.state;
    this.status={state,checkedAt:verified?this.now():this.status.checkedAt};
    if(previous!==state||verified)this.changed({...this.status});
  }
  start(){
    if(this.active)return;
    this.active=true;this.lastNetwork=this.fingerprint();this.next=this.now()+this.interval;
    this.publish('verified',true);this.schedule();
  }
  schedule(){
    if(!this.active)return;
    this.clearTimer(this.timer);
    this.timer=this.setTimer(()=>{this.timer=null;this.schedule();this.backgroundTick();},this.poll);
    this.timer?.unref?.();
  }
  backgroundTick(){void this.tick().catch(()=>{if(this.active&&!this.suspended){this.next=0;this.publish('checking');}}).catch(()=>{});}
  suspend(){this.revision++;this.suspended=true;if(this.active)this.publish('checking');}
  resume(){if(!this.active)return;this.suspended=false;this.next=0;this.backgroundTick();}
  async tick(){
    if(!this.active||this.suspended)return;
    const network=this.fingerprint(),changedNetwork=network!==this.lastNetwork;
    this.lastNetwork=network;
    if(changedNetwork){this.revision++;this.next=0;}
    if(!this.online()){
      if(this.status.state!=='offline')this.revision++;
      this.next=0;this.publish('offline');return;
    }
    if(this.running){if(changedNetwork)this.publish('checking');return;}
    if(!changedNetwork&&this.now()<this.next)return;
    const revision=this.revision;this.running=true;this.next=this.now()+this.interval;
    if(this.status.state==='offline'||changedNetwork)this.publish('checking');
    try{
      await this.probe();
      if(!this.active||this.suspended||revision!==this.revision)return;
      if(this.fingerprint()!==network){this.revision++;this.next=0;this.publish('checking');return;}
      if(!this.online()){this.next=0;this.publish('offline');return;}
      if(this.failures)this.log('info','Tunnel connectivity verified again.');
      this.failures=0;this.publish('verified',true);
    }catch(error){
      if(!this.active||this.suspended||revision!==this.revision)return;
      if(this.fingerprint()!==network){this.revision++;this.next=0;this.publish('checking');return;}
      if(!this.online()){this.next=0;this.publish('offline');return;}
      this.failures++;
      this.publish('degraded');
      if(this.failures===1)this.log('warn','Tunnel connectivity check failed. The existing VPN routes remain in place.');
      // Do not change accounts, endpoints, routes or security policy for a health check.
      if(this.failures===2&&![401,403,429].includes(error?.status)){
        if(this.retire())this.log('info','Retired the unhealthy transport session for new connections.');
      }
      this.next=this.now()+Math.min(this.interval,5000*this.failures);
    }finally{this.running=false;}
  }
  stop(){this.revision++;this.active=false;this.clearTimer(this.timer);this.timer=null;this.status={state:'unknown',checkedAt:null};}
}
module.exports={ConnectionHealth,networkFingerprint};
