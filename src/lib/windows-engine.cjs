// SPDX-License-Identifier: GPL-3.0-or-later
// Windows sing-box lifecycle supervision. Never print raw engine output:
// packet errors can contain destination addresses or other private traffic.
const {spawn}=require('node:child_process');
const {supervisedCommand,confirmedExit,endLease}=require('./windows-owned-process.cjs');
class WindowsEngine {
  constructor({executable,configPath,cwd,log,onUnexpectedStop,supervisor=null,spawnFn=spawn,timeoutMs=15000}){
    Object.assign(this,{executable,configPath,cwd,log,onUnexpectedStop,supervisor,spawnFn,timeoutMs});this.cleanupUncertain=false;
    this.child=null;this.stopping=false;this.warned=false;this.stopFlight=null;this.exitPromise=null;
  }
  start(){
    if(this.child||this.stopFlight||this.cleanupUncertain)return Promise.reject(Error("Previous Windows engine shutdown is not confirmed."));
    this.stopping=false;this.warned=false;
    return new Promise((resolve,reject)=>{
      let child;
      try {
        const cmd=this.supervisor?supervisedCommand(this.supervisor,this.executable,'tun',this.configPath):{file:this.executable,args:['run','-c',this.configPath]};
        child=this.spawnFn(cmd.file,cmd.args,{cwd:this.cwd,windowsHide:true,stdio:[this.supervisor?'pipe':'ignore','pipe','pipe']});
        child.stdin?.on('error',()=>{});
      }
      catch {reject(Error('Unable to start the Windows tunnel engine.'));return;}
      this.child=child;
      this.exitPromise=new Promise(resolve=>{
        const exited=(code,signal,notSpawned=false)=>{if(this.child===child){this.child=null;if(this.supervisor&&!notSpawned&&!confirmedExit(code,signal))this.cleanupUncertain=true;}resolve();};
        child.once('exit',exited);
        child.once('error',()=>{if(!child.pid)exited(null,null,true);});
      });
      let settled=false,unexpectedReported=false,ready=false;
      const reportUnexpected=()=>{if(this.stopping||unexpectedReported)return;unexpectedReported=true;this.onUnexpectedStop();};
      const complete=(error)=>{
        if(settled)return;
        settled=true;clearTimeout(timer);
        if(error)reject(error);else{ready=true;resolve();}
      };
      const timer=setTimeout(()=>{
        this.stopping=true;
        complete(Error('The Windows tunnel engine did not become ready.'));
        try{if(this.supervisor)endLease(child);else child.kill();}catch{}
      },this.timeoutMs);
      child.once('error',()=>{
        if(!settled)complete(Error('Unable to start the Windows tunnel engine.'));
        else if(ready)reportUnexpected();
      });
      child.once('exit',code=>{
        if(this.child===child)this.child=null;
        if(!settled)complete(Error('Windows tunnel engine stopped ('+code+').'));
        else if(ready)reportUnexpected();
      });
      this.cancelStart=()=>complete(Error('Connection cancelled'));
      const processLine=line=>{
        if(this.stopping||this.child!==child)return;
        if(/sing-box started/i.test(line))complete();
        if(/\bFATAL\b/i.test(line))this.log('warn','Windows tunnel engine reported a fatal error; monitoring process health.');
        else if(/\bERROR\b/i.test(line)&&!this.warned){
          this.warned=true;
          this.log('warn','Windows tunnel engine reported a packet or route error; the connection is being monitored.');
        }
      };
      for(const stream of [child.stdout,child.stderr]){
        let partial='';
        stream.on('data',chunk=>{
          partial=(partial+chunk.toString('utf8')).slice(-8192);
          const lines=partial.split(/\r?\n/);
          partial=(lines.pop()||'').slice(-2048);
          for(const line of lines)processLine(line);
        });
      }
    });
  }
  stop(){
    if(this.stopFlight)return this.stopFlight;
    this.stopping=true;this.cancelStart?.();this.cancelStart=null;
    const child=this.child;if(!child)return this.cleanupUncertain?Promise.reject(Error('Windows owned engine cleanup requires recovery.')):Promise.resolve();
    const exit=this.exitPromise;
    const flight=(async()=>{
      const wait=ms=>new Promise(resolve=>{
        const timer=setTimeout(()=>resolve(false),ms);
        exit.then(()=>{clearTimeout(timer);resolve(true);});
      });
      if(this.supervisor){
        try{endLease(child);}catch{this.cleanupUncertain=true;}
        if(!await wait(5500)){
          this.cleanupUncertain=true;try{child.kill();}catch{}await wait(1500);
        }
        if(this.cleanupUncertain)throw Error('Windows owned engine cleanup requires recovery.');
        return;
      }
      try{child.kill();}catch{}
      if(await wait(1500))return;
      try{child.kill('SIGKILL');}catch{}
      if(!await wait(3500))throw Error('Windows tunnel engine shutdown could not be confirmed.');
    })();
    this.stopFlight=flight;
    flight.finally(()=>{if(this.stopFlight===flight)this.stopFlight=null;}).catch(()=>{});
    return flight;
  }
}
module.exports={WindowsEngine};
