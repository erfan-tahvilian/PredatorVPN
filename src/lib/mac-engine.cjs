// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
const fs=require('node:fs');
const path=require('node:path');
const net=require('node:net');
const crypto=require('node:crypto');
const {spawn,execFile}=require('node:child_process');
const quote=value=>"'"+String(value).replace(/'/g,"'\\''")+"'";
function supervisor(executable,config,stop,parent,captureDiagnostics=false) {
  if(!Number.isInteger(parent)||parent<=1)throw Error('Invalid supervisor parent');
  // No root-owned files are written into user-writable directories. The stop file
  // can only terminate this supervisor's own child, never a caller-supplied PID.
  return `if test -e ${quote(stop)} || ! kill -0 ${parent} 2>/dev/null; then exit 0; fi\n${quote(executable)} run -c ${quote(config)} >/dev/null ${captureDiagnostics?'':'2>&1 '}&\npid=$!\ntrap 'kill -TERM "$pid" 2>/dev/null; wait "$pid"' EXIT HUP INT TERM\nwhile kill -0 "$pid" 2>/dev/null; do\n  if ! kill -0 ${parent} 2>/dev/null || test -e ${quote(stop)}; then break; fi\n  /bin/sleep 1\ndone`;
}
async function freePort(){return new Promise((resolve,reject)=>{const s=net.createServer();s.once('error',reject);s.listen(0,'127.0.0.1',()=>{const port=s.address().port;s.close(()=>resolve(port));});});}
class MacEngine {
  constructor(directory,executable,onExit,authorize){this.directory=directory;this.executable=executable;this.onExit=onExit;this.authorize=authorize;this.stopping=false;this.stopFlight=null;this.ended=false;}
  async start(config){
    this.work=fs.mkdtempSync(path.join(this.directory,'mac-tunnel-'));fs.chmodSync(this.work,0o700);
    this.stopFile=path.join(this.work,'stop');const file=path.join(this.work,'config.json');
    const port=await freePort();if(this.stopping)throw Error("Connection cancelled");const secret=crypto.randomBytes(32).toString('hex');
    config.experimental={clash_api:{external_controller:`127.0.0.1:${port}`,secret}};
    fs.writeFileSync(file,JSON.stringify(config),{mode:0o600});
    const command=supervisor(this.executable,file,this.stopFile,process.pid,!!this.captureDiagnostics);
    if(this.authorize)this.child=this.authorize(command);
    else {
      this.child=spawn('/usr/bin/osascript',['-'],{stdio:['pipe','ignore','pipe']});
      this.child.stdin.end(`do shell script ${JSON.stringify(command)} with administrator privileges\n`);
    }
    this.closed=new Promise(resolve=>{
      this.child.once('error',error=>{this.startErrorCode=error.code;this.ended=true;resolve();});
      this.child.once('exit',(code,signal)=>{this.exitCode=code;this.exitSignal=signal;this.ended=true;resolve();if(!this.stopping)this.onExit();});
    });
    if(this.captureDiagnostics){
      // Never publish raw engine output: it may contain local paths or network details.
      let pending='';
      this.child.stderr?.on('data',chunk=>{
        pending=(pending+String(chunk)).slice(-8192);
        this.diagnosticCategory=this.classifyDiagnostic?.(pending)||this.diagnosticCategory;
      });
      this.child.stderr?.once('end',()=>{pending='';});
    }else this.child.stderr?.resume();
    const deadline=Date.now()+120000;
    while(!this.ended&&!this.stopping&&Date.now()<deadline){
      try{const r=await fetch(`http://127.0.0.1:${port}/version`,{headers:{Authorization:'Bearer '+secret},signal:AbortSignal.timeout(1000)});if(r.ok&&!this.stopping&&!this.ended)return;}
      catch{/* Wait for authorization and utun readiness. */}
      await new Promise(r=>setTimeout(r,200));
    }
    await this.stop();throw Error('macOS VPN could not start. Approve the administrator prompt and check that the engine is available.');
  }
  stop(){
    if(this.stopFlight)return this.stopFlight;
    this.stopping=true;
    const flight=(async()=>{
      if(this.stopFile&&fs.existsSync(this.work))fs.writeFileSync(this.stopFile,'stop',{mode:0o600});
      // Do not infer the privileged child stopped from a killed prompt.
      // A late approval sees the stop marker before launching.
      if(this.closed&&!this.ended){
        const confirmed=await new Promise(resolve=>{
          const timer=setTimeout(()=>resolve(false),7000);
          this.closed.then(()=>{clearTimeout(timer);resolve(true);});
        });
        if(!confirmed)throw Error('Privileged tunnel shutdown is not confirmed. Resolve the authorization prompt and retry.');
      }
      if(this.work&&(!this.child||this.ended))fs.rmSync(this.work,{recursive:true,force:true});
    })();
    this.stopFlight=flight;
    flight.finally(()=>{if(this.stopFlight===flight)this.stopFlight=null;}).catch(()=>{});
    return flight;
  }
}
async function networkDns(){return new Promise((resolve,reject)=>execFile('/usr/sbin/scutil',['--dns'],{timeout:10000},(error,out)=>{
  const ip=out?.match(/nameserver\[\d+\]\s*:\s*([^\s]+)/)?.[1];
  if(error||!net.isIP(ip))reject(Error('Cannot identify the network DNS resolver. Choose a DoH provider or custom DNS.'));else resolve(ip);
}));}
module.exports={MacEngine,supervisor,quote,networkDns};
