// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path');
const {spawn}=require('node:child_process'),{createHash}=require('node:crypto');
// The native lease helper holds a protected machine-wide mutex until stdin
// closes. No native firewall mutations may run outside a held session lease.
class ProcessGuardLease{
 constructor({launch,lost=()=>{}}={}){
  if(typeof launch!=='function'||typeof lost!=='function')throw Error('Missing trusted guard lease launcher');
  Object.assign(this,{launch,lost});this.session=null;
 }
 get held(){return this.session?.ready===true&&!this.session.closed&&!this.session.releasing;}
 acquire({tryOnly=false}={}){
  if(this.session)throw Error('Guard lease already owned or cleanup pending');
  const child=this.launch(tryOnly);
  const session={child,ready:false,closed:false,releasing:false,settled:false};this.session=session;
  return new Promise((resolve,reject)=>{
   let buffer='';
   const settle=(error,value)=>{if(session.settled)return;session.settled=true;clearTimeout(timer);error?reject(error):resolve(value);};
   session.exit=new Promise(done=>{session.resolveExit=done;});
   const rejectAndStop=error=>{const wasReady=session.ready;session.ready=false;session.releasing=true;settle(error);if(wasReady){try{this.lost();}catch{}}try{child.kill();}catch{}};
   const timer=setTimeout(()=>rejectAndStop(Error('Guard lease acquisition timed out')),8000);
   child.stderr.resume();child.stdin.on('error',()=>{if(!session.closed&&!session.releasing)rejectAndStop(Error('Guard lease input failed'));});
   child.stdout.on('data',chunk=>{
    if(session.ready||session.releasing)return;
    buffer+=chunk.toString('ascii');
    if(buffer.length>6||!'READY\n'.startsWith(buffer))return rejectAndStop(Error('Invalid guard lease acknowledgement'));
    if(buffer==='READY\n'){session.ready=true;settle(null,true);}
   });
   child.once('error',()=>rejectAndStop(Error('Guard lease process unavailable')));
   child.once('close',code=>{
    const unexpected=session.ready&&!session.releasing;
    session.closed=true;session.ready=false;session.resolveExit(code);
    if(this.session===session)this.session=null;
    if(!session.settled)settle(tryOnly&&code===3?null:Error('Guard lease acquisition not confirmed'),false);
    if(unexpected){try{this.lost();}catch{}}
   });
  });
 }
 async release(){
  const session=this.session;if(!session)return;
  session.releasing=true;session.child.stdin.end();
  const wait=ms=>new Promise(resolve=>{const timer=setTimeout(()=>resolve(null),ms);session.exit.then(code=>{clearTimeout(timer);resolve({code});});});
  let result=await wait(1500);
  if(!result){try{session.child.kill();}catch{}result=await wait(3500);}
  if(!result)throw Error('Guard lease release not confirmed');
  if(result.code!==0)throw Error('Guard lease exited abnormally; recovery required');
 }
}
class WindowsGuardLease extends ProcessGuardLease{
 constructor({executable,sha256,spawnFixture,fixture=false,lost=()=>{}}={}){
  if(spawnFixture&&fixture!==true)throw Error('Injected guard lease requires fixture');
  if(!spawnFixture&&(process.platform!=='win32'||!path.win32.isAbsolute(executable||'')||!/^[a-f0-9]{64}$/.test(sha256||'')))throw Error('Guard lease helper unavailable');
  super({lost,launch:tryOnly=>{
   if(spawnFixture)return spawnFixture(tryOnly);
   const st=fs.lstatSync(executable);
   if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||st.size>16777216||createHash('sha256').update(fs.readFileSync(executable)).digest('hex')!==sha256)throw Error('Guard lease helper integrity failed');
   return spawn(executable,[tryOnly?'lease-try':'lease'],{windowsHide:true,shell:false,stdio:['pipe','pipe','pipe']});
  }});
 }
}
module.exports={WindowsGuardLease,ProcessGuardLease};
