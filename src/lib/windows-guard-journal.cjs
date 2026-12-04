// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path');
const {spawn}=require('node:child_process'),{createHash}=require('node:crypto');
const {record}=require('./guard-session-journal.cjs');
const {checked}=require('./windows-guard-lab.cjs');
const MAX=32768;
function frame(previous,next){
 const a=Buffer.alloc(4),b=Buffer.alloc(4);
 if(previous!==null&&(!Buffer.isBuffer(previous)||!previous.length||previous.length>MAX))throw Error('Invalid previous journal frame');
 if(!Buffer.isBuffer(next)||!next.length||next.length>MAX)throw Error('Invalid next journal frame');
 a.writeUInt32LE(previous===null?0xffffffff:previous.length);b.writeUInt32LE(next.length);
 return Buffer.concat([a,previous||Buffer.alloc(0),b,next]);
}
function runner(executable,sha256){
 if(process.platform!=='win32'||typeof executable!=='string'||!path.win32.isAbsolute(executable)||!/^[a-f0-9]{64}$/.test(sha256||''))throw Error('Protected Windows guard journal unavailable');
 return (action,input)=>new Promise((resolve,reject)=>{
  if(!['load','cas'].includes(action))return reject(Error('Unknown journal command'));
  try{
   const st=fs.lstatSync(executable);
   if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||st.size>16777216||createHash('sha256').update(fs.readFileSync(executable)).digest('hex')!==sha256)throw Error('Untrusted helper');
  }catch{return reject(Error('Guard journal helper integrity failed'));}
  const child=spawn(executable,[action],{windowsHide:true,shell:false,stdio:['pipe','pipe','pipe']});
  let done=false,size=0;const chunks=[];
  const finish=(error,value)=>{if(done)return;done=true;clearTimeout(timer);error?reject(error):resolve(value);};
  const timer=setTimeout(()=>{child.kill();finish(Error('Guard journal acknowledgement timed out'));},10000);
  child.stdout.on('data',data=>{size+=data.length;if(size>MAX){child.kill();finish(Error('Guard journal response exceeded limit'));}else chunks.push(data);});
  child.stderr.resume();child.stdin.on('error',()=>{});
  child.once('error',()=>finish(Error('Guard journal helper unavailable')));
  child.once('close',code=>code===0?finish(null,Buffer.concat(chunks)):finish(Error('Guard journal operation not confirmed')));
  child.stdin.end(input);
 });
}
class WindowsGuardJournal{
 constructor({executable,sha256,run,fixture=false}={}){
  if(run&&fixture!==true)throw Error('Injected runner requires fixture');
  this.run=run||runner(executable,sha256);this.observed=undefined;this.tail=Promise.resolve();
 }
 serial(fn){const next=this.tail.then(fn);this.tail=next.catch(()=>{});return next;}
 decode(bytes){
  if(!Buffer.isBuffer(bytes)||bytes.length>MAX)throw Error('Invalid journal response');
  if(!bytes.length)return null;
  const decoded=record(JSON.parse(bytes.toString('utf8')),checked);
  if(!Buffer.from(JSON.stringify(decoded),'utf8').equals(bytes))throw Error('Noncanonical Windows guard record');
  return decoded;
 }
 load(){return this.serial(async()=>{
  this.observed=undefined;const bytes=await this.run('load',Buffer.alloc(0));
  const decoded=this.decode(bytes);this.observed=bytes.length?Buffer.from(bytes):null;return decoded;
 });}
 save(value){return this.serial(async()=>{
  const next=record(value,checked),bytes=Buffer.from(JSON.stringify(next),'utf8');
  if(bytes.length>MAX)throw Error('Guard session record exceeds limit');
  if(this.observed===undefined)throw Error('Load protected guard journal before writing');
  const previous=this.observed;
  // A lost acknowledgement makes the journal uncertain, not implicitly empty.
  this.observed=undefined;
  const ack=await this.run('cas',frame(previous,bytes));
  if(!Buffer.isBuffer(ack)||!ack.equals(Buffer.from('OK')))throw Error('Guard journal write not confirmed');
  this.observed=bytes;
 });}
}
module.exports={WindowsGuardJournal,frame};
