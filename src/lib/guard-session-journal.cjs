// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path');
const {randomBytes}=require('node:crypto');
const MAX_BYTES=32768;
function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
function record(value,validatePolicy){
 if(!value||value.schema!==1||!Object.hasOwn(value,'current')||!Object.hasOwn(value,'pending')||
  Object.keys(value).sort().join(',')!=='current,pending,schema')throw Error('Invalid guard session record');
 const current=value.current===null?null:validatePolicy(value.current);
 if(value.current!==null&&(!current||!same(current,value.current)))throw Error('Noncanonical guard policy');
 let pending=null;
 if(value.pending!==null){
  if(!current||!value.pending||Object.keys(value.pending).sort().join(',')!=='after,before')throw Error('Invalid pending guard transition');
  const before=validatePolicy(value.pending.before),after=validatePolicy(value.pending.after);
  if(!same(before,current)||!same(before,value.pending.before)||!same(after,value.pending.after)||
    before.platform!==after.platform||before.mode!==after.mode||!same(before.peers,after.peers)||
    (before.stage==='bootstrap')===(after.stage==='bootstrap'))throw Error('Invalid pending guard ownership');
  pending={before,after};
 }
 return {schema:1,current,pending};
}
class GuardSessionJournal{
 // This is a lab/native-owned journal. Do not write into Electron's profile
 // or enable it as a Windows production store without protected ACLs.
 constructor(directory,{validatePolicy,fixture=false,platform=process.platform}={}){
  const native={linux:'/var/lib/predatorvpn/guard',darwin:'/var/db/com.predatorvpn/guard'}[platform];
  if(typeof validatePolicy!=='function'||!path.isAbsolute(directory)||
    (!fixture&&(!native||directory!==native||process.platform!==platform||process.getuid?.()!==0)))throw Error('Trusted guard session journal required');
  Object.assign(this,{directory,validatePolicy,fixture});this.observed=undefined;this.checkDirectory();
 }
 checkDirectory(){
  for(const p of this.fixture?[this.directory]:[path.dirname(this.directory),this.directory]){
   const s=fs.lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink()||(!this.fixture&&(s.uid!==0||(s.mode&0o077)!==0)))throw Error('Unsafe guard session directory');
  }
 }
 get filename(){return path.join(this.directory,'session-state.json');}
 syncDirectory(){
  if(this.fixture&&process.platform==='win32')return;
  const fd=fs.openSync(this.directory,fs.constants.O_RDONLY);try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 }
 read(){
  this.checkDirectory();let fd;
  try{
   const st=fs.lstatSync(this.filename);
   if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||st.size>MAX_BYTES||
      (!this.fixture&&(st.uid!==0||(st.mode&0o077)!==0)))throw Error('Unsafe guard session record');
   fd=fs.openSync(this.filename,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
   const opened=fs.fstatSync(fd);
   if(opened.dev!==st.dev||opened.ino!==st.ino||opened.size!==st.size)throw Error('Guard session file changed');
   return record(JSON.parse(fs.readFileSync(fd,'utf8')),this.validatePolicy);
  }catch(e){if(e.code==='ENOENT')return null;throw e;}finally{if(fd!==undefined)fs.closeSync(fd);}
 }
 async load(){const value=this.read();this.observed=JSON.stringify(value);return value;}
 async save(value){
  this.checkDirectory();const next=record(value,this.validatePolicy),data=Buffer.from(JSON.stringify(next),'utf8');
  if(data.length>MAX_BYTES)throw Error('Guard session record exceeds limit');
  const lock=path.join(this.directory,'.session-state.lock');
  try{fs.mkdirSync(lock,{mode:0o700});}catch(e){if(e.code==='EEXIST')throw Error('Guard session transaction busy or requires isolated recovery');throw e;}
  const acquired=fs.lstatSync(lock);
  const temp=path.join(this.directory,'.session-'+randomBytes(12).toString('hex')+'.tmp');let fd;
  try{
   this.syncDirectory();
   // An independent writer or damaged record never becomes implicit authority.
   const previous=this.read(),serialized=JSON.stringify(previous);
   if(this.observed===undefined){
    if(previous?.current)throw Error('Existing guard session requires explicit restore');
   }else if(this.observed!==serialized)throw Error('Guard session record changed; explicit recovery required');
   fd=fs.openSync(temp,'wx',0o600);fs.writeFileSync(fd,data);fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;
   fs.renameSync(temp,this.filename);this.syncDirectory();this.observed=JSON.stringify(next);
  }finally{
   if(fd!==undefined)fs.closeSync(fd);try{fs.unlinkSync(temp);}catch(e){if(e.code!=='ENOENT')throw e;}
   this.checkDirectory();const current=fs.lstatSync(lock);
   if(!current.isDirectory()||current.isSymbolicLink()||current.dev!==acquired.dev||current.ino!==acquired.ino||
      (!this.fixture&&(current.uid!==0||(current.mode&0o077)!==0)))throw Error('Guard session transaction identity changed');
   fs.rmdirSync(lock);this.syncDirectory();
  }
 }
}
module.exports={GuardSessionJournal,record};
