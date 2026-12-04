// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path');
const {randomBytes}=require('node:crypto');
const limit=16384;
function owner(value){if(typeof value!=='string'||!/^[a-f0-9]{24}$/.test(value))throw Error('Invalid firewall owner');return value;}
function validate(k,v,platform){
 if(!v||!['pending','installed'].includes(v.phase)||v.policy?.owner!==k||v.policy.platform!==platform)throw Error('Invalid guard journal');
 if(v.phase==='installed'&&!/^[a-f0-9]{64}$/.test(v.digest||''))throw Error('Invalid guard digest');
 return v;
}
// Only the root-side helper owns this directory in a native deployment.
// A test directory may be provided for unit tests; never use the GUI profile.
class GuardJournal{
 constructor(directory,{fixture=false,platform='darwin'}={}){
  const nativePath={darwin:'/var/db/com.predatorvpn/guard',linux:'/var/lib/predatorvpn/guard'}[platform];
  if(!nativePath||!fixture&&(process.platform!==platform||process.getuid?.()!==0||directory!==nativePath))throw Error('Requires privileged guard journal');
  if(!path.isAbsolute(directory))throw Error('Invalid guard directory');
  this.directory=directory;this.fixture=fixture;this.platform=platform;
  if(!fixture){
   // Do not create the parent under an untrusted path. The installer must
   // provision both parent and child with root ownership and mode 0700.
   for(const p of [path.dirname(directory),directory])this.checkDir(p);
  }else this.checkDir(directory);
 }
 checkDir(p){
  const st=fs.lstatSync(p);
  if(!st.isDirectory()||st.isSymbolicLink()||!this.fixture&&(st.uid!==0||(st.mode&0o077)!==0))throw Error('Unsafe firewall journal directory');
 }
 file(k){this.checkDir(this.directory);return path.join(this.directory,owner(k)+'.json');}
 // Global per-platform journal lock: different owner IDs must not bypass
 // each other's native preflight. Atomic mkdir works across processes.
 // A crashed writer leaves a lock deliberately. Never steal it using
 // timeout or PID reuse; an isolated operator must inspect and recover.
 async withLock(operation){
  if(typeof operation!=='function')throw Error('Missing firewall transaction');
  this.checkDir(this.directory);
  const lock=path.join(this.directory,'.native-transaction.lock');
  try{fs.mkdirSync(lock,{mode:0o700});}
  catch(e){if(e.code==='EEXIST')throw Error('Firewall transaction busy or requires isolated recovery');throw e;}
  const acquired=fs.lstatSync(lock);
  try{
   this.syncDirectory();
   return await operation();
  }finally{
   this.checkDir(this.directory);
   const current=fs.lstatSync(lock);
   if(!current.isDirectory()||current.isSymbolicLink()||current.dev!==acquired.dev||current.ino!==acquired.ino||
      !this.fixture&&(current.uid!==0||(current.mode&0o077)!==0))throw Error('Firewall transaction lock identity changed');
   // No recursive deletion and no deletion of an unrelated replacement.
   fs.rmdirSync(lock);this.syncDirectory();
  }
 }
 getSync(k){
  const file=this.file(k);let fd;
  try{
   fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
   const st=fs.fstatSync(fd);
   if(!st.isFile()||st.nlink!==1||st.size>limit||!this.fixture&&(st.uid!==0||(st.mode&0o077)!==0))throw Error('Unsafe firewall journal file');
   return validate(k,JSON.parse(fs.readFileSync(fd,'utf8')),this.platform);
  }catch(e){if(e.code==='ENOENT')return null;throw e;}finally{if(fd!==undefined)fs.closeSync(fd);}
 }
 async get(k){return this.getSync(k);}
 // Inventory independent of the session record. Unrecognized files are
 // not interpreted as ownership; a recognized but malformed entry fails.
 async owners(){
  this.checkDir(this.directory);
  const entries=fs.readdirSync(this.directory,{withFileTypes:true});
  if(entries.length>128)throw Error('Guard journal inventory limit');
  const result=[];
  for(const item of entries){
   if(item.name==='session-state.json')continue;
   if(item.name==='session.lease'){
    const st=fs.lstatSync(path.join(this.directory,item.name));
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||st.size!==0||(!this.fixture&&(st.uid!==0||(st.mode&0o777)!==0o600)))throw Error('Unsafe native session lease');
    continue;
   }
   if(item.name.startsWith('.'))throw Error('Unfinished native journal transaction requires isolated recovery');
   if(!/^[a-f0-9]{24}\.json$/.test(item.name)||!item.isFile())throw Error('Unknown guard journal entry');
   const key=item.name.slice(0,-5);
   if(!this.getSync(key))throw Error('Guard journal changed during inventory');
   result.push(key);
  }
  return result.sort();
 }
 syncDirectory(){
  if(this.fixture&&process.platform==='win32')return;
  const fd=fs.openSync(this.directory,fs.constants.O_RDONLY);
  try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 }
 async save(k,value){
  validate(k,value,this.platform);const file=this.file(k),data=Buffer.from(JSON.stringify(value),'utf8');
  if(data.length>limit)throw Error('Guard journal too large');
  const previous=this.getSync(k);
  if(previous&&JSON.stringify(previous.policy)!==JSON.stringify(value.policy))throw Error('Guard owner conflict');
  if(previous?.phase==='installed'&&(value.phase!=='installed'||previous.digest!==value.digest))throw Error('Invalid journal transition');
  const temp=path.join(this.directory,'.'+k+'.'+randomBytes(8).toString('hex')+'.tmp');let fd;
  try{
   fd=fs.openSync(temp,'wx',0o600);fs.writeFileSync(fd,data);fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;
   // First publication must not replace an independently created owner file.
   if(!previous)fs.linkSync(temp,file);else fs.renameSync(temp,file);
   // Drop temporary hardlink before readers check the single-link invariant.
   if(!previous)fs.unlinkSync(temp);
   this.syncDirectory();
  }finally{if(fd!==undefined)fs.closeSync(fd);try{fs.unlinkSync(temp);}catch(e){if(e.code!=='ENOENT')throw e;}}
 }
 async remove(k){
  const file=this.file(k);if(!this.getSync(k))return;
  fs.unlinkSync(file);this.syncDirectory();
 }
}
module.exports={GuardJournal};
