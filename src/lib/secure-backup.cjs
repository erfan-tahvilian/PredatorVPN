// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const crypto=require('node:crypto'),{promisify}=require('node:util'),fs=require('node:fs');
const {validate,DEFAULTS}=require('./settings.cjs');
const derive=promisify(crypto.scrypt),MAGIC=Buffer.from('PREDATOR-BACKUP-1\0'),LIMIT=1024*1024;
const KEYS=['theme','accentColor','locationSort','transport','mtu','favoriteLocations','preferredCountries','automaticUpdates'];
function plain(value){return value&&typeof value==='object'&&!Array.isArray(value);}
function passphrase(value){if(typeof value!=='string'||value.length<12||Buffer.byteLength(value)>1024)throw Error('Use a backup passphrase of at least 12 characters (maximum 1024 bytes).');return value;}
function emails(values){if(!Array.isArray(values)||values.length>100)throw Error('Invalid backup account list.');const seen=new Set(),out=[];for(const value of values){if(typeof value!=='string'||value.length>254||!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/u.test(value)||/[\u0000-\u001f\u007f]/.test(value))throw Error('Invalid backup account address.');const key=value.toLowerCase();if(!seen.has(key)){seen.add(key);out.push(value);}}return out;}
function safeSettings(value){
 if(!plain(value)||Object.keys(value).some(k=>!KEYS.includes(k)))throw Error('Invalid backup preferences.');
 for(const k of KEYS)if(!Object.prototype.hasOwnProperty.call(value,k))throw Error('Incomplete backup preferences.');
 const normalized=validate({...DEFAULTS,...value});
 for(const k of KEYS)if(JSON.stringify(normalized[k])!==JSON.stringify(value[k]))throw Error('Invalid backup preference: '+k);
 return Object.fromEntries(KEYS.map(k=>[k,normalized[k]]));
}
function makeBackup(store,includeAccounts=true){
 const settings=Object.fromEntries(KEYS.map(k=>[k,structuredClone(store.settings[k])]));
 return {schema:1,settings:safeSettings(settings),accounts:emails(includeAccounts?store.accounts.map(a=>a.email).filter(Boolean):[])};
}
function parseBackup(value){
 if(!plain(value)||value.schema!==1||Object.keys(value).some(k=>!['schema','settings','accounts'].includes(k)))throw Error('Unsupported backup format.');
 return {schema:1,settings:safeSettings(value.settings),accounts:emails(value.accounts)};
}
async function keyFor(password,salt){
 const secret=Buffer.from(passphrase(password),'utf8');
 try{return await derive(secret,salt,32,{N:65536,r:8,p:2,maxmem:96*1024*1024});}
 finally{secret.fill(0);}
}
async function encryptBackup(payload,password){
 const plaintext=Buffer.from(JSON.stringify(parseBackup(payload)),'utf8');
 if(plaintext.length>LIMIT-128){plaintext.fill(0);throw Error('Backup is too large.');}
 const salt=crypto.randomBytes(16),nonce=crypto.randomBytes(12);let key;
 try{
  key=await keyFor(password,salt);const cipher=crypto.createCipheriv('aes-256-gcm',key,nonce);
  cipher.setAAD(MAGIC);const encrypted=Buffer.concat([cipher.update(plaintext),cipher.final()]);
  return Buffer.concat([MAGIC,salt,nonce,cipher.getAuthTag(),encrypted]);
 }finally{key?.fill(0);plaintext.fill(0);}
}
async function decryptBackup(input,password){
 if(!Buffer.isBuffer(input)||input.length>LIMIT||input.length<=MAGIC.length+44||!input.subarray(0,MAGIC.length).equals(MAGIC))throw Error('Invalid or unsupported encrypted backup.');
 const start=MAGIC.length,salt=input.subarray(start,start+16),nonce=input.subarray(start+16,start+28),tag=input.subarray(start+28,start+44);
 let key,clear,first,last;
 try{
  key=await keyFor(password,salt);const decipher=crypto.createDecipheriv('aes-256-gcm',key,nonce);
  decipher.setAAD(MAGIC);decipher.setAuthTag(tag);
  first=decipher.update(input.subarray(start+44));last=decipher.final();clear=Buffer.concat([first,last]);
  return parseBackup(JSON.parse(clear.toString('utf8')));
 }catch{throw Error('Backup could not be unlocked. Check the passphrase and file integrity.');}
 finally{key?.fill(0);clear?.fill(0);first?.fill(0);last?.fill(0);}
}
function readBackupFile(file){
 const fd=fs.openSync(file,'r');
 try{const stat=fs.fstatSync(fd);if(!stat.isFile()||stat.size>LIMIT)throw Error('Invalid backup file size.');const buffer=Buffer.alloc(LIMIT+1);let length=0,n;while(length<buffer.length&&(n=fs.readSync(fd,buffer,length,buffer.length-length,null))>0)length+=n;if(length>LIMIT)throw Error('Backup is too large.');return buffer.subarray(0,length);}finally{fs.closeSync(fd);}
}
function writeBackupFile(file,data){fs.writeFileSync(file,data,{flag:'wx',mode:0o600});}
function applyBackup(store,payload){
 const data=parseBackup(payload);
 if(store.loadError||!store.encrypted())throw Error('Unlock the existing secure profile before restoring a backup.');
 const oldSettings=store.settings,oldAccounts=store.accounts;
 const settings=validate({...oldSettings,...data.settings});
 const existing=new Set(oldAccounts.map(a=>a.email.toLowerCase()));
 const added=data.accounts.filter(a=>!existing.has(a.toLowerCase())).map(email=>({id:crypto.randomUUID(),email,auth:null,status:'sign-in-required',quota:null}));
 if(oldAccounts.length+added.length>100)throw Error('Restoring would exceed the 100-account limit.');
 try{store.settings=settings;store.accounts=[...oldAccounts,...added];store.persist();}catch(e){store.settings=oldSettings;store.accounts=oldAccounts;throw e;}
 return {added:added.length,settings:KEYS.length};
}
module.exports={makeBackup,parseBackup,encryptBackup,decryptBackup,readBackupFile,writeBackupFile,applyBackup};
