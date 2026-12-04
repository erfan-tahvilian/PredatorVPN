// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {createHash,timingSafeEqual}=require('node:crypto');
function validLanPassword(value){
 return typeof value==='string'&&(value===''||Buffer.byteLength(value,'utf8')>=12&&Buffer.byteLength(value,'utf8')<=255&&!/[\u0000-\u001f\u007f]/.test(value));
}
function requireLanPassword(settings){
 if(settings.bind==='0.0.0.0'&&(!validLanPassword(settings.lanProxyPassword)||!settings.lanProxyPassword))throw Error('Set a LAN proxy password or choose This device only before connecting.');
}
function isLoopback(address){return address==='::1'||/^127\.(?:\d{1,3}\.){2}\d{1,3}$/.test(String(address||'').replace(/^::ffff:/,''));}
function equal(a,b){return timingSafeEqual(createHash('sha256').update(a).digest(),createHash('sha256').update(b).digest());}
async function negotiate(reader,socket,methods,settings){
 if(isLoopback(socket.remoteAddress)){
  if(!methods.includes(0)){socket.end(Buffer.from([5,255]));return false;}
  socket.write(Buffer.from([5,0]));return true;
 }
 if(settings.bind!=='0.0.0.0'||!settings.lanProxyPassword||!validLanPassword(settings.lanProxyPassword)||!methods.includes(2)){socket.end(Buffer.from([5,255]));return false;}
 socket.write(Buffer.from([5,2]));
 const header=await reader.read(2);
 if(header[0]!==1||!header[1]){socket.end(Buffer.from([1,1]));return false;}
 const username=Buffer.from(await reader.read(header[1]));
 let password;
 try{
  const length=(await reader.read(1))[0];if(!length){socket.end(Buffer.from([1,1]));return false;}
  password=Buffer.from(await reader.read(length));
  const ok=equal(username,Buffer.from('predator')) & equal(password,Buffer.from(settings.lanProxyPassword,'utf8'));
  if(!ok){socket.end(Buffer.from([1,1]));return false;}
  socket.write(Buffer.from([1,0]));return true;
 }finally{username.fill(0);password?.fill(0);}
}
module.exports={validLanPassword,requireLanPassword,isLoopback,negotiate};
