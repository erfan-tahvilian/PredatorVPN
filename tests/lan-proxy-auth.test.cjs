// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {negotiate,requireLanPassword,validLanPassword}=require('../src/lib/lan-proxy-auth.cjs');
const {Store}=require('../src/lib/store.cjs');
const password='fixture-only-long-secret',settings={bind:'0.0.0.0',lanProxyPassword:password};
function fixture(address,username='',pass=''){
 const u=Buffer.from(username),p=Buffer.from(pass),input=Buffer.concat([Buffer.from([1,u.length]),u,Buffer.from([p.length]),p]);
 let index=0;const messages=[];
 return {reader:{read:async n=>{const out=input.subarray(index,index+n);index+=n;if(out.length!==n)throw Error('fixture truncated');return out;}},socket:{remoteAddress:address,write:b=>messages.push([...b]),end:b=>messages.push([...b])},messages};
}
test('legacy LAN exposure cannot start without explicit credentials, loopback still works',()=>{
 assert.throws(()=>requireLanPassword({bind:'0.0.0.0'}),/Set a LAN/);
 assert.doesNotThrow(()=>requireLanPassword({bind:'127.0.0.1'}));assert.doesNotThrow(()=>requireLanPassword(settings));
 for(const v of ['short','x'.repeat(256),'hello\0world123'])assert.equal(validLanPassword(v),false);
});
test('LAN clients must negotiate username/password; no-auth method is rejected',async()=>{
 const no=fixture('192.0.2.3');assert.equal(await negotiate(no.reader,no.socket,Buffer.from([0]),settings),false);assert.deepEqual(no.messages,[[5,255]]);
 const good=fixture('192.0.2.3','predator',password);assert.equal(await negotiate(good.reader,good.socket,Buffer.from([0,2]),settings),true);assert.deepEqual(good.messages,[[5,2],[1,0]]);
 const bad=fixture('192.0.2.3','predator','wrong');assert.equal(await negotiate(bad.reader,bad.socket,Buffer.from([2]),settings),false);assert.deepEqual(bad.messages,[[5,2],[1,1]]);
 const wrongUser=fixture('192.0.2.3','other',password);assert.equal(await negotiate(wrongUser.reader,wrongUser.socket,Buffer.from([2]),settings),false);
});
test('loopback clients use the existing unauthenticated internal protocol',async()=>{
 for(const address of ['127.0.0.1','::ffff:127.0.0.1','::1']){const f=fixture(address);assert(await negotiate(f.reader,f.socket,Buffer.from([0]),settings));assert.deepEqual(f.messages,[[5,0]]);}
});
test('LAN proxy password is redacted in public settings and preserved in secure profile',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-lan-test-')),safe={isEncryptionAvailable:()=>true,encryptString:s=>Buffer.from(s),decryptString:b=>b.toString()};
 try{const store=new Store(dir,safe);store.setSettings({...store.settings,lanProxyPassword:password});assert.equal(store.publicSettings().hasLanProxyPassword,true);assert.equal(store.publicSettings().lanProxyPassword,'');assert(!JSON.stringify(store.publicSettings()).includes(password));assert.equal(new Store(dir,safe).settings.lanProxyPassword,password);}finally{fs.rmSync(dir,{recursive:true,force:true});}
});
