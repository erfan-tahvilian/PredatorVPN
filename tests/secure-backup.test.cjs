// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {Store}=require('../src/lib/store.cjs');
const {makeBackup,parseBackup,encryptBackup,decryptBackup,readBackupFile,writeBackupFile,applyBackup}=require('../src/lib/secure-backup.cjs');
const safe={isEncryptionAvailable:()=>true,encryptString:s=>Buffer.from(s),decryptString:b=>b.toString()};
const password='fixture passphrase - not a real secret';
function fixture(fn){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'predator-backup-test-'));try{return fn(new Store(dir,safe),dir);}finally{fs.rmSync(dir,{recursive:true,force:true});}}
test('portable backup is restricted to account addresses and selected preferences',()=>{
 fixture(s=>{s.addAccount({email:'one@example.test',access_token:'fixture-token',refresh_token:'fixture-refresh'});s.setSettings({...s.settings,upstream:{...s.settings.upstream,password:'fixture-proxy-secret'},accountRecoveryEnabled:true,proxyOnly:true,bootstrapSubUrls:['https://example.test/secret']});
 const p=makeBackup(s),text=JSON.stringify(p);
 assert.deepEqual(p.accounts,['one@example.test']);assert.deepEqual(makeBackup(s,false).accounts,[]);
 for(const banned of ['fixture-token','fixture-refresh','fixture-proxy-secret','accountRecoveryEnabled','proxyOnly','bootstrapSubUrls','example.test/secret','upstream','excludedApps','launchAtStartup'])assert(!text.includes(banned));
 assert.throws(()=>parseBackup({...p,settings:{...p.settings,proxyOnly:true}}),/Invalid/);
 assert.throws(()=>parseBackup({...p,accounts:['bad address']}),/Invalid/);
 assert.throws(()=>parseBackup({...p,settings:{...p.settings,mtu:999}}),/MTU/);
 });
});
test('encrypted backups use random salts/nonces and authenticate ciphertext and password',async()=>{
 const p=fixture(s=>{s.addAccount({email:'fixture@example.test'});return makeBackup(s);});
 const a=await encryptBackup(p,password),b=await encryptBackup(p,password);
 assert(!a.equals(b));assert(!a.includes(Buffer.from('fixture@example.test')));
 assert.deepEqual(await decryptBackup(a,password),p);
 await assert.rejects(decryptBackup(a,'wrong password fixture'),/could not be unlocked/);
 const tampered=Buffer.from(a);tampered[tampered.length-1]^=1;
 await assert.rejects(decryptBackup(tampered,password),/could not be unlocked/);
 await assert.rejects(decryptBackup(Buffer.alloc(1024*1024+1),password),/Invalid/);
 await assert.rejects(encryptBackup(p,'short'),/12 characters/);
});
test('restore merges addresses without overwriting existing sessions, traffic or sensitive routing',()=>{
 fixture(s=>{
  const id=s.addAccount({email:'one@example.test',access_token:'existing-test-token'});
  s.setSettings({...s.settings,proxyOnly:true,launchAtStartup:true,upstream:{...s.settings.upstream,password:'fixture-password'}});
  s.setTraffic({totalUp:123,totalDown:456});
  const p=makeBackup(s);p.accounts=['ONE@example.test','two@example.test'];p.settings.theme='dark';p.settings.mtu=1400;
  assert.deepEqual(applyBackup(s,p),{added:1,settings:8});
  assert.equal(s.activeAccountId,id);assert.equal(s.auth.access_token,'existing-test-token');assert.equal(s.accounts[1].auth,null);assert.equal(s.accounts[1].status,'sign-in-required');
  assert.equal(s.settings.theme,'dark');assert.equal(s.settings.mtu,1400);assert.equal(s.settings.proxyOnly,true);assert.equal(s.settings.launchAtStartup,true);assert.equal(s.settings.upstream.password,'fixture-password');assert.deepEqual(s.traffic,{totalUp:123,totalDown:456});
  const reopened=new Store(s.directory,safe);assert.equal(reopened.accounts.length,2);assert.equal(reopened.auth.access_token,'existing-test-token');
 });
});
test('restore rolls back on persistence failure and refuses unreadable profiles',()=>{
 fixture(s=>{s.addAccount({email:'one@example.test'});const p=makeBackup(s);p.accounts.push('two@example.test');p.settings.theme='dark';const old=s.settings,accounts=s.accounts;s.persist=()=>{throw Error('fixture write failed');};
 assert.throws(()=>applyBackup(s,p),/fixture write failed/);assert.equal(s.settings,old);assert.equal(s.accounts,accounts);s.loadError='fixture';assert.throws(()=>applyBackup(s,p),/Unlock/);});
});
test('backup files are bounded and never overwrite an existing file',()=>{
 fixture((s,dir)=>{const file=path.join(dir,'fixture.pvbackup');writeBackupFile(file,Buffer.from('fixture'));assert.equal(readBackupFile(file).toString(),'fixture');assert.throws(()=>writeBackupFile(file,Buffer.from('overwrite')),/EEXIST/);assert.equal(readBackupFile(file).toString(),'fixture');fs.writeFileSync(file,Buffer.alloc(1024*1024+1));assert.throws(()=>readBackupFile(file),/size/);});
});


test('portable backup v1 interoperability fixture is accepted by desktop',async()=>{
 const fixture=require('./fixtures/portable-backup-v1.json');
 assert.deepEqual(await decryptBackup(Buffer.from(fixture.encoded,'base64'),fixture.password),fixture.payload);
});
