// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {normalizeApps,encodeApps,decodeApps,mergeApps}=require('../src/ui/app-list-transfer.js');
test('versioned application lists contain only platform and app identifiers',()=>{
 const json=encodeApps(['chrome.exe','Firefox.exe'],'win32');
 assert.deepEqual(Object.keys(JSON.parse(json)),['format','platform','apps']);
 assert.deepEqual(decodeApps(json,'win32'),['chrome.exe','Firefox.exe']);
 assert.throws(()=>decodeApps(json,'android'),/same platform/);
 assert.throws(()=>decodeApps(JSON.stringify({...JSON.parse(json),password:'secret'}),'win32'),/same platform/);
});
test('merge and replace preserve valid names and deduplicate Windows identifiers',()=>{
 assert.deepEqual(mergeApps(['Chrome.exe'],['chrome.exe','firefox.exe'],'win32','merge'),['Chrome.exe','firefox.exe']);
 assert.deepEqual(mergeApps(['Chrome.exe'],['firefox.exe'],'win32','replace'),['firefox.exe']);
 assert.deepEqual(normalizeApps(['com.android.chrome','com.android.chrome'],'android'),['com.android.chrome']);
});
test('invalid app identifiers, excessively large lists and unknown formats are rejected',()=>{
 for(const bad of ['../chrome.exe','https://example.invalid',' chrome.exe','chrome.exe\nbad.exe'])assert.throws(()=>normalizeApps([bad],'win32'),/Invalid/);
 assert.throws(()=>normalizeApps(['chrome.exe'],'android') && normalizeApps(['com.android/evil'],'android'),/Invalid/);
 assert.throws(()=>normalizeApps(Array.from({length:101},(_,i)=>'app'+i+'.exe'),'win32'),/maximum/);
 assert.throws(()=>decodeApps('x'.repeat(65537),'linux'),/large/);
 assert.throws(()=>decodeApps('{}','linux'),/same platform/);
});
test('selected app transfer works on Linux and macOS with valid identifiers',()=>{
 for(const os of ['linux','darwin'])assert.deepEqual(decodeApps(encodeApps(['Firefox','Google Chrome'],os),os),['Firefox','Google Chrome']);
});
