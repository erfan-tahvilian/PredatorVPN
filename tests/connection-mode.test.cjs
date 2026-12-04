// SPDX-License-Identifier: GPL-3.0-or-later
const {test}=require('node:test'),assert=require('node:assert/strict');
const {setConnectionMode,connectionMode}=require('../src/lib/connection-mode.cjs');
const {DEFAULTS,validate,engineConfig}=require('../src/lib/settings.cjs');
test('quick modes keep app lists and unrelated settings intact',()=>{
 const s=validate({...DEFAULTS,excludedApps:['chrome.exe'],splitMode:'exclude'},'win32');
 for(const mode of ['all','selected','exclude','proxy']){
  const next=validate(setConnectionMode(s,mode),'win32');assert.equal(connectionMode(next),mode);assert.deepEqual(next.excludedApps,s.excludedApps);
  for(const key of Object.keys(s).filter(k=>!['proxyOnly','splitMode','splitTunnelingEnabled'].includes(k)))assert.deepEqual(next[key],s[key]);
 }
 assert.throws(()=>setConnectionMode(s,'unknown'),/Unknown/);
});
test('all-app mode disables saved exclusions and selected mode keeps explicit routing',()=>{
 const s=validate({...DEFAULTS,excludedApps:['chrome.exe']},'win32');
 const all=engineConfig(setConnectionMode(s,'all'),null,null,null,'win32'),selected=engineConfig(setConnectionMode(s,'selected'),null,null,null,'win32');
 assert.equal(all.route.final,'fox');assert(!all.route.rules.some(r=>r.process_name?.includes('chrome.exe')));
 assert.equal(selected.route.final,'direct');assert(selected.route.rules.some(r=>r.process_name?.includes('chrome.exe')&&r.outbound==='fox'));
 assert(selected.route.rules.some(r=>r.process_name?.includes('chrome.exe')&&r.network==='udp'&&r.action==='reject'));
});
