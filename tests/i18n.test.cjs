// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const {preferences}=require('../src/lib/app-preferences.cjs');
function fixture(){
 const ctx={window:{},document:{body:{querySelectorAll:()=>[]},documentElement:{},createTreeWalker:()=>({nextNode:()=>null})},NodeFilter:{SHOW_TEXT:4}};
 vm.createContext(ctx);
 for(const p of ['locale-catalog.js','i18n.js'])vm.runInContext(fs.readFileSync('src/ui/'+p,'utf8'),ctx);
 return ctx;
}
test('language preference defaults to English and strictly validates supported codes',()=>{
 assert.equal(preferences({}).language,'en');
 for(const language of ['en','fa','ja'])assert.equal(preferences({language}).language,language);
 for(const language of [null,false,'ar','../../secret','FA',{}])assert.throws(()=>preferences({language}),/Invalid/);
});
test('all catalog messages have nonempty translations and preserve interpolation names',()=>{
 const ctx=fixture(),catalog=ctx.window.predatorMessages;
 assert(Object.keys(catalog).length>=533);
 const fields=s=>[...new Set([...s.matchAll(/\{([a-zA-Z]+)\}/g)].map(m=>m[1]))].sort();
 for(const [key,translations] of Object.entries(catalog)){
  for(const locale of ['fa','ja']){
   const value=translations[locale];assert.equal(typeof value,'string');assert(value.trim(),key);assert(!/[\ufffd\u0000]/.test(value),key);assert.deepEqual(fields(value),fields(key),key);
  }
 }
});
test('locale switching preserves placeholders and untrusted data without HTML interpretation',()=>{
 const ctx=fixture(),i=ctx.window.predatorI18n;
 assert.equal(i.t('Overview'),'Overview');
 i.setLocale('fa');assert.equal(ctx.document.documentElement.dir,'rtl');assert.equal(i.t('Overview'),'\u0646\u0645\u0627\u06cc \u06a9\u0644\u06cc');
 const value='<b>$1</b>';assert(i.t('Connected to {location}',{location:value}).includes(value));
 assert.equal(i.t('raw.provider.example'), 'raw.provider.example');
 i.setLocale('ja');assert.equal(ctx.document.documentElement.dir,'ltr');assert.equal(i.t('Overview'),'\u6982\u8981');
 i.setLocale('not-valid');assert.equal(i.locale,'en');assert.equal(i.t('Overview'),'Overview');
});
test('native translations are generated from the same catalog and preserve substitutions',()=>{
 const {execFileSync}=require('node:child_process'),{nativeText}=require('../src/lib/native-i18n.cjs'),catalog=fixture().window.predatorMessages;
 execFileSync(process.execPath,['scripts/native-locales.cjs','--check']);
 const value='fixture <$1> {count}';
 for(const language of ['en','fa','ja']){
  const text=nativeText(language,'Connected - {location}',{location:value});
  assert(text.includes(value));assert(!text.includes('{location}'));
  assert.equal(nativeText(language,'Disconnect'),language==='en'?'Disconnect':catalog.Disconnect[language]);
 }
 assert.equal(nativeText('invalid','Disconnect'),'Disconnect');
});
test('Linux tray localizes and reports degraded connections honestly',()=>{
 const {linuxTrayTemplate}=require('../src/tray.cjs');
 const {nativeText}=require('../src/lib/native-i18n.cjs');
 const state={connection:'connected',health:'degraded',language:'fa',location:'fixture',signedIn:true,busy:false};
 const result=linuxTrayTemplate(state,()=>{},()=>{});
 assert.equal(result[1].label,nativeText('fa','Connection interrupted'));
 assert(result.some(x=>x.label===nativeText('fa','Disconnect')&&x.enabled));
 assert.equal(linuxTrayTemplate({...state,health:'verified',language:'ja'},()=>{},()=>{})[1].label,nativeText('ja','Connected - {location}',{location:'fixture'}));
});
