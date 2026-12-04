// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {preferences,startupSupported,startupPlan,closeAction,defaults}=require('../src/lib/app-preferences.cjs');
const {validate,DEFAULTS}=require('../src/lib/settings.cjs');
test('legacy settings retain default behavior and new preferences are strictly typed',()=>{
 assert.deepEqual(preferences({}),defaults);
 assert.equal(validate(DEFAULTS).automaticUpdates,true);
 for(const key of ['launchAtStartup','startMinimized','autoConnect','automaticUpdates'])assert.throws(()=>preferences({[key]:'false'}),/Invalid/);
 assert.throws(()=>preferences({closeBehavior:'unknown'}),/Invalid/);
});
test('startup registration is restricted to installed Windows and macOS',()=>{
 assert(startupSupported('win32',true));assert(startupSupported('darwin',true));
 assert(!startupSupported('linux',true));assert(!startupSupported('win32',false));assert(!startupSupported('android',true));
});
test('automatic startup requires packaged build, signed-in profile and online status',()=>{
 const env={platform:'win32',packaged:true,hasTray:true,signedIn:true,loadError:null,online:true};
 const settings={autoConnect:true,startMinimized:true};
 assert.deepEqual(startupPlan(settings,env),{hidden:true,connect:true});
 for(const variant of [{signedIn:false},{loadError:'error'},{online:false},{packaged:false}])assert(!startupPlan(settings,{...env,...variant}).connect);
 assert(!startupPlan(settings,{...env,hasTray:false}).hidden);
 assert(!startupPlan(settings,{...env,platform:'linux'}).hidden);
 assert(!startupPlan(settings,{...env,packaged:false}).hidden);
 assert(!startupPlan({},env).connect);
});
test('closing without a usable tray always exits and explicit quit takes precedence',()=>{
 assert.equal(closeAction({},true),'hide');assert.equal(closeAction({},false),'quit');
 assert.equal(closeAction({closeBehavior:'quit'},true),'quit');
});


test('tray status never reports connected until health has been verified',()=>{
 const {trayStatus}=require('../src/lib/app-preferences.cjs');
 assert.equal(trayStatus('connected','verified'),'connected');
 for(const status of ['offline','degraded','checking','unknown'])assert.equal(trayStatus('connected',status),'checking');
 assert.equal(trayStatus('connecting','verified'),'checking');
 assert.equal(trayStatus('disconnected','verified'),'disconnected');
 const fs=require('node:fs');
 for(const name of ['connected','checking','disconnected']){
  const b=fs.readFileSync('assets/tray-state/'+name+'.png');assert.equal(b.readUInt32BE(16),64);assert.equal(b.readUInt32BE(20),64);
 }
});

test('compact desktop is opt-in and persisted with strict boolean validation',()=>{
 assert.equal(preferences({}).compactDesktop,false);
 assert.equal(validate({...DEFAULTS,compactDesktop:true}).compactDesktop,true);
 assert.throws(()=>preferences({compactDesktop:'true'}),/Invalid/);
});
