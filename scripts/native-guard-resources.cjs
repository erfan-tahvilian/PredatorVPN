// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {qualification,verifyFiles,names}=require('../src/lib/qualified-windows-guard.cjs');
const {machine,targets}=require('./windows-target.cjs');
const required=()=>process.env.PREDATOR_REQUIRE_NATIVE_GUARD==='1';
function assertReleaseGuardQualification(pins){
 for(const arch of Object.keys(targets))if(!qualification(arch,pins))throw Error('Missing independently qualified native Windows Kill Switch: '+arch);
 return true;
}
function guardDirectory(arch){if(!Object.hasOwn(targets,arch))throw Error('Invalid Windows guard architecture');return path.resolve('.tools/native-guard-qualified/windows-'+arch);}
function verifyGuardBundle(directory,arch,spec){
 verifyFiles(directory,spec);
 for(const name of names)if(machine(path.join(directory,name))!==targets[arch].machine)throw Error('Native guard PE mismatch: '+name);
}
function nativeGuardResources(arch){
 if(!Object.hasOwn(targets,arch))throw Error('Invalid Windows guard architecture');
 const spec=qualification(arch);
 if(!spec){if(required())throw Error('Native Kill Switch qualification required: '+arch);return [];}
 const directory=guardDirectory(arch);verifyGuardBundle(directory,arch,spec);
 const evidence=path.join(directory,'acceptance-evidence.json'),st=fs.lstatSync(evidence);
 if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||st.size>4194304||crypto.createHash('sha256').update(fs.readFileSync(evidence)).digest('hex')!==spec.evidenceSha256)throw Error('Native guard acceptance evidence mismatch');
 return names.map(name=>({from:path.join(directory,name),to:'engine/'+name}));
}
function verifyPackagedGuard(directory,arch){
 const spec=qualification(arch);
 if(!spec){
  if(required())throw Error('Native Kill Switch qualification required: '+arch);
  for(const name of names)if(fs.existsSync(path.join(directory,name)))throw Error('Unqualified native guard included in package: '+name);
  return false;
 }
 verifyGuardBundle(directory,arch,spec);return true;
}
if(require.main===module)assertReleaseGuardQualification();
module.exports={assertReleaseGuardQualification,nativeGuardResources,verifyPackagedGuard,verifyGuardBundle};
