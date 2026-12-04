// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const assert=require('node:assert/strict');
const targets=Object.freeze(['windows-x64','windows-ia32','windows-arm64','linux-x64','linux-arm64','darwin-x64','darwin-arm64','android-arm64-v8a','android-armeabi-v7a','android-x86_64','android-x86']);
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
function executable(target){return target.startsWith('android-')?'libpredator-warp.so':target.startsWith('windows-')?'predator-warp.exe':'predator-warp';}
function sourcePin(lock,preview=false){
 const s=preview?lock.candidateSource:lock.correspondingSource;
 assert(s&&s.sourceCommit===lock.sourceCommit&&/^[a-f0-9]{40}$/.test(lock.sourceCommit)&&
   typeof s.asset==='string'&&/^aether-[A-Za-z0-9._-]+-source\.tar\.gz$/.test(s.asset)&&
   digest(s.sha256)&&Number.isSafeInteger(s.bytes)&&s.bytes>0,
   'Bundled WARP corresponding source is not qualified');
 return s;
}
function qualifiedFiles(lock,target,preview=false){
 const spec=lock.targets?.[target],files=preview?spec?.previewFiles:spec?.qualifiedFiles,exe=executable(target);
 sourcePin(lock,preview);
 assert(preview||spec?.origin!=='local-build-preview','Local-only WARP engine is not distribution qualified');
 if(!preview&&spec?.origin==='local-build-release'){
  const source=sourcePin(lock);
  assert(spec.localBuild?.sourceSha256===source.sha256&&digest(spec.localBuild?.recordSha256)&&
    spec.archive==='local-warp-'+target+(target.startsWith('windows-')?'.zip':'.tar.gz'),
    'Missing independently reviewed local WARP build provenance: '+target);
 }
 assert(targets.includes(target)&&spec&&digest(spec.sha256)&&files&&typeof files==='object'&&!Array.isArray(files),
   'Bundled WARP target inventory is not qualified: '+target);
 for(const key of [exe,'LICENSES/aether-LICENSE.txt','LICENSES/THIRD-PARTY-NOTICES.txt'])
   assert(Object.hasOwn(files,key),'Bundled WARP qualified inventory incomplete: '+target);
 for(const [name,sha] of Object.entries(files))
   assert((name===exe||/^LICENSES\/[A-Za-z0-9._-]+\.txt$/.test(name))&&digest(sha),
      'Invalid bundled WARP qualified inventory: '+target);
 return files;
}
function verifyQualifiedInventory(lock,target,actual,preview=false){
 const expected=qualifiedFiles(lock,target,preview);
 assert.deepEqual(Object.keys(actual||{}).sort(),Object.keys(expected).sort(),'Bundled WARP qualified inventory differs');
 for(const [name,sha] of Object.entries(expected))assert.equal(actual[name],sha,'Bundled WARP qualified digest differs: '+name);
}
function assertReleaseQualification(lock){
 const missing=targets.filter(t=>!lock.targets?.[t]);
 assert(!missing.length,'Bundled WARP missing release architectures: '+missing.join(', '));
 assert(Array.isArray(lock.missingTargets)&&lock.missingTargets.length===0,'Bundled WARP unresolved target list');
 for(const target of targets)qualifiedFiles(lock,target);
 const source=sourcePin(lock);
 let url;try{url=new URL(source.url);}catch{throw Error('Missing approved WARP corresponding-source URL');}
 assert(url.protocol==='https:'&&['github.com','release-assets.githubusercontent.com','objects.githubusercontent.com','codeload.github.com'].includes(url.hostname)&&
   !url.username&&!url.password&&(!url.port||url.port==='443'),'Unapproved WARP corresponding-source URL');
 return source;
}
module.exports={targets,sourcePin,qualifiedFiles,verifyQualifiedInventory,assertReleaseQualification};
