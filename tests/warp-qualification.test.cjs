// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {targets,sourcePin,verifyQualifiedInventory,assertReleaseQualification}=require('../src/lib/warp-qualification.cjs');
const {desktopWarpResources,verifyPackagedWarp}=require('../scripts/bundled-warp-resources.cjs');
const {verifyPreparedEngine}=require('../src/lib/bundled-warp.cjs');
const {binaries,validateRelease}=require('../.github/scripts/release-tools.cjs');
const actualLock=require('../licenses/aether-engine.lock.json');
const hex='ab'.repeat(32);
const exe=t=>t.startsWith('windows-')?'predator-warp.exe':t.startsWith('android-')?'libpredator-warp.so':'predator-warp';
function fixture(){
 const sourceCommit='a'.repeat(40);
 return {sourceCommit,missingTargets:[],correspondingSource:{sourceCommit,asset:'aether-fixture-source.tar.gz',sha256:hex,bytes:1024,url:'https://github.com/example/example/releases/download/fixture/aether-fixture-source.tar.gz'},
  targets:Object.fromEntries(targets.map(t=>[t,{sha256:hex,qualifiedFiles:{[exe(t)]:hex,'LICENSES/aether-LICENSE.txt':hex,'LICENSES/THIRD-PARTY-NOTICES.txt':hex}}]))};
}
test('release qualification identifies every missing architecture and does not approve CP59',()=>{
 const f=fixture();
 for(const target of targets){
  const copy=structuredClone(f);delete copy.targets[target];
  assert.throws(()=>assertReleaseQualification(copy),new RegExp(target));
 }
 if(actualLock.missingTargets.length)assert.throws(()=>assertReleaseQualification(actualLock),/missing release architectures/);
 else if(!actualLock.correspondingSource)assert.throws(()=>assertReleaseQualification(actualLock),/not qualified/);
 else assert.equal(assertReleaseQualification(actualLock).sha256,actualLock.correspondingSource.sha256);
 assert.equal(assertReleaseQualification(f).asset,f.correspondingSource.asset);
});
test('source pin and independently pinned inventory reject omitted, substituted and extra bytes',()=>{
 const f=fixture(),t='windows-x64',files=f.targets[t].qualifiedFiles;
 verifyQualifiedInventory(f,t,{...files});
 assert.throws(()=>verifyQualifiedInventory(f,t,{...files,[exe(t)]:'cd'.repeat(32)}),/digest differs/);
 assert.throws(()=>verifyQualifiedInventory(f,t,{...files,'LICENSES/extra.txt':hex}),/inventory differs/);
 assert.throws(()=>verifyQualifiedInventory(f,t,{}),/inventory differs/);
 const missing=structuredClone(f);delete missing.targets[t].qualifiedFiles;
 assert.throws(()=>assertReleaseQualification(missing),/target inventory/);
 for(const bad of [{...f.correspondingSource,bytes:0},{...f.correspondingSource,sourceCommit:'b'.repeat(40)},{...f.correspondingSource,asset:'../source.tar.gz'}]){
  assert.throws(()=>sourcePin({...f,correspondingSource:bad}),/not qualified/);
 }
});
test('manifest-only distribution approval cannot qualify a prepared desktop candidate',t=>{

 const root=fs.mkdtempSync(path.join(os.tmpdir(),'predator-warp-qualification-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const target='windows-x64',spec=actualLock.targets[target];
 fs.writeFileSync(path.join(root,'manifest.json'),JSON.stringify({schema:1,target,sourceCommit:actualLock.sourceCommit,archiveSha256:spec.sha256,executable:exe(target),distributionApproved:true,files:{}}));
 assert.throws(()=>verifyPreparedEngine(root,target),actualLock.correspondingSource?/inventory differs/:/corresponding source is not qualified/);
});
test('strict packaging fails on missing engine; local preview remains possible',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'predator-warp-required-'));
 const old=process.env.PREDATOR_REQUIRE_BUNDLED_WARP;
 t.after(()=>{if(old===undefined)delete process.env.PREDATOR_REQUIRE_BUNDLED_WARP;else process.env.PREDATOR_REQUIRE_BUNDLED_WARP=old;fs.rmSync(root,{recursive:true,force:true});});
 delete process.env.PREDATOR_REQUIRE_BUNDLED_WARP;
 assert.deepEqual(desktopWarpResources('win32','x64',root),[]);
 assert.equal(verifyPackagedWarp(root,'win32','x64'),false);
 process.env.PREDATOR_REQUIRE_BUNDLED_WARP='1';
 assert.throws(()=>desktopWarpResources('win32','x64',root),/Missing required bundled WARP/);
 assert.throws(()=>verifyPackagedWarp(root,'win32','x64'),/Packaged WARP missing/);
});
test('qualified source is included in release inventory and must match its pinned bytes',()=>{
 const f=fixture(),v='2.1.0',source=f.correspondingSource;
 const row=name=>({name,state:'uploaded',size:1024,digest:'sha256:'+hex});
 const names=[...binaries(v),...binaries(v).filter(n=>n.endsWith('.AppImage')).map(n=>n+'.zsync'),'sing-box-1.12.0-source.tar.gz','SHA256SUMS-Android.txt'];
 const release={tag_name:'v'+v,prerelease:false,assets:names.map(row)};
 assert.throws(()=>validateRelease(release,v,f),/Missing release asset: aether/);
 release.assets.push(row(source.asset));
 assert.match(validateRelease(release,v,f),/aether-fixture-source.tar.gz/);
 release.assets.at(-1).size++;
 assert.throws(()=>validateRelease(release,v,f),/source archive size differs/);
 release.assets.at(-1).size=source.bytes;release.assets.at(-1).digest='sha256:'+'cd'.repeat(32);
 assert.throws(()=>validateRelease(release,v,f),/source archive digest differs/);
});

test('preview inventory is independent from distribution qualification',()=>{
 const f=fixture(),t='windows-x64';
 const candidate={...f,candidateSource:f.correspondingSource,targets:{...f.targets,[t]:{sha256:hex,previewFiles:f.targets[t].qualifiedFiles}}};
 const files=candidate.targets[t].previewFiles;
 verifyQualifiedInventory(candidate,t,files,true);
 assert.throws(()=>verifyQualifiedInventory(candidate,t,files),/inventory is not qualified/);
 assert.throws(()=>verifyQualifiedInventory(candidate,t,{...files,[exe(t)]:'cd'.repeat(32)},true),/digest differs/);
 assert.throws(()=>assertReleaseQualification(candidate),/target inventory/);
});
test('local preview marker cannot authorize distribution or unpinned binaries',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'predator-warp-preview-test-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const target='windows-x64',spec=actualLock.targets[target];
 if(!spec.previewFiles)return t.skip('no reviewed preview in lock');
 const manifest={schema:1,target,sourceCommit:actualLock.sourceCommit,archiveSha256:spec.sha256,executable:exe(target),distributionApproved:false,localPreviewApproved:true,files:spec.previewFiles};
 fs.writeFileSync(path.join(root,'manifest.json'),JSON.stringify(manifest));
 assert.throws(()=>verifyPreparedEngine(root,target),/manifest is not qualified/);
 fs.mkdirSync(path.join(root,'LICENSES'));
 for(const name of Object.keys(spec.previewFiles))fs.writeFileSync(path.join(root,name),'wrong bytes');
 assert.throws(()=>verifyPreparedEngine(root,target,true),/integrity verification failed/);
 manifest.distributionApproved=true;
 fs.writeFileSync(path.join(root,'manifest.json'),JSON.stringify(manifest));
 assert.throws(()=>verifyPreparedEngine(root,target,true),/manifest is not qualified/);
});

test('locally built preview cannot be promoted merely by adding qualified inventory',()=>{
 const f=fixture(),t='windows-ia32',entry=f.targets[t];entry.origin='local-build-preview';entry.previewFiles={...entry.qualifiedFiles};f.candidateSource=f.correspondingSource;
 verifyQualifiedInventory(f,t,entry.previewFiles,true);
 assert.throws(()=>verifyQualifiedInventory(f,t,entry.qualifiedFiles),/Local-only WARP engine is not distribution qualified/);
 assert.throws(()=>assertReleaseQualification(f),/Local-only WARP engine is not distribution qualified/);
});

test('local release origin needs independently reviewed source and build record',()=>{
 const f=fixture(),t='windows-ia32',entry=f.targets[t];entry.origin='local-build-release';entry.archive='local-warp-windows-ia32.zip';
 assert.throws(()=>assertReleaseQualification(f),/build provenance/);
 entry.localBuild={sourceSha256:f.correspondingSource.sha256,recordSha256:hex};
 assert.doesNotThrow(()=>assertReleaseQualification(f));
 entry.localBuild.sourceSha256='0'.repeat(64);
 assert.throws(()=>assertReleaseQualification(f),/build provenance/);
});
