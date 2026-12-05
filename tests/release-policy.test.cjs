// SPDX-License-Identifier: GPL-3.0-or-later
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {ReleaseNotes}=require('../src/lib/release-notes.cjs');
const {binaries,validateRelease}=require('../.github/scripts/release-tools.cjs');
const {compare}=require('../.github/scripts/release-size-report.cjs');
test('a newly created release is polled with bounded retries until GitHub exposes it',async()=>{
  const {pollRelease}=require('../.github/scripts/release-tools.cjs');let reads=0,waits=0;const draft={id:123,draft:true};
  assert.equal(await pollRelease(()=>++reads===3?draft:null,async()=>{waits++;}),draft);assert.equal(reads,3);assert.equal(waits,2);
  reads=0;waits=0;assert.equal(await pollRelease(()=>{reads++;return null;},async()=>{waits++;}),null);assert.equal(reads,10);assert.equal(waits,9);
});
test('size report covers every architecture and separates compression from a retired source duplicate',()=>{
  const before={tag_name:'v1.0.1',assets:binaries('1.0.1').map(name=>({name,size:1000})).concat({name:'PredatorVPN-1.0.1-source.tar.gz',size:500})};
  const after={tag_name:'v1.0.2',assets:binaries('1.0.2').map(name=>({name,size:900}))};
  const result=compare(before,after);assert.equal(result.rows.length,21);assert.equal(result.totals.savedBytes,2100);assert.equal(result.releaseTotals.savedBytes,2600);assert.equal(result.auxiliary[0].status,'retired');
  assert.throws(()=>compare(before,{...after,assets:after.assets.slice(1)}),/Missing comparable asset/);
});
test('release highlights are acknowledged once per version and filtered for the installed platform',()=>{
  const stateFile=path.join(fs.mkdtempSync(path.join(os.tmpdir(),'fox-notes-')),'state.json'),notes={version:'1.0.1',items:[{platforms:['win32'],title:'Windows improvement',description:'Fixture'},{platforms:['android'],title:'Android improvement',description:'Fixture'}]};
  const store=new ReleaseNotes({notes,version:'1.0.1',platform:'win32',stateFile});assert.equal(store.read().seen,false);assert.deepEqual(store.read().items,[{title:'Windows improvement',description:'Fixture'}]);store.acknowledge();assert.equal(store.read().seen,true);
  const next=new ReleaseNotes({notes:{...notes,version:'1.0.2'},version:'1.0.2',platform:'win32',stateFile});assert.equal(next.read().seen,false);assert.throws(()=>new ReleaseNotes({notes,version:'1.0.2',platform:'win32',stateFile}));
});
test('v2.0.5 and newer require architecture-matched AppImageUpdate .zsync assets',()=>{
  const v='2.0.5',assets=[...binaries(v),'sing-box-1.12.0-source.tar.gz','SHA256SUMS-Android.txt'];
  const row=name=>({name,state:'uploaded',size:1024,digest:'sha256:'+'ab'.repeat(32)});
  const base={tag_name:'v'+v,draft:false,prerelease:false,assets:assets.map(row)};
  assert.throws(()=>validateRelease(base,v),/Missing release asset: .*AppImage.zsync/);
  const zsync=binaries(v).filter(name=>name.endsWith('.AppImage')).map(name=>name+'.zsync');
  const complete={...base,assets:[...base.assets,...zsync.map(row)]};
  assert.equal(validateRelease(complete,v).trim().split('\n').length,25);
});

test('release publication requires every supported binary and rejects temporary or stale assets',()=>{
  const names=[...binaries('1.0.1'),'sing-box-1.12.0-source.tar.gz','SHA256SUMS-Android.txt'];
  const release={tag_name:'v1.0.1',draft:true,prerelease:false,assets:names.map(name=>({name,state:'uploaded',size:1024,digest:'sha256:'+'ab'.repeat(32)}))};
  assert.equal(validateRelease(release,'1.0.1').trim().split('\n').length,23);
  assert.throws(()=>validateRelease({...release,assets:release.assets.slice(1)},'1.0.1'));
  assert.throws(()=>validateRelease({...release,assets:[...release.assets,{name:'android-signing-envelope.json'}]},'1.0.1'));
  assert.throws(()=>validateRelease({...release,tag_name:'v1.0.0'},'1.0.1'));
  assert.throws(()=>validateRelease({...release,assets:[...release.assets,{name:'PredatorVPN-1.0.1-source.tar.gz'}]},'1.0.1'));
});
test('publishing must preserve all previous release assets, descriptions and tags',()=>{
  const source=fs.readFileSync(path.join(__dirname,'../.github/scripts/release-tools.cjs'),'utf8');
  assert(!source.includes('archiveRelease('));
  assert(!source.includes('delete-asset'));
  assert(!source.includes('delete-release'));
  assert(!source.includes('olderTags('));
  assert.match(source,/all older Releases and assets preserved/);
});

function finalFixture(v='2.1.0'){
 const {createHash}=require('node:crypto');
 const doc=(name,bytes)=>({name,state:'uploaded',size:bytes.length,digest:'sha256:'+createHash('sha256').update(bytes).digest('hex')});
 const names=[...binaries(v),...binaries(v).filter(n=>n.endsWith('.AppImage')).map(n=>n+'.zsync'),'sing-box-1.12.0-source.tar.gz'];
 const assets=names.map((name,i)=>({name,state:'uploaded',size:1024+i,digest:'sha256:'+(i+1).toString(16).padStart(64,'0')}));
 const lock=require('../licenses/aether-engine.lock.json');
 if(v==='2.1.0'&&lock.correspondingSource){const p=lock.correspondingSource;assets.push({name:p.asset,state:'uploaded',size:p.bytes,digest:'sha256:'+p.sha256});}
 const android=Buffer.from(assets.filter(a=>a.name.endsWith('.apk')).map(a=>a.digest.slice(7)+'  '+a.name).join('\n')+'\n');
 assets.push(doc('SHA256SUMS-Android.txt',android));
 const release={id:123,tag_name:'v'+v,target_commitish:'a'.repeat(40),draft:true,prerelease:false,assets};
 const manifest=validateRelease(release,v);
 const complete={...release,assets:[...assets,doc('SHA256SUMS.txt',Buffer.from(manifest))]};
 return {v,release,complete,android,manifest,doc};
}
test('Android checksums bind the exact five unique architectures and uploaded manifest bytes',()=>{
 const {verifyAndroidChecksums}=require('../.github/scripts/release-tools.cjs'),f=finalFixture();
 assert.doesNotThrow(()=>verifyAndroidChecksums(f.release,f.v,f.android));
 const lines=f.android.toString().trim().split('\n');
 for(const bad of [
  [...lines.slice(0,4),lines[0]].join('\n')+'\n',
  lines.slice(1).join('\n')+'\n',
  lines.join('\n').replace(/Android-.*?\.apk/,'Android-unknown.apk'),
  lines.join('\n').replace(/^[a-f0-9]{64}/,'0'.repeat(64)),
 ]){
  const bytes=Buffer.from(bad),release={...f.release,assets:f.release.assets.map(a=>a.name==='SHA256SUMS-Android.txt'?f.doc(a.name,bytes):a)};
  assert.throws(()=>verifyAndroidChecksums(release,f.v,bytes));
 }
 const tampered=Buffer.from(f.android);tampered[0]=tampered[0]===48?49:48;
 assert.throws(()=>verifyAndroidChecksums(f.release,f.v,tampered),/digest differs/);
});
test('finalization requires stable draft source, complete payload and matching uploaded checksum',()=>{
 const {verifyFinalSnapshot}=require('../.github/scripts/release-tools.cjs'),f=finalFixture();
 assert.doesNotThrow(()=>verifyFinalSnapshot(f.complete,f.release,f.v,f.manifest,{draft:true}));
 assert.doesNotThrow(()=>verifyFinalSnapshot({...f.complete,draft:false},f.release,f.v,f.manifest,{draft:false}));
 for(const bad of [
  {...f.complete,id:124},
  {...f.complete,target_commitish:'b'.repeat(40)},
  {...f.complete,draft:false},
  {...f.complete,assets:f.complete.assets.slice(0,-1)},
  {...f.complete,assets:f.complete.assets.map((a,i)=>i===0?{...a,size:a.size+1}:a)},
  {...f.complete,assets:f.complete.assets.map((a,i)=>i===0?{...a,digest:'sha256:'+'f'.repeat(64)}:a)},
  {...f.complete,assets:f.complete.assets.map(a=>a.name==='SHA256SUMS.txt'?{...a,digest:'sha256:'+'e'.repeat(64)}:a)}
 ])assert.throws(()=>verifyFinalSnapshot(bad,f.release,f.v,f.manifest,{draft:true}));
});
test('release rejects non-integer, unsafe and non-numeric asset sizes',()=>{
 const f=finalFixture();
 for(const size of [0,-1,1.5,'1024',Infinity,Number.MAX_SAFE_INTEGER+1])
  assert.throws(()=>validateRelease({...f.release,assets:f.release.assets.map((a,i)=>i===0?{...a,size}:a)},f.v),/size/);
});
test('desktop, Android and final publication share a non-cancelling release mutation group',()=>{
 const read=name=>fs.readFileSync(path.join(__dirname,'../.github/workflows',name+'.yml'),'utf8');
 for(const name of ['publish','publish-android','finalize-release']){
  const text=read(name);
  assert.match(text,/concurrency:\r?\n  group: predatorvpn-release-mutation\r?\n  cancel-in-progress: false/);
 }
 const desktop=read('publish');
 assert(desktop.includes("test \"$(jq -r '.path' /tmp/fox-run.json)\" = '.github/workflows/windows.yml'"));
 assert(desktop.includes("test \"$(jq -r '.path' /tmp/fox-mac-run.json)\" = '.github/workflows/macos.yml'"));
 assert(!read('prepare-android-signing').includes('group: predatorvpn-release-mutation'));
});

test('release source comparison includes packaged transport helpers, packaging and legal metadata',()=>{
 const read=name=>fs.readFileSync(path.join(__dirname,'../.github/workflows',name+'.yml'),'utf8');
 const lines=read('publish').split(/\r?\n/).filter(s=>s.includes('git diff --exit-code'));
 assert.equal(lines.length,3);
 for(const line of lines)for(const p of ['desktop/h3','tools/fxa-auth','packaging','LICENSE','COPYRIGHT'])
  assert(line.split(/\s+/).includes(p),p+' missing from desktop source comparison');
 const final=read('finalize-release').split(/\r?\n/).find(s=>s.includes('git diff --exit-code'));
 for(const p of ['desktop/h3','tools/fxa-auth','packaging','LICENSE','COPYRIGHT','RELEASE_NOTES.md'])
  assert(final.split(/\s+/).includes(p),p+' missing from final source comparison');
});

test('distribution payload verifier rejects unknown, missing and modified files or symlinks',()=>{
 const {verifyContents}=require('../scripts/verify-distribution.cjs');
 const a={sha256:'a'.repeat(64),executable:true},b={link:'libreal.so'},expected={'app':a,'libalias.so':b};
 assert.equal(verifyContents({...expected},expected),2);
 assert.throws(()=>verifyContents({...expected,'unexpected.dll':a},expected),/Unexpected/);
 assert.throws(()=>verifyContents({'app':a},expected),/omitted/);
 assert.throws(()=>verifyContents({...expected,app:{...a,executable:false}},expected),/changed/);
 assert.throws(()=>verifyContents({...expected,'libalias.so':{link:'another.so'}},expected),/changed/);
});
test('Linux distribution verifier accepts only bound FPM metadata and per-format package-type',()=>{
 const {linuxPackageExpected,verifyContents}=require('../scripts/verify-distribution.cjs'),{createHash}=require('node:crypto');
 const file=text=>({sha256:createHash('sha256').update(text).digest('hex'),executable:false});
 const snapshot={'app':{...file('elf'),executable:true},'resources/app.asar':file('asar')};
 const final={...snapshot,'resources/apparmor-profile':file('profile'),'resources/app-update.yml':file('metadata'),'resources/package-type':file('rpm')};
 const deb=linuxPackageExpected(snapshot,final,'deb'),rpm=linuxPackageExpected(snapshot,final,'rpm');
 assert.deepEqual(deb['resources/package-type'],file('deb'));
 const existing={...snapshot,'resources/app-update.yml':file('metadata')};
 assert.deepEqual(linuxPackageExpected(existing,final,'deb'),deb);
 assert.throws(()=>linuxPackageExpected(existing,{...final,'resources/app-update.yml':file('changed metadata')},'deb'),/FPM changed/);
 assert.throws(()=>linuxPackageExpected({...existing,'resources/package-type':file('rpm')},final,'rpm'),/FPM-only/);
 assert.throws(()=>linuxPackageExpected(snapshot,{...final,'resources/apparmor-profile':{link:'/tmp/profile'}},'rpm'),/nonregular/);
 assert.equal(verifyContents(final,rpm),5);
 assert.throws(()=>verifyContents(final,deb),/changed/);
 assert.throws(()=>linuxPackageExpected(snapshot,{...final,'resources/unexpected':file('bad')},'deb'),/Unexpected FPM entry/);
 assert.throws(()=>linuxPackageExpected(snapshot,{...final,app:file('changed')},'deb'),/FPM changed/);
 assert.throws(()=>linuxPackageExpected(snapshot,{...snapshot},'rpm'),/Missing/);
 assert.equal(verifyContents({...snapshot,'resources/apparmor-profile':file('profile')},linuxPackageExpected(snapshot,{...snapshot,'resources/apparmor-profile':file('profile')},'rpm')),3);
});

test('historical release snapshot ignores only the new version and download counters',()=>{
 const {historicalSnapshot}=require('../.github/scripts/release-tools.cjs');
 const old={id:1,tag_name:'v2.0.7',target_commitish:'a'.repeat(40),name:'old',body:'old notes',draft:false,prerelease:false,assets:[{id:2,name:'old.apk',size:10,digest:'sha256:'+'a'.repeat(64),state:'uploaded',download_count:10}]};
 const current={...old,id:3,tag_name:'v2.1.0',assets:[]};
 const baseline=historicalSnapshot([old,current],'v2.1.0');
 const counted=structuredClone(old);counted.assets[0].download_count++;
 assert.deepEqual(historicalSnapshot([current,counted],'v2.1.0'),baseline);
 for(const changed of [{...old,assets:[]},{...old,body:'modified'},{...old,tag_name:'v2.0.6'}])
  assert.notDeepEqual(historicalSnapshot([current,changed],'v2.1.0'),baseline);
});

test('AppImage compares exact generated wrappers and original payload in both directions',()=>{
 const {appImageExpected,verifyContents}=require('../scripts/verify-distribution.cjs');
 const app={app:{sha256:'a'.repeat(64),executable:true}};
 const wrappers={'.DirIcon':{link:'usr/share/icons/hicolor/512x512/apps/predator-vpn.png'},AppRun:{sha256:'b'.repeat(64),executable:true}};
 const required=appImageExpected(app,wrappers);
 assert.equal(verifyContents({...app,...wrappers},required),3);
 assert.throws(()=>appImageExpected(app,{app:wrappers.AppRun}),/collides/);
 assert.throws(()=>verifyContents({...required,'usr/lib/unknown.so':wrappers.AppRun},required),/Unexpected/);
 assert.throws(()=>verifyContents({...required,'.DirIcon':{link:'/tmp/foreign'}},required),/changed/);
 assert.throws(()=>verifyContents({...required,AppRun:{...wrappers.AppRun,sha256:'c'.repeat(64)}},required),/changed/);
});
