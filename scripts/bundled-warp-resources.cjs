// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path');
const {verifyPreparedEngine}=require('../src/lib/bundled-warp.cjs');
// A local build may deliberately omit an unavailable optional engine.
// If a bundle exists, however, never ship a partially staged or unqualified one.
function desktopWarpResources(platform,arch,root=path.resolve(__dirname,'..','.tools','warp')){
 const target=(platform==='win32'?'windows':platform)+'-'+arch;
 const preview=process.env.PREDATOR_LOCAL_WARP_PREVIEW==='1'&&process.env.PREDATOR_REQUIRE_BUNDLED_WARP!=='1';
 const directory=path.join(preview?path.join(path.dirname(root),'warp-preview'):root,target);
 if(!fs.existsSync(directory)){
  if(preview||process.env.PREDATOR_REQUIRE_BUNDLED_WARP==='1')throw Error('Missing required bundled WARP engine: '+target);
  return [];
 }
 verifyPreparedEngine(directory,target,process.env.PREDATOR_LOCAL_WARP_PREVIEW==='1'&&process.env.PREDATOR_REQUIRE_BUNDLED_WARP!=='1');
 return [{from:directory,to:'engine/warp',filter:['**/*']}];
}
function verifyPackagedWarp(resources,platform,arch){
 const target=(platform==='win32'?'windows':platform)+'-'+arch;
 const directory=path.resolve(resources,'engine','warp');
 if(!fs.existsSync(directory)){
  if(process.env.PREDATOR_REQUIRE_BUNDLED_WARP==='1'||process.env.PREDATOR_LOCAL_WARP_PREVIEW==='1')throw Error('Packaged WARP missing: '+target);
  return false;
 }
 verifyPreparedEngine(directory,target,process.env.PREDATOR_LOCAL_WARP_PREVIEW==='1'&&process.env.PREDATOR_REQUIRE_BUNDLED_WARP!=='1');
 return true;
}
module.exports={desktopWarpResources,verifyPackagedWarp};
