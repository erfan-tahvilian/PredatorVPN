// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path'),{execFileSync}=require('node:child_process'),{randomBytes}=require('node:crypto');
const {target,engineRoot,machine}=require('./windows-target.cjs');
function build(t=target(),directory=engineRoot()){
 if(process.platform!=='win32')throw Error('Windows supervisor build requires Windows host.');
 const arch={x64:'amd64',ia32:'386',arm64:'arm64'}[t.arch];if(!arch)throw Error('Unsupported supervisor target.');
 const root=path.resolve(__dirname,'..'),dest=path.join(directory,'predator-supervisor.exe');
 fs.mkdirSync(directory,{recursive:true});
 const tmp=path.join(directory,'.supervisor-'+randomBytes(8).toString('hex')+'.exe');
 const env={...process.env,GOOS:'windows',GOARCH:arch,CGO_ENABLED:'0',GOPROXY:'off',GOSUMDB:'off',GOTOOLCHAIN:'local',GOFLAGS:'',GOENV:'off'};
 delete env.GOEXPERIMENT;
 try{
  execFileSync('go',['build','-mod=readonly','-trimpath','-ldflags=-s -w -buildid=','-o',tmp,'./cmd/windows-supervisor'],{cwd:path.join(root,'desktop','h3'),env,stdio:'inherit'});
  if(machine(tmp)!==t.machine)throw Error('Supervisor PE architecture mismatch.');
  fs.renameSync(tmp,dest);return dest;
 }finally{if(fs.existsSync(tmp))fs.unlinkSync(tmp);}
}
if(require.main===module)console.log(build());
module.exports={build};
