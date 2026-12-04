// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs=require('node:fs'),path=require('node:path');
function regular(file){
 if(typeof file!=='string'||!path.isAbsolute(file)||path.resolve(file)!==file)throw Error('Invalid owned engine path.');
 const st=fs.lstatSync(file);if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)throw Error('Invalid owned engine file.');
}
function supervisedCommand(supervisor,binary,mode,config,port){
 regular(supervisor);regular(binary);
 if(path.basename(supervisor)!=='predator-supervisor.exe'||!path.isAbsolute(config)||path.resolve(config)!==config)throw Error('Invalid owned supervisor request.');
 const root=path.dirname(supervisor);
 if(mode==='tun'&&binary===path.join(root,'sing-box.exe')&&path.basename(config)==='tunnel.json')return {file:supervisor,args:['tun',config]};
 if(mode==='warp'&&binary===path.join(root,'warp','predator-warp.exe')&&path.basename(config)==='aether.toml'&&Number.isInteger(port)&&port>=1&&port<=65535)return {file:supervisor,args:['warp',String(port),config]};
 throw Error('Invalid owned supervisor request.');
}
// Native supervisor reports these codes only after no owned child remains.
// A forced termination, unknown exit code or signal cannot certify cleanup.
function confirmedExit(code,signal){return !signal&&[0,20,21].includes(code);}
function endLease(child){
 if(!child.stdin||typeof child.stdin.end!=='function')throw Error('Owned process control pipe missing.');
 child.stdin.end();
}
module.exports={supervisedCommand,confirmedExit,endLease};
