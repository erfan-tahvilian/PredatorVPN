// SPDX-License-Identifier: GPL-3.0-or-later
const fs=require('node:fs'),net=require('node:net');
const {spawn}=require('node:child_process');
const {MacEngine}=require('./mac-engine.cjs');
// Map diagnostic patterns to safe categories; never return raw stderr.
function classifyDiagnostic(value){
  const text=String(value);
  if(/no authentication agent|authentication agent.*not (?:available|found)|cannot register authentication agent/i.test(text))return 'agent';
  if(/cancelled|canceled|dismissed/i.test(text))return 'cancelled';
  if(/not authorized|not authorised|authentication failed|permission denied|operation not permitted/i.test(text))return 'permission';
  if(/(?:\/dev\/net\/tun|tun device).*?(?:no such|not found|does not exist)/i.test(text))return 'tun';
  if(/address already in use|file exists|device or resource busy/i.test(text))return 'conflict';
  if(/invalid (?:config|configuration)|decode config|parse config|unknown field/i.test(text))return 'config';
  if(/exec format error|error while loading shared libraries|cannot execute/i.test(text))return 'binary';
  return null;
}
function linuxStartMessage({category,exitCode,startErrorCode}={}){
  if(category==='agent')return 'Linux VPN could not start: no Polkit authentication agent is available. Sign in to a desktop session with an active authentication agent.';
  if(category==='cancelled'||exitCode===126)return 'Linux VPN authorization was cancelled. Connect again when you are ready.';
  if(category==='tun')return 'Linux VPN could not start: /dev/net/tun is unavailable. Check kernel TUN support.';
  if(category==='conflict')return 'Linux VPN could not start: a tunnel interface, route or local port is already in use. Disconnect conflicting VPNs and retry.';
  if(category==='config')return 'Linux VPN could not start: the tunnel engine rejected its configuration. Export diagnostics and report this issue.';
  if(category==='binary')return 'Linux VPN could not start: the engine is incompatible with this system. Verify the installed architecture and package.';
  if(category==='permission'||exitCode===127||startErrorCode==='EACCES')return 'Linux VPN could not start: Polkit authorization or tunnel permissions failed. Check your desktop authentication agent and permissions.';
  if(startErrorCode==='ENOENT')return 'Linux VPN could not start: the authorization helper or engine is missing. Check the package installation.';
  return 'Linux VPN could not start: the privileged engine did not become ready. Check Polkit, /dev/net/tun and conflicting VPN interfaces.';
}
function preflight({stat=fs.statSync,access=fs.accessSync,checkAuthorization=true,executable}={}){
  let tun;
  try{tun=stat('/dev/net/tun');}catch{}
  if(!tun?.isCharacterDevice())throw Error('Linux VPN could not start: /dev/net/tun is unavailable. Check kernel TUN support.');
  if(checkAuthorization){try{access('/usr/bin/pkexec',fs.constants.X_OK);}catch{throw Error('Linux VPN could not start: pkexec is unavailable. Install the distribution Polkit package and authentication agent.');}}
  if(executable){try{access(executable,fs.constants.X_OK);}catch{throw Error('Linux VPN could not start: the tunnel engine is missing or not executable. Reinstall the correct package.');}}
}
class LinuxEngine extends MacEngine {
  constructor(directory,executable,onExit,authorize){
    super(directory,executable,onExit,authorize||((command)=>spawn('/usr/bin/pkexec',['/bin/sh','-c',command],{cwd:'/',stdio:['ignore','ignore','pipe']})));
    this.captureDiagnostics=true;this.classifyDiagnostic=classifyDiagnostic;this.customAuthorize=!!authorize;
  }
  async start(config){
    preflight({checkAuthorization:!this.customAuthorize,executable:this.executable});
    try{return await super.start(config);}
    catch(error){
      if(error.message.startsWith('macOS VPN could not start'))throw Error(linuxStartMessage({category:this.diagnosticCategory,exitCode:this.exitCode,startErrorCode:this.startErrorCode}));
      throw error;
    }
  }
}
async function networkDns(){const text=await fs.promises.readFile('/etc/resolv.conf','utf8');const ip=text.match(/^nameserver\s+(\S+)/m)?.[1];if(!net.isIP(ip))throw Error('Cannot identify the network DNS resolver. Choose a DoH provider or custom DNS.');return ip;}
module.exports={LinuxEngine,networkDns,preflight,classifyDiagnostic,linuxStartMessage};
