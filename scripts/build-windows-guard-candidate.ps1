# SPDX-License-Identifier: GPL-3.0-or-later
# Local-only candidate builder. It does not install/register the service,
# modify WFP rules, qualify a build, use network downloads or publish files.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidateSet('x64','ia32','arm64')][string]$Architecture,
 [Parameter(Mandatory=$true)][string]$Output,
 [string]$Vcvars,
 [string]$Sdk,
 [string]$Mingw
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$out=[IO.Path]::GetFullPath($Output)
if(Test-Path -LiteralPath $out){throw 'Use a new candidate output directory'}
if($out.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Build native candidates outside the source tree'}
New-Item -ItemType Directory -Path $out|Out-Null
$native=Join-Path $root 'src\native\windows'
function Run([string]$Executable,[string[]]$Arguments){
 & $Executable @Arguments
 if($LASTEXITCODE -ne 0){throw ('Candidate build failed: '+[IO.Path]::GetFileName($Executable))}
}
function Digest([string]$File){(Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()}
function Machine([string]$File){
 $bytes=[IO.File]::ReadAllBytes($File)
 if($bytes.Length -lt 256 -or $bytes[0] -ne 77 -or $bytes[1] -ne 90){throw 'Invalid PE'}
 $off=[BitConverter]::ToInt32($bytes,60)
 if($off -lt 64 -or $off+6 -gt $bytes.Length -or [BitConverter]::ToUInt32($bytes,$off) -ne 0x4550){throw 'Invalid PE signature'}
 [BitConverter]::ToUInt16($bytes,$off+4)
}
function Msvc([string]$HostTarget,[string[]]$Commands){
 if(!$Vcvars -or !(Test-Path -LiteralPath $Vcvars -PathType Leaf)){throw 'vcvarsall.bat is required'}
 # Fixed commands and validated local filesystem paths, never renderer input.
 foreach($v in @($Vcvars,$root,$out)){if($v.IndexOfAny([char[]]'%&|<>^"!') -ge 0 -or $v -match '[\r\n]'){throw 'Unsupported build path'}}
 $batch=Join-Path $out ('compile-'+$HostTarget+'.cmd')
 @('@echo off',('call "'+$Vcvars+'" '+$HostTarget+' >nul'),'if errorlevel 1 exit /b 1',('cd /d "'+$out+'"')) + $Commands | Set-Content -Encoding ascii -LiteralPath $batch
 Run 'cmd.exe' @('/d','/c',$batch)
}
$journal=Join-Path $out 'guard-journal.exe'
$worker=Join-Path $out 'guard-worker.exe'
$watchdog=Join-Path $out 'predator-guard-watchdog.exe'
if($Architecture -eq 'arm64'){
 if(!$Sdk -or !$Mingw){throw 'Explicit installed SDK and cached LLVM-MinGW paths are required'}
 $Sdk=(Resolve-Path -LiteralPath $Sdk).Path
 $cc=(Resolve-Path -LiteralPath (Join-Path $Mingw 'bin\aarch64-w64-mingw32-clang++.exe')).Path
 $header=Join-Path $out 'wfp-sdk-compat.h'
 $ev=Join-Path $out 'sdk-compat.json'
 Run 'python' @((Join-Path $PSScriptRoot 'generate-wfp-sdk-compat.py'),'--sdk',$Sdk,'--source',(Join-Path $native 'kill-switch-check.cpp'),'--output',$header,'--evidence',$ev)
 Msvc 'x64' @(('cl /nologo /std:c++17 /EHsc /O2 /MT "'+$native+'\wfp-abi-probe.cpp" /Fe:wfp-abi-sdk.exe'),'if errorlevel 1 exit /b 1','wfp-abi-sdk.exe > wfp-abi-expected.h','exit /b %errorlevel%')
 Run $cc @('-std=c++17','-DPREDATOR_ABI_ASSERT','-I',$out,'-c',(Join-Path $native 'wfp-abi-probe.cpp'),'-o',(Join-Path $out 'wfp-abi-arm64.obj'))
 Run $cc @('-std=c++17','-O2','-municode','-static','-DUNICODE','-D_UNICODE',(Join-Path $native 'guard-journal.cpp'),'-o',$journal,'-ladvapi32')
 Run $cc @('-std=c++17','-O2','-municode','-static','-DUNICODE','-D_UNICODE','-DPREDATOR_GUARD_SERVICE_CANDIDATE','-include',$header,(Join-Path $native 'kill-switch-check.cpp'),'-o',$worker,'-lfwpuclnt','-liphlpapi','-lws2_32','-lole32','-lbcrypt','-luuid')
}else{
 $target=if($Architecture -eq 'x64'){'x64'}else{'x64_x86'}
 Msvc $target @(('cl /nologo /std:c++17 /EHsc /W4 /O2 /MT "'+$native+'\guard-journal.cpp" /Fe:guard-journal.exe'),'if errorlevel 1 exit /b 1',('cl /nologo /std:c++17 /EHsc /W4 /O2 /MT /DPREDATOR_GUARD_SERVICE_CANDIDATE "'+$native+'\kill-switch-check.cpp" /Fe:guard-worker.exe'),'exit /b %errorlevel%')
}
$env:GOOS='windows'
$env:GOARCH=@{x64='amd64';ia32='386';arm64='arm64'}[$Architecture]
$env:CGO_ENABLED='0'
$env:GOPROXY='off'
$env:GOSUMDB='off'
$env:GOTOOLCHAIN='local'
$env:GOFLAGS=''
$env:GOENV='off'
Remove-Item Env:GOEXPERIMENT -ErrorAction SilentlyContinue
Push-Location (Join-Path $root 'desktop\h3')
try{
 $ldflags='-s -w -buildid= -X main.journalSHA256='+(Digest $journal)+' -X main.wfpSHA256='+(Digest $worker)
 Run 'go' @('build','-mod=readonly','-trimpath',('-ldflags='+$ldflags),'-o',$watchdog,'./cmd/windows-guard-watchdog')
}finally{Pop-Location}
$expected=@{x64=0x8664;ia32=0x014c;arm64=0xaa64}[$Architecture]
$files=[ordered]@{}
foreach($file in @($journal,$worker,$watchdog)){
 if((Machine $file) -ne $expected){throw 'Candidate architecture mismatch'}
 $files[[IO.Path]::GetFileName($file)]=@{sha256=(Digest $file);bytes=(Get-Item -LiteralPath $file).Length;machine=$expected}
}
$executed=$false
if($Architecture -ne 'arm64'){
 Run $journal @('self-test')
 Run $worker @('self-test')
 Run $watchdog @('--self-test')
 $executed=$true
}
[ordered]@{schema=1;architecture=$Architecture;files=$files;nonMutatingSelfTestsExecuted=$executed;abiAssertions=($Architecture -eq 'arm64');distributionApproved=$false;serviceRegistered=$false;firewallChanged=$false}|ConvertTo-Json -Depth 6|Set-Content -Encoding utf8 -LiteralPath (Join-Path $out 'candidate.json')
'Local native guard candidate built; no qualification or installation performed.'
