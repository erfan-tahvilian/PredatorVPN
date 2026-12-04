// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
const fs=require('node:fs');
const path=require('node:path');
const root=path.resolve(__dirname,'..');
require('node:child_process').execFileSync(process.env.PYTHON||'python',['scripts/generate-android-warp-pins.py','--check'],{cwd:root,stdio:'inherit'});
require('node:child_process').execFileSync(process.env.PYTHON||'python',['scripts/prepare-android-warp.py'],{cwd:root,stdio:'inherit'});
const dest=path.join(root,'android/app/src/main/assets');
fs.mkdirSync(dest,{recursive:true});
for(const name of ['src/ui','assets','licenses'])fs.cpSync(path.join(root,name),path.join(dest,name),{recursive:true});
fs.copyFileSync(path.join(root,'android/LICENSE'),path.join(dest,'LICENSE-Android.txt'));
for(const name of ['LICENSE','COPYRIGHT','release-notes.json'])fs.copyFileSync(path.join(root,name),path.join(dest,name));
let html=fs.readFileSync(path.join(dest,'src/ui/index.html'),'utf8');
html=html.replace('<script src="desktop.js"></script>','');
html=html.replace('<link rel="stylesheet" href="desktop-v2.css">','');
html=html.replace('<link rel="stylesheet" href="theme-v2.css">','<link rel="stylesheet" href="theme-v2.css"><link rel="stylesheet" href="mobile.css"><link rel="stylesheet" href="mobile-v2.css">');
html=html.replace('<script src="app.js"></script>','<script src="android-bridge.js"></script><script src="app.js"></script>');
fs.writeFileSync(path.join(dest,'src/ui/index.html'),html);
for(const name of ['android-bridge.js','mobile.css','mobile-v2.css'])fs.copyFileSync(path.join(root,'android/ui',name),path.join(dest,'src/ui',name));
console.log('Android interface assets prepared.');
