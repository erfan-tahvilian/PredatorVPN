// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
const fs=require('node:fs');
const path=require('node:path');
const root=path.resolve(__dirname,'..');
require('node:child_process').execFileSync(process.env.PYTHON||'python',['scripts/generate-android-warp-pins.py','--check'],{cwd:root,stdio:'inherit'});
require('node:child_process').execFileSync(process.env.PYTHON||'python',['scripts/prepare-android-warp.py'],{cwd:root,stdio:'inherit'});
require('./prepare-android-interface.cjs');
