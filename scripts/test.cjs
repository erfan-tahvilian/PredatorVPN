// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
const {spawnSync}=require('node:child_process');
const fs=require('node:fs'),path=require('node:path');
const root=path.resolve(__dirname,'..');
const files=fs.readdirSync(path.join(root,'tests'),{withFileTypes:true})
 .filter(entry=>entry.isFile()&&entry.name.endsWith('.test.cjs')).map(entry=>path.join('tests',entry.name)).sort();
if(!files.length)throw Error('No regression tests found.');
const result=spawnSync(process.execPath,['--test',...files],{cwd:root,stdio:'inherit',env:{...process.env,NODE_EXTRA_CA_CERTS:path.join(root,'tests/fixtures/localhost-cert.pem')}});
process.exit(result.status ?? 1);
