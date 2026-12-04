// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {diagnosticReport,category}=require('../src/lib/diagnostics.cjs');
test('diagnostic report never exports raw log content, addresses, tokens, credentials or profile paths',()=>{
 const sensitive=['alice@example.invalid','Bearer secret-fixture','C:\\Users\\PrivateUser','192.0.2.17','https://private.invalid/?key=secret-fixture'];
 const report=diagnosticReport({version:'2.0.7',platform:'win32',connection:'connected',protocol:'h2',health:{state:'verified',checkedAt:1000},settings:{mtu:1400,doh:'automatic',upstream:{enabled:true,password:'secret-fixture'},excludedApps:sensitive},logs:sensitive.map((message,i)=>({time:1000,level:'warn',message:(i===0?'TLS timeout ':'')+message}))});
 for(const v of sensitive)assert(!report.includes(v));
 assert(!report.includes('secret-fixture'));assert.match(report,/TLS connection or validation/);assert.match(report,/Other event \(details omitted\)/);assert.match(report,/MTU: 1400/);
});
test('Linux failure category remains useful without private data',()=>{
 assert.equal(category('Linux VPN could not start: no Polkit authentication agent is available.'),'Linux authorization / Polkit');
 assert.equal(category('Linux VPN could not start: /dev/net/tun is unavailable.'),'System TUN adapter');
});

test('UDP diagnostics report exposes only allowlisted aggregate counts',()=>{
 const report=diagnosticReport({udp:{mode:'dns-only',active:2,pending:4,completed:10,failed:1,dropped:'private.invalid',destination:'alice@example.invalid'}});
 assert.match(report,/UDP relay: DNS only; general UDP unavailable/);
 assert.match(report,/active=2, pending=4, completed=10, failed=1, dropped=unknown/);
 assert(!report.includes('private.invalid'));assert(!report.includes('alice@example.invalid'));
});


test('security report distinguishes verification scope from leak protection without exporting routing data',()=>{
 const report=diagnosticReport({health:{state:'unknown'},settings:{mtu:99999,lanAccess:false,splitTunnelingEnabled:true,splitMode:'include',ipPreference:'ipv4',customDns:'192.0.2.1',bypassDomains:['private.example'],upstream:{enabled:true,password:'fixture-secret'}}});
 for(const fragment of ['Verification scope: tunnel HTTPS only; not a leak or kill switch test','Desktop kill switch: unavailable','MTU: unknown','LAN access: off','App routing: include','Custom DNS configured: yes','Destination exceptions configured: yes','IP preference: ipv4'])assert(report.includes(fragment),fragment);
 for(const fragment of ['private.example','192.0.2.1','fixture-secret'])assert(!report.includes(fragment));
});
