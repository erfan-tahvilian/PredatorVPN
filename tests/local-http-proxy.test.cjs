// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),http=require('node:http'),net=require('node:net');
const {PassThrough}=require('node:stream');
const {Tunnel,Reader}=require('../src/lib/tunnel.cjs');
const {DEFAULTS,validate}=require('../src/lib/settings.cjs');
const {target,stripHeaders}=require('../src/lib/local-http-proxy.cjs');
test('HTTP proxy target and headers are restricted, with no proxy credentials forwarded',()=>{
 assert.deepEqual(target('[2001:db8::1]:443'),{host:'2001:db8::1',port:443});
 for(const value of ['https://example.com:443','user@example.com:443','example.com','example.com:0','example.com:65536','[bad]:443'])assert.throws(()=>target(value),/CONNECT/);
 assert.deepEqual(stripHeaders({'proxy-authorization':'secret','connection':'X-Secret','x-secret':'secret','host':'example.com','content-length':'3'}),{host:'example.com','content-length':'3'});
 assert.throws(()=>validate({...DEFAULTS,httpProxyEnabled:true,httpProxyPort:1080}),/different/);
});
test('local HTTP CONNECT uses the SOCKS tunnel and closes when VPN stops',{timeout:5000},async()=>{
 const t=new Tunnel({...DEFAULTS,socksPort:0,httpProxyEnabled:true,httpProxyPort:0},()=>{},()=>{});
 t.session=async()=>({});let requested;
 t.open=async(host,port)=>{requested={host,port};return new PassThrough();};
 let client;
 try{
  await t.start({country:'Fixture'},{token:'fixture'});await t.startHttpProxy();
  const addr=t.httpProxy.server.address();assert.equal(addr.address,'127.0.0.1');
  client=net.connect(addr.port,'127.0.0.1');client.on('error',()=>{});
  const reader=new Reader(client);
  const response='HTTP/1.1 200 Connection Established\r\n\r\n';
  client.write('CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n');
  assert.equal((await reader.read(response.length)).toString(),response);
  assert.deepEqual(requested,{host:'example.invalid',port:443});
  client.write('tunnel-fixture');assert.equal((await reader.read(14)).toString(),'tunnel-fixture');
  const closed=new Promise(r=>client.once('close',r));t.stop();await closed;
  assert.equal(t.httpProxy,null);
 }finally{client?.destroy();t.stop();}
});
test('absolute HTTP requests and POST bodies pass through SOCKS, not local DNS',{timeout:5000},async()=>{
 let received,body='',destination;
 const fixture=http.createServer((req,res)=>{received=req.headers;req.on('data',b=>body+=b);req.on('end',()=>{res.writeHead(200,{'content-type':'text/plain','connection':'close'});res.end(req.url+' '+body);});});
 await new Promise(r=>fixture.listen(0,'127.0.0.1',r));
 const t=new Tunnel({...DEFAULTS,socksPort:0,httpProxyEnabled:true,httpProxyPort:0},()=>{},()=>{});
 t.session=async()=>({});
 t.open=async(host,port)=>{destination={host,port};const s=net.connect(fixture.address().port,'127.0.0.1');s.on('error',()=>{});return s;};
 try{
  await t.start({country:'Fixture'},{token:'fixture'});await t.startHttpProxy();
  const result=await new Promise((resolve,reject)=>{
   const req=http.request({host:'127.0.0.1',port:t.httpProxy.server.address().port,path:'http://example.invalid/path?x=1',method:'POST',headers:{host:'wrong.invalid','content-length':3,'proxy-authorization':'Basic fixture','connection':'X-Private','x-private':'secret'}},res=>{let b='';res.on('data',c=>b+=c);res.on('end',()=>resolve({status:res.statusCode,body:b}));});req.on('error',reject);req.end('abc');
  });
  assert.deepEqual(destination,{host:'example.invalid',port:80});assert.deepEqual(result,{status:200,body:'/path?x=1 abc'});
  assert.equal(received.host,'example.invalid');assert.equal(received['proxy-authorization'],undefined);assert.equal(received['x-private'],undefined);
 }finally{t.stop();fixture.closeAllConnections();fixture.close();}
});
test('HTTP proxy returns an error on tunnel failure instead of direct fallback',{timeout:5000},async()=>{
 const t=new Tunnel({...DEFAULTS,socksPort:0,httpProxyEnabled:true,httpProxyPort:0},()=>{},()=>{});t.session=async()=>({});t.open=async()=>{throw Error('fixture unavailable');};
 try{
  await t.start({country:'Fixture'},{token:'fixture'});await t.startHttpProxy();
  const code=await new Promise((resolve,reject)=>{http.get({host:'127.0.0.1',port:t.httpProxy.server.address().port,path:'http://example.invalid/'},res=>{res.resume();resolve(res.statusCode);}).on('error',reject);});
  assert.equal(code,502);
 }finally{t.stop();}
});
