// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Erfan Tahvilian
const net = require('node:net');
const tls = require('node:tls');
const http = require('node:http');
const https = require('node:https');
const http2 = require('node:http2');
const {UDPAssociations}=require('./udp-associations.cjs');
const {createVerifiedUDPFlowOpener,observeExtendedConnect,STANDARD_TEMPLATE,providerUDPPort}=require('./connect-udp-candidate.cjs');
const {SocksClient} = require('socks');
const {LocalHttpProxy}=require('./local-http-proxy.cjs');
const {openH1}=require('./h1-connect.cjs');
const {validateDNSResponse}=require('./dns-response.cjs');
const {requireLanPassword,isLoopback,negotiate}=require('./lan-proxy-auth.cjs');
class Reader {
  constructor(socket) {
    this.socket=socket; this.buffer=Buffer.alloc(0); this.waiter=null; this.error=null;
    this.onData = data=>{this.buffer=Buffer.concat([this.buffer,data]); if(this.buffer.length>65536) socket.destroy(Error('SOCKS handshake too large')); this.pump();};
    this.onClose = ()=>{this.error=Error('Socket closed');this.pump();};
    socket.on('data',this.onData); socket.on('close',this.onClose);
  }
  pump() {
    if(!this.waiter) return;
    const {size,resolve,reject}=this.waiter;
    if(this.error) {this.waiter=null;reject(this.error);}
    else if(this.buffer.length>=size) {const data=this.buffer.subarray(0,size);this.buffer=this.buffer.subarray(size);this.waiter=null;resolve(data);}
  }
  read(size) {return new Promise((resolve,reject)=>{this.waiter={size,resolve,reject};this.pump();});}
  release() {this.socket.pause();this.socket.removeListener('data',this.onData);this.socket.removeListener('close',this.onClose);if(this.buffer.length)this.socket.unshift(this.buffer);}
}
async function address(reader, type) {
  if(type===1) return [...await reader.read(4)].join('.');
  if(type===3) return (await reader.read((await reader.read(1))[0])).toString();
  if(type===4) {const b=await reader.read(16);return Array.from({length:8},(_,i)=>b.readUInt16BE(i*2).toString(16)).join(':');}
  throw Error('Unsupported SOCKS address type');
}

function cancelled(){return Object.assign(Error('Connection cancelled'),{code:'ABORT_ERR'});}
function waitFor(promise,signal){
  if(!signal)return promise;
  return new Promise((resolve,reject)=>{
    const cleanup=()=>signal.removeEventListener('abort',abort);
    const abort=()=>{cleanup();reject(cancelled());};
    signal.addEventListener('abort',abort,{once:true});
    Promise.resolve(promise).then(value=>{cleanup();resolve(value);},error=>{cleanup();reject(error);});
    if(signal.aborted)abort();
  });
}
function directSocket(host,port,signal){
  return new Promise((resolve,reject)=>{
    if(signal?.aborted){reject(cancelled());return;}
    const socket=net.connect({host,port});let settled=false;
    const finish=(error)=>{if(settled)return;settled=true;clearTimeout(timer);signal?.removeEventListener('abort',abort);socket.removeListener('close',closed);if(error){socket.destroy();reject(error);}else resolve(socket);};
    const abort=()=>finish(cancelled()),closed=()=>finish(Error('Edge connection closed before readiness'));
    const timer=setTimeout(()=>finish(Error('Edge connection timed out')),15000);
    socket.once('error',finish);socket.once('close',closed);
    socket.once('connect',()=>finish());
    signal?.addEventListener('abort',abort,{once:true});
    if(signal?.aborted)abort();
  });
}
async function rawSocket(host, port, proxy, signal) {
  if(signal?.aborted)throw cancelled();
  if(proxy.enabled && proxy.type==='socks5') {
    const socket=await directSocket(proxy.host,proxy.port,signal);
    const abort=()=>socket.destroy();
    signal?.addEventListener('abort',abort,{once:true});
    try{
      if(signal?.aborted)throw cancelled();
      const result=await SocksClient.createConnection({command:'connect',existing_socket:socket,proxy:{host:proxy.host,port:proxy.port,type:5,userId:proxy.username,password:proxy.password},destination:{host,port},timeout:15000});
      if(signal?.aborted)throw cancelled();
      return result.socket;
    }catch(error){socket.destroy();throw signal?.aborted?cancelled():error;}
    finally{signal?.removeEventListener('abort',abort);}
  }
  if(proxy.enabled && proxy.type==='http') {
    return new Promise((resolve,reject)=>{
      const authority=net.isIP(host)===6 ? '['+host+']:'+port : host+':'+port;
      let settled=false;
      const request=http.request({host:proxy.host,port:proxy.port,method:'CONNECT',path:authority,headers:{Host:authority,...(proxy.username ? {'Proxy-Authorization':'Basic '+Buffer.from(proxy.username+':'+(proxy.password||'')).toString('base64')} : {})}});
      const finish=(error,socket)=>{if(settled){socket?.destroy();return;}settled=true;clearTimeout(timer);signal?.removeEventListener('abort',abort);if(error){request.destroy();socket?.destroy();reject(error);}else resolve(socket);};
      const abort=()=>finish(cancelled());
      const timer=setTimeout(()=>finish(Error('Upstream proxy timed out')),15000);
      request.on('error',finish);
      request.on('connect',(response,socket,head)=>{if(response.statusCode!==200){finish(Error('Upstream proxy refused CONNECT ('+response.statusCode+')'),socket);}else{if(head.length)socket.unshift(head);finish(null,socket);}});
      signal?.addEventListener('abort',abort,{once:true});
      if(signal?.aborted)abort();else request.end();
    });
  }
  return directSocket(host,port,signal);
}
function finishNestedTLS(socket,callback){
  let done=false;
  const finish=error=>{if(done)return;done=true;clearTimeout(timer);socket.removeListener('close',closed);if(error){socket.destroy();callback(error);}else callback(null,socket);};
  const closed=()=>finish(Error('Tunneled TLS connection closed before readiness'));
  const timer=setTimeout(()=>finish(Error('Tunneled TLS handshake timed out')),10000);
  socket.once('secureConnect',()=>finish());socket.once('error',finish);socket.once('close',closed);
}
class Tunnel {
  constructor(settings, log, onFatal, {udpContract=null,providerUDP=false}={}) {
    this.settings=settings;this.providerUDP=providerUDP===true;this.udpPeer=null;this.udpContract=udpContract?Object.freeze({...udpContract}):null;this.log=log;this.onFatal=onFatal;this.sessions=new Set();this.sockets=new Set();this.server=null;this.active=false;this.up=0;this.down=0;this.setupAbort=new AbortController();this.udpAssociations=new UDPAssociations((query,host,signal)=>this.dns(query,host,signal));
  }
  async start(candidate, pass, {qualificationOnly=false}={}) {
    requireLanPassword(this.settings);
    this.candidate=candidate;this.token=pass.token;this.active=true;
    if(this.setupAbort.signal.aborted){this.setupAbort=new AbortController();this.udpAssociations=new UDPAssociations((query,host,signal)=>this.dns(query,host,signal));}
    await this.session();
    if(!this.active)throw cancelled();
    // Operator qualification must not publish a local proxy listener.
    if(qualificationOnly)return;
    // Only the internal construction path can supply a pre-established
    // provider contract. Saved settings, catalog fields, and IPC cannot.
    const opener=this.candidateUDPOpener();
    if(opener){
      this.udpAssociations.stop();
      this.udpAssociations=new UDPAssociations((query,host,signal)=>this.dns(query,host,signal),undefined,{providerLimited:this.providerUDP,openFlow:async(host,port,signal)=>{
        const flow=await opener(host,port,signal),owner=this;
        return {async send(payload){await flow.send(payload);owner.up+=payload.length;},
          async *datagrams(){for await(const payload of flow.datagrams()){owner.down+=payload.length;yield payload;}},
          close:()=>flow.close()};
      }});
    }
    this.server=net.createServer(socket=>{
      this.sockets.add(socket);socket.on('error',()=>{});socket.once('close',()=>this.sockets.delete(socket));
      this.accept(socket).catch(()=>{if(!socket.destroyed)socket.end(Buffer.from([5,1,0,1,0,0,0,0,0,0]));});
    });
    const server=this.server;
    await new Promise((resolve,reject)=>{const closed=()=>reject(cancelled());server.once('close',closed);server.once('error',reject);server.listen(this.settings.socksPort,this.settings.bind,()=>{server.removeListener('close',closed);resolve();});});
    if(!this.active){server.close();throw cancelled();}
    this.log('info',`${this.settings.transport==='h1'?'HTTP/1.1 candidate':this.protocol==='h3'?'HTTP/3':'HTTP/2'} tunnel ready · ${[candidate.country,candidate.city].filter((v,i,a)=>v&&a.indexOf(v)===i).join(', ')}`);
    this.keepalive=setInterval(()=>{for(const s of this.sessions)if(!s.closed&&!s.destroyed)s.ping((e)=>{if(e)s.destroy();});},20000);
  }
  candidateUDPOpener(){
    if(this.providerUDP){
      const {host,port}=this.candidate,authority=(net.isIP(host)===6?'['+host+']':host)+':'+port;
      const verifiedContract={authority,protocol:'h2',template:STANDARD_TEMPLATE};
      const open=createVerifiedUDPFlowOpener({verifiedContract,authority,token:()=>this.token,session:signal=>{
        if(!this.active||signal.aborted)throw cancelled();
        // Keep UDP flow control separate from the TCP transport (including H1/H3).
        if(!this.udpPeer){
          const settings={...this.settings,transport:'h2',edge:this.edgeIP||this.settings.edge};
          const peer=new Tunnel(settings,()=>{},()=>false);peer.active=true;peer.candidate=this.candidate;peer.token=this.token;
          this.udpPeer=peer;
        }
        return waitFor(this.udpPeer.session(),signal);
      }});
      return (destination,number,signal)=>{
        if(!providerUDPPort(number))throw Error('UDP destination port is not supported by the provider.');
        return open(destination,number,signal);
      };
    }
    if(!this.udpContract||this.settings.transport!=='h2')return null;
    const {host,port}=this.candidate,authority=(net.isIP(host)===6?'['+host+']':host)+':'+port;
    return createVerifiedUDPFlowOpener({verifiedContract:this.udpContract,authority,token:()=>this.token,session:signal=>waitFor(this.session(),signal)});
  }
  generalUDPCandidate(){return this.active&&(this.providerUDP||['h2','h3'].includes(this.settings.transport))&&this.udpAssociations.snapshot().mode==='candidate-relay';}
  async startHttpProxy(){
    if(!this.settings.httpProxyEnabled)return;
    if(!this.active||!this.server)throw cancelled();
    const socksPort=this.server.address().port;
    const proxy=new LocalHttpProxy((host,port,signal)=>rawSocket(host,port,{enabled:true,type:'socks5',host:'127.0.0.1',port:socksPort},signal));
    this.httpProxy=proxy;
    try{await proxy.start(this.settings.httpProxyPort);if(!this.active)throw cancelled();}catch{proxy.stop();throw Error('Local HTTP proxy could not start. Check whether its port is already in use.');}
  }
  async session() {
    if(!this.active)throw Error('Tunnel is disconnected');
    if(this.settings.transport==='h1')return {http1:true};
    if(this.opening)return this.opening;
    if(this.current && !this.current.closed && !this.current.destroyed) return this.current;
    this.opening=this.openSession();
    try{return await this.opening;}finally{this.opening=null;}
  }
  async openSession() {
    const c=this.candidate;
    const signal=this.setupAbort.signal;
    const raw=await rawSocket(this.edgeIP||this.settings.edge||c.host,c.port,this.settings.upstream,signal);
    if(!this.active){raw.destroy();throw Error('Connection cancelled');}
    raw.setNoDelay(true);raw.setKeepAlive(true,30000);if(!this.settings.upstream.enabled)this.edgeIP=raw.remoteAddress?.replace(/^::ffff:/,'');
    const socket=tls.connect({socket:raw,servername:net.isIP(c.host)?undefined:c.host,ALPNProtocols:['h2'],rejectUnauthorized:true,checkServerIdentity:(_host,cert)=>tls.checkServerIdentity(c.host,cert)});
    await new Promise((resolve,reject)=>{
      let settled=false;
      const finish=error=>{if(settled)return;settled=true;clearTimeout(timer);signal.removeEventListener('abort',abort);socket.removeListener('close',closed);if(error){socket.destroy();reject(error);}else resolve();};
      const abort=()=>finish(cancelled()),closed=()=>finish(Error('TLS connection closed before readiness'));
      const timer=setTimeout(()=>finish(Error('TLS handshake timed out')),15000);
      socket.once('error',finish);socket.once('close',closed);
      socket.once('secureConnect',()=>finish(socket.alpnProtocol!=='h2'?Object.assign(Error('The edge did not negotiate HTTP/2'),{code:'ERR_PREDATOR_H2_NEGOTIATION'}):null));
      signal.addEventListener('abort',abort,{once:true});if(signal.aborted)abort();
    });
    if(!this.active||signal.aborted){socket.destroy();throw cancelled();}
    const s=http2.connect(`https://${c.host}:${c.port}`,{createConnection:()=>socket,settings:{initialWindowSize:4*1024*1024}});
    observeExtendedConnect(s);
    this.sessions.add(s);
    s.on('error',e=>this.log('warn',`Edge session: ${e.code || 'connection interrupted'}`));
    s.on('goaway',()=>{if(this.current===s)this.current=null;s.close();});
    s.on('close',()=>{this.sessions.delete(s);if(this.current===s)this.current=null;});
    await new Promise((resolve,reject)=>{
      let settled=false;
      const finish=error=>{if(settled)return;settled=true;clearTimeout(timer);signal.removeEventListener('abort',abort);s.removeListener('close',closed);if(error){s.destroy();reject(error);}else resolve();};
      const abort=()=>finish(cancelled()),closed=()=>finish(Error('HTTP/2 session closed before readiness'));
      const timer=setTimeout(()=>finish(Error('HTTP/2 session timed out')),15000);
      s.once('connect',()=>finish());s.once('error',finish);s.once('close',closed);signal.addEventListener('abort',abort,{once:true});if(signal.aborted)abort();
    });
    // Ensure enough aggregate receive credit on high-RTT paths without reducing
    // a larger window supplied by a newer runtime.
    s.setLocalWindowSize(Math.max(s.state.effectiveLocalWindowSize,8*1024*1024));
    if(!this.active||signal.aborted){s.destroy();throw cancelled();}
    this.current=s;return s;
  }
  async openH1(host,port,retryAuth,requestSignal){
    if(!this.active)throw cancelled();
    const c=this.candidate,signal=requestSignal?AbortSignal.any([this.setupAbort.signal,requestSignal]):this.setupAbort.signal;
    let address;
    try{
      const socket=await openH1({edge:this.edgeIP||this.settings.edge||c.host,identity:c.host,edgePort:c.port,host,port,token:this.token,signal,
        dial:async(edge,number,abort)=>{
          const raw=await rawSocket(edge,number,this.settings.upstream,abort);
          if(!this.settings.upstream.enabled)address=raw.remoteAddress?.replace(/^::ffff:/,'');
          return raw;
        }});
      if(!this.active||signal.aborted){socket.destroy();throw cancelled();}
      if(!this.edgeIP&&address)this.edgeIP=address;
      if(address&&address!==this.edgeIP){socket.destroy();throw Error('Edge address changed during connection setup.');}
      const {Duplex}=require('node:stream');const owner=this;
      // A stream wrapper also counts nested TLS, which may bypass native socket.write.
      const stream=new Duplex({read(){socket.resume();},write(chunk,_encoding,done){socket.write(chunk,error=>{if(!error)owner.up+=chunk.length;done(error);});},final(done){socket.end(done);},destroy(error,done){socket.destroy();done(error);}});
      stream.on('error',()=>{});
      socket.on('data',chunk=>{owner.down+=chunk.length;if(!stream.push(chunk))socket.pause();});
      socket.once('end',()=>stream.push(null));socket.once('error',error=>stream.destroy(error));socket.once('close',()=>stream.destroy());socket.pause();
      this.sockets.add(stream);stream.once('close',()=>this.sockets.delete(stream));
      return stream;
    }catch(error){
      if([401,403,429].includes(error.status)&&retryAuth&&!signal.aborted&&this.active&&await this.onFatal(error)&&this.active&&!signal.aborted)return this.openH1(host,port,false,requestSignal);
      throw error;
    }
  }
  async open(host,port,retryAuth=true,signal) {
    if(signal?.aborted)throw cancelled();
    if(this.settings.transport==='h1')return this.openH1(host,port,retryAuth,signal);
    const s=await waitFor(this.session(),signal);
    if(signal?.aborted)throw cancelled();
    const authority=net.isIP(host)===6?'['+host+']:'+port:host+':'+port;
    const stream=s.request({':method':'CONNECT',':authority':authority,'proxy-authorization':'Bearer '+this.token},{endStream:false});
    stream.on('error',()=>{});
    try{
      await new Promise((resolve,reject)=>{
        let settled=false;
        const finish=error=>{
          if(settled)return;settled=true;clearTimeout(timer);signal?.removeEventListener('abort',abort);
          if(error){stream.close();reject(error);}else resolve();
        };
        const abort=()=>finish(cancelled());
        const timer=setTimeout(()=>finish(Error('CONNECT timed out')),15000);
        stream.once('error',finish);stream.once('close',()=>finish(Error('CONNECT closed')));
        stream.once('response',headers=>{
          const status=Number(headers[':status']);
          if(status>=200&&status<300){finish();return;}
          if([401,403,429].includes(status)){
            finish(Object.assign(Error('The proxy pass was rejected or the account quota was exhausted.'),{status,quota:{limit:headers['x-quota-limit'],remaining:headers['x-quota-remaining'],reset:headers['x-quota-reset']}}));return;
          }
          finish(Error('CONNECT rejected ('+status+')'));
        });
        signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
      });
      if(signal?.aborted){stream.destroy();throw cancelled();}
    }catch(error){
      if([401,403,429].includes(error.status)&&retryAuth&&!signal?.aborted&&this.active&&await this.onFatal(error)&&!signal?.aborted)return this.open(host,port,false,signal);
      throw error;
    }
    const originalPush=stream.push;
    stream.push=(chunk,...args)=>{if(chunk)this.down+=Buffer.byteLength(chunk);return originalPush.call(stream,chunk,...args);};
    const original=stream.write;
    stream.write=(chunk,...args)=>{this.up+=Buffer.byteLength(chunk);return original.call(stream,chunk,...args);};
    return stream;
  }
  async accept(socket) {
    socket.setTimeout(15000,()=>socket.destroy());
    const reader=new Reader(socket);
    const header=await reader.read(2);
    if(header[0]!==5)throw Error('SOCKS5 required');
    const methods=await reader.read(header[1]);
    if(!await negotiate(reader,socket,methods,this.settings))return;
    const request=await reader.read(4);
    if(request[0]!==5 || request[2]!==0)throw Error('Invalid SOCKS request');
    const host=await address(reader,request[3]);const port=(await reader.read(2)).readUInt16BE();
    if(request[1]===3&&!isLoopback(socket.remoteAddress)){socket.end(Buffer.from([5,7,0,1,0,0,0,0,0,0]));return;}
    if(request[1]===3) {reader.release();await this.udpAssociations.attach(socket,host,port);return;}
    if(request[1]!==1){socket.end(Buffer.from([5,7,0,1,0,0,0,0,0,0]));return;}
    reader.release();
    const stream=await this.open(host,port);
    socket.setTimeout(0);socket.write(Buffer.from([5,0,0,1,127,0,0,1,0,0]));
    socket.on('error',()=>stream.destroy());stream.on('error',()=>socket.destroy());
    socket.once('close',()=>stream.destroy());stream.once('close',()=>socket.destroy());
    socket.pipe(stream);stream.pipe(socket);socket.resume();
  }
  createProbeAgent(url) {
    const u=new URL(url),host=u.hostname.replace(/^\[|\]$/g,'');
    const agent=new https.Agent({keepAlive:true,maxSockets:1});
    agent.createConnection=(_options,callback)=>{
      this.open(host,Number(u.port)||443).then(stream=>{
        const socket=tls.connect({socket:stream,servername:net.isIP(host)?undefined:host,rejectUnauthorized:true,checkServerIdentity:(_host,cert)=>tls.checkServerIdentity(host,cert)});
        finishNestedTLS(socket,callback);
      },callback);
    };
    return agent;
  }
  retireSession(){
    const session=this.current;
    if(!session||session.closed||session.destroyed||this.sessions.size>2)return false;
    this.current=null;session.close();return true;
  }
  async request(url, body, contentType, options={}) {
    const u=new URL(url), host=u.hostname.replace(/^\[|\]$/g,'');
    const stream=options.agent?null:await this.open(host,Number(u.port)||443,options.retryAuth!==false,options.signal);
    const agent=options.agent||new https.Agent({keepAlive:false});
    if(!options.agent)agent.createConnection=(_options,callback)=>{
      const socket=tls.connect({socket:stream,servername:net.isIP(host)?undefined:host,rejectUnauthorized:true,checkServerIdentity:(_host,cert)=>tls.checkServerIdentity(host,cert)});
      finishNestedTLS(socket,callback);
    };
    try {
      return await new Promise((resolve,reject)=>{
        const req=https.request(u,{agent,signal:options.signal,method:body?'POST':'GET',headers:body?{'Content-Type':contentType,Accept:contentType,'Content-Length':body.length}:{}},res=>{
          if(!(options.statuses||[200]).includes(res.statusCode)){res.resume();reject(Error(`Tunneled request failed (${res.statusCode})`));return;}
          let size=0;const chunks=[];res.on('data',b=>{size+=b.length;if(size>1024*1024)req.destroy(Error('Response too large'));else chunks.push(b);});res.on('end',()=>resolve(Buffer.concat(chunks)));res.on('error',reject);
        });const timer=setTimeout(()=>req.destroy(Error('Tunneled request timed out')),20000);req.once('close',()=>clearTimeout(timer));req.on('error',reject);req.end(body);
      });
    } finally {if(!options.agent){agent.destroy();stream.destroy();}}
  }
  async dns(query, host,associationSignal) {
    const providers={automatic:['cloudflare-dns.com','dns.google','dns.quad9.net'],cloudflare:['cloudflare-dns.com'],google:['dns.google'],quad9:['dns.quad9.net']};
    const targets=providers[this.settings.doh];
    if(targets && !this.settings.customDns) {
      for(const provider of targets)try{return validateDNSResponse(query,await this.request('https://'+provider+'/dns-query',query,'application/dns-message',{signal:AbortSignal.any([this.setupAbort.signal,AbortSignal.timeout(5000),...(associationSignal?[associationSignal]:[])]),retryAuth:false}));}catch{if(this.setupAbort.signal.aborted||associationSignal?.aborted)throw cancelled();/* Try only the next encrypted provider. */}
      throw Error('Encrypted DNS providers are unreachable');
    }
    const signal=AbortSignal.any([this.setupAbort.signal,AbortSignal.timeout(10000),...(associationSignal?[associationSignal]:[])]);const s=await this.open(this.settings.customDns || host,53,false,signal);
    try {
      const reader=new Reader(s);const n=Buffer.alloc(2);n.writeUInt16BE(query.length);s.write(Buffer.concat([n,query]));
      const abort=()=>s.destroy();signal.addEventListener('abort',abort,{once:true});if(signal.aborted)abort();
      try{const size=(await reader.read(2)).readUInt16BE();if(size>4096)throw Error('DNS response too large');return validateDNSResponse(query,await reader.read(size));}finally{signal.removeEventListener('abort',abort);reader.release();}
    } finally{s.destroy();}
  }
  async exit(expected,options={}) {
    const text=(await this.request('https://www.cloudflare.com/cdn-cgi/trace',undefined,undefined,options)).toString();
    const fields=Object.fromEntries(text.trim().split('\n').map(l=>l.split('=')));
    if(!net.isIP(fields.ip||'') || !/^[a-z]{2}$/i.test(fields.loc||''))throw Error('Exit verification returned no IP or country.');
    if(expected && expected!=='REC' && expected.toUpperCase()!==fields.loc.toUpperCase())throw Error(`Exit mismatch: expected ${expected}, received ${fields.loc}.`);
    return {ip:fields.ip,country:fields.loc,ipv4:net.isIP(fields.ip)===4?fields.ip:'',ipv6:net.isIP(fields.ip)===6?fields.ip:'',pending:true};
  }
  async addresses(base) {
    const result={...base};
    const family=result.ipv4?6:4;
    try {
      const address=family===4?'1.1.1.1':'[2606:4700:4700::1111]';
      const fields=Object.fromEntries((await this.request(`https://${address}/cdn-cgi/trace`,undefined,undefined,{retryAuth:false,signal:AbortSignal.any([this.setupAbort.signal,AbortSignal.timeout(8000)])})).toString().trim().split('\n').map(line=>line.split('=')));
      if(net.isIP(fields.ip||'')===family&&fields.loc?.toUpperCase()===base.country.toUpperCase())result[family===4?'ipv4':'ipv6']=fields.ip;
    } catch {/* A missing address family does not interrupt an established connection. */}
    return result;
  }
  stop() {
    this.active=false;this.setupAbort.abort();this.udpAssociations.stop();this.udpPeer?.stop();this.udpPeer=null;this.httpProxy?.stop();this.httpProxy=null;clearInterval(this.keepalive);
    for(const socket of this.sockets)socket.destroy();this.sockets.clear();
    if(this.server){this.server.close();this.server=null;}
    for(const s of this.sessions)s.destroy();this.sessions.clear();this.current=null;
  }
}
module.exports={Tunnel, Reader, address, rawSocket, waitFor};
