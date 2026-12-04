// SPDX-License-Identifier: GPL-3.0-or-later
const {spawn}=require('node:child_process'),net=require('node:net'),crypto=require('node:crypto'),dns=require('node:dns').promises,fs=require('node:fs');
const {Tunnel,Reader,waitFor}=require('./tunnel.cjs');
const {STANDARD_TEMPLATE,providerUDPPort}=require('./connect-udp-candidate.cjs');
// Desktop transports share encrypted bootstrap and verified automatic selection.
async function workerConfig(settings,candidate,platform=process.platform){
  const hostname=settings.edge||candidate.host;
  const numeric=net.isIP(hostname);
  const encrypted=!numeric&&!settings.edge&&!settings.customDns&&settings.doh!=='off';
  // A pre-resolved guard endpoint must not trigger a resolver request.
  const addresses=numeric?[{address:hostname,family:numeric}]:encrypted?[]:await dns.lookup(hostname,{all:true});
  return {host:candidate.host,edge:hostname,edges:addresses.map(a=>a.address),bootstrapDNS:encrypted?(settings.doh||'automatic'):'',port:candidate.port,timeout:settings.transport==='h3'?20000:3500};
}
function connectionCandidates(servers,id,platform=process.platform,options={}){
  return require('./locations.cjs').selectCandidates(servers,id,options);
}
// Race completed HTTPS probes, rather than treating a TCP/QUIC handshake as
// proof of working internet access. A losing path must release its resources.
async function raceHealthyPaths(paths,signal){
  const controllers=paths.map(()=>new AbortController());
  let rejectAbort;
  const interrupted=new Promise((_,reject)=>{rejectAbort=reject;});
  const cancel=()=>{controllers.forEach(c=>c.abort());rejectAbort(Error('Connection cancelled'));};
  if(signal?.aborted)throw Error('Connection cancelled');
  signal?.addEventListener('abort',cancel,{once:true});
  try{
    const winner=await Promise.race([interrupted,Promise.any(paths.map((path,i)=>Promise.resolve().then(()=>path.run(controllers[i].signal)).then(value=>{
      if(controllers[i].signal.aborted)throw Error('Connection cancelled');
      return {index:i,protocol:path.protocol,value};
    })))]);
    controllers.forEach((c,i)=>{if(i!==winner.index)c.abort();});
    return winner;
  }catch(error){cancel();if(signal?.aborted)throw Error('Connection cancelled');const failure=Error('Neither HTTP/3 nor HTTP/2 could complete a secure connection.');failure.cause=error;throw failure;}
  finally{signal?.removeEventListener('abort',cancel);}
}
function h1FallbackAllowed(h2Error,aggregate){
  const code=h2Error?.code;
  const protocol=code==='ERR_PREDATOR_H2_NEGOTIATION'||code==='ERR_SSL_TLSV1_ALERT_NO_APPLICATION_PROTOCOL'||
    (['ERR_HTTP2_ERROR','ERR_HTTP2_SESSION_ERROR'].includes(code)&&/PROTOCOL_ERROR/i.test(String(h2Error.message)));
  if(!protocol)return false;
  function rejected(e){
    if(!e)return false;
    if(e instanceof AggregateError)return e.errors.some(rejected);
    if(e.status||e.name==='AbortError'||e.code==='ABORT_ERR'||/certificate|authentication|quota|pass was rejected|cancelled/i.test(String(e.message)))return true;
    return e.cause?rejected(e.cause):false;
  }
  return !rejected(aggregate);
}
async function probePath(open,url='https://www.google.com/generate_204'){
  const probe=Object.create(Tunnel.prototype);probe.open=open;
  await probe.request(url,undefined,undefined,{statuses:[200,204]});
}
class H3Worker {
  constructor(executable,config){this.executable=executable;this.config=config;this.secret=crypto.randomBytes(32).toString('hex');this.sockets=new Set();this.stopped=false;}
  start(){
    if(this.ready)return this.ready;
    this.ready=new Promise((resolve,reject)=>{
      if(!fs.existsSync(this.executable)){reject(Error('HTTP/3 transport is missing. Reinstall Predator VPN.'));return;}
      if(this.stopped){reject(Error('HTTP/3 transport stopped.'));return;}
      const child=this.child=spawn(this.executable,[],{windowsHide:true,stdio:['pipe','pipe','ignore']});
      let buffer='',settled=false;
      const finish=(error,data)=>{
        if(settled)return;
        settled=true;clearTimeout(timer);buffer='';
        if(error){this.stop();reject(error);}
        else{this.port=data.port;this.edgeIP=data.edgeIP;this.udpRelay=data.udpRelay===true;resolve();}
      };
      const timer=setTimeout(()=>finish(Error('HTTP/3 connection timed out.')),this.config.timeout+2500);
      child.once('error',()=>{this.dead=true;finish(Error('HTTP/3 transport could not start.'));});
      child.once('exit',()=>{this.dead=true;finish(Error('HTTP/3 connection could not be established.'));});
      child.stdin.on('error',()=>{if(!settled)finish(Error('HTTP/3 worker input failed.'));else this.dead=true;});
      child.stdout.on('error',()=>{if(!settled)finish(Error('HTTP/3 worker output failed.'));else this.dead=true;});
      child.stdout.on('data',chunk=>{
        if(settled)return; // stdout is drained but never accumulated after handshake.
        const text=chunk.toString(),newline=text.indexOf('\n');
        const prefix=newline===-1?text:text.slice(0,newline);
        if(buffer.length+prefix.length>8192){finish(Error('Invalid HTTP/3 transport response.'));return;}
        buffer+=prefix;
        if(newline<0)return;
        try{
          const data=JSON.parse(buffer);
          if(data.error)throw Error('HTTP/3 connection could not be established.');
          if(!Number.isInteger(data.port)||data.port<1||data.port>65535||data.protocol!=='h3'||!net.isIP(data.edgeIP))throw Error('Invalid HTTP/3 ready response.');
          finish(null,data);
        }catch(error){finish(error);}
      });
      child.stdin.write(JSON.stringify({...this.config,secret:this.secret})+'\n');
    });
    return this.ready;
  }
  update(token){this.config.token=token;if(this.child&&!this.dead&&!this.stopped)this.child.stdin.write(JSON.stringify({type:'token',token})+'\n');}
  async open(host,port,signal){return this.openMode(host,port,signal,'tcp');}
  async openMode(host,port,signal,mode){
    if(signal?.aborted)throw Error('HTTP/3 CONNECT cancelled.');
    await waitFor(this.start(),signal);
    if(this.dead||this.stopped||signal?.aborted)throw Error('HTTP/3 transport stopped or cancelled.');
    if(mode==='udp'&&(!this.config.udpRelay||!this.udpRelay))throw Error('HTTP/3 UDP relay is unavailable.');
    const socket=net.connect({host:'127.0.0.1',port:this.port});
    this.sockets.add(socket);socket.on('error',()=>{});socket.once('close',()=>this.sockets.delete(socket));
    const abort=()=>socket.destroy(Error('HTTP/3 CONNECT cancelled.'));
    signal?.addEventListener('abort',abort,{once:true});
    const timer=setTimeout(()=>socket.destroy(Error('HTTP/3 CONNECT timed out.')),16000);
    try{
      if(signal?.aborted){abort();throw Error('HTTP/3 CONNECT cancelled.');}
      await new Promise((resolve,reject)=>{socket.once('connect',resolve);socket.once('error',reject);socket.once('close',()=>reject(Error('HTTP/3 CONNECT closed.')));});
      const reader=new Reader(socket),data=Buffer.from(JSON.stringify({secret:this.secret,host,port,mode})),size=Buffer.alloc(4);
      size.writeUInt32BE(data.length);socket.write(Buffer.concat([size,data]));
      const length=(await reader.read(4)).readUInt32BE();if(length>65536)throw Error('Invalid HTTP/3 response.');
      const response=JSON.parse((await reader.read(length)).toString());reader.release();
      if(signal?.aborted)throw Error('HTTP/3 CONNECT cancelled.');
      if(!response.ok)throw Object.assign(Error(response.error||'HTTP/3 CONNECT failed.'),{status:response.status,quota:response.quota});
      return socket;
    }catch(error){socket.destroy();throw error;}
    finally{clearTimeout(timer);signal?.removeEventListener('abort',abort);}
  }
  async openUDP(host,port,signal){
    const socket=await this.openMode(host,port,signal,'udp');
    const abort=()=>socket.destroy();signal?.addEventListener('abort',abort,{once:true});socket.once('close',()=>signal?.removeEventListener('abort',abort));
    if(signal?.aborted){abort();throw Error('HTTP/3 UDP cancelled.');}
    let reading=false;
    return {async send(payload){
      if(!Buffer.isBuffer(payload)||payload.length>65507||socket.destroyed||socket.writableLength>131072)throw Error('Invalid or congested UDP flow.');
      const head=Buffer.alloc(4);head.writeUInt32BE(payload.length);
      await new Promise((resolve,reject)=>socket.write(Buffer.concat([head,payload]),e=>e?reject(e):resolve()));
    },async *datagrams(){
      if(reading)throw Error('UDP flow already has a reader.');reading=true;
      let header=Buffer.alloc(4),hn=0,body=null,bn=0;
      try{for await(const chunk of socket){let offset=0;while(offset<chunk.length){
        if(body===null){const n=Math.min(4-hn,chunk.length-offset);chunk.copy(header,hn,offset,offset+n);hn+=n;offset+=n;if(hn<4)continue;const size=header.readUInt32BE();if(size>65507)throw Error('Invalid UDP frame.');body=Buffer.alloc(size);bn=0;hn=0;if(!size){yield body;body=null;continue;}}
        const n=Math.min(body.length-bn,chunk.length-offset);chunk.copy(body,bn,offset,offset+n);bn+=n;offset+=n;if(bn===body.length){yield body;body=null;}
      }}if(hn||body!==null)throw Error('Truncated UDP frame.');}finally{socket.destroy();}
    },close:()=>socket.destroy()};
  }
  stop(){this.stopped=true;for(const socket of this.sockets)socket.destroy();this.sockets.clear();if(this.child){this.child.stdin.end();this.child.kill();this.child=null;}}
}
class AdaptiveTunnel extends Tunnel {
  constructor(settings,log,onFatal,helper,internal){super(settings,log,onFatal,internal);this.helper=helper;this.probeURL=internal?.probeURL;this.protocol=settings.transport==='h1'?'h1':settings.transport==='h2'?'h2':null;this.worker=null;this.h3Opening=null;}
  get token(){return this._token;}set token(value){this._token=value;this.worker?.update(value);}
  h3UDPContract(){
    if(this.providerUDP&&!this.settings.upstream?.enabled&&['auto','h3'].includes(this.settings.transport))return true;
    if(!this.udpContract||this.settings.transport!=='h3')return false;
    const {host,port}=this.candidate,authority=(net.isIP(host)===6?'['+host+']':host)+':'+port;
    if(this.udpContract.protocol!=='h3'||this.udpContract.authority!==authority||this.udpContract.template!==STANDARD_TEMPLATE)throw Error('Unverified HTTP/3 UDP provider contract.');
    return true;
  }
  candidateUDPOpener(){
    if(this.providerUDP){
      const h2=super.candidateUDPOpener();
      return async(host,port,signal)=>{
        if(!providerUDPPort(port))throw Error('UDP destination port is not supported by the provider.');
        if(!this.active||signal?.aborted)throw Error('UDP flow cancelled.');
        // Use the already-selected verified H3 edge, not a second TCP
        // connection. Do not retry a refused datagram over another carrier.
        if(this.settings.transport==='h3'||this.protocol==='h3'){
          if(!this.h3UDPContract())throw Error('HTTP/3 UDP relay is unavailable.');
          await waitFor(this.session(false),signal);
          const worker=this.worker;
          if(!this.active||this.protocol!=='h3'||!worker?.udpRelay||signal?.aborted)throw Error('HTTP/3 UDP unavailable.');
          const flow=await worker.openUDP(host,port,signal);
          if(!this.active||this.worker!==worker||this.protocol!=='h3'||signal?.aborted){flow.close();throw Error('HTTP/3 UDP flow cancelled.');}
          return flow;
        }
        // H1 has no datagram extension; H1/H2 continue using the dedicated
        // verified H2 relay. A WARP upstream also stays on TCP.
        return h2(host,port,signal);
      };
    }
    if(!this.h3UDPContract())return super.candidateUDPOpener();
    if(!this.worker?.udpRelay)throw Error('HTTP/3 UDP helper is unavailable.');
    return async(host,port,signal)=>{await waitFor(this.session(false),signal);const worker=this.worker;if(!this.active||this.protocol!=='h3'||!worker?.udpRelay||signal?.aborted)throw Error('HTTP/3 UDP unavailable.');const flow=await worker.openUDP(host,port,signal);if(!this.active||this.worker!==worker||signal?.aborted){flow.close();throw Error('HTTP/3 UDP flow cancelled.');}return flow;};
  }
  async automaticSession(){
    const abort=this.automaticAbort=new AbortController();
    const h2=new Tunnel({...this.settings,transport:'h2'},()=>{},this.onFatal);
    h2.active=true;h2.candidate=this.candidate;h2.token=this.token;
    let candidateWorker,h2Error,winner;
    try{winner=await raceHealthyPaths([
      ...(!this.settings.upstream?.enabled?[{protocol:'h3',run:async signal=>{
        const config=await workerConfig({...this.settings,transport:'h3'},this.candidate);
        if(signal.aborted)throw Error('Connection cancelled');
        candidateWorker=new H3Worker(this.helper,{...config,token:this.token,udpRelay:this.h3UDPContract()});
        signal.addEventListener('abort',()=>candidateWorker.stop(),{once:true});
        await candidateWorker.start();
        if(!net.isIP(candidateWorker.edgeIP))throw Error('Invalid HTTP/3 edge address.');
        await probePath((host,port)=>candidateWorker.open(host,port,signal),this.probeURL);
        return candidateWorker;
      }}]:[]),
      {protocol:'h2',run:async signal=>{
        if(signal.aborted){h2.stop();throw Error('Connection cancelled');}
        signal.addEventListener('abort',()=>h2.stop(),{once:true});
        try{await h2.session();await probePath((host,port)=>h2.open(host,port,false,signal),this.probeURL);return h2.current;}
        catch(e){h2Error=e;throw e;}
      }}
    ],abort.signal);}catch(error){
      if(!this.active||abort.signal.aborted||!h1FallbackAllowed(h2Error,error))throw error;
      const h1=new Tunnel({...this.settings,transport:'h1'},()=>{},this.onFatal);
      h1.active=true;h1.candidate=this.candidate;h1.token=this.token;
      const cancel=()=>h1.stop();abort.signal.addEventListener('abort',cancel,{once:true});
      try{
        await probePath((host,port)=>h1.open(host,port,false,abort.signal),this.probeURL);
        if(!this.active||abort.signal.aborted)throw Error('Connection cancelled');
        this.settings={...this.settings,transport:'h1'};this.protocol='h1';this.edgeIP=h1.edgeIP;
        this.log('info','Automatic selected HTTP/1.1 after a verified HTTPS response.');
        return {http1:true};
      }finally{abort.signal.removeEventListener('abort',cancel);h1.stop();}
    }
    if(!this.active){candidateWorker?.stop();h2.stop();throw Error('Connection cancelled');}
    this.protocol=winner.protocol;
    if(winner.protocol==='h3'){this.worker=winner.value;this.edgeIP=this.worker.edgeIP;}
    else{
      const session=winner.value;h2.sessions.delete(session);h2.current=null;h2.stop();
      this.edgeIP=h2.edgeIP;
      this.current=session;this.sessions.add(session);
      session.on('goaway',()=>{if(this.current===session)this.current=null;});
      session.on('close',()=>{this.sessions.delete(session);if(this.current===session)this.current=null;});
    }
    this.log('info',`Automatic selected ${this.protocol==='h3'?'HTTP/3':'HTTP/2'} after a successful HTTPS response.`);
    return this.protocol==='h3'?{http3:true}:this.current;
  }
  async session(allowFallback=true){
    if(this.protocol==='h2'||this.protocol==='h1')return super.session();
    if(!this.active)throw Error('Tunnel is disconnected.');
    if(this.settings.transport==='h3'&&this.settings.upstream?.enabled)throw Error('HTTP/3 requires a direct UDP connection. Disable the upstream proxy or choose Automatic.');
    if(this.h3Opening)return this.h3Opening;
    const pending=this.settings.transport==='auto'&&!this.protocol?this.automaticSession():(async()=>{try{if(!this.worker||this.worker.dead){this.worker?.stop();const config=await workerConfig(this.edgeIP?{...this.settings,edge:this.edgeIP}:this.settings,this.candidate);if(!this.active)throw Error('Connection cancelled');this.worker=new H3Worker(this.helper,{...config,token:this.token,udpRelay:this.h3UDPContract()});await this.worker.start();if(!net.isIP(this.worker.edgeIP))throw Error('Invalid HTTP/3 edge address.');this.edgeIP=this.worker.edgeIP;}if(!this.active){this.worker.stop();throw Error('Tunnel is disconnected.');}this.protocol='h3';return {http3:true};}catch(error){this.worker?.stop();this.worker=null;if(this.settings.transport==='h3'||!this.active||!allowFallback)throw error;this.protocol='h2';if(this.edgeIP)this.settings.edge=this.edgeIP;this.log('info','HTTP/3 unavailable on this network. Using HTTP/2 over TLS.');return super.session();}})();this.h3Opening=pending;
    try{return await pending;}finally{if(this.h3Opening===pending)this.h3Opening=null;}
  }
  async open(host,port,retryAuth=true,signal){
    if(signal?.aborted)throw Error('CONNECT cancelled');
    await waitFor(this.session(retryAuth),signal);
    if(signal?.aborted)throw Error('CONNECT cancelled');
    if(this.protocol==='h2'||this.protocol==='h1')return super.open(host,port,retryAuth,signal);
    const worker=this.worker;
    try{
      const socket=await worker.open(host,port,signal);
      if(!this.active||signal?.aborted||this.worker!==worker){socket.destroy();throw Error('Transport changed before CONNECT completed.');}
      const push=socket.push,write=socket.write;
      socket.push=(chunk,...args)=>{if(chunk)this.down+=Buffer.byteLength(chunk);return push.call(socket,chunk,...args);};
      socket.write=(chunk,...args)=>{if(chunk)this.up+=Buffer.byteLength(chunk);return write.call(socket,chunk,...args);};
      return socket;
    }catch(error){
      if(!this.active||signal?.aborted)throw error;
      if(this.worker!==worker){
        if(this.protocol==='h2'&&retryAuth)return super.open(host,port,retryAuth,signal);
        throw error;
      }
      if([401,403,429].includes(error.status)){
        if(retryAuth&&!signal?.aborted&&await this.onFatal(error)&&this.active&&!signal?.aborted)return this.open(host,port,false,signal);
        throw error;
      }
      if(this.settings.transport==='h3'||!retryAuth)throw error;
      worker?.stop();this.worker=null;this.protocol='h2';
      if(this.edgeIP)this.settings.edge=this.edgeIP;
      this.log('info','HTTP/3 interrupted. New connections will use HTTP/2 over TLS.');
      return super.open(host,port,retryAuth,signal);
    }
  }
  retireSession(){
    if(this.protocol!=='h3')return super.retireSession();
    if(!this.worker||this.h3Opening)return false;
    // Do not change protocol or drop live streams solely because a health probe failed.
    if(this.worker.sockets.size>0&&!this.worker.dead)return false;
    this.worker.stop();this.worker=null;return true;
  }
  stop(){this.automaticAbort?.abort();super.stop();this.worker?.stop();this.worker=null;}
}
module.exports={H3Worker,AdaptiveTunnel,workerConfig,connectionCandidates,raceHealthyPaths,h1FallbackAllowed};
