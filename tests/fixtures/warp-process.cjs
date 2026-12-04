// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Local fixture only, no WARP account, remote socket or external traffic.
const net=require('node:net');
const mode=process.argv[2],args=process.argv.slice(3);
const address=args[args.indexOf('--bind')+1];
if(!/^127\.0\.0\.1:\d+$/.test(address)||!args.includes('--masque')||!args.includes('--h2')||!args.includes('--tls-verify'))process.exit(2);
if(mode==='exit')process.exit(3);
if(process.env.RUST_LOG!=='info'||process.env.RUST_LOG_STYLE!=='never'||!args.includes('--quick-reconnect'))process.exit(8);
if(mode==='silent'){setInterval(()=>{},1000);}
else {
 const server=net.createServer(socket=>{
  socket.on('error',()=>{});
  socket.once('data',data=>{
   if(data.equals(Buffer.from([5,1,0])))socket.write(Buffer.from([5,0]));
   else socket.destroy();
  });
 });
 server.listen(Number(address.split(':')[1]),'127.0.0.1',()=>{
  console.log('[+] socks5 server listening on '+(mode==='wrong'?'127.0.0.1:1':address));
  if(mode==='loss')setTimeout(()=>console.log('MASQUE tunnel closed; reconnecting'),400);
  if(mode==='overflow')setTimeout(()=>process.stdout.write('x'.repeat(140000)),400);
 });
}
