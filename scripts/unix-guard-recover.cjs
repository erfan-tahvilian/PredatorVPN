// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Explicit root operator entrypoint; not used by main process or installers.
// No arbitrary commands or policy input. Only exact persisted ownership.
const {createNativeRecovery}=require('../src/lib/unix-guard-runtime.cjs');
async function main(){
 if(process.argv.length!==3||process.argv[2]!=='--isolated-idle-host')throw Error('Explicit isolated idle host required');
 const {withIsolatedUnixLease}=require('../src/lib/unix-guard-lease.cjs');
 const result=await withIsolatedUnixLease(async lease=>{
  const session=createNativeRecovery({isolatedLab:true,lease});
  return session.recoverBlocked();
 });
 console.log(JSON.stringify({state:result.state,mode:result.mode,stage:result.stage,certified:false}));
}
if(require.main===module)main().catch(()=>{console.error('Unix guard recovery unconfirmed; no automatic firewall reset');process.exitCode=1;});
