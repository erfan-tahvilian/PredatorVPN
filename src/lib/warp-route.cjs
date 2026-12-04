// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// An alternative encrypted path to the SAME authorized provider, not a way
// around an account refusal. No public setting supplies a proxy endpoint.
const networkCodes=new Set(['ECONNRESET','ECONNREFUSED','ETIMEDOUT','ENETUNREACH','EHOSTUNREACH','EAI_AGAIN','ENOTFOUND','ERR_PREDATOR_H2_NEGOTIATION','ERR_SSL_TLSV1_ALERT_NO_APPLICATION_PROTOCOL']);
function refused(error){
 if(!error)return true;
 if(error instanceof AggregateError)return error.errors.some(refused);
 if(error.status||error.name==='AbortError'||error.code==='ABORT_ERR'||
  /certificate|authentication|quota|pass was rejected|cancelled|canceled|exit mismatch|sign.in|CONNECT rejected|forbidden|HTTP\/[123].*rejected/i.test(String(error.message)))return true;
 return error.cause?refused(error.cause):false;
}
function networkFailure(error){
 if(!error||refused(error))return false;
 if(error instanceof AggregateError)return error.errors.length>0&&error.errors.every(networkFailure);
 if(error.cause)return networkFailure(error.cause);
 return networkCodes.has(error.code)||/edge connection timed out|edge connection closed before readiness|TLS handshake timed out|HTTP\/2 session timed out|HTTP\/2 session closed before readiness|did not negotiate HTTP\/2|HTTP\/3 connection timed out|HTTP\/3 connection could not be established|HTTP\/3 transport is missing/i.test(String(error.message));
}
function mayTryWarp(settings,errors,signal){
 return !signal?.aborted&&settings?.warpMode==='auto'&&settings?.transport!=='h3'&&
  !settings?.upstream?.enabled&&!settings?.subscriptionsEnabled&&!settings?.edge&&
  settings?.doh!=='off'&&Array.isArray(errors)&&errors.length>0&&errors.every(networkFailure);
}
function ownedSettings(settings,route){
 if(!route||route.enabled!==true||route.type!=='socks5'||route.host!=='127.0.0.1'||
  !Number.isInteger(route.port)||route.port<1||route.port>65535||route.username||route.password)
  throw Error('Invalid internal WARP route.');
 if(settings.upstream?.enabled||settings.transport==='h3'||settings.edge)throw Error('Incompatible WARP routing preferences.');
 return {...structuredClone(settings),transport:settings.transport==='h1'?'h1':'h2',upstream:{...route}};
}
module.exports={mayTryWarp,ownedSettings,networkFailure};
