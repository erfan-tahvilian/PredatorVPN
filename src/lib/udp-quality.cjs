// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
// Only use matched echo trials from a known UDP endpoint. DNS failure counters
// or HTTP latency are not packet-loss or jitter measurements.
function summarizeUDPEcho(samples){
 if(!Array.isArray(samples)||samples.length<1||samples.length>10000||samples.some(v=>v!==null&&(!Number.isFinite(v)||v<0)))throw Error('Invalid UDP echo samples');
 const successful=samples.filter(v=>v!==null),variations=[];
 for(let i=1;i<samples.length;i++)if(samples[i]!==null&&samples[i-1]!==null)variations.push(Math.abs(samples[i]-samples[i-1]));
 const avg=a=>a.length?a.reduce((s,v)=>s+v,0)/a.length:null;
 return {sent:samples.length,received:successful.length,timeoutPercent:100*(samples.length-successful.length)/samples.length,rttMs:avg(successful),rttVariationMs:avg(variations)};
}
module.exports={summarizeUDPEcho};
