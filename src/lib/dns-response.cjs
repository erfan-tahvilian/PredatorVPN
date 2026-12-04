// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
function readName(data,offset){
 const labels=[],seen=new Set();let next=null,total=0;
 for(let steps=0;steps<128;steps++){
  if(offset>=data.length||seen.has(offset))throw Error('Invalid DNS name');
  seen.add(offset);
  const n=data[offset++];
  if(n===0)return {labels,next:next??offset};
  if((n&0xc0)===0xc0){
   if(offset>=data.length)throw Error('Invalid DNS pointer');
   const pointer=((n&63)<<8)|data[offset++];
   if(pointer>=offset-2)throw Error('Invalid DNS pointer');
   next??=offset;offset=pointer;continue;
  }
  if(n>63||offset+n>data.length||(total+=n+1)>255)throw Error('Invalid DNS label');
  const label=Buffer.from(data.subarray(offset,offset+n));for(let i=0;i<label.length;i++)if(label[i]>=65&&label[i]<=90)label[i]+=32;
  labels.push(label.toString('hex'));offset+=n;
 }
 throw Error('DNS name too complex');
}
function question(data){
 if(!Buffer.isBuffer(data)||data.length<17||data.length>4096||data.readUInt16BE(4)!==1)throw Error('Invalid DNS question');
 const name=readName(data,12);
 if(name.next+4>data.length)throw Error('Incomplete DNS question');
 return JSON.stringify([name.labels,data.readUInt16BE(name.next),data.readUInt16BE(name.next+2)]);
}
function validateDNSResponse(query,response){
 const q=question(query),a=question(response);
 const request=query.readUInt16BE(2),answer=response.readUInt16BE(2);
 if(request&0x8000||!(answer&0x8000)||(request&0x7800)!==(answer&0x7800)||query.readUInt16BE(0)!==response.readUInt16BE(0)||q!==a)throw Error('DNS response did not match the request');
 if(answer&0x0200)throw Error('Truncated DNS response');
 if(![0,3].includes(answer&15))throw Error('DNS resolver returned an error');
 return response;
}
function validDNSQuery(data){try{question(data);return (data.readUInt16BE(2)&0xf800)===0;}catch{return false;}}
module.exports={validateDNSResponse,validDNSQuery};
