(function(){
﻿// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const DAY=86400000,RETENTION=90;
const bytes=v=>typeof v==='number'&&Number.isFinite(v)&&v>=0?Math.min(Number.MAX_SAFE_INTEGER,Math.floor(v)):0;
function dayKey(now=Date.now()){return new Date(now).toISOString().slice(0,10);}
function normalizeHistory(value,now=Date.now()){
 const latest=dayKey(now),first=dayKey(now-(RETENTION-1)*DAY),days={};
 if(value&&typeof value==='object'&&!Array.isArray(value))for(const [key,row] of Object.entries(value)){
  if(!/^\d{4}-\d{2}-\d{2}$/.test(key)||key<first||key>latest||!row||typeof row!=='object')continue;
  const parsed=Date.parse(key+'T00:00:00Z');if(!Number.isFinite(parsed)||dayKey(parsed)!==key)continue;
  days[key]={up:bytes(row.up),down:bytes(row.down)};
 }
 return days;
}
function addTraffic(days,up,down,now=Date.now()){
 const key=dayKey(now);
 if(!Object.prototype.hasOwnProperty.call(days,key))days=normalizeHistory(days,now);
 const old=days[key]||{up:0,down:0};
 days[key]={up:bytes(old.up+bytes(up)),down:bytes(old.down+bytes(down))};
 return days;
}
function periodSummary(history,count,now=Date.now()){
 const n=[1,7,30].includes(count)?count:7,days=normalizeHistory(history,now);
 const result=[];
 for(let i=n-1;i>=0;i--){const key=dayKey(now-i*DAY);result.push({date:key,recorded:Object.prototype.hasOwnProperty.call(days,key),...(days[key]||{up:0,down:0})});}
 return {days:result,up:result.reduce((a,b)=>a+b.up,0),down:result.reduce((a,b)=>a+b.down,0)};
}
class SpeedHistory{
 constructor(){this.samples=[];this.previous=null;}
 observe(s,now=Date.now()){
  if(s.connection!=='connected'){const changed=this.previous!==null||this.samples.length>0;this.previous=null;this.samples=[];return changed;}
  const point={at:now,up:bytes(s.up),down:bytes(s.down),epoch:s.startedAt??null};
  const prev=this.previous;
  if(!prev||prev.epoch!==point.epoch||point.at<prev.at||point.up<prev.up||point.down<prev.down||point.at-prev.at>10000){
   this.previous=point;this.samples=[];return true;
  }
  const elapsed=(point.at-prev.at)/1000;if(elapsed<1)return false;
  this.previous=point;
  this.samples=this.samples.filter(x=>now-x.at<=60000);
  this.samples.push({at:now,up:(point.up-prev.up)/elapsed,down:(point.down-prev.down)/elapsed});
  if(this.samples.length>60)this.samples=this.samples.slice(-60);
  return true;
 }
}
const api={dayKey,normalizeHistory,addTraffic,periodSummary,SpeedHistory};
if(typeof module!=='undefined'&&module.exports)module.exports=api;else window.trafficHistory=api;


})();
