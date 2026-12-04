// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const groupPattern=/^[A-Z]{2}\/[A-Za-z0-9._-]{0,80}$/;
function locationKey(server){
 const key=String(server?.code||'').toUpperCase()+'/'+String(server?.cityCode||'');
 return groupPattern.test(key)?key:'';
}
function normalizeList(values,pattern,limit){
 if(!Array.isArray(values))return [];
 return [...new Set(values.filter(v=>typeof v==='string'&&pattern.test(v)))].slice(0,limit);
}
function locationPreferences(settings={}){
 return {favoriteLocations:normalizeList(settings.favoriteLocations,groupPattern,100),recentLocations:normalizeList(settings.recentLocations,groupPattern,8),preferredCountries:normalizeList(settings.preferredCountries,/^[A-Z]{2}$/,100)};
}
function recordLocation(settings,server){
 const prefs=locationPreferences(settings),key=locationKey(server);
 if(!key)return prefs;
 return {...prefs,recentLocations:[key,...prefs.recentLocations.filter(v=>v!==key)].slice(0,8)};
}
function changeLocationPreferences(settings,servers,action,value){
 const prefs=locationPreferences(settings);
 if(action==='favorite'){
  if(typeof value!=='string'||!groupPattern.test(value)||(!prefs.favoriteLocations.includes(value)&&!servers.some(s=>locationKey(s)===value)))throw Error('Unknown location.');
  if(prefs.favoriteLocations.includes(value))prefs.favoriteLocations=prefs.favoriteLocations.filter(v=>v!==value);
  else{if(prefs.favoriteLocations.length>=100)throw Error('Too many favorite locations.');prefs.favoriteLocations.push(value);}
 }else if(action==='clearRecent')prefs.recentLocations=[];
 else if(action==='countries'){
  if(!Array.isArray(value)||value.length>100||value.some(v=>typeof v!=='string'||!(/^[A-Z]{2}$/.test(v))||(!prefs.preferredCountries.includes(v)&&!servers.some(s=>s.code===v))))throw Error('Unknown preferred country.');
  prefs.preferredCountries=[...new Set(value)];
 }else throw Error('Unsupported location preference.');
 return prefs;
}
function rank(servers,latencies,transport,now){
 function score(server){
  const r=latencies?.[server.id];
  if(!r||r.kind!=='real-delay'||!Number.isFinite(r.measuredAt)||r.measuredAt>now||now-r.measuredAt>300000||(transport!=='auto'&&r.protocol!==transport))return Infinity;
  return Number.isFinite(r.ms)&&r.ms>=0?r.ms:Infinity;
 }
 return [...servers].sort((a,b)=>{const x=score(a),y=score(b);return x===y?0:x-y;});
}
function selectCandidates(servers,id,{settings={},latencies={},now=Date.now()}={}){
 const sort=list=>rank(list,latencies,settings.transport||'auto',now);
 if(id!=='REC'){
  const exact=servers.find(s=>s.id===id);
  const key=exact?locationKey(exact):String(id).split('/').slice(0,2).join('/');
  const peers=groupPattern.test(key)?sort(servers.filter(s=>s.id!==id&&locationKey(s)===key)):[];
  return exact?[exact,...peers]:peers;
 }
 const preferred=locationPreferences(settings).preferredCountries;
 if(preferred.length)return sort(servers.filter(s=>preferred.includes(s.code)));
 const recommended=servers.filter(s=>s.code==='REC');
 if(recommended.length)return sort(recommended);
 return sort(servers.filter(s=>locationKey(s)));
}
function expectedCountry(candidate){return /^[A-Z]{2}$/.test(candidate?.code||'')?candidate.code:null;}
module.exports={locationKey,locationPreferences,changeLocationPreferences,recordLocation,selectCandidates,expectedCountry};
