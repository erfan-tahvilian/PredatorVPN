// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {locationKey,locationPreferences,changeLocationPreferences,recordLocation,selectCandidates,expectedCountry}=require('../src/lib/locations.cjs');
const {validate,DEFAULTS}=require('../src/lib/settings.cjs');
const de={id:'DE/berlin/a:443',code:'DE',cityCode:'berlin'},de2={id:'DE/berlin/b:443',code:'DE',cityCode:'berlin'},de3={id:'DE/frankfurt/c:443',code:'DE',cityCode:'frankfurt'},gb={id:'GB/london/d:443',code:'GB',cityCode:'london'},rec={id:'REC/anycast/e:443',code:'REC',cityCode:'anycast'};
const servers=[de,de2,de3,gb,rec];
test('location lists migrate safely and reject malformed stored values',()=>{
 assert.deepEqual(locationPreferences({}),{favoriteLocations:[],recentLocations:[],preferredCountries:[]});
 assert.deepEqual(validate({...DEFAULTS,favoriteLocations:['DE/berlin','DE/berlin','invalid',null],preferredCountries:['DE','REC','GB']}).favoriteLocations,['DE/berlin']);
 assert.deepEqual(locationPreferences({preferredCountries:['DE','REC','GB','DE']}).preferredCountries,['DE','GB']);
 assert.equal(locationKey(rec),'');
});
test('favorite locations remain stable when individual endpoints rotate',()=>{
 let p=changeLocationPreferences({},servers,'favorite','DE/berlin');
 assert.deepEqual(p.favoriteLocations,['DE/berlin']);
 assert.equal(locationKey(de2),p.favoriteLocations[0]);
 p=changeLocationPreferences(p,[],'favorite','DE/berlin');assert.deepEqual(p.favoriteLocations,[]);
 assert.throws(()=>changeLocationPreferences({},servers,'favorite','DE/unknown'),/Unknown/);
});
test('recent list deduplicates and is bounded, excludes anycast, and can be cleared',()=>{
 let p={};
 for(let i=0;i<12;i++)p=recordLocation(p,{code:'DE',cityCode:'city'+i});
 assert.equal(p.recentLocations.length,8);assert.equal(p.recentLocations[0],'DE/city11');
 p=recordLocation(p,{code:'DE',cityCode:'city7'});assert.equal(p.recentLocations[0],'DE/city7');assert.equal(p.recentLocations.length,8);
 assert.deepEqual(recordLocation(p,rec),p);
 assert.deepEqual(changeLocationPreferences(p,servers,'clearRecent').recentLocations,[]);
});
test('recommended selection preserves existing anycast default and preferences never fall back outside allowed countries',()=>{
 assert.deepEqual(selectCandidates(servers,'REC'),[rec]);
 const p=changeLocationPreferences({},servers,'countries',['GB','GB']);
 assert.deepEqual(p.preferredCountries,['GB']);
 assert.deepEqual(selectCandidates(servers,'REC',{settings:p}),[gb]);
 assert.deepEqual(selectCandidates([de,rec],'REC',{settings:p}),[]);
 assert.throws(()=>changeLocationPreferences({},servers,'countries',['FR']),/Unknown/);
 assert.equal(expectedCountry(gb),'GB');assert.equal(expectedCountry(rec),null);
});
test('manual selection fails over only within the selected country and city, including a rotated endpoint',()=>{
 assert.deepEqual(selectCandidates(servers,de.id),[de,de2]);
 assert.deepEqual(selectCandidates([de2,de3,gb,rec],de.id),[de2]);
 assert.deepEqual(selectCandidates([de3,gb,rec],de.id),[]);
 assert.deepEqual(selectCandidates(servers,de.id,{settings:{preferredCountries:['GB']}}),[de,de2]);
});
test('automatic candidate order uses only recent verified compatible latency samples',()=>{
 const now=1000000,latencies={
  [de.id]:{ms:30,measuredAt:now-1000,kind:'real-delay',protocol:'h2'},
  [de2.id]:{ms:1,measuredAt:now-400000,kind:'real-delay',protocol:'h2'},
  [de3.id]:{ms:2,measuredAt:now-1000,kind:'real-delay',protocol:'h3'},
  [gb.id]:{ms:10,measuredAt:now-1000,kind:'real-delay',protocol:'h2'}
 };
 assert.deepEqual(selectCandidates(servers,'REC',{settings:{preferredCountries:['DE','GB'],transport:'h2'},latencies,now}),[gb,de,de2,de3]);
 assert.deepEqual(selectCandidates(servers,'REC',{settings:{preferredCountries:['DE','GB'],transport:'auto'},latencies,now}),[de3,gb,de,de2]);
});
