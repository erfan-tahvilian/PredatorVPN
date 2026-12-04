// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {normalizeHistory,periodSummary,addTraffic}=require('../src/ui/traffic-history.js');
const {TrafficLedger}=require('../src/lib/traffic.cjs');
const DAY=86400000,now=Date.parse('2026-12-03T00:00:00Z');
test('migration preserves historical totals without inventing daily history',()=>{
 const l=new TrafficLedger({totalUp:500,totalDown:1000,since:now-DAY},()=>{},()=>now);
 const s=l.snapshot();assert.equal(s.totalUp,500);assert.equal(s.totalDown,1000);assert.equal(s.historySince,now);
 assert.deepEqual(s.history,{});assert.equal(periodSummary(s.history,7,now).days.filter(d=>d.recorded).length,0);
});
test('daily counter deltas survive rollover and restart without double counting',()=>{
 let clock=now-1000,saved;const l=new TrafficLedger(null,s=>saved=structuredClone(s),()=>clock);
 l.begin();l.observe(10,20);l.observe(10,20);clock+=2000;l.observe(15,35);l.finish();
 assert.deepEqual(saved.history,{'2026-12-02':{up:10,down:20},'2026-12-03':{up:5,down:15}});
 const next=new TrafficLedger(saved,s=>saved=s,()=>clock);next.begin();next.observe(3,4);next.finish();
 assert.deepEqual(saved.history['2026-12-03'],{up:8,down:19});assert.equal(saved.totalUp,18);assert.equal(saved.totalDown,39);
});
test('90-day retention prunes invalid, expired and future dates',()=>{
 const days=normalizeHistory({'2026-09-04':{up:1,down:2},'2026-09-05':{up:3,down:4},'2026-12-03':{up:-1,down:NaN},'2026-12-04':{up:100,down:100},'2026-11-31':{up:5,down:5}},now);
 assert.deepEqual(days,{'2026-09-05':{up:3,down:4},'2026-12-03':{up:0,down:0}});
});
test('period summary distinguishes unrecorded days from a recorded zero',()=>{
 const days=addTraffic({},0,0,now),s=periodSummary(days,7,now);assert.equal(s.days.length,7);
 assert.equal(s.days[0].recorded,false);assert.equal(s.days[6].recorded,true);assert.equal(s.up,0);
 assert.equal(periodSummary(days,30,now).days.length,30);
});


test('live speed samples use counter deltas, not cumulative traffic or a bandwidth test',()=>{
 const {SpeedHistory}=require('../src/ui/traffic-history.js'),h=new SpeedHistory();
 const base={connection:'connected',startedAt:100,up:1000,down:2000};
 assert(h.observe(base,now));assert.equal(h.samples.length,0);
 assert.equal(h.observe({...base,up:1200},now+500),false);
 assert(h.observe({...base,up:1400,down:3000},now+2000));
 assert.deepEqual(h.samples,[{at:now+2000,up:200,down:500}]);
 assert(h.observe({...base,startedAt:200},now+3000));assert.equal(h.samples.length,0);
});
test('speed history is bounded and clears at disconnect or long sleep',()=>{
 const {SpeedHistory}=require('../src/ui/traffic-history.js'),h=new SpeedHistory();
 for(let i=0;i<100;i++)h.observe({connection:'connected',startedAt:100,up:i*100,down:i*100},now+i*1000);
 assert.equal(h.samples.length,60);
 h.observe({connection:'connected',startedAt:100,up:20000,down:20000},now+120000);assert.equal(h.samples.length,0);
 h.observe({connection:'connected',startedAt:100,up:20100,down:20200},now+121000);assert.equal(h.samples.length,1);
 h.observe({connection:'disconnected'},now+122000);assert.equal(h.samples.length,0);
});
