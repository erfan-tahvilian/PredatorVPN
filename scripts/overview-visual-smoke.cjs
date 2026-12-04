// SPDX-License-Identifier: GPL-3.0-or-later
// Local fixture only: check shared visual semantics without a live VPN.
const assert=require('node:assert/strict');
async function overviewVisuals(win){
 const result=await win.webContents.executeJavaScript('('+function(){
  const original=currentState,now=Date.now(),date=new Date(now).toISOString().slice(0,10);
  const logs=['info','warn','error'].map((level,i)=>({level,time:now+i,message:'Fixture '+level}));
  const sample={...original,logs,totalTraffic:{totalUp:1024,totalDown:4096,since:now,historySince:now,history:{[date]:{up:1024,down:4096}}}};
  const $=id=>document.getElementById(id);
  const style=e=>getComputedStyle(e);
  const rgb=color=>(color.match(/[\d.]+/g)||[]).slice(0,3).map(Number);
  const luminance=color=>rgb(color).reduce((sum,c,i)=>{const a=c/255;return sum+[.2126,.7152,.0722][i]*(a<=.04045?a/12.92:((a+.055)/1.055)**2.4)},0);
  const contrast=(a,b)=>{const x=luminance(a),y=luminance(b);return (Math.max(x,y)+.05)/(Math.min(x,y)+.05)};
  const records=[];
  try{
   navigate('home');render({...sample,connection:'disconnected'});
   const hero=document.querySelector('#home .connection-card'),history=$('usage-history'),orbital=hero.querySelector('.orbital'),nav=document.querySelector('.sidebar');
   const geometry={historyAfterDiagnostics:history.getBoundingClientRect().top>=$('recent-activity').getBoundingClientRect().bottom-1,heroBeforeHistory:hero.getBoundingClientRect().bottom<history.getBoundingClientRect().top,visible:!history.hidden};
   for(const theme of ['dark','light'])for(const accentColor of ['orange','gold','blue','teal','emerald','red','purple','pink','indigo','cyan']){
    const base={...sample,settings:{...sample.settings,theme,accentColor},connection:'disconnected'};
    render(base);
    const mode=$('mode-label'),before=style(history).borderTopColor;
    const ringColors=()=>[...orbital.querySelectorAll('.orbit')].map(e=>style(e).borderTopColor);
    const pointColors=()=>[...orbital.querySelectorAll('.orbit-point')].map(e=>style(e).backgroundColor);
    const beforeRings=ringColors(),beforePoints=pointColors();
    const modeContrast=contrast(style(mode).color,style(hero).backgroundColor);
    const rangeBorders=[];
    for(const period of [1,7,30]){
     const b=document.querySelector('[data-history-days="'+period+'"]');b.focus({preventScroll:true});b.click();
     rangeBorders.push({period,border:style(history).borderTopColor,selected:b.getAttribute('aria-pressed')});
    }
    const overviewColors=Object.fromEntries(logs.map(({level})=>[level,style($('recent-activity-list').querySelector('.recent-severity.'+level)).color]));
    renderLogs();
    const activityColors=Object.fromEntries(logs.map(({level})=>[level,style($('log-list').querySelector('.log-level.'+level)).color]));
    render({...base,connection:'connecting'});const connectingRings=ringColors();
    render({...base,connection:'connected',health:{state:'verified'}});const connectedRings=ringColors(),connectedPoints=pointColors(),connectedState=orbital.dataset.connection;
    render({...base,connection:'connected',health:{state:'degraded'}});const degradedState=orbital.dataset.connection,degradedSecureHidden=$('protocol-secure').hidden;
    for(const health of [undefined,{state:'unknown'},{state:'invalid'}]){render({...base,connection:'connected',health});if(orbital.dataset.connection!=='checking'||!$('protocol-secure').hidden||$('connect').classList.contains('connected'))throw Error('Unverified tunnel displayed as verified');}
    render(base);const restoredRings=ringColors(),restoredPoints=pointColors();
    records.push({theme,accentColor,modeContrast,before,rangeBorders,overviewColors,activityColors,beforeRings,beforePoints,connectingRings,connectedRings,connectedPoints,connectedState,degradedState,degradedSecureHidden,restoredRings,restoredPoints});
   }
   return {geometry,records};
  }finally{document.activeElement?.blur();document.querySelector('[data-history-days="7"]').click();render(original);navigate('home');}
 }.toString()+')()');
 assert(result.geometry.historyAfterDiagnostics&&result.geometry.heroBeforeHistory&&result.geometry.visible,JSON.stringify(result.geometry));
 for(const r of result.records){
  const key=r.theme+'/'+r.accentColor;
  assert(r.modeContrast>=4.5,'Readable mode badge: '+key+' contrast '+r.modeContrast);
  assert(r.rangeBorders.every(b=>b.border===r.before&&b.selected==='true'),'History card border changed: '+key);
  assert.deepEqual(r.overviewColors,r.activityColors,'Severity colors diverged: '+key);
  assert.equal(new Set(Object.values(r.activityColors)).size,3);
  assert.equal(r.connectedState,'connected');assert.equal(r.degradedState,'checking');assert(r.degradedSecureHidden);
  assert(r.connectedRings.every(c=>/^rgba?\(56, 203, 128,/.test(c)),'Rings not green: '+key+' '+r.connectedRings);
  assert(r.connectedPoints.every(c=>c==='rgb(56, 203, 128)'),'Orbit markers not green: '+key);
  assert.deepEqual(r.beforeRings,r.connectingRings,'Connecting should preserve accent: '+key);
  assert.deepEqual(r.beforeRings,r.restoredRings,'Disconnect restores accent: '+key);
  assert.deepEqual(r.beforePoints,r.restoredPoints);
 }
 console.log('PASS overview card order, neutral history border, mode contrast, matching log colors, green connected rings and restored accent across 20 theme palettes');
}
module.exports={overviewVisuals};
