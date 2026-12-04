// SPDX-License-Identifier: GPL-3.0-or-later
const {app,BrowserWindow}=require('electron');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {DEFAULTS}=require('../src/lib/settings.cjs');
const {overviewVisuals}=require('./overview-visual-smoke.cjs');
const root=path.resolve(__dirname,'..'),out=path.join(root,'test-results');
fs.mkdirSync(out,{recursive:true});
app.setPath('userData',path.join(out,'studio-layout-profile'));
app.setPath('sessionData',path.join(out,'studio-layout-profile'));
app.disableHardwareAcceleration();
app.on('window-all-closed',()=>{}); // Keep Electron alive between desktop and Android geometry windows.
const wait=ms=>new Promise(r=>setTimeout(r,ms));
async function inspect(win,expression){return win.webContents.executeJavaScript(expression);}

async function checkLocales(w,platform){
 const mobile=platform==='android';
 const sizes=mobile?[[320,568],[390,844],[768,900]]:[[1180,800],[1024,820],[800,650]];
 const pages=['home','locations','account','settings','logs'];
 await inspect(w,"window.__localeOriginal=currentState");
 for(const language of ['fa','ja','en']){
  for(const [width,height] of sizes){
   w.setSize(width,height);await wait(150);
   const payload={language,compactDesktop:!mobile&&width===800,platform};
   await inspect(w,"(()=>{const base=window.__localeOriginal;const p="+JSON.stringify(payload)+";render({...base,platform:p.platform,settings:{...base.settings,language:p.language,compactDesktop:p.compactDesktop,customDns:'1.1.1.1'},vpnSecurity:{alwaysOn:null,lockdown:null,compatible:false,managed:false}});})()");
   for(const page of pages){
    const value=await inspect(w,"(()=>{navigate("+JSON.stringify(page)+");const active=document.querySelector('.page.active'),side=document.querySelector('.sidebar').getBoundingClientRect(),work=document.querySelector('.workspace').getBoundingClientRect();const q=document.querySelector('#quick-settings').getBoundingClientRect(),account=document.querySelector('#account-shortcut').getBoundingClientRect(),header=document.querySelector('header').getBoundingClientRect();return {lang:document.documentElement.lang,dir:document.documentElement.dir,nav:document.querySelector('[data-page][aria-current=page]').textContent.trim(),heading:active.querySelector('h1').textContent.trim(),overflow:document.documentElement.scrollWidth-innerWidth,sideRight:Math.abs(side.right-document.documentElement.clientWidth)<2||Math.abs(side.right-innerWidth)<2,sideLeft:Math.abs(side.left)<2,workspace:work.width,geometry:{side:side.toJSON(),work:work.toJSON(),innerWidth,clientWidth:document.documentElement.clientWidth,clientLeft:document.documentElement.clientLeft},headerFit:q.left>=header.left-1&&q.right<=header.right+1&&account.left>=header.left-1&&account.right<=header.right+1,dnsDir:getComputedStyle(document.getElementById('customDns')).direction,protocol:document.getElementById('transport').value,signIn:document.getElementById('account-name').textContent,security:document.getElementById('vpn-routing-scope').textContent};})()");
    assert.equal(value.lang,language);assert.equal(value.dir,language==='fa'?'rtl':'ltr');assert(value.overflow<=2&&value.headerFit,'Locale layout '+platform+' '+language+' '+width+' '+page+' '+JSON.stringify(value));
    if(!mobile)assert(language==='fa'?value.sideRight:value.sideLeft,'Sidebar must mirror only for Persian: '+language+' '+width+' '+page+' '+JSON.stringify(value));
    assert.equal(value.dnsDir,'ltr');
    if(language==='fa'&&page==='home')assert.match(value.heading,/\u0646\u0645\u0627\u06cc/);
    if(language==='ja'&&page==='home')assert.match(value.heading,/\u6982\u8981/);
    if(language==='en'&&page==='home')assert.equal(value.heading,'Overview');
   }
   await inspect(w,"navigate('home')");
   if(language==='fa'&&width===(mobile?390:1180))fs.writeFileSync(path.join(out,'phase17-'+platform+'-fa.png'),(await w.webContents.capturePage()).toPNG());
   if(language==='ja'&&width===(mobile?390:1180))fs.writeFileSync(path.join(out,'phase17-'+platform+'-ja.png'),(await w.webContents.capturePage()).toPNG());
  }
 }
 const dynamic=await inspect(w,"(()=>{const original=window.__localeOriginal,raw='[HTTP/2] CONNECT 192.0.2.1:443 (status 502) -> retry';const s={...original,connection:'connected',health:{state:'degraded'},signedIn:false,logs:[{level:'warn',message:raw,time:new Date().toISOString()}],settings:{...original.settings,language:'fa',lanAccess:true}};render(s);const fa={status:document.getElementById('status-label').textContent,subtitle:document.getElementById('health-subtitle').textContent,raw:document.querySelector('#recent-activity-list .recent-row span:last-child')?.textContent,log:document.querySelector('#log-list .log-row span:last-child')?.textContent,body:document.body.classList.contains('light'),recentDir:getComputedStyle(document.querySelector('#recent-activity-list .diagnostic-message')).direction,logDir:getComputedStyle(document.querySelector('#log-list .diagnostic-message')).direction,logBidi:getComputedStyle(document.querySelector('#log-list .diagnostic-message')).unicodeBidi,timeDir:getComputedStyle(document.querySelector('#log-list .log-time')).direction};render({...s,settings:{...s.settings,language:'ja'}});const ja={status:document.getElementById('status-label').textContent,log:document.querySelector('#log-list .log-row span:last-child')?.textContent};render(original);delete window.__localeOriginal;navigate('home');return {fa,ja,raw};})()");
 assert.match(dynamic.fa.status,/\u0627\u062a\u0635\u0627\u0644/);assert.match(dynamic.ja.status,/\u63a5\u7d9a/);
 assert.equal(dynamic.fa.log,dynamic.raw);assert.equal(dynamic.fa.raw,dynamic.raw);assert.equal(dynamic.ja.log,dynamic.raw);
 assert.equal(dynamic.fa.recentDir,'ltr');assert.equal(dynamic.fa.logDir,'ltr');assert.equal(dynamic.fa.logBidi,'isolate');assert.equal(dynamic.fa.timeDir,'ltr');
 console.log('PASS '+platform+' 45 locale viewport/page combinations, locale roundtrip, mirrored sidebar, technical fields and raw diagnostics');
}



async function checkCountryLocale(w,platform){
 const mobile=platform==='android';
 w.setSize(mobile?390:1180,800);await wait(150);
 const result=await inspect(w,"("+String(async function(){
  const original=currentState,servers=[
   {id:'DE/berlin/fixture:443',code:'DE',country:'Germany',city:'Berlin',cityCode:'berlin',host:'fixture',port:443},
   {id:'US/newyork/fixture:443',code:'US',country:'United States',city:'New York',cityCode:'newyork',host:'fixture',port:443},
   {id:'AT/vienna/fixture:443',code:'AT',country:'Austria',city:'Vienna',cityCode:'vienna',host:'fixture',port:443}
  ];
  try{
   render({...original,servers,settings:{...original.settings,language:'fa',serverId:servers[0].id}});
   navigate('locations');await document.fonts.ready;
   const loaded=await document.fonts.load('600 13px Vazirmatn','\u0622\u0644\u0645\u0627\u0646');
   const labels=[...document.querySelectorAll('.server-choice')].map(e=>{
    const f=e.querySelector('.country-code').getBoundingClientRect(),t=e.querySelector('.server-location-copy').getBoundingClientRect(),p=e.querySelector('.latency').getBoundingClientRect();
    return {id:e.dataset.serverId,name:e.querySelector('strong').textContent,align:getComputedStyle(e.querySelector('strong')).textAlign,dir:getComputedStyle(e).direction,flagGap:f.left-t.right,pingGap:t.left-p.right,font:getComputedStyle(e).fontFamily};
   });
   const search=document.getElementById('server-search');
   search.value='\u0622\u0644\u0645\u0627\u0646';renderServers();
   const matches=[...document.querySelectorAll('.server-choice')].map(e=>e.dataset.serverId);
   search.value='Germany';renderServers();
   const englishMatches=[...document.querySelectorAll('.server-choice')].map(e=>e.dataset.serverId);
   search.value='';renderServers();
   document.getElementById('preferred-countries').click();
   const preferred=[...document.querySelectorAll('#preferred-country-list label')].map(e=>({code:e.querySelector('input').value,name:e.querySelector('span').textContent}));
   document.getElementById('preferred-countries-dialog').close();
   const selected=document.getElementById('selected-location').textContent;
   const font=loaded.some(f=>f.family==='Vazirmatn'&&f.status==='loaded');
   render({...original,servers,settings:{...original.settings,language:'en'}});
   const restored=[...document.querySelectorAll('.server-choice strong')].map(e=>e.textContent);
   const englishFont=getComputedStyle(document.body).fontFamily;
   return {labels,matches,englishMatches,preferred,selected,font,restored,englishFont};
  }finally{document.getElementById('server-search').value='';render(original);navigate('home');}
 })+")()");
 assert(result.font,JSON.stringify(result));
 assert.equal(result.labels.length,3);
 assert(result.labels.every(l=>l.align==='start'||l.align==='right'),JSON.stringify(result.labels));
 assert(result.labels.every(l=>l.dir==='rtl'&&l.flagGap>=8&&l.pingGap>=8&&l.font.includes('Vazirmatn')),JSON.stringify(result.labels));
 assert.equal(result.labels.find(l=>l.id.startsWith('DE/')).name,'\u0622\u0644\u0645\u0627\u0646');
 assert.equal(result.labels.find(l=>l.id.startsWith('AT/')).name,'\u0627\u062a\u0631\u06cc\u0634');
 assert.deepEqual(result.matches,['DE/berlin/fixture:443']);assert.deepEqual(result.englishMatches,result.matches);
 assert.equal(result.preferred.find(l=>l.code==='DE').name,'\u0622\u0644\u0645\u0627\u0646');
 assert(result.selected.includes('\u0622\u0644\u0645\u0627\u0646'));
 assert(result.restored.includes('Germany')&&!result.englishFont.includes('Vazirmatn'));
 console.log('PASS '+platform+' Persian variable font loaded, localized country labels, search, preferred countries, selected location, RTL spacing, original IDs and English roundtrip');
}


async function checkStablePower(w,platform){
 const result=await inspect(w,"("+String(function(){
  const original=currentState,states=[];
  try{
   navigate('home');
   const session=Date.now();
   for(const [connection,health,startedAt] of [['connecting','unknown',null],['connected','checking',session],['connected','verified',session],['connected','checking',session],['connected','verified',session],['connected','degraded',session],['connected','checking',session],['connected','verified',session],['connected','offline',session],['connected','checking',session],['connected','verified',session],['disconnected','unknown',null]]){
    render({...original,connection,health:{state:health,checkedAt:session},startedAt,busy:false});
    const power=document.getElementById('connect'),orbital=power.closest('.orbital');
    states.push({power:power.className,orbital:orbital.dataset.connection,background:getComputedStyle(power).backgroundImage,secure:!document.getElementById('protocol-secure').hidden,health:document.getElementById('connection-health').dataset.status});
   }
   return states;
  }finally{render(original);navigate('home');}
 })+")()");
 const expected=['connecting','checking','connected','connected','connected','checking','checking','connected','checking','checking','connected','disconnected'];
 assert.deepEqual(result.map(r=>r.orbital),expected);
 assert.deepEqual(result.map(r=>r.power),expected.map(x=>'power-button '+x));
 assert(result[2].background.includes('98, 230, 161')&&result[3].background===result[2].background);
 assert.equal(result[3].secure,false);assert.equal(result[3].health,'connecting');
 assert.equal(result[2].secure,true);
 for(const i of [1,5,6,8,9])assert(!result[i].secure);
 console.log('PASS '+platform+' stable connected power/orbital during recheck, warnings retained for loss and initial check');
}

async function checkPolish(w,platform){
 const mobile=platform==='android';
 await inspect(w,"window.__polishBase=currentState");
 let cases=0;
 for(const language of ['en','fa','ja']){
  for(const theme of ['dark','light']){
   for(const size of (mobile?[[320,568],[768,900]]:[[800,650],[1180,800]])){
    w.setSize(...size);await wait(80);
    const data={language,theme};
    await inspect(w,"render({...window.__polishBase,settings:{...window.__polishBase.settings,language:"+JSON.stringify(language)+",theme:"+JSON.stringify(theme)+"}})");await wait(100);
    const result=await inspect(w,"("+String(function(p){
     const base=window.__polishBase;
     render({...base,settings:{...base.settings,language:p.language,theme:p.theme},systemDark:p.theme==='dark'});
     for(const dialog of document.querySelectorAll('dialog[open]'))dialog.close();
     navigate('settings');
     const d=document.getElementById('connection-mode-dialog'),reports=[];
     for(const dialog of document.querySelectorAll('dialog')){
      if(dialog.id==='release-highlights')continue;
      dialog.showModal();
      const bounds=dialog.getBoundingClientRect(),style=getComputedStyle(dialog);
      reports.push({id:dialog.id,radius:parseFloat(style.borderTopLeftRadius),overflow:dialog.scrollWidth-dialog.clientWidth,inView:bounds.left>=-1&&bounds.right<=innerWidth+1&&bounds.top>=-1&&bounds.bottom<=innerHeight+1});
      dialog.close();
     }
     d.showModal();
     const rows=[...d.querySelectorAll('[data-connection-mode]')].map(e=>{
      const a=e.getBoundingClientRect(),b=e.querySelector('strong').getBoundingClientRect(),c=e.querySelector('small').getBoundingClientRect(),rtl=p.language==='fa';
      return {title:rtl?a.right-b.right:b.left-a.left,desc:rtl?a.right-c.right:c.left-a.left,fit:b.left>=a.left&&c.left>=a.left&&b.right<=a.right&&c.right<=a.right,align:getComputedStyle(e.querySelector('strong')).textAlign};
     });
     d.close();
     const ids=[...document.querySelectorAll('#settings .settings-sections>.settings-card')].map(e=>e.id);
     const rail=[...document.querySelectorAll('[data-settings-jump]')].map(e=>e.dataset.settingsJump);
     const about=document.getElementById('settings-license');
     const button=document.getElementById('open-vpn-settings'),note=document.querySelector('.vpn-security-note');
     const gap=note.getBoundingClientRect().top-button.getBoundingClientRect().bottom;
     const arrows=[];for(const pg of ['home','locations','account','settings','logs']){navigate(pg);for(const e of document.querySelectorAll('.directional-arrow'))if(e.getBoundingClientRect().width>0)arrows.push(getComputedStyle(e).transform);}navigate('settings');
     const selectors={home:'.connection-card,.network-card,.privacy-card,.destination-panel,.allowance-card,.metrics,.recent-activity,.usage-history',locations:'.recommended,.server-row',account:'.form-card,.account-story,.saved-account,.account-routing',settings:'.settings-sections>.settings-card',logs:'.log-list'};
     const gaps=[];
     for(const [page,selector] of Object.entries(selectors)){
      navigate(page);
      const cards=[...document.getElementById(page).querySelectorAll(selector)].filter(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0;});
      for(let i=0;i<cards.length;i++)for(let j=i+1;j<cards.length;j++){
       if(cards[i].contains(cards[j])||cards[j].contains(cards[i]))continue;
       const a=cards[i].getBoundingClientRect(),b=cards[j].getBoundingClientRect();
       const ox=Math.min(a.right,b.right)-Math.max(a.left,b.left),oy=Math.min(a.bottom,b.bottom)-Math.max(a.top,b.top);
       const gap=ox>2?Math.max(b.top-a.bottom,a.top-b.bottom):oy>2?Math.max(b.left-a.right,a.left-b.right):Infinity;
       if(Number.isFinite(gap))gaps.push({page,a:cards[i].id||cards[i].className,b:cards[j].id||cards[j].className,gap});
      }
     }
     navigate('settings');
     return {reports,rows,ids,rail,gaps,dir:document.documentElement.dir,about:!!about.querySelector('#check-updates')&&!!about.querySelector('#view-license'),quit:!!document.getElementById('quit-desktop'),gap,arrows,theme:document.body.classList.contains('light'),download:getComputedStyle(document.querySelector('svg:has(use[href="#glyph-download"])')).transform};
    })+")("+JSON.stringify(data)+")");
    assert(result.reports.length>=7,JSON.stringify(result));
    for(const d of result.reports)assert(d.radius>=17&&d.overflow<=2&&d.inView,platform+' '+language+' '+theme+' '+size+' '+JSON.stringify(d));
    for(const r of result.rows)assert(r.fit&&Math.abs(r.title-r.desc)<1&&Math.abs(r.title-result.rows[0].title)<1,JSON.stringify(result.rows));
    assert(result.ids.at(-1)==='settings-license'&&result.rail.at(-1)==='settings-license'&&result.about&&!result.quit,JSON.stringify(result.ids));
    if(mobile)assert(result.gap>=12,'Security note spacing: '+result.gap);
    assert(result.gaps.length>12&&result.gaps.every(g=>g.gap>=(g.page==='settings'?12:9.5)),JSON.stringify(result.gaps.filter(g=>g.gap<(g.page==='settings'?12:9.5))));
    assert.equal(result.dir,language==='fa'?'rtl':'ltr');
    assert(result.arrows.length>=3&&result.arrows.every(v=>language==='fa'?v==='matrix(-1, 0, 0, 1, 0, 0)':v==='none'),JSON.stringify({platform,language,arrows:result.arrows}));
    assert.equal(result.download,'none');assert.equal(result.theme,theme==='light');
    cases++;
    if(theme==='dark'&&size[0]===(mobile?320:1180)){
      await inspect(w,"document.getElementById('connection-mode-dialog').showModal()");
      fs.writeFileSync(path.join(out,'phase26-'+platform+'-'+language+'-mode.png'),(await w.webContents.capturePage()).toPNG());
      await inspect(w,"document.getElementById('connection-mode-dialog').close()");
    }
   }
  }
 }
 await inspect(w,"render(window.__polishBase);delete window.__polishBase;navigate('home')");
 console.log('PASS '+platform+' '+cases+' popup/theme/locale/viewport cases, alignment, RTL arrows and Settings order');
}

async function desktop(){
 const errors=[],w=new BrowserWindow({width:1459,height:942,show:false,webPreferences:{preload:path.join(__dirname,'smoke-preload.cjs'),contextIsolation:true,sandbox:false,nodeIntegration:false}});
 w.webContents.on('console-message',event=>{if(event.level==='error')errors.push(event.message);});
 try{
  await w.loadFile(path.join(root,'src/ui/index.html'));await wait(300);
  await overviewVisuals(w);
  const hierarchy=await inspect(w,"(()=>{const h=document.querySelector('#home'),c=h.querySelector('.connection-card'),choice=h.querySelector('.server-selector'),dest=h.querySelector('.destination-grid'),ins=h.querySelector('.insights-grid');const d=[...dest.children].map(e=>e.getBoundingClientRect()),i=[...ins.children].map(e=>e.getBoundingClientRect());return {inside:!c.contains(choice),dest:dest.children.length,ins:ins.children.length,distance:d[1].left-d[0].right,insightGap:i[1].left-i[0].right,overflow:document.documentElement.scrollWidth>innerWidth+2}})()");
  const disabledCursorStates=await inspect(w,`(()=>{
    const variants=['','primary','secondary','icon-button','power-button'],out=[];
    const node=document.createElement('div');node.style.cssText='position:absolute;left:-10000px;top:0';
    document.body.append(node);
    const originalLight=document.body.classList.contains('light'),originalAccent=document.body.dataset.accent;
    try{
      for(const theme of ['dark','light'])for(const accent of ['orange','gold','blue','teal','emerald','red','purple','pink','indigo','cyan']){
        document.body.classList.toggle('light',theme==='light');document.body.dataset.accent=accent;
        for(const variant of variants){
          const button=document.createElement('button');button.className=variant;
          button.disabled=true;button.textContent='Disabled sample';node.append(button);
          out.push({theme,accent,variant,kind:'disabled',cursor:getComputedStyle(button).cursor});
          button.disabled=false;
          out.push({theme,accent,variant,kind:'enabled',cursor:getComputedStyle(button).cursor});
          button.setAttribute('aria-disabled','true');
          out.push({theme,accent,variant,kind:'aria-disabled',cursor:getComputedStyle(button).cursor});
          button.remove();
        }
        const toggle=document.createElement('input');toggle.type='checkbox';toggle.className='switch';toggle.disabled=true;node.append(toggle);
        out.push({theme,accent,variant:'switch',kind:'disabled',cursor:getComputedStyle(toggle).cursor});toggle.remove();
      }
    }finally{
      document.body.classList.toggle('light',originalLight);if(originalAccent===undefined)delete document.body.dataset.accent;else document.body.dataset.accent=originalAccent;
      node.remove();
    }
    return out;
  })()`);
  for(const entry of disabledCursorStates)assert.equal(entry.cursor,entry.kind==='enabled'?'pointer':'default',
    'Disabled controls use ordinary cursor across desktop themes and accents: '+JSON.stringify(entry));
  console.log('PASS disabled buttons, ARIA-disabled actions and switches: normal cursor in all desktop themes and accents');
  assert(hierarchy.inside,'Server selector must live in a separate destination module');
  assert.equal(hierarchy.dest,2);assert.equal(hierarchy.ins,2);
  assert(hierarchy.distance>=11,'Desktop destination panels need distinct gutters');
  assert(hierarchy.insightGap>=11,'Desktop insight modules need distinct gutters');
  assert(!hierarchy.overflow,'Desktop must not overflow viewport horizontally');
  fs.writeFileSync(path.join(out,'studio-overview-dark.png'),(await w.webContents.capturePage()).toPNG());
  await inspect(w,"document.querySelector('[data-page=settings]').click()");
  await wait(150);
  const checks=await inspect(w,"(()=>{const s=document.querySelector('#settings'),layout=s.querySelector('.settings-layout'),nav=s.querySelector('.settings-section-nav'),cards=[...s.querySelectorAll('.settings-sections>.settings-card')],swatches=[...s.querySelectorAll('.accent-choice')],rs=swatches.map(e=>e.getBoundingClientRect()),box=swatches[0].parentElement.getBoundingClientRect(),toggle=s.querySelector('#proxyOnly'),rect=toggle.getBoundingClientRect();return {layout:getComputedStyle(layout).display,navWidth:nav.getBoundingClientRect().width,cards:cards.length,swatches:swatches.length,overflow:rs.some(r=>r.left<box.left-1||r.right>box.right+1),gap:rs[1].left-rs[0].right,switchWidth:rect.width,switchHeight:rect.height,navItems:nav.querySelectorAll('[data-settings-jump]').length}})()");
  assert.equal(checks.layout,'grid');assert(checks.navWidth>=130);assert(checks.cards>=6,'All live preference cards must remain available');
  assert.equal(checks.swatches,10);assert(!checks.overflow);assert(checks.gap>=9,'Accent cards must have visible gap');
  assert(checks.switchWidth>=46&&checks.switchHeight>=26,'Native switch geometry must remain stable');
  assert.equal(checks.navItems,10,'General, backup and security sections are present');
  assert(await inspect(w,"!document.getElementById('settings-security').hidden&&!document.getElementById('security-settings-jump').hidden&&!document.getElementById('desktop-vpn-security').hidden&&document.getElementById('desktop-guard-state').textContent==='Desktop kill switch is not active.'&&!!document.getElementById('settings-connection').querySelector('#vpn-routing-scope')"));
  assert(await inspect(w,"!!document.querySelector('[data-settings-jump=settings-general]')&&!!document.getElementById('settings-general')"));
  fs.writeFileSync(path.join(out,'studio-settings-dark.png'),(await w.webContents.capturePage()).toPNG());
  await inspect(w,"document.querySelector('[data-accent=gold]').click()");
  await wait(75);
  const gold=await inspect(w,"(()=>{const b=document.body,s=document.querySelector('#connect'),sw=document.querySelector('#proxyOnly');return {accent:b.dataset.accent,power:getComputedStyle(s).borderTopColor,root:getComputedStyle(b).getPropertyValue('--accent').trim(),checked:getComputedStyle(sw).width}})()");
  assert.equal(gold.accent,'gold');assert(gold.root.startsWith('#'));assert(gold.power);
  await inspect(w,"document.body.classList.add('light');document.querySelector('#proxyOnly').checked=true");await wait(100);
  const checkedVisual=await inspect(w,"(()=>{const b=document.body;const swatches=document.querySelector('.accent-options');const selector=document.querySelector('#settings .accent-setting .select-control');const emblem=document.querySelector('.connection-health .health-emblem');document.getElementById('connection-health').dataset.status='connected';const connected=getComputedStyle(emblem).backgroundColor;document.querySelector('#connect').classList.add('connecting');const animation=getComputedStyle(document.querySelector('#connect')).animationName;const power=getComputedStyle(document.querySelector('#connect')).borderTopColor;const transfer=document.querySelector('#total-traffic-card use').getAttribute('href');const gap=swatches.getBoundingClientRect().top-selector.getBoundingClientRect().bottom;const label=getComputedStyle(document.querySelector('.accent-choice small')).color;const knob=getComputedStyle(document.querySelector('#proxyOnly'),'::after').backgroundColor;const primary=getComputedStyle(document.querySelector('#login-button')).color;return {connected,animation,power,transfer,gap,label,knob,primary,reducedMotion:matchMedia('(prefers-reduced-motion: reduce)').matches}})()");
  assert.match(checkedVisual.connected,/45, 184, 113|33, 138, 96/,'Connected status emblem must use semantic green');
  assert.equal(checkedVisual.transfer,'#glyph-transfer','Total transferred must use up/down arrows');
  assert(checkedVisual.gap>=10,'Color selector and swatches must have at least a full-card gap');
  if(checkedVisual.reducedMotion)assert.equal(checkedVisual.animation,'none','Reduced-motion preference must disable the connecting pulse');
  else assert.match(checkedVisual.animation,/pulse/,'Connecting state uses accent-variable pulse animation');
  assert.equal(checkedVisual.knob,'rgb(255, 255, 255)','Light theme switch knob must be white');
  assert.equal(checkedVisual.primary,'rgb(255, 255, 255)','Light theme filled buttons must be legible');
  assert.equal(checkedVisual.label,'rgb(38, 51, 71)','Light theme swatch labels must use readable neutral text');
  await inspect(w,"document.body.classList.remove('light');document.querySelector('#proxyOnly').checked=false");
  await w.setSize(1024,820);await wait(125);
  const compact=await inspect(w,"(()=>{const b=document.querySelector('.settings-sections').getBoundingClientRect(),items=[...document.querySelectorAll('#settings .accent-choice')].map(e=>e.getBoundingClientRect());return {overflow:items.some(r=>r.right>b.right+2||r.left<b.left-2),gap:items[1].left-items[0].right,all:items.length}})()");
  assert(!compact.overflow,'Compact settings must keep all color tiles in bounds');
  assert(compact.gap>=8,'Compact settings accent gaps must remain visible');
  await inspect(w,"document.querySelector('[data-page=home]').click()");
  const pingStates=await inspect(w,`(()=>{
    const source=currentState,selected=source.servers[0];
    if(!selected)throw Error('Latency fixture requires location');
    const values=[75,149,150,240,349,350,480];const records=[];
    for(const theme of ['dark','light'])for(const accentColor of ['orange','gold','blue','teal','emerald','red','purple','pink','indigo','cyan'])
      for(const ms of values){
        render({...source,settings:{...source.settings,theme,accentColor,serverId:selected.id},
          latencies:{[selected.id]:{ms,measuredAt:Date.now()}}});
        const badge=document.querySelector('#selected-latency');
        const ping=document.querySelector('#ping-selected');
        const loc=document.querySelector('#choose-location');
        const rect=badge.getBoundingClientRect(),icon=ping.getBoundingClientRect();
        const css=getComputedStyle(badge);
        records.push({theme,accentColor,ms,text:badge.textContent,color:css.color,
          background:css.backgroundColor,border:css.borderColor,display:css.display,
          visible:rect.width>=40&&rect.height>=12,overlap:rect.right>icon.left+1,
          className:badge.className,home:getComputedStyle(document.querySelector('#home')).display});
      }
    render(source);return records;
  })()`);
  assert.equal(pingStates.length,140);
  for(const p of pingStates){
    assert.equal(p.text,p.ms+' ms','Overview must display selected-location latency');
    assert.notEqual(p.display,'none','Compact desktop overview must show latency');
    assert(p.visible&&!p.overlap,'Latency label and ping control must fit without overlap');
    assert(p.className.includes(p.ms<150?'fast':p.ms<350?'moderate':'slow'));
    assert.notEqual(p.home,'none');
  }
  const expected={
    dark:{fast:['rgb(34, 197, 94)','rgb(16, 36, 23)'],moderate:['rgb(234, 179, 8)','rgb(42, 37, 16)'],slow:['rgb(239, 68, 68)','rgb(43, 20, 20)']},
    light:{fast:['rgb(23, 106, 67)','rgb(232, 247, 238)'],moderate:['rgb(133, 85, 12)','rgb(255, 245, 223)'],slow:['rgb(180, 54, 56)','rgb(255, 240, 240)']},
  };
  for(const theme of ['dark','light'])for(const ms of [75,149,150,240,349,350,480]){
    const group=pingStates.filter(p=>p.theme===theme&&p.ms===ms);
    assert.equal(new Set(group.map(p=>p.color+'|'+p.background)).size,1,
      'Each ping bucket must be independent of the accent within a theme');
    const tier=ms<150?'fast':ms<350?'moderate':'slow';
    assert.deepEqual([group[0].color,group[0].background],expected[theme][tier],
      'Latency badge must use theme-specific readable semantic colors');
  }
  console.log('PASS latency badges: semantic green/amber/red, distinct accessible dark/light backgrounds across 10 accents');
  // Quick settings is tested through the same shared renderer as the desktop.
  await inspect(w,"document.getElementById('quick-settings').click();new Promise(r=>setTimeout(r,80))");
  assert(await inspect(w,"document.getElementById('quick-settings-dialog').open"));
  await inspect(w,"document.getElementById('quick-transport').value='h3';document.getElementById('quick-transport').dispatchEvent(new Event('change'));new Promise(r=>setTimeout(r,80))");
  assert(await inspect(w,"currentState.settings.transport==='h3'&&document.getElementById('transport').value==='h3'"));
  await inspect(w,"document.getElementById('quick-theme').value='light';document.getElementById('quick-theme').dispatchEvent(new Event('change'));new Promise(r=>setTimeout(r,80))");
  assert(await inspect(w,"currentState.settings.theme==='light'&&document.body.classList.contains('light')"));
  const locked=await inspect(w,"(()=>{const original=currentState;render({...original,connection:'connected'});const locked=document.getElementById('quick-transport').disabled&&document.getElementById('quick-mode').disabled&&!document.getElementById('quick-theme').disabled;render(original);return locked;})()");
  assert(locked);
  await inspect(w,"document.getElementById('quick-close').click();document.getElementById('quick-settings').click();new Promise(r=>setTimeout(r,80))");
  await inspect(w,"document.getElementById('quick-theme').value='dark';document.getElementById('quick-theme').dispatchEvent(new Event('change'));new Promise(r=>setTimeout(r,80))");
  await inspect(w,"document.getElementById('quick-transport').value='auto';document.getElementById('quick-transport').dispatchEvent(new Event('change'));new Promise(r=>setTimeout(r,80))");
  await inspect(w,"document.getElementById('quick-full').click()");
  assert(await inspect(w,"document.querySelector('[data-page=settings]').getAttribute('aria-current')==='page'&&!document.getElementById('quick-settings-dialog').open"));
  await inspect(w,"navigate('home');window.__compactTest=currentState;render({...currentState,settings:{...currentState.settings,compactDesktop:true}})");
  for(const size of [[720,560],[800,650],[960,700]]){
   w.setSize(...size);await wait(100);
   for(const page of ['home','locations','account','settings','logs']){
    const result=await inspect(w,"(()=>{navigate("+JSON.stringify(page)+");const p=document.querySelector('#connect').getBoundingClientRect();return {width:innerWidth,overflow:document.documentElement.scrollWidth-innerWidth,primary:page!=='home'||(p.width>50&&p.top>=document.querySelector('header').getBoundingClientRect().bottom&&p.bottom<innerHeight),active:document.querySelectorAll('[data-page][aria-current=page]').length};})()");
    assert(result.overflow<=2&&result.primary&&result.active===1,'Compact layout '+size+' '+page+' '+JSON.stringify(result));
   }
  }
  await inspect(w,"render(window.__compactTest);delete window.__compactTest;navigate('home')");
  console.log('PASS Quick settings protocol/theme, active-state gating, navigation and compact desktop layouts across 15 view/page combinations');
  await checkLocales(w,'win32');
  await checkPolish(w,'win32');
  await checkStablePower(w,'win32');
  await checkCountryLocale(w,'win32');
  assert.deepEqual(errors,[],'Renderer must not emit console errors');
  console.log('PASS desktop studio layout: structural modules, gutters, settings navigation, palette, switches and 1024px responsive state');
 }finally{w.destroy();}
}
async function mobile(){
 const errors=[],w=new BrowserWindow({width:390,height:844,show:false,webPreferences:{preload:path.join(__dirname,'mobile-layout-preload.cjs'),contextIsolation:true,sandbox:false,nodeIntegration:false}});
 w.webContents.on('console-message',event=>{if(event.level==='error')errors.push(event.message);});
 try{
  await w.loadFile(path.join(root,'android/app/src/main/assets/src/ui/index.html'));await wait(200);
  const state={version:'2.0.0',platform:'android',latencies:{},pinging:false,pingingIds:[],activeServer:null,settings:structuredClone(DEFAULTS),signedIn:false,email:'',servers:[],logs:[],connection:'disconnected',startedAt:null,exit:null,quota:null,lastError:null,up:0,down:0,systemDark:true,busy:false};
  await inspect(w,'window.fox.receive('+JSON.stringify(state)+')');await wait(150);
  await overviewVisuals(w);
  const security=await inspect(w,"(()=>{const original=currentState;const $=id=>document.getElementById(id);render({...original,vpnSecurity:{alwaysOn:null,lockdown:null,compatible:false,managed:false}});const unknown=$('vpn-security-state').textContent;const androidVisible=!$('android-vpn-security').hidden&&!$('settings-security').hidden&&!$('security-settings-jump').hidden;const incompatible=$('vpn-security-compatibility').textContent;render({...original,vpnSecurity:{alwaysOn:true,lockdown:false,compatible:true,managed:true}});const managed=$('vpn-security-state').textContent,backupDisabled=$('export-backup').disabled;render({...original,settings:{...original.settings,proxyOnly:false,lanAccess:true,splitTunnelingEnabled:true,splitMode:'include',doh:'off',customDns:''}});const scope=$('vpn-routing-scope').textContent;render({...original,settings:{...original.settings,proxyOnly:true}});const proxyScope=$('vpn-routing-scope').textContent;render(original);return {unknown,androidVisible,incompatible,managed,backupDisabled,scope,proxyScope};})()");
  assert(security.androidVisible);assert.match(security.unknown,/Check Android settings/);assert.match(security.incompatible,/not compatible/);assert.match(security.managed,/Always-on VPN: On.*Block connections without VPN: Off/);assert(security.backupDisabled);assert.match(security.scope,/LAN traffic can bypass/);assert.match(security.scope,/Only selected applications/);assert.match(security.scope,/Network DNS uses the regular connection/);assert.match(security.proxyScope,/Proxy-only/);
  console.log('PASS Android OS VPN security status, compatibility and backup gating');
  const result=await inspect(w,"(()=>{const home=document.querySelector('#home'),hero=home.querySelector('.connection-card'),dest=home.querySelector('.destination-grid'),selected=home.querySelector('.selected-panel'),recommended=home.querySelector('.recommended-panel'),nav=document.querySelector('.sidebar'),btn=document.getElementById('connect').getBoundingClientRect(),row=selected.querySelector('.server-selector').getBoundingClientRect(),flag=selected.querySelector('.location-symbol').getBoundingClientRect(),ping=selected.querySelector('#ping-selected').getBoundingClientRect(),latency=selected.querySelector('#selected-latency').getBoundingClientRect();return {insideHero:hero.contains(selected),afterOrbital:selected.previousElementSibling?.classList.contains('orbital'),remainingDest:dest.querySelectorAll('.destination-panel').length,grid:getComputedStyle(dest).display,stackGap:recommended.getBoundingClientRect().top-hero.getBoundingClientRect().bottom,oneRow:Math.abs((flag.top+flag.bottom)/2-(ping.top+ping.bottom)/2)<12&&Math.abs((latency.top+latency.bottom)/2-(ping.top+ping.bottom)/2)<12,controlsFit:ping.right<=row.right+1,overflow:document.documentElement.scrollWidth-innerWidth,navBottom:Math.round(nav.getBoundingClientRect().bottom-innerHeight),powerSize:btn.width,quickTileSetting:!!document.querySelector('#quick-tile-setting')}})()");
  assert(result.insideHero,'Selected location must be inside the Connect card');
  assert(result.afterOrbital,'Selected location should follow the power button immediately');
  assert.equal(result.remainingDest,1);assert.equal(result.grid,'contents');assert(result.stackGap>=8);
  assert(result.oneRow&&result.controlsFit,'Selected location and Ping must fit on one row');
  assert(result.overflow<=2,'Mobile document may not overflow horizontally');
  assert(Math.abs(result.navBottom)<3,'Mobile navigation stays docked');
  assert(result.powerSize>=85,'Mobile connect tap target is usable');
  assert(!result.quickTileSetting);
  fs.writeFileSync(path.join(out,'studio-mobile-overview.png'),(await w.webContents.capturePage()).toPNG());
  await inspect(w,"document.querySelector('[data-page=settings]').click()");await wait(80);
  const settings=await inspect(w,"(()=>{const nav=document.querySelector('#settings .settings-section-nav'),section=document.querySelector('#settings .settings-sections'),tiles=[...document.querySelectorAll('#settings .accent-choice')].map(e=>e.getBoundingClientRect()),r=section.getBoundingClientRect(),sw=document.querySelector('#proxyOnly').getBoundingClientRect();return {hidden:getComputedStyle(nav).display==='none',cards:section.querySelectorAll('.settings-card').length,overflow:tiles.some(t=>t.left<r.left-2||t.right>r.right+2),gap:tiles[1].left-tiles[0].right,switchW:sw.width}})()");
  assert(settings.hidden);assert(settings.cards>=6);assert(!settings.overflow);assert(settings.gap>=6);assert(settings.switchW>=46);
  fs.writeFileSync(path.join(out,'studio-mobile-settings.png'),(await w.webContents.capturePage()).toPNG());
  await checkLocales(w,'android');
  await checkPolish(w,'android');
  await checkStablePower(w,'android');
  await checkCountryLocale(w,'android');
  w.setSize(1280,720);await wait(150);
  await inspect(w,"navigate('home');document.getElementById('connect').focus();window.predatorDpad.enable()");await wait(250);
  const focus=await inspect(w,"(()=>{const active=document.activeElement;const outline=getComputedStyle(active).outlineWidth;const evt=new KeyboardEvent('keydown',{key:'ArrowDown',bubbles:true,cancelable:true});active.dispatchEvent(evt);return {initial:active.id,next:document.activeElement.id,changed:document.activeElement!==active,handled:evt.defaultPrevented,outline,tv:document.body.classList.contains('tv-mode'),overflow:document.documentElement.scrollWidth-innerWidth};})()");
  assert(focus.tv&&focus.initial==='connect'&&focus.changed&&focus.handled&&parseInt(focus.outline)>=3&&focus.overflow<=2,JSON.stringify(focus));
  const modal=await inspect(w,"(()=>{const d=document.getElementById('quick-settings-dialog');d.showModal();document.getElementById('quick-close').focus();const evt=new KeyboardEvent('keydown',{key:'ArrowLeft',bubbles:true,cancelable:true});document.activeElement.dispatchEvent(evt);const kept=d.contains(document.activeElement);d.close();return kept;})()");
  assert(modal,'D-pad focus stays in the active dialog');
  const input=await inspect(w,"(()=>{navigate('settings');const field=document.getElementById('settings-search');field.focus();const evt=new KeyboardEvent('keydown',{key:'ArrowLeft',bubbles:true,cancelable:true});field.dispatchEvent(evt);const kept=document.activeElement===field&&!evt.defaultPrevented;navigate('home');return kept;})()");
  assert(input,'Text field cursor keys remain native');
  const tvPages=await inspect(w,"(()=>{const out=[];for(const p of ['home','locations','account','settings','logs']){navigate(p);out.push({page:p,overflow:document.documentElement.scrollWidth-innerWidth})}navigate('home');return out;})()");
  assert(tvPages.every(p=>p.overflow<=2),JSON.stringify(tvPages));
  fs.writeFileSync(path.join(out,'phase19-tv-overview.png'),(await w.webContents.capturePage()).toPNG());
  console.log('PASS TV mode directional focus, modal containment, native text editing and five landscape pages');

  assert.deepEqual(errors,[],'Mobile renderer must not emit errors');
  console.log('PASS mobile-first layout: bottom navigation, destination stack, no overflow, responsive palette, toggle geometry');
 }finally{w.destroy();}
}
app.whenReady().then(async()=>{
 try{await mobile();await desktop();fs.writeFileSync(path.join(out,'studio-layout-status.txt'),'PASS: desktop/mobile structural visual checks');app.exit(0);}
 catch(e){console.error(e);fs.writeFileSync(path.join(out,'studio-layout-status.txt'),'FAIL: '+e.stack);app.exit(1);}
});
