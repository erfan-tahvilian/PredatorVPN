// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
(() => {
 const messages=window.predatorMessages;
 const supported=['en','fa','ja'];
 let locale='en';
 const records=[];
 const seen=new WeakSet(),attrs=new WeakMap();
 const own=(object,key)=>Object.prototype.hasOwnProperty.call(object,key);
 function t(key,values={}){
  const source=String(key),entry=own(messages,source)?messages[source]:null;
  const text=locale==='en'?source:entry?.[locale]||source;
  return text.replace(/\{([a-zA-Z]+)\}/g,(match,name)=>own(values,name)?String(values[name]):match);
 }
 function capture(root=document.body){
  const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);
  for(let n=walker.nextNode();n;n=walker.nextNode()){
   if(seen.has(n)||n.parentElement?.closest('script,style,[data-no-translate]'))continue;
   seen.add(n);
   const original=n.nodeValue,source=original.trim();
   if(own(messages,source)){records.push({n,source,original,last:original});}
  }
  for(const n of root.querySelectorAll('[title],[aria-label],[placeholder],[alt]')){
   if(n.closest('[data-no-translate]'))continue;
   let set=attrs.get(n);if(!set){set=new Set();attrs.set(n,set);}
   for(const name of ['title','aria-label','placeholder','alt']){
    if(set.has(name)||!n.hasAttribute(name))continue;set.add(name);
    const original=n.getAttribute(name),source=original.trim();
    if(own(messages,source))records.push({n,name,source,original,last:original});
   }
  }
 }
 function apply(){
  for(const record of records){
   if(!record.n.isConnected)continue;
   const value=record.name?record.n.getAttribute(record.name):record.n.nodeValue;
   // Do not overwrite text subsequently rendered from live state or user data.
   if(value!==record.last&&value!==record.original)continue;
   const next=record.original.replace(record.source,()=>t(record.source));
   if(record.name)record.n.setAttribute(record.name,next);else record.n.nodeValue=next;
   record.last=next;
  }
 }
 function setLocale(value){
  const next=supported.includes(value)?value:'en',changed=next!==locale;
  locale=next;document.documentElement.lang=locale;document.documentElement.dir=locale==='fa'?'rtl':'ltr';
  if(changed)apply();
  return changed;
 }
 window.predatorI18n={t,capture,apply,setLocale,get locale(){return locale;}};
 capture();
})();
function tr(key,values){return window.predatorI18n.t(key,values);}
