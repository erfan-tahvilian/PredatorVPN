// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
(function(root,factory){
 const api=factory();if(typeof module==='object'&&module.exports)module.exports=api;
 else root.predatorDpad=api;
})(typeof window==='undefined'?globalThis:window,()=>{
 const directions={ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowUp:[0,-1],ArrowDown:[0,1]};
 function nextIndex(rects,index,key){
  const vector=directions[key],from=rects[index];if(!vector||!from)return -1;
  const [dx,dy]=vector,cx=(from.left+from.right)/2,cy=(from.top+from.bottom)/2;
  let best=-1,bestScore=Infinity;
  for(let i=0;i<rects.length;i++){
   if(i===index)continue;
   const r=rects[i],x=(r.left+r.right)/2-cx,y=(r.top+r.bottom)/2-cy,forward=x*dx+y*dy,side=Math.abs(x*dy-y*dx);
   if(forward<=1)continue;
   const aligned=dx?r.bottom>from.top&&r.top<from.bottom:r.right>from.left&&r.left<from.right;
   const score=forward+side*(aligned?1.1:2.5)+(aligned?0:60);
   if(score<bestScore){bestScore=score;best=i;}
  }
  return best;
 }
 let enabled=false,lastFocus=null;
 function visible(element){
  return !element.disabled&&element.getAttribute('aria-disabled')!=='true'&&
   !element.closest('[hidden],[inert],[aria-hidden=true]')&&element.tabIndex>=0&&
   element.getClientRects().length>0&&getComputedStyle(element).visibility==='visible';
 }
 function controls(){
  const modal=[...document.querySelectorAll('dialog[open]')].at(-1);
  return [...(modal||document).querySelectorAll('button,a[href],input,textarea,select,[tabindex]')].filter(visible);
 }
 function mark(element){if(lastFocus&&lastFocus!==element)lastFocus.removeAttribute("data-dpad-focused");lastFocus=element;element?.setAttribute("data-dpad-focused","");}
 function focus(element){
  if(!element)return;
  element.focus({preventScroll:true});if(document.activeElement===element)mark(element);
  element.scrollIntoView({block:'nearest',inline:'nearest',behavior:'auto'});
 }
 function initial(){
  const list=controls();
  return list.find(e=>e.id==='connect'&&e.closest('.page.active'))||
   list.find(e=>e.matches('.page.active button,.page.active input'))||list[0];
 }
 function enable(){
  if(enabled)return;enabled=true;document.body.classList.add('tv-mode');
  document.addEventListener('focusin',event=>mark(event.target));
  document.addEventListener('focusout',event=>event.target.removeAttribute('data-dpad-focused'));
  document.addEventListener('keydown',event=>{
   if(event.defaultPrevented||event.isComposing||event.altKey||event.ctrlKey||event.metaKey||!directions[event.key])return;
   const active=document.activeElement;
   // Preserve cursor movement and native input editing; Back/Tab exits text fields.
   if(active?.matches('input:not([type=checkbox]):not([type=radio]),textarea,[contenteditable=true],select'))return;
   const list=controls();if(!list.length)return;
   const index=list.indexOf(active);
   if(index<0){event.preventDefault();focus(initial());return;}
   const next=nextIndex(list.map(e=>e.getBoundingClientRect()),index,event.key);
   event.preventDefault();
   if(next>=0)focus(list[next]);
  });
  // Renderer updates can replace location/account rows; recover focus only
  // if the previously focused element was removed, not while typing.
  const observer=new MutationObserver(()=>{
   if(lastFocus&&!lastFocus.isConnected&&document.activeElement===document.body){lastFocus=null;focus(initial());}
  });
  observer.observe(document.body,{subtree:true,childList:true});
  if(document.activeElement===document.body)focus(initial());else mark(document.activeElement);
 }
 return {nextIndex,enable};
});
