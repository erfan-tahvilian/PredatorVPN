// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const {nextIndex}=require('../src/ui/dpad.js');
const rect=(x,y,w=40,h=40)=>({left:x,right:x+w,top:y,bottom:y+h});
test('D-pad picks aligned visible geometry in physical directions',()=>{
 const r=[rect(0,0),rect(70,0),rect(0,70),rect(70,70),rect(18,50)];
 assert.equal(nextIndex(r,0,'ArrowRight'),1);
 assert.equal(nextIndex(r,0,'ArrowDown'),4);
 assert.equal(nextIndex(r,3,'ArrowLeft'),2);
 assert.equal(nextIndex(r,3,'ArrowUp'),1);
});
test('D-pad never wraps or chooses opposite direction at an edge',()=>{
 const r=[rect(0,0),rect(100,0)];
 assert.equal(nextIndex(r,0,'ArrowLeft'),-1);assert.equal(nextIndex(r,1,'ArrowRight'),-1);
 assert.equal(nextIndex(r,0,'ArrowUp'),-1);assert.equal(nextIndex(r,-1,'ArrowDown'),-1);
});
