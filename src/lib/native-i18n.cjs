// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const messages=require('./native-messages.json');
function nativeText(language,key,values={}){
 const entry=Object.prototype.hasOwnProperty.call(messages,key)?messages[key]:null;
 const text=language==='fa'||language==='ja'?entry?.[language]||key:key;
 return text.replace(/\{([a-zA-Z]+)\}/g,(match,name)=>Object.prototype.hasOwnProperty.call(values,name)?String(values[name]):match);
}
module.exports={nativeText};
