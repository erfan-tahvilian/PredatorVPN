// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;
public class ManagedVpnPolicyCheck {
 static int count=0;
 static void expect(boolean a,boolean b){count++;if(a!=b)throw new AssertionError();}
 public static void main(String[] args){
  // Exhaustive combinations of the eight independent restriction flags,
  // plus all exception counts and split modes.
  for(int m=0;m<128;m++){
   boolean proxy=(m&1)!=0,lan=(m&2)!=0,split=(m&4)!=0,include=(m&8)!=0,dns=(m&16)!=0,local=(m&32)!=0,apps=(m&64)!=0;
   for(int domains=0;domains<=1;domains++)for(int cidrs=0;cidrs<=1;cidrs++){
    boolean expected=!proxy&&!lan&&!dns&&local&&(!split||!include&&!apps&&domains==0&&cidrs==0);
    expect(ManagedVpnPolicy.compatible(proxy,lan,split,include,apps?1:0,domains,cidrs,dns,local),expected);
   }
  }
  long[] delays={5000,10000,20000,40000,60000,60000,60000,60000};
  for(int i=0;i<delays.length;i++)expect(ManagedVpnPolicy.retryDelay(i+1)==delays[i],true);
  expect(ManagedVpnPolicy.retryDelay(Integer.MAX_VALUE)==60000,true);
  System.out.println("PASS "+count+" managed VPN policy assertions");
 }
}
