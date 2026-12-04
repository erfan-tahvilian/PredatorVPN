package com.foxvpn.android;
public class WidgetPolicyCheck {
 static int count=0;
 static void expect(String a,String b){count++;if(!a.equals(b))throw new AssertionError(a+" != "+b);}
 public static void main(String[] args){
  expect(WidgetPolicy.action("disconnected",true,true,false,false),"connect");
  expect(WidgetPolicy.action("disconnected",true,false,false,false),"open");
  expect(WidgetPolicy.action("disconnected",false,true,false,false),"open");
  expect(WidgetPolicy.action("connected",true,true,false,false),"disconnect");
  expect(WidgetPolicy.action("connecting",true,true,false,false),"disconnect");
  expect(WidgetPolicy.action("disconnecting",true,true,false,false),"open");
  expect(WidgetPolicy.action("connected",true,true,true,false),"settings");
  expect(WidgetPolicy.action("disconnected",true,true,true,false),"settings");
  expect(WidgetPolicy.action("disconnected",true,true,false,true),"open");
  expect(WidgetPolicy.resolve("connect","disconnect",false),"open");
  expect(WidgetPolicy.resolve("disconnect","connect",false),"open");
  expect(WidgetPolicy.resolve("disconnect","settings",false),"open");
  expect(WidgetPolicy.resolve("connect","connect",true),"open");
  expect(WidgetPolicy.resolve("disconnect","disconnect",true),"open");
  expect(WidgetPolicy.resolve("connect","connect",false),"connect");
  expect(WidgetPolicy.resolve("disconnect","disconnect",false),"disconnect");
  expect(WidgetPolicy.resolve("settings","settings",false),"settings");
  expect(WidgetPolicy.resolve("arbitrary","open",false),"open");
  System.out.println("PASS "+count+" widget policy assertions");
 }
}
