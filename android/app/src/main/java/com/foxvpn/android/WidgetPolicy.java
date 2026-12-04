// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

/** Pure decision policy. A stale launcher snapshot never reverses an action. */
final class WidgetPolicy {
    private WidgetPolicy(){}
    static String action(String connection,boolean ready,boolean signedIn,boolean managed,boolean busy){
        if(managed)return "settings";
        if(!ready||busy||"disconnecting".equals(connection))return "open";
        if("connected".equals(connection)||"connecting".equals(connection))return "disconnect";
        if("disconnected".equals(connection)&&signedIn)return "connect";
        return "open";
    }
    static String resolve(String requested,String current,boolean locked){
        if(locked||requested==null||!requested.equals(current))return "open";
        return current;
    }
}
