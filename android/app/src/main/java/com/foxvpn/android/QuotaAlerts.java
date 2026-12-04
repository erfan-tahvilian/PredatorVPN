// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

final class QuotaAlerts {
    private static final String CHANNEL="account_allowance";
    private final Map<String,Integer> seen=new HashMap<>();
    private static double amount(Object value){
        if(!(value instanceof String)&&!(value instanceof Number))return Double.NaN;
        try{String raw=value.toString().trim();if(value instanceof String&&!raw.matches("[0-9]+(\\.[0-9]+)?"))return Double.NaN;double n=Double.parseDouble(raw);return Double.isFinite(n)&&n>=0?n:Double.NaN;}catch(Exception e){return Double.NaN;}
    }
    String observe(JSONObject state,long now){
        JSONArray accounts=state.optJSONArray("accounts");Set<String> ids=new HashSet<>();JSONObject active=null;
        if(accounts!=null)for(int i=0;i<accounts.length();i++){JSONObject a=accounts.optJSONObject(i);if(a==null)continue;ids.add(a.optString("id"));if(a.optBoolean("active"))active=a;}
        seen.keySet().retainAll(ids);
        JSONObject prefs=state.optJSONObject("accountPreferences");
        if(prefs==null||!prefs.optBoolean("quotaNotifications")){seen.clear();return null;}
        if(active==null||"sign-in-required".equals(active.optString("status")))return null;
        long checked=active.optLong("checkedAt");String id=active.optString("id");
        if(id.isEmpty()||checked<=0||checked>now||now-checked>900000)return null;
        JSONObject q=active.optJSONObject("quota");if(q==null)return null;
        if(q.optBoolean("unlimited")){seen.remove(id);return null;}
        double total=amount(q.opt("limit")),remaining=amount(q.opt("remaining"));
        if(!Double.isFinite(total)||total<=0||!Double.isFinite(remaining)||remaining>total)return null;
        if(remaining/total>=.2){seen.remove(id);return null;}
        if(remaining/total>.1)return null;
        int level=remaining==0?2:1;
        if(seen.getOrDefault(id,0)>=level)return null;
        seen.put(id,level);
        return level==2?"The active account has no data remaining. Review your saved accounts.":"The active account has 10% or less of its data allowance remaining.";
    }
    void publish(Context context,JSONObject state){
        try{
            NotificationManager manager=context.getSystemService(NotificationManager.class);
            if(manager==null||!manager.areNotificationsEnabled())return;
            manager.createNotificationChannel(new NotificationChannel(CHANNEL,FoxApp.message(context,"Account allowance"),NotificationManager.IMPORTANCE_DEFAULT));
            if(manager.getNotificationChannel(CHANNEL).getImportance()==NotificationManager.IMPORTANCE_NONE)return;
            String message=observe(state,System.currentTimeMillis());if(message==null)return;message=NativeMessages.translate(FoxApp.language(state),message);
            PendingIntent open=PendingIntent.getActivity(context,9,new Intent(context,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
            manager.notify(29,new Notification.Builder(context,CHANNEL).setSmallIcon(R.drawable.ic_fox_tile).setContentTitle("Predator VPN")
                .setContentText(message).setStyle(new Notification.BigTextStyle().bigText(message)).setVisibility(Notification.VISIBILITY_PRIVATE)
                .setContentIntent(open).setAutoCancel(true).build());
        }catch(Exception ignored){/* Never interrupt the VPN for a notification. */}
    }
}
