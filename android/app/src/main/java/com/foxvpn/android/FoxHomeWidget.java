// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.widget.RemoteViews;
import org.json.JSONObject;

/** No account identity, IP, traffic, or credentials are displayed on the launcher. */
public final class FoxHomeWidget extends AppWidgetProvider {
    private static String previous="";
    static String action(FoxApp app){
        return WidgetPolicy.action(app.connection(),app.backend!=null,app.state.optBoolean("signedIn"),app.managedVpn(),app.state.optBoolean("busy"));
    }
    @Override public void onUpdate(Context context,AppWidgetManager manager,int[] ids){
        refresh(context,true);
    }
    static void refresh(Context context,boolean force){
        try{
            FoxApp app=(FoxApp)context.getApplicationContext();
            AppWidgetManager manager=AppWidgetManager.getInstance(context);
            int[] ids=manager.getAppWidgetIds(new ComponentName(context,FoxHomeWidget.class));
            if(ids.length==0){previous="";return;}
            String connection=app.connection(),action=action(app),language=FoxApp.language(app.state);
            String status=app.backend==null?"Connection status unavailable": "connected".equals(connection)?app.connectionHealthLabel():
                "connecting".equals(connection)?"Connecting":"disconnecting".equals(connection)?"Disconnecting":"Disconnected";
            String key=connection+"|"+action+"|"+language+"|"+status;
            if(!force&&key.equals(previous))return;
            String label="connect".equals(action)?"Connect":"disconnect".equals(action)?("connecting".equals(connection)?"Cancel connection":"Disconnect"):
                "settings".equals(action)?"VPN settings":"Open Predator VPN";
            RemoteViews view=new RemoteViews(context.getPackageName(),R.layout.home_widget);
            view.setTextViewText(R.id.widget_status,NativeMessages.translate(language,status));
            view.setTextViewText(R.id.widget_action,NativeMessages.translate(language,label));
            view.setTextColor(R.id.widget_status,"Connected".equals(status)?0xff62d6a4:0xffe6e8ed);
            view.setOnClickPendingIntent(R.id.widget_title,PendingIntent.getActivity(context,60,new Intent(context,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT));
            // Different actions use different request codes. Old launcher views retain their
            // original intent; the private activity revalidates the action before execution.
            int code="connect".equals(action)?61:"disconnect".equals(action)?62:"settings".equals(action)?63:64;
            Intent intent=new Intent(context,WidgetActionActivity.class).setAction("com.foxvpn.android.widget."+action);
            view.setOnClickPendingIntent(R.id.widget_action,PendingIntent.getActivity(context,code,intent,PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT));
            manager.updateAppWidget(ids,view);previous=key;
        }catch(Exception ignored){/* A launcher failure must not interrupt VPN. */}
    }
}
