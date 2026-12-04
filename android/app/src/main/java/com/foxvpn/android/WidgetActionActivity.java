// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.os.Bundle;

/** Only an explicit immutable launcher PendingIntent can reach this private activity. */
public final class WidgetActionActivity extends Activity {
    @Override protected void onCreate(Bundle saved){
        super.onCreate(saved);
        try{
            FoxApp app=(FoxApp)getApplication();
            String raw=getIntent().getAction(),prefix="com.foxvpn.android.widget.";
            String requested=raw!=null&&raw.startsWith(prefix)?raw.substring(prefix.length()):"open";
            KeyguardManager keyguard=getSystemService(KeyguardManager.class);
            String action=WidgetPolicy.resolve(requested,FoxHomeWidget.action(app),keyguard==null||keyguard.isKeyguardLocked());
            if("disconnect".equals(action)&&!app.managedVpn()){
                app.stopVpn();
            }else if("settings".equals(action)){
                startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS));
            }else{
                // Connection still uses the normal visible permission and sign-in flow.
                startActivity(new Intent(this,MainActivity.class).putExtra("connect","connect".equals(action)));
            }
        }catch(Exception ignored){
            startActivity(new Intent(this,MainActivity.class));
        }finally{finish();}
    }
}
