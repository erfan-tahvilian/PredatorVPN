// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

import android.app.PendingIntent;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

public final class FoxTileService extends TileService {
    private FoxApp app() { return (FoxApp) getApplication(); }
    @Override public void onStartListening() { super.onStartListening(); refresh(); }
    private void refresh() {
        Tile tile = getQsTile(); if (tile == null) return;
        String connection = app().connection();
        tile.setIcon(Icon.createWithResource(this, R.drawable.ic_fox_tile));
        tile.setLabel("Predator VPN");
        tile.setState("connected".equals(connection) ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        if (Build.VERSION.SDK_INT >= 29) tile.setSubtitle(FoxApp.message(this,"connected".equals(connection) ? app().connectionHealthLabel()
            : "connecting".equals(connection) ? "Connecting…" : "disconnecting".equals(connection)?"Disconnecting":"Disconnected"));
        tile.updateTile();
    }
    @Override public void onClick() {
        super.onClick();
        if (isLocked()) { unlockAndRun(this::toggle); } else toggle();
    }
    private void toggle() {
        if(app().managedVpn()){Intent intent=new Intent(android.provider.Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);if(Build.VERSION.SDK_INT>=34)startActivityAndCollapse(PendingIntent.getActivity(this,8,intent,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE));else openLegacy(intent);return;}
        if (!"disconnected".equals(app().connection())) { app().stopVpn(); refresh(); return; }
        boolean needsPermission=app().state.optJSONObject("settings")==null||!app().state.optJSONObject("settings").optBoolean("proxyOnly")&&VpnService.prepare(this)!=null;
        if (app().backend == null || !app().state.optBoolean("signedIn") || needsPermission) {
            Intent intent = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK).putExtra("connect", true);
            if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(PendingIntent.getActivity(this, 7, intent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
            else openLegacy(intent);
            return;
        }
        FoxVpnService.connect(this);
    }
    // PendingIntent overload is unavailable before Android 14.
    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    private void openLegacy(Intent intent) { startActivityAndCollapse(intent); }
}
