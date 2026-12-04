// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

import android.app.Application;
import android.content.ComponentName;
import android.content.res.Configuration;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Handler;
import android.os.Build;
import android.os.Looper;
import android.service.quicksettings.TileService;
import android.util.Base64;
import com.foxvpn.nativebridge.mobile.Backend;
import com.foxvpn.nativebridge.mobile.Host;
import com.foxvpn.nativebridge.mobile.Mobile;
import com.foxvpn.nativebridge.libbox.Libbox;
import com.foxvpn.nativebridge.libbox.SetupOptions;
import java.lang.ref.WeakReference;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import org.json.JSONObject;

public final class FoxApp extends Application implements Host {
    final Handler main = new Handler(Looper.getMainLooper());
    final ExecutorService actions = Executors.newSingleThreadExecutor();
    final ExecutorService catalog = Executors.newSingleThreadExecutor();
    final ExecutorService probes = Executors.newSingleThreadExecutor();
    Backend backend;
    volatile FoxVpnService vpn;
    volatile Network network;
    volatile LinkProperties physicalLinks;
    volatile JSONObject state = new JSONObject();
    volatile String initializationError;
    WeakReference<MainActivity> activity = new WeakReference<>(null);
    private CryptoVault vault;
    private final QuotaAlerts quotaAlerts=new QuotaAlerts();
    private ConnectivityManager connectivity;
    private String certificates;
    @Override public void onCreate() {
        super.onCreate(); vault = new CryptoVault(this);
        connectivity = getSystemService(ConnectivityManager.class);
        refreshPhysicalNetwork(null);
        ConnectivityManager.NetworkCallback changes=new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network value) { refreshPhysicalNetwork(null); }
            @Override public void onCapabilitiesChanged(Network value,NetworkCapabilities caps) { refreshPhysicalNetwork(null); }
            @Override public void onLinkPropertiesChanged(Network value,LinkProperties links) { refreshPhysicalNetwork(null); }
            @Override public void onLost(Network value) { refreshPhysicalNetwork(value); }
        };
        connectivity.registerNetworkCallback(new NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), changes, main);
        // Default changes can occur while both physical networks remain available.
        connectivity.registerDefaultNetworkCallback(new ConnectivityManager.NetworkCallback(){
            @Override public void onAvailable(Network value){refreshPhysicalNetwork(null);}
            @Override public void onLost(Network value){refreshPhysicalNetwork(null);}
            @Override public void onCapabilitiesChanged(Network value,NetworkCapabilities caps){refreshPhysicalNetwork(null);}
        },main);
        try {
            certificates = loadCertificates();
            SetupOptions options = new SetupOptions();
            options.setBasePath(getFilesDir().getAbsolutePath()); options.setWorkingPath(getFilesDir().getAbsolutePath());
            options.setTempPath(getCacheDir().getAbsolutePath()); options.setFixAndroidStack(true);
            Libbox.setup(options); Libbox.setLocale("en");
            backend = Mobile.newBackend(this, vault.read()); configureBundledWarp(); backend.setDark(isDark());
            state = new JSONObject(backend.snapshot());
            catalog.execute(() -> backend.call("servers", "[]"));
        } catch (Exception e) { initializationError = "Secure storage could not be initialized. Restart Predator VPN or reinstall if the problem persists."; }
        main.post(()->FoxHomeWidget.refresh(this,true));
    }
    private Network lastReportedNetwork;
    private LinkProperties lastReportedLinks;
    private boolean reportedNetwork;
    private boolean physicalCandidate(Network candidate,Network excluded){
        if(candidate==null||candidate.equals(excluded))return false;
        NetworkCapabilities caps=connectivity.getNetworkCapabilities(candidate);
        return caps!=null&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            &&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
    }
    private int physicalScore(Network candidate){
        NetworkCapabilities caps=connectivity.getNetworkCapabilities(candidate);
        return caps!=null&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)?1:0;
    }
    // When Android's default is a physical network, follow it. While a VPN is
    // the default, retain a usable validated physical network rather than
    // switching to whichever callback happens to arrive last.
    private void refreshPhysicalNetwork(Network excluded){
        Network active=connectivity.getActiveNetwork(),chosen=null;
        if(physicalCandidate(active,excluded))chosen=active;
        else{
            if(physicalCandidate(network,excluded))chosen=network;
            for(Network candidate:connectivity.getAllNetworks()){
                if(physicalCandidate(candidate,excluded)&&(chosen==null||physicalScore(candidate)>physicalScore(chosen)))chosen=candidate;
            }
        }
        LinkProperties links=chosen==null?null:connectivity.getLinkProperties(chosen);
        if(java.util.Objects.equals(network,chosen)&&java.util.Objects.equals(physicalLinks,links)&&reportedNetwork)return;
        network=chosen;physicalLinks=links;
        main.removeCallbacks(reportPhysicalNetwork);main.postDelayed(reportPhysicalNetwork,500);
        FoxVpnService service=vpn;if(service!=null)service.networkChanged();
    }
    private final Runnable reportPhysicalNetwork=()->{
        if(backend==null)return;
        Network current=network;LinkProperties links=physicalLinks;
        if(reportedNetwork&&java.util.Objects.equals(current,lastReportedNetwork)&&java.util.Objects.equals(links,lastReportedLinks))return;
        reportedNetwork=true;lastReportedNetwork=current;lastReportedLinks=links;
        backend.call("networkChanged",current!=null?"[true]":"[false]");
    };

    boolean isDark() { return (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES; }
    @Override public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config); if (backend != null) backend.setDark(isDark());
    }
    // The executable is supplied by the signed APK, never downloaded or set through IPC.
    private void configureBundledWarp(){
        java.io.File binary=new java.io.File(getApplicationInfo().nativeLibraryDir,"libpredator-warp.so");
        if(!binary.isFile())return;
        for(String abi:new String[]{"arm64-v8a","armeabi-v7a","x86_64"}){
            String base="licenses/warp-bundles/"+abi+"/";
            try(java.io.InputStream input=getAssets().open(base+"manifest.json");
                java.io.ByteArrayOutputStream output=new java.io.ByteArrayOutputStream()){
                byte[] buffer=new byte[4096];int n;
                while((n=input.read(buffer))!=-1){if(output.size()+n>32768)throw new java.io.IOException("Manifest too large");output.write(buffer,0,n);}
                if(backend.setBundledWarp(binary.getAbsolutePath(),
                    new java.io.File(getFilesDir(),"warp-identity").getAbsolutePath(),
                    output.toString("UTF-8")))return;
            }catch(Exception ignored){/* Absent or unqualified optional helper remains inactive. */}
        }
    }

    @Override public void save(String value) throws Exception { vault.write(value); }
    @Override public void changed(String value) {
        try { state = new JSONObject(value); } catch (Exception e) { return; }
        main.post(() -> {
            quotaAlerts.publish(this,state);
            FoxHomeWidget.refresh(this,false);
            MainActivity current = activity.get(); if (current != null) current.receive(state.toString());
            TileService.requestListeningState(this, new ComponentName(this, FoxTileService.class));
            FoxVpnService service = vpn; if (service != null) service.stateChanged();
        });
    }
    @Override public boolean protect(int fd) { FoxVpnService service = vpn; return service == null || service.protect(fd); }
    @Override public String dnsAddress() {
        LinkProperties links = physicalLinks;
        if (links == null || links.getDnsServers().isEmpty()) return "";
        // Prefer an IPv4 physical-network resolver where one is available:
        // some carriers advertise an unreachable IPv6 DNS endpoint first.
        for (java.net.InetAddress server : links.getDnsServers()) {
            if (server instanceof java.net.Inet4Address) return server.getHostAddress();
        }
        return links.getDnsServers().get(0).getHostAddress();
    }
    @Override public String certificates() { return certificates == null ? "" : certificates; }
    @Override public String solveCaptcha(String imageDataURI) throws Exception {
        MainActivity current = activity.get();
        if (current == null) throw new java.io.IOException("Open Predator VPN to complete account verification");
        return CaptchaPrompt.request(current, imageDataURI);
    }
    @Override public String bootstrapNodes() {
        try (java.io.InputStream stream=getAssets().open("assets/bootstrap-nodes.txt");
             java.io.ByteArrayOutputStream output=new java.io.ByteArrayOutputStream()) {
            byte[] buffer=new byte[4096];int count;
            while ((count=stream.read(buffer))!=-1)output.write(buffer,0,count);
            return output.toString("UTF-8");
        } catch (Exception ignored) { return ""; }
    }
    String loadCertificates() throws Exception {
        StringBuilder pem = new StringBuilder();
        try {
            KeyStore store = KeyStore.getInstance("AndroidCAStore"); store.load(null);
            Enumeration<String> aliases = store.aliases();
            while (aliases.hasMoreElements()) {
                java.security.cert.Certificate cert = store.getCertificate(aliases.nextElement());
                if (cert != null) pem.append("-----BEGIN CERTIFICATE-----\n")
                    .append(Base64.encodeToString(cert.getEncoded(), Base64.NO_WRAP)).append("\n-----END CERTIFICATE-----\n");
            }
        } catch (Exception ignored) {
            // Some devices (e.g. MIUI) restrict or empty the AndroidCAStore; fall back to the bundled Mozilla CA list below.
        }
        java.io.InputStream bundled = getResources().openRawResource(R.raw.cacert);
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buffer = new byte[8192]; int read;
        while ((read = bundled.read(buffer)) != -1) out.write(buffer, 0, read);
        bundled.close();
        pem.append(out.toString("UTF-8"));
        return pem.toString();
    }
    String connection() { return state.optString("connection", "disconnected"); }
    static String language(JSONObject state){JSONObject settings=state==null?null:state.optJSONObject("settings");return settings==null?"en":settings.optString("language","en");}
    static String message(android.content.Context context,String key,String... values){android.content.Context application=context.getApplicationContext();return NativeMessages.translate(application instanceof FoxApp?language(((FoxApp)application).state):"en",key,values);}
    String connectionHealthLabel(){JSONObject health=state.optJSONObject("health");String value=health==null?"unknown":health.optString("state","unknown");if("offline".equals(value))return "Network offline";if("degraded".equals(value))return "Connection interrupted";return "verified".equals(value)?"Connected":"Checking connection";}
    boolean managedVpn(){FoxVpnService service=vpn;return service!=null&&service.managedLifecycle();}
    JSONObject securityState(){JSONObject value=new JSONObject();try{FoxVpnService service=vpn;value.put("alwaysOn",service==null||Build.VERSION.SDK_INT<29||service.pendingSystemStart()?JSONObject.NULL:service.managed());value.put("lockdown",service==null||Build.VERSION.SDK_INT<29||service.pendingSystemStart()?JSONObject.NULL:service.lockdown());value.put("compatible",FoxVpnService.compatible(state.optJSONObject("settings")));value.put("managed",managedVpn());}catch(Exception ignored){}return value;}
    boolean canStartVpn(){
        FoxVpnService service=vpn;
        return ManagedVpnPolicy.manualStart(backend!=null,state.optBoolean("signedIn"),managedVpn(),
            service!=null&&service.isStopping(),connection(),state.optBoolean("busy"));
    }
    boolean stopVpn() {
        FoxVpnService service=vpn;
        // Recheck at the shared entry point, including tile/widget callers.
        if(service!=null&&service.managedLifecycle())return false;
        if(service!=null)service.requestStop();
        else if(backend!=null)backend.disconnect();
        return true;
    }
}
