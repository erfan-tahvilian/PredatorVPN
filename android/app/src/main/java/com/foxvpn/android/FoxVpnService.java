// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import com.foxvpn.nativebridge.libbox.*;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import org.json.JSONObject;

public class FoxVpnService extends VpnService implements PlatformInterface {
    static final String CHANNEL="foxvpn.connection";
    static final int NOTIFICATION=101;
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Object engineLock=new Object();
    // Native engine callbacks may run on another thread during engine.start().
    // Never acquire engineLock from openTun: engine.close() may await callbacks.
    private final Object tunLock=new Object();
    private BoxService engine;
    private ParcelFileDescriptor tun;
    private volatile boolean starting,stopping,systemRequested;
    private boolean retryQueued;
    // Main-thread admission is distinct from backend connection state. A
    // snapshot emitted during onCreate must not tear down a new system start.
    private volatile boolean startAdmitted,systemBootstrap;
    private volatile long bootstrapDeadline;
    private volatile long nativeAttempt;
    private static void lifecycle(String event){android.util.Log.i("PredatorVPNLifecycle",event);}
    private boolean mayProcessState(){return ManagedVpnPolicy.mayProcessState(startAdmitted,app().vpn==this,stopping);}
    private int failures;
    private String managedStatus="Waiting for connection";
    private final java.util.concurrent.atomic.AtomicBoolean cleanupQueued=new java.util.concurrent.atomic.AtomicBoolean();
    private volatile InterfaceUpdateListener interfaceListener;
    private final Runnable notificationTick=new Runnable(){
        @Override public void run(){
            if(stopping)return;
            if(systemBootstrap&&!bootstrapMayContinue()){lifecycle("bootstrap_expired");requestStop();return;}
            if(app().backend!=null&&"connected".equals(app().connection())){
                try{app().state=new JSONObject(app().backend.snapshot());stateChanged();}catch(Exception ignored){}
            }
            if(mayProcessState()&&!starting&&"disconnected".equals(app().connection())&&managedLifecycle())scheduleManagedRetry();
            app().main.postDelayed(this,1000);
        }
    };
    private FoxApp app(){return (FoxApp)getApplication();}
    public static void connect(Context context){
        FoxApp app=(FoxApp)context.getApplicationContext();
        if(!app.canStartVpn())return;
        context.startForegroundService(new Intent(context,FoxVpnService.class).setAction("connect"));
    }
    boolean isStopping(){return stopping;}
    private boolean ownsAttempt(){return ManagedVpnPolicy.ownsAttempt(app().vpn==this,stopping);}
    private boolean ownsNativeAttempt(){return ownsAttempt()&&nativeGenerationCurrent();}
    boolean nativeGenerationCurrent(){return app().backend!=null&&app().backend.nativeAttemptCurrent(nativeAttempt);}
    private void disconnectOwned(){if(app().vpn==this&&app().backend!=null)app().backend.disconnect();}
    @Override public void onCreate(){
        super.onCreate();app().vpn=this;lifecycle("service_created");app().main.postDelayed(notificationTick,1000);
        getSystemService(NotificationManager.class).createNotificationChannel(new NotificationChannel(CHANNEL,FoxApp.message(this,"VPN connection"),NotificationManager.IMPORTANCE_LOW));
    }
    boolean managed(){
        if(Build.VERSION.SDK_INT>=29)return isAlwaysOn();
        return systemRequested;
    }
    boolean lockdown(){return Build.VERSION.SDK_INT>=29&&isLockdownEnabled();}
    private boolean protectedMode(){return managed()||lockdown();}
    boolean pendingSystemStart(){return systemBootstrap&&!stopping;}
    boolean managedLifecycle(){return pendingSystemStart()||protectedMode();}
    private boolean bootstrapMayContinue(){return ManagedVpnPolicy.bootstrapMayContinue(systemBootstrap,stopping,android.os.SystemClock.elapsedRealtime(),bootstrapDeadline);}
    private boolean bootstrapMayEstablish(){
        return ManagedVpnPolicy.bootstrapMayEstablish(systemBootstrap,stopping,android.os.SystemClock.elapsedRealtime(),bootstrapDeadline,
            VpnService.prepare(this)==null,compatible(app().state.optJSONObject("settings")));
    }
    static boolean compatible(JSONObject settings){
        if(settings==null||"auto".equals(settings.optString("warpMode")))return false;
        return ManagedVpnPolicy.compatible(settings.optBoolean("proxyOnly"),settings.optBoolean("lanAccess",true),
            settings.optBoolean("splitTunnelingEnabled",true),"include".equals(settings.optString("splitMode")),
            length(settings,"excludedApps"),length(settings,"bypassDomains"),length(settings,"bypassCidrs"),
            "off".equals(settings.optString("doh"))&&settings.optString("customDns").isEmpty(),"127.0.0.1".equals(settings.optString("bind")));
    }
    private static int length(JSONObject settings,String key){org.json.JSONArray values=settings.optJSONArray(key);return values==null?0:values.length();}
    private String managedBlocker(){
        if(app().backend==null)return "Unlock the device and open Predator VPN";
        if(!app().state.optBoolean("signedIn"))return "Sign in to restore the VPN";
        if(!compatible(app().state.optJSONObject("settings")))return "Use system VPN, local proxy and tunneled DNS; disable LAN and split-routing exceptions";
        if(VpnService.prepare(this)!=null)return "VPN permission required";
        if(app().network==null)return "Waiting for a network";
        return null;
    }
    private void closeEngine(){
        synchronized(engineLock){
            if(engine!=null){try{engine.close();}catch(Exception ignored){}engine=null;}
            closeTun();
        }
    }
    private void closeTun(){
        synchronized(tunLock){if(tun!=null){try{tun.close();}catch(Exception ignored){}tun=null;}}
    }
    private void scheduleManagedRetry(){
        if(!mayProcessState()||starting||retryQueued)return;
        if(!managedLifecycle()){requestStop();return;}
        retryQueued=true;
        worker.execute(()->{
            closeEngine();
            app().main.post(()->{
                if(!ownsAttempt())return;
                String blocker=managedBlocker();
                managedStatus=blocker==null?"Reconnecting":blocker;
                getSystemService(NotificationManager.class).notify(NOTIFICATION,notification(managedStatus));
                app().main.postDelayed(managedRetry,ManagedVpnPolicy.retryDelay(++failures));
            });
        });
    }
    private final Runnable managedRetry=()->{
        retryQueued=false;
        if(!mayProcessState())return;
        if(!managedLifecycle()){requestStop();return;}
        if(!"disconnected".equals(app().connection()))return;
        if(managedBlocker()!=null){scheduleManagedRetry();return;}
        startAttempt();
    };
    private void beginAdmittedStart(){
        if(!mayProcessState())return;
        if(!starting&&!retryQueued&&"disconnected".equals(app().connection())){
            if(managedLifecycle()&&managedBlocker()!=null)scheduleManagedRetry();else startAttempt();
        }
    }
    @Override public int onStartCommand(Intent intent,int flags,int startID){
        String action=intent==null?null:intent.getAction();
        if("disconnect".equals(action)){
            if(managedLifecycle()){
                if(startAdmitted)getSystemService(NotificationManager.class).notify(NOTIFICATION,notification("Managed by Android VPN settings"));
                return START_STICKY;
            }
            requestStop();return START_NOT_STICKY;
        }
        boolean system=SERVICE_INTERFACE.equals(action),manual="connect".equals(action),modern=Build.VERSION.SDK_INT>=29;
        if(system)systemRequested=true;
        lifecycle(system?"start_system":manual?"start_manual":intent==null?"start_sticky":"start_unrecognized");
        if(stopping)return START_NOT_STICKY;
        // Never extend a provisional admission or let a duplicate start create
        // another worker. A revoke/stop still cancels the existing attempt.
        if(systemBootstrap)return START_STICKY;
        int admission=ManagedVpnPolicy.startAdmission(manual,system,intent==null,modern,protectedMode(),stopping);
        if(admission==ManagedVpnPolicy.START_REJECT){
            lifecycle("start_rejected");if(!startAdmitted)requestStop();return startAdmitted&&protectedMode()?START_STICKY:START_NOT_STICKY;
        }
        if(admission==ManagedVpnPolicy.START_BOOTSTRAP){
            bootstrapDeadline=android.os.SystemClock.elapsedRealtime()+ManagedVpnPolicy.BOOTSTRAP_WINDOW_MS;
            systemBootstrap=true;lifecycle("system_bootstrap_admitted");
        }
        startForeground(NOTIFICATION,notification(systemBootstrap?"Waiting for connection":"Connecting"));
        startAdmitted=true;
        if(!systemBootstrap)lifecycle(admission==ManagedVpnPolicy.START_MANAGED?"start_managed_admitted":"start_manual_admitted");
        beginAdmittedStart();
        return modern&&managedLifecycle()?START_STICKY:START_NOT_STICKY;
    }
    private void startAttempt(){
        if(starting||!mayProcessState())return;
        starting=true;nativeAttempt=0;managedStatus="Connecting";lifecycle("attempt_started");
        getSystemService(NotificationManager.class).notify(NOTIFICATION,notification(managedStatus));
        worker.execute(()->{
            try{
                if(!ownsAttempt())return;
                if(app().backend==null)throw new Exception("Predator VPN could not start");
                if(managedLifecycle()&&managedBlocker()!=null)throw new Exception("System-managed VPN requires compatible settings");
                if(systemBootstrap&&!bootstrapMayEstablish())throw new Exception("System VPN startup no longer authorized");
                nativeAttempt=app().backend.connectNative();
                if(!ownsNativeAttempt())return;
                JSONObject settings=app().state.optJSONObject("settings");
                if(managedLifecycle()&&!compatible(settings))throw new Exception("System-managed VPN requires compatible settings");
                if(!settings.optBoolean("proxyOnly")){
                    if(VpnService.prepare(this)!=null)throw new Exception("VPN permission is required");
                    synchronized(engineLock){
                        if(!ownsNativeAttempt())return;
                        if(systemBootstrap&&!bootstrapMayEstablish())throw new Exception("System VPN startup no longer authorized");
                        engine=Libbox.newService(nativeConfig(app().backend.engineConfig(),settings.optBoolean("splitTunnelingEnabled",true)?settings.optString("splitMode","exclude"):"exclude"),this);
                        engine.start();
                    }
                }
                if(!ownsAttempt())return;
                if(systemBootstrap){
                    // Confirm actual OS ownership only AFTER the TUN exists.
                    // Never report successful managed startup based on an intent.
                    for(int i=0;i<12&&ownsAttempt()&&bootstrapMayContinue()&&!protectedMode();i++)Thread.sleep(250);
                    if(!ownsAttempt())return;
                    if(!bootstrapMayContinue()||!protectedMode()){
                        systemBootstrap=false;lifecycle("system_bootstrap_unconfirmed");
                        throw new Exception("Android did not confirm system VPN ownership");
                    }
                    systemBootstrap=false;lifecycle("system_bootstrap_confirmed");
                }
                if(!ownsNativeAttempt()||!app().backend.readyNative(nativeAttempt))throw new Exception("VPN startup was cancelled");
                lifecycle("attempt_ready");
            }catch(Exception e){
                lifecycle("attempt_failed");
                if(ownsAttempt()&&app().backend!=null&&nativeAttempt>0)app().backend.failedNative(nativeAttempt,e.getMessage()==null?"Connection failed":e.getMessage());
                closeEngine();
            }finally{
                // A stop may arrive before the queued native call acquires
                // its generation. Clean up that late call only while this
                // service still owns the backend, never a replacement.
                if(stopping)disconnectOwned();
                starting=false;
                app().main.post(()->{
                    if(!ownsAttempt())return;
                    if("disconnected".equals(app().connection())){
                        if(managedLifecycle())scheduleManagedRetry();else requestStop();
                    }else{failures=0;stateChanged();}
                });
            }
        });
    }
    static String nativeConfig(String raw)throws org.json.JSONException{
        return nativeConfig(raw,"exclude");
    }
    static String nativeConfig(String raw,String splitMode)throws org.json.JSONException{
        JSONObject config=new JSONObject(raw);
        org.json.JSONArray inbounds=config.getJSONArray("inbounds");
        for(int i=0;i<inbounds.length();i++){
            JSONObject inbound=inbounds.getJSONObject(i);
            // This app is excluded from VPN routing. Kernel TCP replies in the mixed
            // stack can bypass the TUN on Android; keep TCP entirely in userspace.
            if("tun".equals(inbound.optString("type"))){
                inbound.put("stack","gvisor");
                if("include".equals(splitMode)){
                    // Current core emits include_package directly. Only migrate legacy
                    // configs without an explicit allowlist; never replace a new list.
                    if(!inbound.has("include_package"))inbound.put("include_package",inbound.optJSONArray("exclude_package"));
                    inbound.remove("exclude_package");
                }else{inbound.remove("include_package");}
            }
        }
        if(BuildConfig.DEBUG)config.getJSONObject("log").put("level","debug");
        return config.toString();
    }
    void stateChanged(){
        if(!mayProcessState())return;
        String connection=app().connection();
        if("disconnected".equals(connection)){if(!starting){if(managedLifecycle())scheduleManagedRetry();else requestStop();}return;}
        if(managedLifecycle()&&!compatible(app().state.optJSONObject("settings"))){if(app().backend!=null)app().backend.disconnect();return;}
        getSystemService(NotificationManager.class).notify(NOTIFICATION,notification("connected".equals(connection)?app().connectionHealthLabel():"Connecting…"));
    }
    private static String locationLabel(JSONObject server){
        String country=server.optString("country").trim(),city=server.optString("city").trim();
        return city.isEmpty()||city.equalsIgnoreCase(country)?country:country.isEmpty()?city:country+", "+city;
    }
    private Notification notification(String status){
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop=PendingIntent.getService(this,1,new Intent(this,FoxVpnService.class).setAction("disconnect"),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        JSONObject server=app().state.optJSONObject("activeServer");
        status=FoxApp.message(this,status);String text=status;if(server!=null&&"connected".equals(app().connection()))text+=" · "+locationLabel(server);
        JSONObject exit=app().state.optJSONObject("exit");
        if(exit!=null&&server!=null&&"connected".equals(app().connection())&&!exit.optString("country").equals(server.optString("code")))
            text=status+" · "+new java.util.Locale("",exit.optString("country")).getDisplayCountry(java.util.Locale.ENGLISH);
        boolean connected="connected".equals(app().connection());
        long started=app().state.optLong("startedAt",0);
        String stats=ConnectionStats.summary(app().state.optLong("down"),app().state.optLong("up"));
        String detail=FoxApp.message(this,"Downloaded: {amount}","amount",ConnectionStats.bytes(app().state.optLong("down")))+"\n"+FoxApp.message(this,"Uploaded: {amount}","amount",ConnectionStats.bytes(app().state.optLong("up")));
        return new Notification.Builder(this,CHANNEL).setSmallIcon(R.drawable.ic_fox_tile).setContentTitle("Predator VPN")
            .setContentText(connected?stats:text).setSubText(connected?text:null)
            .setStyle(new Notification.BigTextStyle().bigText(connected?detail:text))
            .setWhen(connected?started:0).setShowWhen(connected&&started>0).setUsesChronometer(connected&&started>0)
            .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true).setCategory(Notification.CATEGORY_SERVICE)
            .addAction(managedLifecycle()?new Notification.Action.Builder(null,FoxApp.message(this,"VPN settings"),PendingIntent.getActivity(this,2,new Intent(android.provider.Settings.ACTION_VPN_SETTINGS),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE)).build():new Notification.Action.Builder(null,FoxApp.message(this,"Disconnect"),stop).build()).build();
    }
    void requestStop(){
        stopping=true;
        if(!cleanupQueued.compareAndSet(false,true))return;
        lifecycle("stop_requested");systemBootstrap=false;
        app().main.removeCallbacks(managedRetry);app().main.removeCallbacks(notificationTick);
        disconnectOwned();
        worker.execute(() -> {
            closeEngine();
            app().main.post(() -> {
                if(app().vpn==this){stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();}
            });
        });
    }
    @Override public void onRevoke(){requestStop();super.onRevoke();}
    @Override public void onDestroy(){stopping=true;systemBootstrap=false;lifecycle("service_destroyed");app().main.removeCallbacks(managedRetry);app().main.removeCallbacks(notificationTick);if(!cleanupQueued.get())disconnectOwned();closeEngine();if(app().vpn==this)app().vpn=null;worker.shutdown();super.onDestroy();}

    @Override public int openTun(TunOptions options)throws Exception{
        if(!ownsNativeAttempt()||VpnService.prepare(this)!=null)throw new Exception("VPN permission was revoked");
        if(systemBootstrap&&!bootstrapMayEstablish())throw new Exception("System VPN startup no longer authorized");
        if(managedLifecycle()&&!compatible(app().state.optJSONObject("settings")))throw new Exception("Incompatible system-managed VPN settings");
        Builder builder=new Builder().setSession("Predator VPN").setMtu(options.getMTU());
        RoutePrefixIterator addresses=options.getInet4Address();while(addresses.hasNext()){RoutePrefix p=addresses.next();builder.addAddress(p.address(),p.prefix());}
        addresses=options.getInet6Address();while(addresses.hasNext()){RoutePrefix p=addresses.next();builder.addAddress(p.address(),p.prefix());}
        builder.addDnsServer(options.getDNSServerAddress().getValue());
        RoutePrefixIterator routes=options.getInet4RouteRange();while(routes.hasNext()){RoutePrefix p=routes.next();builder.addRoute(p.address(),p.prefix());}
        routes=options.getInet6RouteRange();while(routes.hasNext()){RoutePrefix p=routes.next();builder.addRoute(p.address(),p.prefix());}
        StringIterator included=options.getIncludePackage();
        if(app().state.optJSONObject("settings").optBoolean("splitTunnelingEnabled",true)&&"include".equals(app().state.optJSONObject("settings").optString("splitMode"))){
            int count=0;
            while(included.hasNext()){String pkg=included.next();if(!pkg.equals(getPackageName())){try{builder.addAllowedApplication(pkg);count++;}catch(android.content.pm.PackageManager.NameNotFoundException ignored){}}}
            // An empty Android allowlist routes every app through the VPN. Never
            // fall back to that behavior when only selected apps were requested.
            if(count==0)throw new Exception("Select at least one installed app to use the VPN.");
        }else{
            builder.addDisallowedApplication(getPackageName());
            StringIterator packages=options.getExcludePackage();while(packages.hasNext()){String pkg=packages.next();if(!pkg.equals(getPackageName())){try{builder.addDisallowedApplication(pkg);}catch(android.content.pm.PackageManager.NameNotFoundException ignored){}}}
        }
        if(Build.VERSION.SDK_INT>=29)builder.setMetered(false);
        if(Build.VERSION.SDK_INT>=29){android.net.Network underlying=app().network;if(underlying!=null)builder.setUnderlyingNetworks(new android.net.Network[]{underlying});}
        if(!ownsNativeAttempt()||(systemBootstrap&&!bootstrapMayEstablish()))throw new Exception("VPN startup was cancelled");
        // Establish can return after revoke/cancel. Do not publish a descriptor
        // to an obsolete service, or overwrite a live descriptor.
        ParcelFileDescriptor established=builder.establish();
        if(established==null)throw new Exception("Android could not establish the VPN interface");
        boolean accepted=false;
        try{
            synchronized(tunLock){
                if(!ownsNativeAttempt()||VpnService.prepare(this)!=null||
                   (systemBootstrap&&!bootstrapMayEstablish())||
                   (managedLifecycle()&&!compatible(app().state.optJSONObject("settings")))||
                   tun!=null)throw new Exception("VPN startup was cancelled or an interface is already owned");
                int fd=established.getFd();tun=established;accepted=true;return fd;
            }
        }finally{if(!accepted)established.close();}
    }
    @Override public LocalDNSTransport localDNSTransport(){return null;}
    @Override public boolean usePlatformAutoDetectInterfaceControl(){return true;}
    @Override public void autoDetectInterfaceControl(int fd)throws Exception{if(!protect(fd))throw new Exception("Could not protect a VPN socket");}
    @Override public void writeLog(String message){if(BuildConfig.DEBUG)android.util.Log.i("FoxVPNEngine",message);}
    @Override public boolean useProcFS(){return false;}
    @Override public int findConnectionOwner(int protocol,String source,int sourcePort,String destination,int destinationPort)throws Exception{
        if(Build.VERSION.SDK_INT>=29)return getSystemService(ConnectivityManager.class).getConnectionOwnerUid(protocol,new InetSocketAddress(source,sourcePort),new InetSocketAddress(destination,destinationPort));
        throw new Exception("Connection owner lookup requires Android 10");
    }
    @Override public String packageNameByUid(int uid){String[] packages=getPackageManager().getPackagesForUid(uid);return packages==null||packages.length==0?"":packages[0];}
    @Override public int uidByPackageName(String name)throws Exception{return getPackageManager().getApplicationInfo(name,0).uid;}
    @Override public void startDefaultInterfaceMonitor(InterfaceUpdateListener listener){interfaceListener=listener;networkChanged();}
    @Override public void closeDefaultInterfaceMonitor(InterfaceUpdateListener listener){if(interfaceListener==listener)interfaceListener=null;}
    void networkChanged(){
        if(!ownsAttempt())return;
        InterfaceUpdateListener listener=interfaceListener;if(listener==null)return;
        LinkProperties links=app().physicalLinks;
        String name=links==null?"":links.getInterfaceName();if(name==null)name="";
        int index=-1;try{NetworkInterface value=NetworkInterface.getByName(name);if(value!=null)index=value.getIndex();}catch(Exception ignored){}
        NetworkCapabilities caps=app().network==null?null:getSystemService(ConnectivityManager.class).getNetworkCapabilities(app().network);
        listener.updateDefaultInterface(name,index,caps!=null&&!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),false);
    }
    static final class Strings implements StringIterator{
        final java.util.Iterator<String> iterator;final int length;
        Strings(List<String> values){iterator=values.iterator();length=values.size();}
        @Override public boolean hasNext(){return iterator.hasNext();}
        @Override public String next(){return iterator.next();}
        @Override public int len(){return length;}
    }
    @Override public NetworkInterfaceIterator getInterfaces()throws Exception{
        List<com.foxvpn.nativebridge.libbox.NetworkInterface> interfaces=new ArrayList<>();
        for(NetworkInterface value:Collections.list(NetworkInterface.getNetworkInterfaces())){
            if(!value.isUp())continue;
            com.foxvpn.nativebridge.libbox.NetworkInterface entry=new com.foxvpn.nativebridge.libbox.NetworkInterface();
            entry.setIndex(value.getIndex());entry.setMTU(value.getMTU());entry.setName(value.getName());
            List<String> addresses=new ArrayList<>();value.getInterfaceAddresses().forEach(address -> addresses.add(address.getAddress().getHostAddress().split("%")[0]+"/"+address.getNetworkPrefixLength()));
            entry.setAddresses(new Strings(addresses));entry.setFlags(1|64|(value.isLoopback()?8:0)|(value.isPointToPoint()?16:0)|(value.supportsMulticast()?4096:0));
            LinkProperties links=app().physicalLinks;
            List<String> dns=new ArrayList<>();if(links!=null&&value.getName().equals(links.getInterfaceName()))links.getDnsServers().forEach(address -> dns.add(address.getHostAddress()));
            entry.setDNSServer(new Strings(dns));entry.setType(0);interfaces.add(entry);
        }
        java.util.Iterator<com.foxvpn.nativebridge.libbox.NetworkInterface> iterator=interfaces.iterator();
        return new NetworkInterfaceIterator(){@Override public boolean hasNext(){return iterator.hasNext();}@Override public com.foxvpn.nativebridge.libbox.NetworkInterface next(){return iterator.next();}};
    }
    @Override public boolean underNetworkExtension(){return false;}
    @Override public boolean includeAllNetworks(){return false;}
    @Override public WIFIState readWIFIState(){return null;}
    @Override public StringIterator systemCertificates(){
        String value=app().certificates();List<String> certs=new ArrayList<>();
        for(String part:value.split("-----END CERTIFICATE-----"))if(part.contains("-----BEGIN CERTIFICATE-----"))certs.add(part.trim()+"\n-----END CERTIFICATE-----\n");
        return new Strings(certs);
    }
    @Override public void clearDNSCache(){}
    @Override public void sendNotification(com.foxvpn.nativebridge.libbox.Notification notification){}
}
