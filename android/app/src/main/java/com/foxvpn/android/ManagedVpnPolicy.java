// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

/** Conservative policy for a system-managed VPN. No settings are silently changed. */
final class ManagedVpnPolicy {
    private ManagedVpnPolicy(){}
    static boolean compatible(boolean proxyOnly,boolean lanAccess,boolean split,boolean include,int apps,int domains,int cidrs,boolean directDNS,boolean localProxy){
        return !proxyOnly&&!lanAccess&&!directDNS&&localProxy&&(!split||(!include&&apps==0&&domains==0&&cidrs==0));
    }
    // Manual starts must not race a stopping service or bypass Android's
    // system-managed lifecycle. Permission callbacks recheck this policy.
    static boolean manualStart(boolean ready,boolean signedIn,boolean managed,boolean stopping,String connection,boolean busy){
        return ready&&signedIn&&!managed&&!stopping&&!busy&&"disconnected".equals(connection);
    }
    static boolean ownsAttempt(boolean current,boolean stopping){return current&&!stopping;}
    static final int START_REJECT=0, START_MANUAL=1, START_MANAGED=2, START_BOOTSTRAP=3;
    static final long BOOTSTRAP_WINDOW_MS=120000;
    // The exported VPN service requires BIND_VPN_SERVICE. Its explicit system
    // action authorizes a provisional start, not a claim of Always-on status.
    // On Android versions that require an established owner, isAlwaysOn()
    // can return false until Builder.establish() has succeeded.
    static int startAdmission(boolean manual,boolean system,boolean restart,boolean modern,boolean protectedMode,boolean stopping){
        if(stopping)return START_REJECT;
        if(manual)return protectedMode?START_MANAGED:START_MANUAL;
        if(!system&&!(restart&&modern))return START_REJECT;
        if(protectedMode)return START_MANAGED;
        return modern?START_BOOTSTRAP:START_REJECT;
    }
    static boolean bootstrapMayContinue(boolean bootstrap,boolean stopping,long now,long deadline){
        return bootstrap&&!stopping&&now<deadline;
    }
    static boolean bootstrapMayEstablish(boolean bootstrap,boolean stopping,long now,long deadline,boolean permission,boolean compatible){
        return bootstrapMayContinue(bootstrap,stopping,now,deadline)&&permission&&compatible;
    }
    static boolean mayProcessState(boolean admitted,boolean current,boolean stopping){
        return admitted&&ownsAttempt(current,stopping);
    }
    static long retryDelay(int failures){
        return Math.min(60_000L,5_000L << Math.min(4,Math.max(0,failures-1)));
    }
}
