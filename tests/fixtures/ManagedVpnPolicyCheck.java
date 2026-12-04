// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;
public final class ManagedVpnPolicyCheck {
    private static void check(boolean value){if(!value)throw new AssertionError("Managed VPN policy assertion failed");}
    public static void main(String[] args){
        check(ManagedVpnPolicy.compatible(false,false,false,true,5,4,3,false,true));
        check(ManagedVpnPolicy.compatible(false,false,true,false,0,0,0,false,true));
        check(!ManagedVpnPolicy.compatible(true,false,false,false,0,0,0,false,true));
        check(!ManagedVpnPolicy.compatible(false,true,false,false,0,0,0,false,true));
        check(!ManagedVpnPolicy.compatible(false,false,true,true,0,0,0,false,true));
        check(!ManagedVpnPolicy.compatible(false,false,true,false,1,0,0,false,true));
        check(!ManagedVpnPolicy.compatible(false,false,true,false,0,1,0,false,true));
        check(!ManagedVpnPolicy.compatible(false,false,true,false,0,0,1,false,true));
        check(!ManagedVpnPolicy.compatible(false,false,false,false,0,0,0,true,true));
        check(!ManagedVpnPolicy.compatible(false,false,false,false,0,0,0,false,false));
        long[] delays={5000,10000,20000,40000,60000,60000};
        for(int i=0;i<delays.length;i++)check(ManagedVpnPolicy.retryDelay(i+1)==delays[i]);
        check(ManagedVpnPolicy.retryDelay(1000)==60000);
        check(ManagedVpnPolicy.manualStart(true,true,false,false,"disconnected",false));
        check(!ManagedVpnPolicy.manualStart(false,true,false,false,"disconnected",false));
        check(!ManagedVpnPolicy.manualStart(true,false,false,false,"disconnected",false));
        check(!ManagedVpnPolicy.manualStart(true,true,true,false,"disconnected",false));
        check(!ManagedVpnPolicy.manualStart(true,true,false,true,"disconnected",false));
        check(!ManagedVpnPolicy.manualStart(true,true,false,false,"connected",false));
        check(!ManagedVpnPolicy.manualStart(true,true,false,false,"connecting",false));
        check(!ManagedVpnPolicy.manualStart(true,true,false,false,"disconnected",true));
        check(ManagedVpnPolicy.ownsAttempt(true,false));
        check(!ManagedVpnPolicy.ownsAttempt(false,false));
        check(!ManagedVpnPolicy.ownsAttempt(true,true));
        check(ManagedVpnPolicy.startAdmission(true,false,false,true,false,false)==ManagedVpnPolicy.START_MANUAL);
        check(ManagedVpnPolicy.startAdmission(true,false,false,true,true,false)==ManagedVpnPolicy.START_MANAGED);
        check(ManagedVpnPolicy.startAdmission(false,true,false,true,false,false)==ManagedVpnPolicy.START_BOOTSTRAP);
        check(ManagedVpnPolicy.startAdmission(false,true,false,true,true,false)==ManagedVpnPolicy.START_MANAGED);
        check(ManagedVpnPolicy.startAdmission(false,false,true,true,false,false)==ManagedVpnPolicy.START_BOOTSTRAP);
        check(ManagedVpnPolicy.startAdmission(false,false,true,false,true,false)==ManagedVpnPolicy.START_REJECT);
        check(ManagedVpnPolicy.startAdmission(false,true,false,false,false,false)==ManagedVpnPolicy.START_REJECT);
        check(ManagedVpnPolicy.startAdmission(false,false,false,true,true,false)==ManagedVpnPolicy.START_REJECT);
        check(ManagedVpnPolicy.startAdmission(false,true,false,true,true,true)==ManagedVpnPolicy.START_REJECT);
        check(ManagedVpnPolicy.bootstrapMayContinue(true,false,100,120000));
        check(!ManagedVpnPolicy.bootstrapMayContinue(false,false,100,120000));
        check(!ManagedVpnPolicy.bootstrapMayContinue(true,true,100,120000));
        check(!ManagedVpnPolicy.bootstrapMayContinue(true,false,120000,120000));
        check(ManagedVpnPolicy.bootstrapMayEstablish(true,false,100,120000,true,true));
        check(!ManagedVpnPolicy.bootstrapMayEstablish(true,false,100,120000,false,true));
        check(!ManagedVpnPolicy.bootstrapMayEstablish(true,false,100,120000,true,false));
        check(!ManagedVpnPolicy.bootstrapMayEstablish(true,true,100,120000,true,true));
        check(!ManagedVpnPolicy.bootstrapMayEstablish(true,false,120000,120000,true,true));
        check(!ManagedVpnPolicy.bootstrapMayEstablish(false,false,100,120000,true,true));
        check(!ManagedVpnPolicy.mayProcessState(false,true,false));
        check(!ManagedVpnPolicy.mayProcessState(true,false,false));
        check(!ManagedVpnPolicy.mayProcessState(true,true,true));
        check(ManagedVpnPolicy.mayProcessState(true,true,false));
        System.out.println("PASS: 51 managed VPN compatibility, retry and lifecycle assertions");
    }
}
