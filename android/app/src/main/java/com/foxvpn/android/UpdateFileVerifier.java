// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Build;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Verify a user-selected APK, without downloading it or invoking an installer. */
final class UpdateFileVerifier {
    private static final long LIMIT=256L*1024*1024;
    private static long versionCode(PackageInfo p){return Build.VERSION.SDK_INT>=28?p.getLongVersionCode():p.versionCode;}
    private static List<String> signers(PackageInfo p)throws Exception{
        Signature[] values=Build.VERSION.SDK_INT>=28?(p.signingInfo==null?null:p.signingInfo.getApkContentsSigners()):p.signatures;
        if(values==null||values.length==0)throw new Exception("APK signing certificate unavailable.");
        List<String> hashes=new ArrayList<>();
        for(Signature signature:values)hashes.add(hex(MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())));
        Collections.sort(hashes);return hashes;
    }
    static String hex(byte[] data){
        StringBuilder out=new StringBuilder(data.length*2);
        for(byte b:data){out.append(Character.forDigit((b>>>4)&15,16));out.append(Character.forDigit(b&15,16));}return out.toString();
    }
    static JSONObject verify(Context context,Uri uri,JSONObject metadata)throws Exception{
        long size=metadata.optLong("size",-1);
        String expected=metadata.optString("sha256"),version=metadata.optString("latestVersion"),name=metadata.optString("name");
        if(!metadata.optBoolean("available")||size<=0||size>LIMIT||!expected.matches("[a-f0-9]{64}")||!version.matches("(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})")||!name.matches("PredatorVPN-"+java.util.regex.Pattern.quote(version)+"-Android-(arm64-v8a|armeabi-v7a|x86_64|x86|universal)\\.apk"))throw new Exception("Verified release metadata unavailable.");
        if(uri==null||!"content".equals(uri.getScheme()))throw new Exception("Invalid document selection.");
        File temporary=File.createTempFile("update-verification-",".apk",context.getCacheDir());
        try{
            MessageDigest digest=MessageDigest.getInstance("SHA-256");
            long count=0;
            try(InputStream input=context.getContentResolver().openInputStream(uri);FileOutputStream output=new FileOutputStream(temporary)){
                if(input==null)throw new Exception("Cannot read selected APK.");
                byte[] buffer=new byte[65536];int n;
                while((n=input.read(buffer))!=-1){count+=n;if(count>size)throw new Exception("Package size does not match the official release.");digest.update(buffer,0,n);output.write(buffer,0,n);}
            }
            if(count!=size)throw new Exception("Package size does not match the official release.");
            if(!MessageDigest.isEqual(hex(digest.digest()).getBytes(java.nio.charset.StandardCharsets.US_ASCII),expected.getBytes(java.nio.charset.StandardCharsets.US_ASCII)))throw new Exception("Package SHA-256 does not match the official release. Do not install it.");
            PackageManager pm=context.getPackageManager();
            int flags=Build.VERSION.SDK_INT>=28?PackageManager.GET_SIGNING_CERTIFICATES:PackageManager.GET_SIGNATURES;
            PackageInfo installed=pm.getPackageInfo(context.getPackageName(),flags);
            PackageInfo archive=pm.getPackageArchiveInfo(temporary.getAbsolutePath(),flags);
            if(archive==null||!context.getPackageName().equals(archive.packageName)||!version.equals(archive.versionName)||versionCode(archive)<=versionCode(installed))throw new Exception("APK package identity or version does not match.");
            if(!signers(installed).equals(signers(archive)))throw new Exception("APK signing certificate differs from the installed application. Do not install it.");
            return new JSONObject().put("verified",true).put("certificateMatched",true).put("version",version).put("name",name);
        }finally{if(!temporary.delete())temporary.deleteOnExit();}
    }
}
