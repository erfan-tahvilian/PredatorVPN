// SPDX-License-Identifier: GPL-3.0-or-later
package com.foxvpn.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.util.Base64;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;

/** Portable backups use Android's document picker. Never expose decrypted payloads to WebView. */
final class BackupDocuments {
    static final int EXPORT=41, RESTORE=42;
    private static final int LIMIT=1024*1024;
    private final MainActivity owner;
    private Operation pending;
    private static final class Operation {
        final String id;
        final boolean export,accounts;
        volatile boolean cancelled;
        volatile String password;
        volatile byte[] packet;
        Operation(String id,boolean export,boolean accounts,String password){this.id=id;this.export=export;this.accounts=accounts;this.password=password;}
        void clear(){cancelled=true;password=null;packet=null;}
    }
    BackupDocuments(MainActivity owner){this.owner=owner;}
    private FoxApp app(){return (FoxApp)owner.getApplication();}
    private boolean ready(){return app().backend!=null&&!app().managedVpn()&&"disconnected".equals(app().connection())&&!app().state.optBoolean("busy")&&!app().state.optBoolean("pinging");}
    void begin(String id,boolean export,String password,boolean accounts){
        if(pending!=null){owner.respond(id,owner.envelope(false,"A backup operation is already in progress."));return;}
        if(!ready()){owner.respond(id,owner.envelope(false,"Disconnect VPN and finish account operations before using backups."));return;}
        Operation op=new Operation(id,export,accounts,password);pending=op;
        if(!export){pick(op);return;}
        app().actions.execute(()->{
            try{
                if(op.cancelled||!ready())throw new Exception("Backup operation cancelled.");
                JSONObject response=new JSONObject(app().backend.call("nativeBackupExport",new JSONArray().put(op.password).put(op.accounts).put(owner.backupLocationSort()).toString()));
                op.password=null;
                if(!response.optBoolean("ok"))throw new Exception(response.optString("error","Backup encryption failed."));
                byte[] packet=Base64.decode(response.getString("data"),Base64.NO_WRAP);
                if(packet.length>LIMIT)throw new Exception("Backup exceeds size limit.");
                if(op.cancelled){Arrays.fill(packet,(byte)0);return;}
                op.packet=packet;
                app().main.post(()->{if(pending==op&&!op.cancelled)pick(op);});
            }catch(Exception e){finish(op,false,"Could not create encrypted backup.",null);}
        });
    }
    private void pick(Operation op){
        try{
            Intent intent=new Intent(op.export?Intent.ACTION_CREATE_DOCUMENT:Intent.ACTION_OPEN_DOCUMENT).setType("application/octet-stream").addCategory(Intent.CATEGORY_OPENABLE);
            if(op.export)intent.putExtra(Intent.EXTRA_TITLE,"PredatorVPN-backup.pvbackup");
            owner.startActivityForResult(intent,op.export?EXPORT:RESTORE);
        }catch(Exception e){finish(op,false,"Could not open the document picker.",null);}
    }
    boolean result(int request,int result,Intent data){
        if(request!=EXPORT&&request!=RESTORE)return false;
        Operation op=pending;
        if(op==null||op.cancelled||op.export!=(request==EXPORT))return true;
        if(result!=Activity.RESULT_OK||data==null||data.getData()==null){finish(op,true,null,cancelled());return true;}
        Uri uri=data.getData();
        if(!"content".equals(uri.getScheme())){finish(op,false,"Invalid document selection.",null);return true;}
        app().actions.execute(()->{
            try{
                if(op.cancelled||!ready())throw new Exception("VPN state changed.");
                if(op.export){
                    byte[] packet=op.packet;
                    if(packet==null||packet.length>LIMIT)throw new Exception("Invalid backup.");
                    try(OutputStream stream=owner.getContentResolver().openOutputStream(uri,"rwt")){
                        if(stream==null)throw new Exception("Document unavailable.");
                        stream.write(packet);stream.flush();
                    }
                    finish(op,true,null,new JSONObject());
                }else{
                    try(InputStream stream=owner.getContentResolver().openInputStream(uri);ByteArrayOutputStream output=new ByteArrayOutputStream()){
                        if(stream==null)throw new Exception("Document unavailable.");
                        byte[] block=new byte[8192];int count;
                        while((count=stream.read(block))!=-1){if(op.cancelled||output.size()+count>LIMIT)throw new Exception("Backup exceeds size limit.");output.write(block,0,count);}
                        op.packet=output.toByteArray();
                    }
                    JSONObject preview=invokeRestore(op,false);
                    app().main.post(()->confirm(op,preview));
                }
            }catch(Exception e){finish(op,false,op.export?"Could not save encrypted backup.":"Could not unlock backup. Check its passphrase, format and account limit.",null);}
        });
        return true;
    }
    private JSONObject invokeRestore(Operation op,boolean apply)throws Exception{
        if(op.cancelled||!ready()||op.packet==null||op.password==null)throw new Exception("Restore unavailable.");
        JSONObject response=new JSONObject(app().backend.call(apply?"nativeBackupRestore":"nativeBackupPreview",new JSONArray().put(Base64.encodeToString(op.packet,Base64.NO_WRAP)).put(op.password).toString()));
        if(!response.optBoolean("ok"))throw new Exception(response.optString("error","Restore failed."));
        return response.getJSONObject("data");
    }
    private void confirm(Operation op,JSONObject preview){
        if(pending!=op||op.cancelled)return;
        if(owner.isFinishing()||owner.isDestroyed()||!ready()){finish(op,false,"Restore cancelled because the application state changed.",null);return;}
        new AlertDialog.Builder(owner.dialogContext()).setTitle(FoxApp.message(owner,"Restore encrypted backup"))
            .setMessage(FoxApp.message(owner,"Merge {added} saved account addresses and restore {settings} preferences? Existing sign-in sessions, routing rules and traffic history are preserved.","added",String.valueOf(preview.optInt("added")),"settings",String.valueOf(preview.optInt("settings"))))
            .setNegativeButton(FoxApp.message(owner,"Cancel"),(d,w)->finish(op,true,null,cancelled()))
            .setOnCancelListener(d->finish(op,true,null,cancelled()))
            .setPositiveButton(FoxApp.message(owner,"Restore"),(d,w)->app().actions.execute(()->{
                try{JSONObject restored=invokeRestore(op,true);op.password=null;finish(op,true,null,restored);}
                catch(Exception e){finish(op,false,"Could not restore backup. No incomplete restore was applied.",null);}
            })).show();
    }
    private static JSONObject cancelled(){JSONObject result=new JSONObject();try{result.put("cancelled",true);}catch(Exception ignored){}return result;}
    private void finish(Operation op,boolean ok,String error,JSONObject data){
        app().main.post(()->{
            if(pending!=op)return;
            pending=null;op.clear();
            try{owner.respond(op.id,new JSONObject().put("ok",ok).put("data",data==null?JSONObject.NULL:data).put("error",error==null?JSONObject.NULL:error).toString());}
            catch(Exception e){owner.respond(op.id,owner.envelope(false,"Backup operation failed."));}
        });
    }
    void destroy(){if(pending!=null){pending.clear();pending=null;}}
}
