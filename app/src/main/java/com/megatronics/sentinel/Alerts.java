package com.megatronics.sentinel;
import android.app.*;
import android.content.*;
import android.os.*;
import java.util.*;
import java.util.concurrent.*;
/** Local notifications with anti-spam cooldown. Nothing leaves the device. */
public final class Alerts {
    private static final Map<String,Long> LAST=new ConcurrentHashMap<>();
    public static void notify(Context ctx,String key,String title,String text){
        long now=System.currentTimeMillis();
        Long prev=LAST.get(key);
        if(prev!=null && now-prev<10*60_000) return;
        LAST.put(key,now);
        FlowLog.alert(title+": "+text);
        try{
            NotificationManager nm=ctx.getSystemService(NotificationManager.class);
            if(Build.VERSION.SDK_INT>=26)
                nm.createNotificationChannel(new NotificationChannel("alerts","Alertas Sentinel",NotificationManager.IMPORTANCE_HIGH));
            Intent open=new Intent(ctx,MainActivity.class);
            PendingIntent pi=PendingIntent.getActivity(ctx,key.hashCode(),open,PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
            Notification.Builder b=Build.VERSION.SDK_INT>=26?new Notification.Builder(ctx,"alerts"):new Notification.Builder(ctx);
            nm.notify(key.hashCode(),b.setContentTitle(title).setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setSmallIcon(android.R.drawable.ic_dialog_alert).setContentIntent(pi).setAutoCancel(true).build());
        }catch(Exception ignored){}
    }
}
