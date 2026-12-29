package com.megatronics.sentinel;
import android.app.*;
import android.bluetooth.*;
import android.bluetooth.le.*;
import android.content.*;
import android.content.pm.*;
import android.net.*;
import android.net.wifi.*;
import android.os.*;
import android.util.SparseArray;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
/**
 * Vigia: periodic defensive watch while enabled by the user.
 * - New LAN device vs trusted baseline -> alert (possible intruder)
 * - Gateway MAC change -> alert (possible ARP spoofing)
 * - BLE tracker nearby -> alert
 * Concepts inspired by open-source defensive tools (see README credits);
 * this is an original implementation, no third-party code copied.
 */
public class GuardService extends Service {
    public static final String ACTION_START="guard-start", ACTION_STOP="guard-stop";
    public static volatile boolean running;
    private volatile boolean alive;
    private Thread loop;
    private BluetoothLeScanner scanner;
    private ScanCallback callback;

    @Override public IBinder onBind(Intent i){ return null; }
    @Override public int onStartCommand(Intent intent,int flags,int startId){ if (!Integrity.ok(this)) { stopSelf(); return START_NOT_STICKY; }
        String a=intent==null?"":intent.getAction();
        if(ACTION_STOP.equals(a)){ stopAll(); return START_NOT_STICKY; }
        startForeground(8, notification("Vigia ativo: novo dispositivo, gateway e rastreadores"));
        if(!alive){
            alive=true; running=true;
            Policy.prefs(this).edit().putBoolean("guardOn",true).apply();
            loop=new Thread(this::runLoop,"sentinel-guard"); loop.start();
            FlowLog.add("Vigia ligado (checagem a cada 3 min)");
        }
        return START_STICKY;
    }
    private Notification notification(String text){
        NotificationManager nm=getSystemService(NotificationManager.class);
        if(Build.VERSION.SDK_INT>=26)
            nm.createNotificationChannel(new NotificationChannel("sentinel","Sentinel",NotificationManager.IMPORTANCE_LOW));
        Intent open=new Intent(this,MainActivity.class);
        PendingIntent pi=PendingIntent.getActivity(this,1,open,PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b=Build.VERSION.SDK_INT>=26?new Notification.Builder(this,"sentinel"):new Notification.Builder(this);
        return b.setContentTitle("Sentinel Vigia").setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock).setContentIntent(pi).setOngoing(true).build();
    }
    private void runLoop(){
        while(alive){
            try{ checkLan(); }catch(Exception ignored){}
            try{ checkBle(); }catch(Exception ignored){}
            for(int i=0;i<180 && alive;i++){ try{Thread.sleep(1000);}catch(Exception e){break;} }
        }
    }
    static String intIp(int ip){return (ip&0xFF)+"."+((ip>>8)&0xFF)+"."+((ip>>16)&0xFF)+"."+((ip>>24)&0xFF);}
    private void checkLan() throws Exception {
        WifiManager wm=(WifiManager)getApplicationContext().getSystemService(WIFI_SERVICE);
        DhcpInfo dhcp=wm==null?null:wm.getDhcpInfo();
        if(dhcp==null||dhcp.ipAddress==0) return;
        String base=intIp(dhcp.ipAddress), gateway=intIp(dhcp.gateway);
        String prefix=base.substring(0,base.lastIndexOf('.')+1);
        ExecutorService ex=Executors.newFixedThreadPool(48);
        List<Future<String>> futs=new ArrayList<>();
        for(int i=1;i<=254;i++){
            final String ip=prefix+i; if(ip.equals(base)) continue;
            futs.add(ex.submit(()->{
                try{ if(InetAddress.getByName(ip).isReachable(300)) return ip; }catch(Exception ignored){}
                for(int port:new int[]{80,443,22,53,445,3389,8080,554}){
                    try(Socket s=new Socket()){ s.connect(new InetSocketAddress(ip,port),200); return ip; }catch(Exception ignored){}
                }
                return null;
            }));
        }
        Set<String> found=new TreeSet<>();
        for(Future<String> f:futs){ try{String r=f.get(); if(r!=null) found.add(r);}catch(Exception ignored){} }
        ex.shutdown();
        Map<String,String> arp=arpTable();
        found.addAll(arp.keySet());
        found.remove(base);
        // identity = MAC when known, else IP
        Set<String> ids=new TreeSet<>();
        Map<String,String> idToIp=new HashMap<>();
        for(String ip:found){ String id=arp.containsKey(ip)?arp.get(ip).toLowerCase(Locale.ROOT):ip; ids.add(id); idToIp.put(id,ip); }
        SharedPreferences p=Policy.prefs(this);
        Set<String> known=new HashSet<>(p.getStringSet("knownDevices",new HashSet<>()));
        String ssid="";
        try{ WifiInfo wi=wm.getConnectionInfo(); if(wi!=null&&wi.getSSID()!=null) ssid=wi.getSSID(); }catch(Exception ignored){}
        String lastSsid=p.getString("guardSsid","");
        if(known.isEmpty() || !ssid.equals(lastSsid)){
            // baseline for this network: trust current devices, no false alarm
            p.edit().putStringSet("knownDevices",ids).putString("guardSsid",ssid).apply();
            FlowLog.add("Vigia: base criada em "+ssid+" com "+ids.size()+" dispositivo(s) confiável(is)");
        } else {
            for(String id:GuardLogic.newDevices(known,ids)){
                String ip=idToIp.getOrDefault(id,id);
                Alerts.notify(this,"intruder-"+id,"⚠ Possível invasor na rede",
                    "Novo dispositivo "+ip+" ("+id+") entrou no Wi-Fi "+ssid+". Se não reconhece, troque a senha do Wi-Fi e confira no roteador.");
            }
        }
        // gateway MAC watch (ARP spoofing suspicion)
        String gwMac=arp.get(gateway);
        if(gwMac!=null){
            String saved=p.getString("gatewayMac","");
            if(saved.isEmpty()) p.edit().putString("gatewayMac",gwMac).apply();
            else if(!saved.equalsIgnoreCase(gwMac))
                Alerts.notify(this,"gwmac","⚠ Gateway mudou de MAC",
                    "O roteador "+gateway+" estava "+saved+" e agora é "+gwMac+". Pode ser troca de roteador ou ARP spoofing — confira.");
        }
        p.edit().putString("guardLastCheck",new java.text.SimpleDateFormat("dd/MM HH:mm",Locale.getDefault()).format(new Date()))
         .putInt("guardDeviceCount",ids.size()).apply();
    }
    private Map<String,String> arpTable(){
        Map<String,String> m=new HashMap<>();
        try(BufferedReader r=new BufferedReader(new FileReader("/proc/net/arp"))){
            String line; r.readLine();
            while((line=r.readLine())!=null){
                String[] parts=line.trim().split("\\s+");
                if(parts.length>=4&&!parts[3].equals("00:00:00:00:00:00")) m.put(parts[0],parts[3]);
            }
        }catch(Exception ignored){}
        return m;
    }
    private void checkBle(){
        if(Build.VERSION.SDK_INT>=31 && checkSelfPermission(android.Manifest.permission.BLUETOOTH_SCAN)!=PackageManager.PERMISSION_GRANTED) return;
        BluetoothManager bm=getSystemService(BluetoothManager.class);
        BluetoothAdapter ad=bm==null?null:bm.getAdapter();
        if(ad==null||!ad.isEnabled()) return;
        scanner=ad.getBluetoothLeScanner(); if(scanner==null) return;
        callback=new ScanCallback(){
            @Override public void onScanResult(int type,android.bluetooth.le.ScanResult r){
                Map<Integer,byte[]> mfr=new HashMap<>(); List<String> uuids=new ArrayList<>(); String name=null;
                try{name=r.getDevice().getName();}catch(SecurityException ignored){}
                if(r.getScanRecord()!=null){
                    if(name==null) name=r.getScanRecord().getDeviceName();
                    SparseArray<byte[]> sa=r.getScanRecord().getManufacturerSpecificData();
                    if(sa!=null) for(int i=0;i<sa.size();i++) mfr.put(sa.keyAt(i),sa.valueAt(i));
                    if(r.getScanRecord().getServiceUuids()!=null)
                        for(ParcelUuid u:r.getScanRecord().getServiceUuids()) uuids.add(u.toString());
                }
                String tracker=TrackerDetector.detect(mfr,uuids,name);
                if(tracker!=null && r.getRssi()>-70)
                    Alerts.notify(GuardService.this,"tracker-"+r.getDevice().getAddress(),
                        "⚠ Rastreador perto de você",tracker+" "+r.getDevice().getAddress()+" ("+r.getRssi()+" dBm)");
            }
        };
        try{
            scanner.startScan(null,new ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_POWER).build(),callback);
            Thread.sleep(15000);
            scanner.stopScan(callback);
        }catch(Exception ignored){}
    }
    private void stopAll(){
        alive=false; running=false;
        Policy.prefs(this).edit().putBoolean("guardOn",false).apply();
        try{ if(scanner!=null&&callback!=null) scanner.stopScan(callback); }catch(Exception ignored){}
        FlowLog.add("Vigia desligado");
        stopForeground(true); stopSelf();
    }
    @Override public void onDestroy(){ alive=false; running=false; super.onDestroy(); }
}
