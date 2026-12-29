package com.megatronics.sentinel;
import java.util.*;
import java.util.concurrent.*;
/** Live connection registry fed by the local VPN (own implementation). */
public final class ConnRegistry {
    public static final class Conn {
        public String key, pkg, proto, dstIp, dns = "";
        public int dstPort;
        public long first = System.currentTimeMillis(), last = first;
        public long upBytes, downBytes, packets;
        public volatile boolean blocked;
    }
    private static final Map<String,Conn> MAP = new ConcurrentHashMap<>();
    public static Conn touch(String pkg,String proto,String dstIp,int dstPort,long bytes,boolean blocked){
        String key=pkg+"|"+proto+"|"+dstIp+":"+dstPort;
        Conn c=MAP.computeIfAbsent(key,k->{Conn n=new Conn();n.key=k;n.pkg=pkg;n.proto=proto;n.dstIp=dstIp;n.dstPort=dstPort;return n;});
        c.last=System.currentTimeMillis(); c.upBytes+=bytes; c.packets++; c.blocked=blocked;
        if(MAP.size()>600) prune(60_000);
        return c;
    }
    public static void down(String pkg,String proto,String dstIp,int dstPort,long bytes){
        Conn c=MAP.get(pkg+"|"+proto+"|"+dstIp+":"+dstPort);
        if(c!=null){c.downBytes+=bytes;c.last=System.currentTimeMillis();}
    }
    public static void attachDns(String pkg,String host){
        for(Conn c:MAP.values()) if(c.pkg.equals(pkg)&&c.dns.isEmpty()) c.dns=host;
    }
    public static List<Conn> snapshot(){
        prune(180_000);
        List<Conn> l=new ArrayList<>(MAP.values());
        l.sort((a,b)->Long.compare(b.last,a.last)); return l;
    }
    public static void prune(long maxAgeMs){
        long now=System.currentTimeMillis();
        MAP.values().removeIf(c->now-c.last>maxAgeMs);
    }
    public static int activeCount(){ prune(60_000); return MAP.size(); }
    public static void clear(){ MAP.clear(); }
}
