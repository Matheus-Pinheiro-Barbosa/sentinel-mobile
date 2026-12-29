package com.megatronics.sentinel;
import android.content.*;
import java.util.*;
public final class Policy {
    public static SharedPreferences prefs(Context c) { return c.getSharedPreferences("sentinel", Context.MODE_PRIVATE); }
    private static Set<String> get(Context c,String k){ return new HashSet<>(prefs(c).getStringSet(k, new HashSet<>())); }
    private static void put(Context c,String k,Set<String> s){ prefs(c).edit().putStringSet(k,s).apply(); }
    public static Set<String> blocked(Context c) { return get(c,"blocked"); }
    public static void setBlocked(Context c, String pkg, boolean on) {
        Set<String> s = blocked(c); if (on) s.add(pkg); else s.remove(pkg); put(c,"blocked",s);
    }
    public static Set<String> blockedIps(Context c){ return get(c,"blockedIps"); }
    public static void setBlockedIp(Context c,String ip,boolean on){
        Set<String> s=blockedIps(c); if(on) s.add(ip.trim()); else s.remove(ip.trim()); put(c,"blockedIps",s);
    }
    public static Set<String> blockedDomains(Context c){ return get(c,"blockedDomains"); }
    public static void setBlockedDomain(Context c,String d,boolean on){
        Set<String> s=blockedDomains(c); String v=d.trim().toLowerCase(Locale.ROOT);
        if(on) s.add(v); else s.remove(v); put(c,"blockedDomains",s);
    }
    public static Set<String> knownDevices(Context c){ return get(c,"knownDevices"); }
    public static void trustDevices(Context c,Collection<String> ids){
        Set<String> s=knownDevices(c); s.addAll(ids); put(c,"knownDevices",s);
    }
    public static boolean dnsGuard(Context c) { return prefs(c).getBoolean("dnsGuard", true); }
    public static boolean guardOn(Context c){ return prefs(c).getBoolean("guardOn", false); }
}
