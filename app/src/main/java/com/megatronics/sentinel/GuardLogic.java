package com.megatronics.sentinel;
import java.util.*;
/** Pure defensive logic (own implementation, unit-tested). */
public final class GuardLogic {
    public static boolean ipBlocked(Set<String> rules, String ip) {
        if (rules == null || ip == null) return false;
        for (String r : rules) {
            if (r == null) continue; r = r.trim();
            if (r.equals(ip)) return true;
            if (r.endsWith("/24")) { String p = r.substring(0, r.length()-3); int i = p.lastIndexOf('.'); if (i>0 && ip.startsWith(p.substring(0,i+1))) return true; }
            if (r.endsWith("/16")) { String p = r.substring(0, r.length()-3); String[] a=p.split("\\."); if (a.length>=2 && ip.startsWith(a[0]+"."+a[1]+".")) return true; }
            if (r.endsWith(".") && ip.startsWith(r)) return true;
        }
        return false;
    }
    public static boolean domainBlocked(Set<String> rules, String host) {
        if (rules == null || host == null) return false;
        String h = host.toLowerCase(Locale.ROOT);
        for (String r : rules) { if (r==null) continue; String d=r.trim().toLowerCase(Locale.ROOT);
            if (h.equals(d) || h.endsWith("."+d)) return true; }
        return false;
    }
    public static boolean isTrackerDomain(String host) {
        if (host==null) return false; String h=host.toLowerCase(Locale.ROOT);
        String[] bad={"doubleclick","googlesyndication","google-analytics","facebook.net","graph.facebook","analytics","tracker","telemetry","ads.","adservice","scorecardresearch","hotjar","mixpanel","segment.io","amplitude","appsflyer","adjust.com","branch.io"};
        for(String b:bad) if(h.contains(b)) return true; return false;
    }
    public static List<String> newDevices(Set<String> known, Collection<String> found) {
        List<String> out=new ArrayList<>();
        if(found!=null) for(String f:found) if(known==null||!known.contains(f)) out.add(f);
        Collections.sort(out); return out;
    }
    public static int portRisk(Collection<Integer> ports) {
        int s=0; if(ports==null) return 0;
        for(int p:ports){ if(p==23||p==2323) s+=40; else if(p==445||p==3389||p==5900) s+=30;
            else if(p==4444||p==1337||p==31337) s+=50; else if(p==22) s+=10; else if(p==554) s+=15; }
        return Math.min(100,s);
    }
    public static String riskLabel(int score){ return score>=50?"ALTO":score>=25?"MÉDIO":score>0?"BAIXO":"OK"; }
    public static boolean validIp(String s){
        if(s==null) return false; String[] a=s.trim().split("\\."); if(a.length!=4) return false;
        for(String x:a){ try{int v=Integer.parseInt(x); if(v<0||v>255) return false;}catch(Exception e){return false;} } return true;
    }
}
