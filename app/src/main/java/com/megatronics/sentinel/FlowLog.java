package com.megatronics.sentinel;
import java.text.SimpleDateFormat;
import java.util.*;
public final class FlowLog {
    public static final List<String> lines = Collections.synchronizedList(new ArrayList<>());
    public static final List<String> alerts = Collections.synchronizedList(new ArrayList<>());
    public static volatile Runnable listener;
    public static volatile long packets, bytes, blocked;
    public static volatile String pcapPath = "";
    private static final SimpleDateFormat F = new SimpleDateFormat("HH:mm:ss", Locale.getDefault());
    public static void add(String s) {
        lines.add(0, F.format(new Date()) + "  " + s);
        while (lines.size() > 300) lines.remove(lines.size()-1);
        Runnable r = listener; if (r != null) r.run();
    }
    public static void alert(String s) {
        alerts.add(0, F.format(new Date()) + "  ⚠ " + s);
        while (alerts.size() > 100) alerts.remove(alerts.size()-1);
        add("ALERTA: " + s);
    }
}
