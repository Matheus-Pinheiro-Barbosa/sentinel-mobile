package com.megatronics.sentinel;
import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.net.*;
import android.os.*;
import java.io.*;
import java.net.*;
import java.nio.*;
import java.nio.channels.*;
import java.util.*;
import java.util.concurrent.*;
public class SentinelVpnService extends VpnService {
    public static final String ACTION_START_CAPTURE = "capture";
    public static final String ACTION_START_FIREWALL = "firewall";
    public static final String ACTION_STOP = "stop";
    public static volatile boolean running;
    public static volatile String mode = "";
    private ParcelFileDescriptor tun;
    private FileOutputStream tunOut;
    private Thread reader;
    private volatile boolean alive;
    private final Map<String, UdpSession> udp = new ConcurrentHashMap<>();
    private final Map<String, TcpSession> tcp = new ConcurrentHashMap<>();
    private final Set<Integer> blockedUids = ConcurrentHashMap.newKeySet();
    private final Map<Integer,String> uidPkg = new ConcurrentHashMap<>();
    private OutputStream pcap;
    public static volatile SentinelVpnService instance;
    private final Object writeLock = new Object();

    @Override public int onStartCommand(Intent intent, int flags, int startId) { if (!Integrity.ok(this)) { stopSelf(); return START_NOT_STICKY; }
        String a = intent == null ? "" : intent.getAction();
        if (ACTION_STOP.equals(a)) { stopAll(); return START_NOT_STICKY; }
        instance=this;
        startForeground(7, notification("Sentinel monitorando (" + a + ")"));
        try { startVpn(ACTION_START_FIREWALL.equals(a)); }
        catch (Exception e) { FlowLog.alert("Falha ao iniciar VPN: " + e.getMessage()); stopAll(); }
        return START_STICKY;
    }
    private Notification notification(String text) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26)
            nm.createNotificationChannel(new NotificationChannel("sentinel", "Sentinel", NotificationManager.IMPORTANCE_LOW));
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Build.VERSION.SDK_INT >= 26
            ? new Notification.Builder(this, "sentinel") : new Notification.Builder(this);
        return b.setContentTitle("Sentinel ativo").setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock).setContentIntent(pi).setOngoing(true).build();
    }
    private void startVpn(boolean firewallOnly) throws Exception {
        stopTun();
        blockedUids.clear(); uidPkg.clear();
        PackageManager pm = getPackageManager();
        for (String pkg : Policy.blocked(this)) {
            try { int uid = pm.getApplicationInfo(pkg, 0).uid; blockedUids.add(uid); uidPkg.put(uid, pkg); }
            catch (Exception ignored) {}
        }
        Builder b = new Builder();
        b.setSession("Sentinel").setMtu(1500).setBlocking(true);
        b.addAddress("10.77.0.2", 32);
        b.addRoute("0.0.0.0", 0);
        b.addDnsServer("1.1.1.1"); b.addDnsServer("8.8.8.8");
        if (firewallOnly) {
            if (blockedUids.isEmpty()) { FlowLog.alert("Firewall: nenhum app bloqueado selecionado"); }
            for (String pkg : Policy.blocked(this)) {
                try { b.addAllowedApplication(pkg); } catch (Exception ignored) {}
            }
            try { b.addAddress("fd00:77::2", 128); b.addRoute("::", 0); } catch (Exception ignored) {}
            mode = "firewall";
        } else {
            try { b.addDisallowedApplication(getPackageName()); } catch (Exception ignored) {}
            mode = "captura";
            openPcap();
        }
        tun = b.establish();
        if (tun == null) throw new IOException("VPN não estabelecida (consentimento?)");
        tunOut = new FileOutputStream(tun.getFileDescriptor());
        alive = true; running = true;
        FlowLog.add("VPN iniciada: " + mode + (firewallOnly ? " (só apps bloqueados entram e são descartados)" : " (IPv4, captura local)"));
        reader = new Thread(this::readLoop, "sentinel-tun");
        reader.start();
    }
    private void openPcap() {
        try {
            File dir = getExternalFilesDir(null);
            File f = new File(dir, "sentinel-" + System.currentTimeMillis() + ".pcap");
            pcap = new BufferedOutputStream(new FileOutputStream(f));
            ByteBuffer h = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
            h.putInt(0xa1b2c3d4); h.putShort((short)2); h.putShort((short)4);
            h.putInt(0); h.putInt(0); h.putInt(65535); h.putInt(101);
            pcap.write(h.array()); pcap.flush();
            FlowLog.pcapPath = f.getAbsolutePath();
        } catch (Exception e) { FlowLog.alert("PCAP: " + e.getMessage()); }
    }
    private synchronized void writePcap(byte[] data, int len) {
        if (pcap == null) return;
        try {
            long now = System.currentTimeMillis();
            ByteBuffer h = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
            h.putInt((int)(now/1000)); h.putInt((int)((now%1000)*1000));
            h.putInt(len); h.putInt(len);
            pcap.write(h.array()); pcap.write(data, 0, len); pcap.flush();
        } catch (Exception ignored) {}
    }
    private void readLoop() {
        FileInputStream in = new FileInputStream(tun.getFileDescriptor());
        byte[] buf = new byte[32767];
        while (alive) {
            int len;
            try { len = in.read(buf); } catch (Exception e) { break; }
            if (len <= 0) continue;
            byte[] data = Arrays.copyOf(buf, len);
            FlowLog.packets++; FlowLog.bytes += len;
            if ("firewall".equals(mode)) { FlowLog.blocked++; continue; }
            writePcap(data, len);
            Packet p = Packet.parse(data, len);
            if (p == null) continue;
            int uid = ownerUid(p);
            String pkg = pkgFor(uid);
            String dstIp = Packet.ip(p.dstIp);
            boolean blocked = blockedUids.contains(uid)
                || Policy.blocked(this).contains(pkg)
                || GuardLogic.ipBlocked(Policy.blockedIps(this), dstIp);
            ConnRegistry.touch(pkg, p.protoName(), dstIp, p.dstPort, len, blocked);
            if (blocked) {
                FlowLog.blocked++;
                FlowLog.add("BLOQUEADO " + pkg + " " + p.protoName() + " → " + dstIp + ":" + p.dstPort);
                continue;
            }
            if (TrackerDetector.suspiciousPort(p.dstPort))
                Alerts.notify(this, "susport-"+pkg+"-"+p.dstPort, "⚠ Conexão suspeita",
                    pkg + " → " + dstIp + ":" + p.dstPort + " (" + p.protoName() + ")");
            if (p.protocol == 17) {
                logFlow(p, pkg);
                if (p.dstPort == 53 && dnsCheck(p, pkg)) { FlowLog.blocked++; continue; }
                handleUdp(p, pkg);
            } else if (p.protocol == 6) {
                if ((p.tcpFlags & 0x02) != 0 && (p.tcpFlags & 0x10) == 0) logFlow(p, pkg);
                handleTcp(p, pkg);
            }
        }
    }
    private final Set<String> seenFlows = ConcurrentHashMap.newKeySet();
    private void logFlow(Packet p, String pkg) {
        String key = pkg + p.protocol + Packet.ip(p.dstIp) + p.dstPort;
        if (seenFlows.add(key))
            FlowLog.add(pkg + " " + p.protoName() + " → " + Packet.ip(p.dstIp) + ":" + p.dstPort);
        if (seenFlows.size() > 2000) seenFlows.clear();
    }
    /** @return true if the DNS query must be dropped (blocked domain). */
    private boolean dnsCheck(Packet p, String pkg) {
        try {
            byte[] d = p.payload;
            if (d.length < 13) return false;
            StringBuilder name = new StringBuilder();
            int i = 12;
            while (i < d.length && d[i] != 0) {
                int l = d[i] & 0xFF; i++;
                if (name.length() > 0) name.append('.');
                name.append(new String(d, i, Math.min(l, d.length - i), "UTF-8"));
                i += l;
            }
            String n = name.toString().toLowerCase(Locale.ROOT);
            FlowLog.add("DNS " + pkg + " → " + n);
            ConnRegistry.attachDns(pkg, n);
            if (GuardLogic.domainBlocked(Policy.blockedDomains(this), n)) {
                FlowLog.add("BLOQUEADO DNS " + n + " (" + pkg + ")");
                return true;
            }
            if (Policy.dnsGuard(this) && GuardLogic.isTrackerDomain(n))
                Alerts.notify(this, "dns-"+n, "⚠ DNS rastreador/ads", n + " (" + pkg + ") — alerta; bloqueie o domínio na aba Firewall se quiser cortar");
            return false;
        } catch (Exception ignored) { return false; }
    }
    private int ownerUid(Packet p) {
        if (Build.VERSION.SDK_INT < 29 || p.srcPort == 0) return -1;
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            return cm.getConnectionOwnerUid(p.protocol,
                new InetSocketAddress(InetAddress.getByAddress(p.srcIp), p.srcPort),
                new InetSocketAddress(InetAddress.getByAddress(p.dstIp), p.dstPort));
        } catch (Exception e) { return -1; }
    }
    private String pkgFor(int uid) {
        if (uid < 0) return "desconhecido";
        String cached = uidPkg.get(uid);
        if (cached != null) return cached;
        String[] pkgs = getPackageManager().getPackagesForUid(uid);
        String name = pkgs != null && pkgs.length > 0 ? pkgs[0] : ("uid " + uid);
        uidPkg.put(uid, name);
        return name;
    }
    private void writeTun(byte[] packet) {
        synchronized (writeLock) {
            try { if (tunOut != null) { tunOut.write(packet); tunOut.flush(); } } catch (Exception ignored) {}
        }
        writePcap(packet, packet.length);
    }
    // ---------- UDP ----------
    private class UdpSession {
        DatagramChannel ch; byte[] srcIp, dstIp; int srcPort, dstPort; String pkg=""; long last = System.currentTimeMillis();
    }
    private void handleUdp(Packet p, String pkg) {
        String key = Packet.ip(p.srcIp)+":"+p.srcPort+"-"+Packet.ip(p.dstIp)+":"+p.dstPort;
        UdpSession s = udp.get(key);
        try {
            if (s == null) {
                s = new UdpSession();
                s.srcIp = p.srcIp; s.dstIp = p.dstIp; s.srcPort = p.srcPort; s.dstPort = p.dstPort; s.pkg = pkg;
                s.ch = DatagramChannel.open();
                protect(s.ch.socket());
                s.ch.connect(new InetSocketAddress(InetAddress.getByAddress(p.dstIp), p.dstPort));
                udp.put(key, s);
                final UdpSession fs = s;
                new Thread(() -> {
                    ByteBuffer rb = ByteBuffer.allocate(32767);
                    while (alive && fs.ch.isOpen()) {
                        try {
                            rb.clear();
                            int n = fs.ch.read(rb);
                            if (n <= 0) continue;
                            fs.last = System.currentTimeMillis();
                            byte[] payload = Arrays.copyOf(rb.array(), n);
                            ConnRegistry.down(fs.pkg,"UDP",Packet.ip(fs.dstIp),fs.dstPort,n);
                            writeTun(Packet.udp(fs.dstIp, fs.srcIp, fs.dstPort, fs.srcPort, payload));
                        } catch (Exception e) { break; }
                    }
                    udp.remove(key);
                }, "sentinel-udp").start();
            }
            s.last = System.currentTimeMillis();
            s.ch.write(ByteBuffer.wrap(p.payload));
        } catch (Exception e) { udp.remove(key); }
    }
    // ---------- TCP ----------
    private class TcpSession {
        Socket socket; byte[] srcIp, dstIp; int srcPort, dstPort; String pkg="";
        long clientSeq, serverSeq; volatile boolean open;
    }
    private void handleTcp(Packet p, String pkg) {
        String key = Packet.ip(p.srcIp)+":"+p.srcPort+"-"+Packet.ip(p.dstIp)+":"+p.dstPort;
        boolean syn = (p.tcpFlags & 0x02) != 0, ackF = (p.tcpFlags & 0x10) != 0;
        boolean fin = (p.tcpFlags & 0x01) != 0, rst = (p.tcpFlags & 0x04) != 0;
        TcpSession s = tcp.get(key);
        if (rst) { closeTcp(key, s); return; }
        if (syn && !ackF) {
            if (s != null) return;
            s = new TcpSession();
            s.srcIp = p.srcIp; s.dstIp = p.dstIp; s.srcPort = p.srcPort; s.dstPort = p.dstPort; s.pkg = pkg;
            s.clientSeq = p.seq + 1;
            s.serverSeq = (System.nanoTime() & 0x7FFFFFFF);
            tcp.put(key, s);
            final TcpSession fs = s;
            new Thread(() -> {
                try {
                    fs.socket = new Socket();
                    protect(fs.socket);
                    fs.socket.connect(new InetSocketAddress(InetAddress.getByAddress(fs.dstIp), fs.dstPort), 10000);
                    fs.open = true;
                    writeTun(Packet.tcp(fs.dstIp, fs.srcIp, fs.dstPort, fs.srcPort, fs.serverSeq, fs.clientSeq, 0x12, new byte[0]));
                    fs.serverSeq += 1;
                    InputStream in = fs.socket.getInputStream();
                    byte[] rb = new byte[16384];
                    int n;
                    while (alive && fs.open && (n = in.read(rb)) >= 0) {
                        if (n == 0) continue;
                        byte[] payload = Arrays.copyOf(rb, n);
                        ConnRegistry.down(fs.pkg,"TCP",Packet.ip(fs.dstIp),fs.dstPort,n);
                        writeTun(Packet.tcp(fs.dstIp, fs.srcIp, fs.dstPort, fs.srcPort, fs.serverSeq, fs.clientSeq, 0x18, payload));
                        fs.serverSeq += n;
                    }
                    writeTun(Packet.tcp(fs.dstIp, fs.srcIp, fs.dstPort, fs.srcPort, fs.serverSeq, fs.clientSeq, 0x11, new byte[0]));
                    fs.serverSeq += 1;
                } catch (Exception e) {
                    writeTun(Packet.tcp(fs.dstIp, fs.srcIp, fs.dstPort, fs.srcPort, fs.serverSeq, fs.clientSeq, 0x14, new byte[0]));
                } finally { closeTcp(key, fs); }
            }, "sentinel-tcp").start();
            return;
        }
        if (s == null) return;
        if (p.payload.length > 0 && s.open && s.socket != null) {
            try {
                s.socket.getOutputStream().write(p.payload);
                s.socket.getOutputStream().flush();
                s.clientSeq = p.seq + p.payload.length;
                writeTun(Packet.tcp(s.dstIp, s.srcIp, s.dstPort, s.srcPort, s.serverSeq, s.clientSeq, 0x10, new byte[0]));
            } catch (Exception e) { closeTcp(key, s); }
        }
        if (fin) {
            s.clientSeq = p.seq + p.payload.length + 1;
            writeTun(Packet.tcp(s.dstIp, s.srcIp, s.dstPort, s.srcPort, s.serverSeq, s.clientSeq, 0x10, new byte[0]));
            closeTcp(key, s);
        }
    }
    private void closeTcp(String key, TcpSession s) {
        tcp.remove(key);
        if (s != null) { s.open = false; try { if (s.socket != null) s.socket.close(); } catch (Exception ignored) {} }
    }
    /** Immediately cut live sessions to an IP and/or from a package (block now). */
    public void killSessions(String dstIp, String pkg) {
        for (Map.Entry<String,UdpSession> e : new ArrayList<>(udp.entrySet())) {
            UdpSession s = e.getValue();
            if ((dstIp != null && Packet.ip(s.dstIp).equals(dstIp)) || (pkg != null && pkg.equals(s.pkg))) {
                try { s.ch.close(); } catch (Exception ignored) {} udp.remove(e.getKey());
            }
        }
        for (Map.Entry<String,TcpSession> e : new ArrayList<>(tcp.entrySet())) {
            TcpSession s = e.getValue();
            if ((dstIp != null && Packet.ip(s.dstIp).equals(dstIp)) || (pkg != null && pkg.equals(s.pkg)))
                closeTcp(e.getKey(), s);
        }
        FlowLog.add("Conexões cortadas: " + (dstIp != null ? dstIp : "") + " " + (pkg != null ? pkg : ""));
    }
    private void stopTun() {
        alive = false;
        for (UdpSession s : udp.values()) try { s.ch.close(); } catch (Exception ignored) {}
        udp.clear();
        for (TcpSession s : new ArrayList<>(tcp.values())) { s.open = false; try { if (s.socket != null) s.socket.close(); } catch (Exception ignored) {} }
        tcp.clear(); seenFlows.clear(); ConnRegistry.clear();
        try { if (pcap != null) pcap.close(); } catch (Exception ignored) {}
        pcap = null;
        try { if (tun != null) tun.close(); } catch (Exception ignored) {}
        tun = null; tunOut = null;
    }
    private void stopAll() {
        stopTun(); running = false; mode = "";
        FlowLog.add("VPN parada");
        stopForeground(true); stopSelf();
    }
    @Override public void onRevoke() { stopAll(); }
    @Override public void onDestroy() { stopTun(); running = false; super.onDestroy(); }
}
