package com.megatronics.sentinel;
import java.io.*;
import java.net.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.zip.*;
/**
 * Field/lab tools: non-destructive checks for targets the user declared as
 * theirs or laboratory. No exploit payloads, no credential attacks, no DoS,
 * no deauthentication or password cracking.
 */
public final class FieldTools {
    public static String recon(String host) {
        StringBuilder sb = new StringBuilder("Recon: ").append(host).append("\n");
        sb.append(NetTools.dnsLookup(host)).append("\n");
        List<Integer> open = NetTools.portScan(host, NetTools.COMMON_PORTS, 300);
        sb.append("Portas abertas: ").append(open).append("\n");
        for (int p : open) sb.append(p).append("/tcp ").append(NetTools.serviceName(p)).append("\n");
        int risk = GuardLogic.portRisk(open);
        sb.append("Risco de exposição: ").append(GuardLogic.riskLabel(risk)).append(" (").append(risk).append("/100)");
        return sb.toString();
    }
    public static String fingerprint(String host) {
        StringBuilder sb = new StringBuilder("Fingerprint: ").append(host).append("\n");
        int[] ports = {21,22,23,25,80,110,143,443,554,1883,8080,8443,8883};
        List<Integer> open = NetTools.portScan(host, ports, 350);
        if (open.isEmpty()) sb.append("Nenhum serviço comum respondeu.");
        for (int p : open) {
            sb.append(p).append(" ").append(NetTools.serviceName(p)).append(": ");
            sb.append(p == 443 || p == 8443 ? NetTools.tlsCheck(host, p).replace("\n", " | ")
                                             : NetTools.banner(host, p)).append("\n");
        }
        return sb.toString().trim();
    }
    /** Public-PoC exposure check: banner/version hygiene only, never runs a PoC. */
    public static String pocExposure(String host) {
        String fp = fingerprint(host);
        StringBuilder sb = new StringBuilder(fp).append("\n\nChecagem de exposição (sem executar PoC):\n");
        String low = fp.toLowerCase(Locale.ROOT);
        boolean any = false;
        if (low.contains("23 telnet")) { sb.append("• Telnet aberto: texto puro, desative ou troque por SSH.\n"); any = true; }
        if (low.contains("445") || low.contains("smb")) { sb.append("• SMB exposto: atualize e restrinja à LAN.\n"); any = true; }
        if (low.contains("3389") || low.contains("rdp")) { sb.append("• RDP exposto: exija VPN e autenticação forte.\n"); any = true; }
        if (low.contains("554") || low.contains("rtsp")) { sb.append("• Câmera/RTSP: troque senha padrão e atualize firmware.\n"); any = true; }
        if (low.contains("1883") || low.contains("mqtt")) { sb.append("• MQTT sem TLS: exija autenticação/TLS (8883).\n"); any = true; }
        if (low.contains("expirado")) { sb.append("• Certificado TLS expirado.\n"); any = true; }
        if (!any) sb.append("• Nenhuma exposição clássica detectada nos banners.");
        sb.append("\nPoC público só deve ser reproduzido em laboratório isolado, com snapshot/backup.");
        return sb.toString();
    }
    /** Limited HTTP robustness check for a lab target: few requests, low rate. */
    public static String httpRobustness(String host) {
        StringBuilder sb = new StringBuilder("Robustez HTTP (laboratório, ").append(host).append(")\n");
        String[] probes = {
            "GET / HTTP/1.0\r\nHost: " + host + "\r\n\r\n",
            "GET /" + repeat("a", 512) + " HTTP/1.0\r\nHost: " + host + "\r\n\r\n",
            "GET / HTTP/1.0\r\nHost: " + host + "\r\nX-Test: " + repeat("b", 1024) + "\r\n\r\n",
            "OPTIONS / HTTP/1.0\r\nHost: " + host + "\r\n\r\n"
        };
        int port = NetTools.portScan(host, new int[]{80,8080,8000}, 400).stream().findFirst().orElse(80);
        for (int i = 0; i < probes.length; i++) {
            long t0 = System.currentTimeMillis();
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(host, port), 2500); s.setSoTimeout(2500);
                s.getOutputStream().write(probes[i].getBytes("UTF-8")); s.getOutputStream().flush();
                byte[] buf = new byte[256]; int n = s.getInputStream().read(buf);
                String first = n > 0 ? new String(buf, 0, n, "UTF-8").split("\r?\n")[0] : "(sem resposta)";
                sb.append(i + 1).append(": ").append(first).append(" em ")
                  .append(System.currentTimeMillis() - t0).append(" ms\n");
            } catch (Exception e) {
                sb.append(i + 1).append(": erro ").append(e.getMessage()).append("\n");
            }
            try { Thread.sleep(400); } catch (InterruptedException ignored) {}
        }
        sb.append("Limite: 4 requisições espaçadas; sem carga, sem bypass, sem credenciais.");
        return sb.toString();
    }
    private static String repeat(String s, int n) { StringBuilder b = new StringBuilder(); for (int i=0;i<n;i++) b.append(s); return b.toString(); }
    /** IoT discovery: SSDP/UPnP multicast + MQTT/Telnet/RTSP service presence. */
    public static String iotDiscovery(String host) {
        StringBuilder sb = new StringBuilder("Discovery IoT\n");
        sb.append("SSDP/UPnP (multicast LAN):\n").append(ssdp()).append("\n");
        if (host != null && !host.trim().isEmpty()) {
            int[] ports = {23,554,1883,8883,1900,5000,8080,9100};
            List<Integer> open = NetTools.portScan(host.trim(), ports, 350);
            sb.append("Alvo ").append(host.trim()).append(" portas IoT abertas: ").append(open).append("\n");
            for (int p : open) sb.append(p).append(" ").append(NetTools.serviceName(p)).append("\n");
            if (open.contains(1883)) sb.append("MQTT 1883: ").append(mqttProbe(host.trim(), 1883)).append("\n");
            if (open.contains(23)) sb.append("Telnet: ").append(NetTools.banner(host.trim(), 23)).append("\n");
        }
        return sb.toString().trim();
    }
    public static String ssdp() {
        StringBuilder sb = new StringBuilder();
        try (DatagramSocket s = new DatagramSocket()) {
            s.setSoTimeout(2500);
            String req = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
            byte[] data = req.getBytes("UTF-8");
            s.send(new DatagramPacket(data, data.length, InetAddress.getByName("239.255.255.250"), 1900));
            Set<String> seen = new HashSet<>();
            long end = System.currentTimeMillis() + 2500;
            while (System.currentTimeMillis() < end) {
                byte[] buf = new byte[2048];
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                try { s.receive(p); } catch (SocketTimeoutException e) { break; }
                String from = p.getAddress().getHostAddress();
                if (!seen.add(from)) continue;
                String txt = new String(p.getData(), 0, p.getLength(), "UTF-8");
                String server = "", location = "";
                for (String line : txt.split("\r?\n")) {
                    String l = line.toLowerCase(Locale.ROOT);
                    if (l.startsWith("server:")) server = line.substring(7).trim();
                    if (l.startsWith("location:")) location = line.substring(9).trim();
                }
                sb.append("• ").append(from).append(server.isEmpty() ? "" : " — " + server)
                  .append(location.isEmpty() ? "" : "\n  " + location).append("\n");
            }
            if (seen.isEmpty()) sb.append("(nenhum aparelho UPnP respondeu)");
        } catch (Exception e) { sb.append("erro SSDP: ").append(e.getMessage()); }
        return sb.toString().trim();
    }
    /** MQTT CONNECT with a random client id, reads CONNACK, disconnects. No publish/subscribe. */
    public static String mqttProbe(String host, int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 3000); s.setSoTimeout(3000);
            String cid = "sentinel-" + (System.currentTimeMillis() % 100000);
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            body.write(0); body.write(4); body.write("MQTT".getBytes("UTF-8"));
            body.write(4); body.write(2); body.write(0); body.write(30);
            body.write(0); body.write(cid.length()); body.write(cid.getBytes("UTF-8"));
            ByteArrayOutputStream pkt = new ByteArrayOutputStream();
            pkt.write(0x10); pkt.write(body.size()); pkt.write(body.toByteArray());
            s.getOutputStream().write(pkt.toByteArray()); s.getOutputStream().flush();
            byte[] resp = new byte[4]; int n = s.getInputStream().read(resp);
            if (n >= 4 && (resp[0] & 0xFF) == 0x20) {
                int rc = resp[3] & 0xFF;
                return rc == 0 ? "broker aceitou conexão anônima ⚠ (exija autenticação)"
                               : "broker recusou (código " + rc + ") — autenticação ativa";
            }
            return "sem CONNACK válido";
        } catch (Exception e) { return "erro: " + e.getMessage(); }
    }
    public static String sha256(InputStream in) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] buf = new byte[8192]; int n;
        while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        StringBuilder sb = new StringBuilder();
        for (byte b : md.digest()) sb.append(String.format(Locale.ROOT, "%02x", b));
        return sb.toString();
    }
    /** Static APK inventory: entries, native libs, URL/IP indicators. Never executes it. */
    public static String apkInventory(InputStream in, long size) {
        StringBuilder sb = new StringBuilder();
        int entries = 0; List<String> nativeLibs = new ArrayList<>(); Set<String> urls = new TreeSet<>();
        try (ZipInputStream z = new ZipInputStream(in)) {
            ZipEntry e;
            while ((e = z.getNextEntry()) != null) {
                entries++;
                String name = e.getName();
                if (name.startsWith("lib/") && name.endsWith(".so")) nativeLibs.add(name);
                if ((name.endsWith(".dex") || name.equals("AndroidManifest.xml")) && urls.size() < 40) {
                    byte[] data = readAll(z, 4 * 1024 * 1024);
                    String txt = new String(data, "ISO-8859-1");
                    java.util.regex.Matcher m = java.util.regex.Pattern
                        .compile("https?://[A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=%-]{4,120}").matcher(txt);
                    while (m.find() && urls.size() < 40) urls.add(m.group());
                }
            }
        } catch (Exception ex) { sb.append("erro lendo APK: ").append(ex.getMessage()).append("\n"); }
        sb.append("Tamanho: ").append(size).append(" bytes\nEntradas: ").append(entries)
          .append("\nBibliotecas nativas: ").append(nativeLibs.isEmpty() ? "nenhuma" : nativeLibs.toString())
          .append("\nURLs encontradas (indicadores):\n");
        if (urls.isEmpty()) sb.append("(nenhuma em texto)");
        for (String u : urls) sb.append("• ").append(u).append("\n");
        return sb.toString().trim();
    }
    private static byte[] readAll(InputStream in, int max) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192]; int n;
        while ((n = in.read(buf)) > 0 && out.size() < max) out.write(buf, 0, Math.min(n, max - out.size()));
        return out.toByteArray();
    }
    /** PCAP summary for raw-IP (linktype 101/12) and Ethernet (1) captures. */
    public static String pcapSummary(InputStream in) {
        try {
            byte[] all = readAll(in, 32 * 1024 * 1024);
            if (all.length < 24) return "Arquivo pequeno demais para PCAP.";
            long magic = u32le(all, 0);
            boolean le = magic == 0xa1b2c3d4L || magic == 0xa1b23c4dL;
            if (!le && magic != 0xd4c3b2a1L) return "Magic PCAP não reconhecido — pode ser pcapng.";
            long link = le ? u32le(all, 20) : u32be(all, 20);
            int off = 24, packets = 0, tcp = 0, udp = 0, other = 0;
            Map<String,Integer> dsts = new HashMap<>();
            while (off + 16 <= all.length) {
                long incl = le ? u32le(all, off + 8) : u32be(all, off + 8);
                off += 16;
                if (incl < 0 || off + incl > all.length) break;
                int ipOff = (int) off;
                if (link == 1 && incl > 14) ipOff += 14;
                int ipLen = (int) incl - (ipOff - off);
                if (ipLen > 0) {
                    Packet p = Packet.parse(Arrays.copyOfRange(all, ipOff, ipOff + ipLen), ipLen);
                    if (p != null) {
                        if (p.protocol == 6) tcp++; else if (p.protocol == 17) udp++; else other++;
                        String d = Packet.ip(p.dstIp) + ":" + p.dstPort;
                        dsts.put(d, dsts.getOrDefault(d, 0) + 1);
                    } else other++;
                }
                packets++; off += incl;
            }
            List<Map.Entry<String,Integer>> top = new ArrayList<>(dsts.entrySet());
            top.sort((a,b) -> b.getValue() - a.getValue());
            StringBuilder sb = new StringBuilder("PCAP linktype ").append(link)
                .append("\nPacotes: ").append(packets).append(" · TCP ").append(tcp)
                .append(" · UDP ").append(udp).append(" · outros ").append(other)
                .append("\nDestinos mais frequentes:\n");
            for (int i = 0; i < Math.min(20, top.size()); i++)
                sb.append("• ").append(top.get(i).getKey()).append(" × ").append(top.get(i).getValue()).append("\n");
            return sb.toString().trim();
        } catch (Exception e) { return "erro PCAP: " + e.getMessage(); }
    }
    private static long u32le(byte[] b, int o) {
        return (b[o] & 0xFFL) | ((b[o+1] & 0xFFL) << 8) | ((b[o+2] & 0xFFL) << 16) | ((b[o+3] & 0xFFL) << 24);
    }
    private static long u32be(byte[] b, int o) {
        return ((b[o] & 0xFFL) << 24) | ((b[o+1] & 0xFFL) << 16) | ((b[o+2] & 0xFFL) << 8) | (b[o+3] & 0xFFL);
    }
    // ---- Local HTTP proxy (own traffic only, loopback, no TLS interception) ----
    public static volatile boolean proxyRunning;
    public static final List<String> proxyLog = Collections.synchronizedList(new ArrayList<>());
    private static ServerSocket proxySocket;
    public static String startProxy(int port) {
        if (proxyRunning) return "Proxy já ligado em 127.0.0.1:" + port;
        try {
            proxySocket = new ServerSocket(port, 20, InetAddress.getByName("127.0.0.1"));
            proxyRunning = true;
            Thread t = new Thread(() -> {
                while (proxyRunning) {
                    try { Socket c = proxySocket.accept(); new Thread(() -> handleProxy(c)).start(); }
                    catch (Exception e) { break; }
                }
            });
            t.setDaemon(true); t.start();
            return "Proxy HTTP local ligado em 127.0.0.1:" + port
                + " — aponte o Wi-Fi do seu aparelho para ele. HTTPS só registra CONNECT (host:porta), sem descriptografar.";
        } catch (Exception e) { return "erro proxy: " + e.getMessage(); }
    }
    public static String stopProxy() {
        proxyRunning = false;
        try { if (proxySocket != null) proxySocket.close(); } catch (Exception ignored) {}
        return "Proxy desligado.";
    }
    private static void handleProxy(Socket client) {
        try (Socket c = client) {
            c.setSoTimeout(15000);
            BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream(), "ISO-8859-1"));
            String first = r.readLine();
            if (first == null) return;
            String[] parts = first.split(" ");
            if (parts.length < 2) return;
            String method = parts[0], target = parts[1];
            Map<String,String> headers = new LinkedHashMap<>();
            String line;
            while ((line = r.readLine()) != null && !line.isEmpty()) {
                int i = line.indexOf(':');
                if (i > 0) headers.put(line.substring(0, i).trim().toLowerCase(Locale.ROOT), line.substring(i + 1).trim());
            }
            addProxyLog(method + " " + target);
            if (method.equalsIgnoreCase("CONNECT")) {
                String[] hp = target.split(":");
                int port = hp.length > 1 ? Integer.parseInt(hp[1]) : 443;
                try (Socket up = new Socket()) {
                    up.connect(new InetSocketAddress(hp[0], port), 10000);
                    c.getOutputStream().write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes("UTF-8"));
                    c.getOutputStream().flush();
                    relay(c, up);
                }
                return;
            }
            URL url = new URL(target);
            int port = url.getPort() > 0 ? url.getPort() : 80;
            try (Socket up = new Socket()) {
                up.connect(new InetSocketAddress(url.getHost(), port), 10000); up.setSoTimeout(15000);
                OutputStream o = up.getOutputStream();
                String path = url.getFile().isEmpty() ? "/" : url.getFile();
                o.write((method + " " + path + " HTTP/1.0\r\n").getBytes("ISO-8859-1"));
                for (Map.Entry<String,String> h : headers.entrySet()) {
                    if (h.getKey().equals("proxy-connection") || h.getKey().equals("connection")) continue;
                    o.write((h.getKey() + ": " + h.getValue() + "\r\n").getBytes("ISO-8859-1"));
                }
                o.write("\r\n".getBytes("ISO-8859-1")); o.flush();
                // request body (Content-Length only)
                int len = 0;
                try { len = Integer.parseInt(headers.getOrDefault("content-length", "0")); } catch (Exception ignored) {}
                for (int i = 0; i < len; i++) { int ch = r.read(); if (ch < 0) break; o.write(ch); }
                o.flush();
                InputStream in = up.getInputStream(); OutputStream out = c.getOutputStream();
                byte[] buf = new byte[8192]; int n;
                while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); out.flush(); }
            }
        } catch (Exception e) { addProxyLog("erro: " + e.getMessage()); }
    }
    private static void relay(Socket a, Socket b) {
        Thread t = new Thread(() -> {
            try { InputStream in = b.getInputStream(); OutputStream out = a.getOutputStream();
                byte[] buf = new byte[8192]; int n;
                while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); out.flush(); }
            } catch (Exception ignored) {}
        });
        t.setDaemon(true); t.start();
        try { InputStream in = a.getInputStream(); OutputStream out = b.getOutputStream();
            byte[] buf = new byte[8192]; int n;
            while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); out.flush(); }
        } catch (Exception ignored) {}
    }
    private static void addProxyLog(String s) {
        synchronized (proxyLog) { proxyLog.add(0, s); while (proxyLog.size() > 100) proxyLog.remove(proxyLog.size() - 1); }
    }
}
