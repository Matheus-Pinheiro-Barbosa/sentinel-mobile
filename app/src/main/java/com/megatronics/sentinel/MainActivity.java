package com.megatronics.sentinel;
import android.Manifest;
import android.app.*;
import android.bluetooth.*;
import android.bluetooth.le.*;
import android.content.*;
import android.content.pm.*;
import android.graphics.*;
import android.graphics.drawable.*;
import android.net.*;
import android.net.wifi.*;
import android.os.*;
import android.provider.Settings;
import android.app.usage.*;
import android.hardware.*;
import android.media.*;
import android.nfc.*;
import android.nfc.tech.*;
import android.util.SparseArray;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
public class MainActivity extends Activity {
    static final int BG = 0xFF0B1220, CARD = 0xFF14213D, ACC = 0xFF22D3EE, TXT = 0xFFF1F5F9, MUT = 0xFF94A3B8, WARN = 0xFFF59E0B, BAD = 0xFFEF4444, OK = 0xFF34D399;
    LinearLayout content;
    String tab = "inicio";
    TextView statusLine;
    final ExecutorService pool = Executors.newCachedThreadPool();
    BluetoothLeScanner bleScanner;
    ScanCallback bleCallback;
    final Map<String,String> bleSeen = new LinkedHashMap<>();
    LinearLayout bleList, lanList, flowList, connList;
    List<String> lastLanIds = new ArrayList<>();
    boolean bleScanning;
    TextView fieldOut;
    EditText fieldTarget;
    Spinner fieldAuth;
    CheckBox fieldDeclared;
    String pendingFieldModule;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (!Integrity.ok(this)) { android.widget.Toast.makeText(this, "Sentinel: assinatura inválida ou depuração detectada.", android.widget.Toast.LENGTH_LONG).show(); finish(); return; }
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = col(); root.setBackgroundColor(BG); root.setPadding(dp(16), dp(16), dp(16), dp(32));
        TextView title = tv("🛡 Sentinel", 28, TXT, true);
        root.addView(title);
        root.addView(tv("Monitor de rede, Bluetooth e firewall local — tudo no aparelho, sem enviar dados.", 14, MUT, false));
        statusLine = tv("", 14, ACC, true); root.addView(statusLine);
        HorizontalScrollView hs = new HorizontalScrollView(this);
        LinearLayout tabs = new LinearLayout(this); tabs.setOrientation(LinearLayout.HORIZONTAL);
        String[][] defs = {{"inicio","Início"},{"conexoes","Conexões ao vivo"},{"vigia","Vigia · Invasor"},{"rede","Rede"},{"bluetooth","Bluetooth"},{"captura","Captura"},{"firewall","Firewall"},{"ferramentas","Campo"},{"seguranca","Segurança"},{"permissoes","Permissões"}};
        for (String[] d : defs) {
            Button btn = button(d[1]);
            btn.setOnClickListener(v -> { tab = d[0]; render(); });
            tabs.addView(btn);
        }
        hs.addView(tabs); root.addView(hs);
        content = col(); root.addView(content);
        scroll.addView(root);
        setContentView(scroll);
        FlowLog.listener = () -> runOnUiThread(() -> {
            updateStatus();
            if (tab.equals("captura") && flowList != null) fillFlows();
        });
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            @Override public void run() {
                if (tab.equals("conexoes") && connList != null) fillConns();
                updateStatus();
                new Handler(Looper.getMainLooper()).postDelayed(this, 2000);
            }
        }, 2000);
        render();
        requestNeededPermissions();
    }
    @Override protected void onResume() { super.onResume(); updateStatus(); }
    @Override protected void onPause() {
        super.onPause();
        try { NfcAdapter a=NfcAdapter.getDefaultAdapter(this); if(a!=null) a.disableReaderMode(this); } catch(Exception ignored){}
    }
    void updateStatus() {
        if (statusLine == null) return;
        statusLine.setText(SentinelVpnService.running
            ? "● VPN ativa (" + SentinelVpnService.mode + ") · " + FlowLog.packets + " pacotes · " + FlowLog.blocked + " bloqueados"
            : "○ VPN desligada — monitoramento de rede/Bluetooth disponível nas abas");
    }
    int dp(int v) { return (int)(v * getResources().getDisplayMetrics().density); }
    LinearLayout col() { LinearLayout l = new LinearLayout(this); l.setOrientation(LinearLayout.VERTICAL); return l; }
    TextView tv(String s, int size, int color, boolean bold) {
        TextView t = new TextView(this); t.setText(s); t.setTextSize(size); t.setTextColor(color);
        t.setPadding(0, dp(4), 0, dp(4));
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }
    Button button(String s) {
        Button b = new Button(this); b.setText(s); b.setTextColor(BG); b.setAllCaps(false);
        GradientDrawable g = new GradientDrawable(); g.setColor(ACC); g.setCornerRadius(dp(10));
        b.setBackground(g);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
        lp.setMargins(dp(4), dp(6), dp(4), dp(6)); b.setLayoutParams(lp);
        return b;
    }
    LinearLayout card(String title) {
        LinearLayout c = col();
        GradientDrawable g = new GradientDrawable(); g.setColor(CARD); g.setCornerRadius(dp(14));
        g.setStroke(dp(1), 0xFF1E3A5F);
        c.setBackground(g); c.setPadding(dp(14), dp(10), dp(14), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, dp(8), 0, dp(8)); c.setLayoutParams(lp);
        if (title != null) c.addView(tv(title, 18, TXT, true));
        content.addView(c);
        return c;
    }
    void render() {
        content.removeAllViews(); bleList = null; lanList = null; flowList = null; connList = null;
        updateStatus();
        switch (tab) {
            case "conexoes": renderConexoes(); break;
            case "vigia": renderVigia(); break;
            case "rede": renderRede(); break;
            case "bluetooth": renderBluetooth(); break;
            case "captura": renderCaptura(); break;
            case "firewall": renderFirewall(); break;
            case "ferramentas": renderFerramentas(); break;
            case "seguranca": renderSeguranca(); break;
            case "permissoes": renderPermissoes(); break;
            default: renderInicio();
        }
    }
    void renderInicio() {
        LinearLayout c = card("Proteção do aparelho");
        c.addView(tv("Conexões ao vivo: veja quem está conectado agora e bloqueie IP/app na hora.\nVigia: alerta automático de novo dispositivo (possível invasor), troca de MAC do roteador e rastreador perto.\nRede: dispositivos no Wi-Fi, portas abertas, redes inseguras.\nBluetooth: procura rastreadores BLE perto de você.\nCaptura: VPN local que registra conexões por app e grava .pcap no aparelho.\nCampo: laboratório autorizado com alvo, tipo de autorização e registro de cada execução.\nFirewall: bloqueia internet de apps escolhidos.\nSegurança: auditoria de permissões perigosas, DNS e conexões suspeitas.", 15, TXT, false));
        Button b1 = button("Ativar captura + firewall"); b1.setOnClickListener(v -> startVpn(false)); c.addView(b1);
        Button b2 = button("Ativar só firewall"); b2.setOnClickListener(v -> startVpn(true)); c.addView(b2);
        Button b3 = button("Desligar VPN"); b3.setOnClickListener(v -> stopVpn()); c.addView(b3);
        LinearLayout a = card("Alertas recentes");
        if (FlowLog.alerts.isEmpty()) a.addView(tv("Nenhum alerta ainda.", 14, MUT, false));
        synchronized (FlowLog.alerts) { for (String s : FlowLog.alerts) a.addView(tv(s, 14, WARN, false)); }
        LinearLayout l = card("Limites honestos");
        l.addView(tv("Sem root o Android não deixa ver tráfego de outros apps sem VPN local — por isso captura/firewall usam VPN (ícone de chave). Captura é IPv4; IPv6 passa fora na captura (no modo só-firewall, IPv6 dos apps bloqueados também é descartado). ICMP/ping não é encaminhado na captura. Nada sai do aparelho.", 14, MUT, false));
    }
    // ---------- VPN ----------
    void startVpn(boolean firewallOnly) {
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            getSharedPreferences("sentinel", MODE_PRIVATE).edit().putBoolean("pendingFirewall", firewallOnly).apply();
            startActivityForResult(prep, 42);
            toast("Aceite a VPN local do Sentinel para monitorar/bloquear");
        } else launchVpn(firewallOnly);
    }
    void launchVpn(boolean firewallOnly) {
        Intent i = new Intent(this, SentinelVpnService.class);
        i.setAction(firewallOnly ? SentinelVpnService.ACTION_START_FIREWALL : SentinelVpnService.ACTION_START_CAPTURE);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i); else startService(i);
        toast("Sentinel iniciando…");
        new Handler(Looper.getMainLooper()).postDelayed(this::render, 1200);
    }
    void stopVpn() {
        Intent i = new Intent(this, SentinelVpnService.class);
        i.setAction(SentinelVpnService.ACTION_STOP);
        startService(i);
        new Handler(Looper.getMainLooper()).postDelayed(this::render, 600);
    }
    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == 42 && res == RESULT_OK)
            launchVpn(getSharedPreferences("sentinel", MODE_PRIVATE).getBoolean("pendingFirewall", false));
        else if (req == 42) toast("VPN recusada — captura/firewall não funcionam sem ela");
        else if ((req == 77 || req == 78) && res == RESULT_OK && data != null && data.getData() != null)
            analyzePickedFile(req == 77, data.getData());
    }
    void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }
    // ---------- Rede ----------
    void renderRede() {
        LinearLayout c = card("Sua rede");
        c.addView(tv(networkInfo(), 15, TXT, false));
        Button scan = button("Escanear dispositivos (LAN)");
        lanList = col();
        scan.setOnClickListener(v -> scanLan());
        c.addView(scan); c.addView(lanList);
        LinearLayout w = card("Redes Wi-Fi ao redor");
        Button wb = button("Escanear Wi-Fi");
        LinearLayout wl = col();
        wb.setOnClickListener(v -> scanWifi(wl));
        w.addView(wb); w.addView(wl);
    }
    String networkInfo() {
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            Network n = cm.getActiveNetwork();
            NetworkCapabilities cap = n == null ? null : cm.getNetworkCapabilities(n);
            String type = cap == null ? "sem rede"
                : cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? "Wi-Fi"
                : cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? "Dados móveis"
                : cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ? "VPN" : "Outra";
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
            WifiInfo wi = wm.getConnectionInfo();
            DhcpInfo dhcp = wm.getDhcpInfo();
            StringBuilder sb = new StringBuilder();
            sb.append("Conexão: ").append(type).append("\n");
            if (wi != null && wi.getSSID() != null) sb.append("SSID: ").append(wi.getSSID()).append("  Sinal: ").append(wi.getRssi()).append(" dBm\n");
            if (dhcp != null) {
                sb.append("Seu IP: ").append(intIp(dhcp.ipAddress)).append("\n");
                sb.append("Gateway/roteador: ").append(intIp(dhcp.gateway)).append("\n");
                sb.append("DNS: ").append(intIp(dhcp.dns1));
                if (dhcp.dns2 != 0) sb.append(", ").append(intIp(dhcp.dns2));
                sb.append("\n");
                String dns = intIp(dhcp.dns1);
                if (!dns.equals("1.1.1.1") && !dns.equals("8.8.8.8") && !dns.equals("9.9.9.9") && !dns.equals(intIp(dhcp.gateway)))
                    sb.append("⚠ DNS diferente do roteador e de resolvedores conhecidos — confira se foi você que configurou.\n");
            }
            LinkProperties lp = n == null ? null : cm.getLinkProperties(n);
            if (Build.VERSION.SDK_INT >= 28 && lp != null && lp.isPrivateDnsActive())
                sb.append("DNS privado (DoT): ativo ").append(lp.getPrivateDnsServerName() == null ? "" : lp.getPrivateDnsServerName());
            else sb.append("DNS privado: inativo — considere 1.1.1.1 em Configurações > Rede > DNS privado.");
            return sb.toString();
        } catch (Exception e) { return "Erro lendo rede: " + e.getMessage(); }
    }
    static String intIp(int ip) { return (ip&0xFF)+"."+((ip>>8)&0xFF)+"."+((ip>>16)&0xFF)+"."+((ip>>24)&0xFF); }
    void scanLan() {
        lanList.removeAllViews();
        lanList.addView(tv("Escaneando… (ping + portas comuns)", 14, ACC, false));
        pool.execute(() -> {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
            DhcpInfo dhcp = wm.getDhcpInfo();
            if (dhcp == null || dhcp.ipAddress == 0) {
                runOnUiThread(() -> { lanList.removeAllViews(); lanList.addView(tv("Sem Wi-Fi — conecte numa rede para escanear.", 14, BAD, false)); });
                return;
            }
            String base = intIp(dhcp.ipAddress);
            String prefix = base.substring(0, base.lastIndexOf('.') + 1);
            Map<String,String> arp = arpTable();
            List<Future<String>> futs = new ArrayList<>();
            ExecutorService ex = Executors.newFixedThreadPool(48);
            int[] ports = {80,443,22,53,445,3389,8080,554,8000,5000};
            for (int i = 1; i <= 254; i++) {
                final String ip = prefix + i;
                if (ip.equals(base)) continue;
                futs.add(ex.submit(() -> {
                    boolean alive = false;
                    try { alive = InetAddress.getByName(ip).isReachable(350); } catch (Exception ignored) {}
                    List<Integer> open = new ArrayList<>();
                    for (int port : ports) {
                        try (Socket s = new Socket()) {
                            s.connect(new InetSocketAddress(ip, port), 220);
                            open.add(port); alive = true;
                        } catch (Exception ignored) {}
                    }
                    if (!alive && !arp.containsKey(ip)) return null;
                    String host = "";
                    try { String h = InetAddress.getByName(ip).getCanonicalHostName(); if (!h.equals(ip)) host = h; } catch (Exception ignored) {}
                    String mac = arp.getOrDefault(ip, "");
                    return ip + (host.isEmpty() ? "" : "  " + host)
                        + (mac.isEmpty() ? "" : "\nMAC " + mac + "  " + vendor(mac))
                        + (open.isEmpty() ? "" : "\nPortas abertas: " + open
                            + (open.contains(23) || open.contains(445) || open.contains(3389) ? "  ⚠ serviço arriscado exposto" : ""));
                }));
            }
            List<String> found = new ArrayList<>();
            for (Future<String> f : futs) { try { String r = f.get(); if (r != null) found.add(r); } catch (Exception ignored) {} }
            ex.shutdown();
            Collections.sort(found);
            runOnUiThread(() -> {
                if (lanList == null) return;
                lanList.removeAllViews();
                Set<String> known = Policy.knownDevices(this);
                lastLanIds = new ArrayList<>();
                int novos = 0;
                lanList.addView(tv(found.size() + " dispositivo(s) além do seu (" + base + ")", 15, OK, true));
                for (String line : found) {
                    String ip = line.split(" ")[0];
                    String id = arp.containsKey(ip) ? arp.get(ip).toLowerCase(Locale.ROOT) : ip;
                    lastLanIds.add(id);
                    boolean isNew = !known.isEmpty() && !known.contains(id);
                    if (isNew) novos++;
                    lanList.addView(tv((isNew ? "🆕 NOVO — possível invasor\n" : "• ") + line, 14, isNew ? BAD : TXT, isNew));
                }
                if (novos > 0) Alerts.notify(this, "lan-new", "⚠ Possível invasor na rede",
                    novos + " dispositivo(s) novo(s) no Wi-Fi. Confira na aba Rede/Vigia.");
                if (found.isEmpty()) lanList.addView(tv("Nenhum respondeu — roteador pode isolar clientes (AP isolation).", 14, MUT, false));
                else {
                    Button trust = button(known.isEmpty() ? "Confiar nestes dispositivos (criar base)" : "Confiar em todos os atuais");
                    trust.setOnClickListener(v -> { Policy.trustDevices(this, lastLanIds); toast("Dispositivos marcados como confiáveis"); render(); });
                    lanList.addView(trust);
                }
            });
        });
    }
    Map<String,String> arpTable() {
        Map<String,String> m = new HashMap<>();
        try (BufferedReader r = new BufferedReader(new FileReader("/proc/net/arp"))) {
            String line; r.readLine();
            while ((line = r.readLine()) != null) {
                String[] p = line.trim().split("\\s+");
                if (p.length >= 4 && !p[3].equals("00:00:00:00:00:00")) m.put(p[0], p[3]);
            }
        } catch (Exception ignored) {}
        return m;
    }
    String vendor(String mac) {
        String oui = mac.replace(":", "").substring(0, Math.min(6, mac.replace(":","").length())).toUpperCase(Locale.ROOT);
        Map<String,String> v = new HashMap<>();
        v.put("B827EB","Raspberry Pi"); v.put("DCA632","Raspberry Pi"); v.put("001B63","Apple");
        v.put("3C22FB","Apple"); v.put("F01898","Apple"); v.put("001A11","Google"); v.put("F4F5D8","Google");
        v.put("001C42","Parallels"); v.put("0050F2","Microsoft"); v.put("00155D","Microsoft");
        v.put("002272","Ubiquiti"); v.put("FCECDA","Ubiquiti"); v.put("001E58","D-Link");
        v.put("001D0F","TP-Link"); v.put("50C7BF","TP-Link"); v.put("0023CD","TP-Link");
        v.put("001E2A","Netgear"); v.put("0024B2","Netgear"); v.put("000C43","Ralink/MediaTek");
        v.put("001A2B","Samsung"); v.put("5C3C27","Samsung"); v.put("001632","Samsung");
        v.put("001E75","LG"); v.put("A8B8D0","Xiaomi"); v.put("64CC2E","Xiaomi");
        return v.getOrDefault(oui, "");
    }
    void scanWifi(LinearLayout out) {
        out.removeAllViews();
        WifiManager wm = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
        BroadcastReceiver recv = new BroadcastReceiver() {
            @Override public void onReceive(Context ctx, Intent i) {
                try { unregisterReceiver(this); } catch (Exception ignored) {}
                out.removeAllViews();
                try {
                    List<android.net.wifi.ScanResult> rs = wm.getScanResults();
                    rs.sort((a,b) -> b.level - a.level);
                    for (android.net.wifi.ScanResult r : rs) {
                        String risk = TrackerDetector.wifiRisk(r.capabilities);
                        int color = risk.startsWith("ABERTA") || risk.startsWith("WEP") ? BAD : risk.startsWith("WPA3") ? OK : TXT;
                        out.addView(tv((r.SSID == null || r.SSID.isEmpty() ? "(oculta)" : r.SSID) + "  " + r.level + " dBm\n" + r.BSSID + " · " + risk, 14, color, false));
                    }
                    if (rs.isEmpty()) out.addView(tv("Nenhuma rede — localização precisa estar ligada para scan Wi-Fi.", 14, MUT, false));
                } catch (SecurityException e) {
                    out.addView(tv("Permissão de localização negada — libere na aba Permissões.", 14, BAD, false));
                }
            }
        };
        registerReceiver(recv, new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION));
        out.addView(tv("Escaneando Wi-Fi…", 14, ACC, false));
        try { if (!wm.startScan()) out.addView(tv("Android limitou scans seguidos — aguarde e tente de novo.", 14, WARN, false)); }
        catch (Exception e) { out.addView(tv("Erro: " + e.getMessage(), 14, BAD, false)); }
    }
    // ---------- Bluetooth ----------
    void renderBluetooth() {
        LinearLayout c = card("Rastreadores e dispositivos BLE");
        c.addView(tv("Procura rastreadores BLE de redes de localização e lista todo Bluetooth LE ao redor com força do sinal. Rastreador visto repetidamente ou muito perto gera alerta local.", 14, MUT, false));
        Button b = button(bleScanning ? "Parar scan Bluetooth" : "Escanear Bluetooth (25s)");
        b.setOnClickListener(v -> { if (bleScanning) stopBle(); else startBle(); render(); });
        c.addView(b);
        bleList = col(); c.addView(bleList);
        fillBle();
        LinearLayout h = card("Histórico de rastreadores");
        SharedPreferences p = getSharedPreferences("sentinel", MODE_PRIVATE);
        String hist = p.getString("trackerHist", "");
        h.addView(tv(hist.isEmpty() ? "Nenhum rastreador registrado ainda." : hist, 14, TXT, false));
    }
    void fillBle() {
        if (bleList == null) return;
        bleList.removeAllViews();
        if (bleSeen.isEmpty()) { bleList.addView(tv("Nada ainda — toque em escanear.", 14, MUT, false)); return; }
        for (String s : bleSeen.values()) {
            boolean tracker = s.contains("⚠");
            bleList.addView(tv(s, 14, tracker ? BAD : TXT, tracker));
        }
    }
    void startBle() {
        BluetoothManager bm = getSystemService(BluetoothManager.class);
        BluetoothAdapter ad = bm == null ? null : bm.getAdapter();
        if (ad == null || !ad.isEnabled()) { toast("Ligue o Bluetooth"); return; }
        if (checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) != PackageManager.PERMISSION_GRANTED
                && Build.VERSION.SDK_INT >= 31) { requestNeededPermissions(); toast("Libere Bluetooth nas permissões"); return; }
        bleScanner = ad.getBluetoothLeScanner();
        if (bleScanner == null) { toast("BLE indisponível"); return; }
        bleSeen.clear();
        bleCallback = new ScanCallback() {
            @Override public void onScanResult(int type, android.bluetooth.le.ScanResult r) {
                BluetoothDevice d = r.getDevice();
                String addr = d.getAddress();
                String name = null;
                try { name = d.getName(); } catch (SecurityException ignored) {}
                if (name == null && r.getScanRecord() != null) name = r.getScanRecord().getDeviceName();
                Map<Integer,byte[]> mfr = new HashMap<>();
                List<String> uuids = new ArrayList<>();
                if (r.getScanRecord() != null) {
                    SparseArray<byte[]> sa = r.getScanRecord().getManufacturerSpecificData();
                    if (sa != null) for (int i = 0; i < sa.size(); i++) mfr.put(sa.keyAt(i), sa.valueAt(i));
                    if (r.getScanRecord().getServiceUuids() != null)
                        for (ParcelUuid u : r.getScanRecord().getServiceUuids()) uuids.add(u.toString());
                }
                String tracker = TrackerDetector.detect(mfr, uuids, name);
                String label = (tracker != null ? "⚠ " + tracker + "\n" : "")
                    + (name == null ? "(sem nome)" : name) + "  " + addr + "  " + r.getRssi() + " dBm"
                    + (uuids.isEmpty() ? "" : "\nServiços: " + uuids);
                boolean isNew = !bleSeen.containsKey(addr);
                bleSeen.put(addr, label);
                if (tracker != null && isNew) {
                    recordTracker(tracker, addr, r.getRssi());
                    FlowLog.alert("Bluetooth: " + tracker + " " + addr + " (" + r.getRssi() + " dBm)");
                    if (r.getRssi() > -65) notifyAlert("Rastreador perto de você", tracker + " " + addr);
                }
                runOnUiThread(() -> fillBle());
            }
            @Override public void onScanFailed(int e) { runOnUiThread(() -> toast("Scan BLE falhou: " + e)); }
        };
        ScanSettings st = new ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build();
        try { bleScanner.startScan(null, st, bleCallback); bleScanning = true; }
        catch (SecurityException e) { toast("Sem permissão Bluetooth"); return; }
        new Handler(Looper.getMainLooper()).postDelayed(() -> { stopBle(); if (tab.equals("bluetooth")) render(); }, 25000);
    }
    void stopBle() {
        if (bleScanner != null && bleCallback != null) {
            try { bleScanner.stopScan(bleCallback); } catch (Exception ignored) {}
        }
        bleScanning = false;
    }
    void recordTracker(String kind, String addr, int rssi) {
        SharedPreferences p = getSharedPreferences("sentinel", MODE_PRIVATE);
        String hist = p.getString("trackerHist", "");
        String entry = new java.text.SimpleDateFormat("dd/MM HH:mm", Locale.getDefault()).format(new Date())
            + " " + kind + " " + addr + " " + rssi + "dBm";
        if (!hist.contains(addr)) hist = entry + "\n" + hist;
        p.edit().putString("trackerHist", hist).apply();
    }
    void notifyAlert(String title, String text) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26)
            nm.createNotificationChannel(new NotificationChannel("alerts", "Alertas Sentinel", NotificationManager.IMPORTANCE_HIGH));
        Notification.Builder b = Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(this, "alerts") : new Notification.Builder(this);
        nm.notify((int) System.currentTimeMillis(), b.setContentTitle(title).setContentText(text)
            .setSmallIcon(android.R.drawable.ic_dialog_alert).setAutoCancel(true).build());
    }
    // ---------- Captura ----------
    void renderCaptura() {
        LinearLayout c = card("Captura local (VPN)");
        c.addView(tv("Registra conexões por app, consultas DNS e grava arquivo .pcap no aparelho (abre no Wireshark). Apps bloqueados no Firewall são descartados também aqui.", 14, MUT, false));
        Button b1 = button(SentinelVpnService.running ? "Desligar captura" : "Ligar captura");
        b1.setOnClickListener(v -> { if (SentinelVpnService.running) stopVpn(); else startVpn(false); });
        c.addView(b1);
        c.addView(tv("Pacotes: " + FlowLog.packets + " · Bytes: " + FlowLog.bytes + " · Bloqueados: " + FlowLog.blocked
            + (FlowLog.pcapPath.isEmpty() ? "" : "\nPCAP: " + FlowLog.pcapPath), 14, ACC, false));
        CheckBox dns = new CheckBox(this);
        dns.setText("Alertar DNS de rastreadores/ads (só alerta)");
        dns.setTextColor(TXT); dns.setChecked(Policy.dnsGuard(this));
        dns.setOnCheckedChangeListener((v, on) -> Policy.prefs(this).edit().putBoolean("dnsGuard", on).apply());
        c.addView(dns);
        LinearLayout f = card("Conexões ao vivo");
        flowList = col(); f.addView(flowList); fillFlows();
    }
    void fillFlows() {
        if (flowList == null) return;
        flowList.removeAllViews();
        synchronized (FlowLog.lines) {
            if (FlowLog.lines.isEmpty()) flowList.addView(tv("Nenhuma conexão registrada — ligue a captura e use o aparelho.", 14, MUT, false));
            int n = 0;
            for (String s : FlowLog.lines) { flowList.addView(tv(s, 13, s.contains("BLOQUEADO") ? BAD : s.contains("ALERTA") ? WARN : TXT, false)); if (++n >= 80) break; }
        }
    }
    // ---------- Firewall ----------
    void renderFirewall() {
        LinearLayout c = card("Firewall por app");
        c.addView(tv("Marque apps para cortar a internet deles. Depois ligue o firewall (ou a captura — bloqueados valem nos dois). Mudança vale ao religar a VPN.", 14, MUT, false));
        Button b1 = button("Ligar só firewall"); b1.setOnClickListener(v -> startVpn(true)); c.addView(b1);
        Button b2 = button("Desligar VPN"); b2.setOnClickListener(v -> stopVpn()); c.addView(b2);
        LinearLayout sug = card("Sugestões automáticas");
        renderFirewallSuggestions(sug);
        LinearLayout dom = card("Domínios bloqueados (DNS)");
        dom.addView(tv("Com a captura ligada, consulta DNS para estes domínios é cortada na hora.", 14, MUT, false));
        Set<String> doms = Policy.blockedDomains(this);
        if (doms.isEmpty()) dom.addView(tv("Nenhum domínio bloqueado.", 14, MUT, false));
        for (String d : doms) {
            LinearLayout row = new LinearLayout(this); row.setOrientation(LinearLayout.HORIZONTAL);
            row.addView(tv(d, 15, BAD, true));
            Button un = button("Liberar");
            un.setOnClickListener(v -> { Policy.setBlockedDomain(this, d, false); render(); });
            row.addView(un); dom.addView(row);
        }
        EditText din = new EditText(this); din.setHint("ex.: doubleclick.net");
        din.setTextColor(TXT); din.setHintTextColor(MUT); dom.addView(din);
        Button dadd = button("Bloquear domínio");
        dadd.setOnClickListener(v -> { String v2=din.getText().toString().trim(); if(!v2.isEmpty()){Policy.setBlockedDomain(this,v2,true); render();} });
        dom.addView(dadd);
        LinearLayout list = card("Apps com internet");
        list.addView(tv("Carregando apps…", 14, MUT, false));
        pool.execute(() -> {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> apps = pm.getInstalledApplications(0);
            List<ApplicationInfo> net = new ArrayList<>();
            for (ApplicationInfo a : apps) {
                if (a.packageName.equals(getPackageName())) continue;
                if (pm.checkPermission(Manifest.permission.INTERNET, a.packageName) == PackageManager.PERMISSION_GRANTED)
                    net.add(a);
            }
            net.sort(Comparator.comparing(a -> pm.getApplicationLabel(a).toString().toLowerCase(Locale.ROOT)));
            Set<String> blocked = Policy.blocked(this);
            runOnUiThread(() -> {
                list.removeAllViews();
                list.addView(tv("Apps com internet (" + net.size() + ") — " + blocked.size() + " bloqueado(s)", 18, TXT, true));
                for (ApplicationInfo a : net) {
                    CheckBox cb = new CheckBox(this);
                    cb.setText(pm.getApplicationLabel(a) + "\n" + a.packageName);
                    cb.setTextColor(TXT); cb.setChecked(blocked.contains(a.packageName));
                    cb.setOnCheckedChangeListener((v, on) -> {
                        Policy.setBlocked(this, a.packageName, on);
                        toast((on ? "Bloqueado: " : "Liberado: ") + pm.getApplicationLabel(a) + " — religue a VPN para valer");
                    });
                    list.addView(cb);
                }
            });
        });
    }
    // ---------- Firewall: sugestões automáticas ----------
    void renderFirewallSuggestions(LinearLayout host) {
        host.addView(tv("Analisando apps com internet + permissões sensíveis, rastreadores e uso recente…", 14, ACC, false));
        pool.execute(() -> {
            PackageManager pm = getPackageManager();
            // uso recente (se o usuário liberou acesso ao uso)
            Map<String,Long> lastUsed = new HashMap<>();
            boolean usageOk = false;
            try {
                UsageStatsManager usm = getSystemService(UsageStatsManager.class);
                long now = System.currentTimeMillis();
                List<UsageStats> stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_MONTHLY, now - 90L*86400000L, now);
                if (stats != null && !stats.isEmpty()) {
                    usageOk = true;
                    for (UsageStats u : stats) lastUsed.put(u.getPackageName(), u.getLastTimeUsed());
                }
            } catch (Exception ignored) {}
            Set<String> seenInCapture = new HashSet<>();
            for (ConnRegistry.Conn cn : ConnRegistry.snapshot()) seenInCapture.add(cn.pkg);
            Set<String> enabledAccessibility = new HashSet<>();
            try {
                String en = Settings.Secure.getString(getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
                if (en != null) for (String part : en.split(":")) {
                    ComponentName cn2 = ComponentName.unflattenFromString(part);
                    if (cn2 != null) enabledAccessibility.add(cn2.getPackageName());
                }
            } catch (Exception ignored) {}
            long now = System.currentTimeMillis();
            List<String[]> rows = new ArrayList<>(); // label, pkg, reasons, system?
            for (ApplicationInfo a : pm.getInstalledApplications(0)) {
                if (a.packageName.equals(getPackageName())) continue;
                if (pm.checkPermission(Manifest.permission.INTERNET, a.packageName) != PackageManager.PERMISSION_GRANTED) continue;
                boolean system = (a.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                boolean mic = pm.checkPermission(Manifest.permission.RECORD_AUDIO, a.packageName) == PackageManager.PERMISSION_GRANTED;
                boolean cam = pm.checkPermission(Manifest.permission.CAMERA, a.packageName) == PackageManager.PERMISSION_GRANTED;
                boolean loc = pm.checkPermission(Manifest.permission.ACCESS_FINE_LOCATION, a.packageName) == PackageManager.PERMISSION_GRANTED;
                boolean sms = pm.checkPermission(Manifest.permission.READ_SMS, a.packageName) == PackageManager.PERMISSION_GRANTED
                    || pm.checkPermission(Manifest.permission.SEND_SMS, a.packageName) == PackageManager.PERMISSION_GRANTED;
                boolean contacts = pm.checkPermission(Manifest.permission.READ_CONTACTS, a.packageName) == PackageManager.PERMISSION_GRANTED;
                boolean calls = pm.checkPermission(Manifest.permission.READ_CALL_LOG, a.packageName) == PackageManager.PERMISSION_GRANTED;
                boolean accessibility = enabledAccessibility.contains(a.packageName);
                if (!accessibility) {
                    try {
                        PackageInfo pi = pm.getPackageInfo(a.packageName, PackageManager.GET_SERVICES);
                        if (pi.services != null) for (ServiceInfo sv : pi.services)
                            if (sv.permission != null && sv.permission.contains("BIND_ACCESSIBILITY")) accessibility = true;
                    } catch (Exception ignored) {}
                }
                String label = pm.getApplicationLabel(a).toString();
                boolean unused;
                if (usageOk) {
                    Long lu = lastUsed.get(a.packageName);
                    unused = lu == null || lu == 0 || now - lu > 30L*86400000L;
                } else {
                    long installed = 0;
                    try { installed = pm.getPackageInfo(a.packageName, 0).firstInstallTime; } catch (Exception ignored) {}
                    unused = !seenInCapture.contains(a.packageName) && installed > 0 && now - installed > 30L*86400000L;
                }
                List<String> reasons = FieldLogic.suggestionReasons(mic, cam, accessibility, loc, sms, contacts, calls,
                    FieldLogic.trackerName(label, a.packageName), unused && !system);
                // sistema só entra com motivo forte; não-usado sozinho não sugere app de sistema
                if (system && reasons.size() == 1 && reasons.get(0).startsWith("sem uso")) reasons.clear();
                if (!reasons.isEmpty())
                    rows.add(new String[]{label, a.packageName, String.join(" · ", reasons), system ? "sistema" : "usuario"});
            }
            rows.sort((x,y) -> {
                int c = x[3].compareTo(y[3]); // usuario antes de sistema? "sistema" < "usuario": inverter
                if (c != 0) return -c;
                return x[0].toLowerCase(Locale.ROOT).compareTo(y[0].toLowerCase(Locale.ROOT));
            });
            final boolean usageOkF = usageOk;
            runOnUiThread(() -> {
                if (tab == null || !tab.equals("firewall")) return;
                host.removeAllViews();
                host.addView(tv("Sugestões automáticas de bloqueio (" + rows.size() + ")", 18, TXT, true));
                host.addView(tv("Indicativo automático: serviços que combinam internet remota com microfone, câmera, acessibilidade/leitura de tela, localização, SMS, contatos ou chamadas; rastreadores; e apps sem uso recente. Bloquear aqui corta a internet do app — não desliga microfone/câmera localmente (para isso revogue a permissão nas configurações do app)."
                    + (usageOkF ? " Uso recente lido do Android (30+ dias = sem uso)."
                                : " Sem acesso ao uso: 'sem uso' = sem conexão observada na captura e instalado há 30+ dias. Libere 'Acesso ao uso' para precisão."), 14, MUT, false));
                Button usageBtn = button("Abrir acesso ao uso (precisão de não-usados)");
                usageBtn.setOnClickListener(v -> {
                    try { startActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)); }
                    catch (Exception e) { toast("Configurações > Apps > Acesso especial > Acesso ao uso"); }
                });
                host.addView(usageBtn);
                Button trackers = button("Bloquear domínios de rastreadores conhecidos");
                trackers.setOnClickListener(v -> {
                    for (String d : FieldLogic.TRACKER_DOMAINS) Policy.setBlockedDomain(this, d, true);
                    toast(FieldLogic.TRACKER_DOMAINS.length + " domínios de rastreador bloqueados (vale na captura)");
                    render();
                });
                host.addView(trackers);
                List<String[]> userRows = new ArrayList<>();
                for (String[] r : rows) if (r[3].equals("usuario")) userRows.add(r);
                Button all = button("Bloquear todos os sugeridos (apps do usuário: " + userRows.size() + ")");
                all.setOnClickListener(v -> {
                    for (String[] r : userRows) Policy.setBlocked(this, r[1], true);
                    toast(userRows.size() + " app(s) bloqueado(s) — religue a VPN para valer");
                    render();
                });
                host.addView(all);
                Set<String> blockedNow = Policy.blocked(this);
                int shown = 0;
                for (String[] r : rows) {
                    if (++shown > 80) { host.addView(tv("… e mais " + (rows.size()-80) + " (use bloquear todos ou a lista abaixo)", 13, MUT, false)); break; }
                    boolean isBlocked = blockedNow.contains(r[1]);
                    LinearLayout row = col();
                    GradientDrawable g = new GradientDrawable(); g.setColor(0xFF0F1D33); g.setCornerRadius(dp(10));
                    g.setStroke(dp(1), isBlocked ? BAD : WARN);
                    row.setBackground(g); row.setPadding(dp(10), dp(6), dp(10), dp(8));
                    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1,-2); lp.setMargins(0,dp(5),0,dp(5)); row.setLayoutParams(lp);
                    row.addView(tv((isBlocked ? "⛔ " : "⚠ ") + r[0] + (r[3].equals("sistema") ? " (sistema)" : "")
                        + "\n" + r[2] + "\n" + r[1], 14, TXT, false));
                    LinearLayout btns = new LinearLayout(this); btns.setOrientation(LinearLayout.HORIZONTAL);
                    Button tog = button(isBlocked ? "Liberar internet" : "Bloquear internet");
                    tog.setOnClickListener(v -> {
                        Policy.setBlocked(this, r[1], !isBlocked);
                        if (!isBlocked && SentinelVpnService.instance != null) SentinelVpnService.instance.killSessions(null, r[1]);
                        toast((isBlocked ? "Liberado: " : "Bloqueado: ") + r[0] + " — religue a VPN para valer");
                        render();
                    });
                    btns.addView(tog);
                    Button cfg = button("Permissões do app");
                    cfg.setOnClickListener(v -> openAppSettings(r[1]));
                    btns.addView(cfg);
                    row.addView(btns);
                    host.addView(row);
                }
                if (rows.isEmpty()) host.addView(tv("Nenhuma sugestão — nenhum app combinou internet com permissão sensível/rastreador/sem uso.", 14, OK, false));
            });
        });
    }
    // ---------- Segurança ----------
    void renderSeguranca() {
        LinearLayout score = card("Módulos de proteção");
        KeyguardManager kg = getSystemService(KeyguardManager.class);
        boolean lockOk = kg != null && kg.isDeviceSecure();
        int pts = 0; StringBuilder sb = new StringBuilder();
        if (lockOk) pts += 20; sb.append(lockOk ? "✅ Bloqueio de tela com senha/biometria\n" : "❌ Sem bloqueio de tela seguro\n");
        if (SentinelVpnService.running) pts += 20; sb.append(SentinelVpnService.running ? "✅ Firewall/captura ativos\n" : "○ Firewall/captura desligados\n");
        if (GuardService.running) pts += 20; sb.append(GuardService.running ? "✅ Vigia anti-invasor ligado\n" : "○ Vigia desligado (aba Vigia)\n");
        boolean privDns = false;
        try { ConnectivityManager cm=getSystemService(ConnectivityManager.class); Network n=cm.getActiveNetwork();
            LinkProperties lp=n==null?null:cm.getLinkProperties(n);
            privDns = Build.VERSION.SDK_INT>=28 && lp!=null && lp.isPrivateDnsActive(); } catch(Exception ignored){}
        if (privDns) pts += 15; sb.append(privDns ? "✅ DNS privado (DoT)\n" : "○ DNS privado inativo\n");
        boolean adb = Settings.Global.getInt(getContentResolver(), Settings.Global.ADB_ENABLED, 0) == 1;
        boolean dev = Settings.Global.getInt(getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1;
        if (!adb) pts += 15; sb.append(adb ? "⚠ Depuração USB (ADB) ligada\n" : "✅ Depuração USB desligada\n");
        sb.append(dev ? "⚠ Opções de desenvolvedor ligadas\n" : "✅ Opções de desenvolvedor desligadas\n");
        if (!dev) pts += 10;
        score.addView(tv("Pontuação local: " + pts + "/100", 20, pts>=70?OK:pts>=40?WARN:BAD, true));
        score.addView(tv(sb.toString(), 15, TXT, false));
        LinearLayout mods = card("Módulos inclusos");
        mods.addView(tv("• Conexões ao vivo + bloquear IP/app/domínio\n• Vigia: invasor LAN, troca de MAC do gateway, rastreador BLE\n• Rede: scan LAN/Wi-Fi, portas, fabricante\n• Bluetooth: rastreadores BLE e dispositivos ao redor\n• Captura: VPN local + .pcap + DNS\n• Firewall por app/IP/domínio + sugestões automáticas\n• Campo: laboratório autorizado com registro\n• Auditoria de permissões + acessibilidade\nTudo no aparelho, sem servidor.", 14, MUT, false));
        LinearLayout c = card("Auditoria de permissões perigosas");
        c.addView(tv("Apps com acesso a localização, microfone, câmera, SMS, contatos, acessibilidade ou instalação de apps. Toque num app para abrir as configurações dele.", 14, MUT, false));
        LinearLayout out = col(); c.addView(out);
        out.addView(tv("Auditando…", 14, ACC, false));
        pool.execute(() -> {
            PackageManager pm = getPackageManager();
            String[][] dangerous = {
                {Manifest.permission.ACCESS_FINE_LOCATION, "localização precisa"},
                {Manifest.permission.RECORD_AUDIO, "microfone"},
                {Manifest.permission.CAMERA, "câmera"},
                {Manifest.permission.READ_SMS, "ler SMS"},
                {Manifest.permission.SEND_SMS, "enviar SMS"},
                {Manifest.permission.READ_CONTACTS, "contatos"},
                {Manifest.permission.READ_CALL_LOG, "histórico de chamadas"},
                {Manifest.permission.BODY_SENSORS, "sensores corporais"},
            };
            List<String[]> rows = new ArrayList<>();
            for (ApplicationInfo a : pm.getInstalledApplications(0)) {
                if ((a.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                List<String> granted = new ArrayList<>();
                for (String[] d : dangerous)
                    if (pm.checkPermission(d[0], a.packageName) == PackageManager.PERMISSION_GRANTED) granted.add(d[1]);
                boolean accessibility = false;
                try {
                    PackageInfo pi = pm.getPackageInfo(a.packageName, PackageManager.GET_SERVICES);
                    if (pi.services != null) for (ServiceInfo s : pi.services)
                        if (s.permission != null && s.permission.contains("BIND_ACCESSIBILITY")) accessibility = true;
                } catch (Exception ignored) {}
                if (accessibility) granted.add("ACESSIBILIDADE (lê a tela)");
                if (!granted.isEmpty())
                    rows.add(new String[]{pm.getApplicationLabel(a).toString(), a.packageName, String.join(", ", granted)});
            }
            rows.sort(Comparator.comparing(r -> r[0].toLowerCase(Locale.ROOT)));
            runOnUiThread(() -> {
                out.removeAllViews();
                out.addView(tv(rows.size() + " app(s) com permissões sensíveis", 15, rows.isEmpty() ? OK : WARN, true));
                for (String[] r : rows) {
                    TextView t = tv("• " + r[0] + "\n" + r[2], 14, r[2].contains("ACESSIBILIDADE") ? BAD : TXT, false);
                    t.setOnClickListener(v -> openAppSettings(r[1]));
                    out.addView(t);
                }
            });
        });
        LinearLayout d = card("DNS e conexões suspeitas");
        d.addView(tv("Com a captura ligada, o Sentinel alerta: portas de risco (Telnet 23, SMB 445, RDP 3389, VNC 5900, backdoors comuns) e DNS de rastreadores/ads. Alertas ficam locais e aparecem na aba Início.", 14, MUT, false));
        Button priv = button("Abrir DNS privado do Android");
        priv.setOnClickListener(v -> {
            try { startActivity(new Intent("android.settings.PRIVATE_DNS_SETTINGS")); }
            catch (Exception e) { startActivity(new Intent(Settings.ACTION_WIRELESS_SETTINGS)); }
        });
        d.addView(priv);
        LinearLayout w = card("Wi-Fi inseguro");
        w.addView(tv("Na aba Rede, redes abertas/WEP aparecem em vermelho. Evite banco/Pix em Wi-Fi aberto; prefira dados móveis ou WPA2/WPA3 com senha forte.", 14, MUT, false));
    }
    void openAppSettings(String pkg) {
        Intent i = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + pkg));
        startActivity(i);
    }

    // ---------- Conexões ao vivo ----------
    String fmtBytes(long b){ if(b<1024) return b+" B"; if(b<1024*1024) return String.format(Locale.ROOT,"%.1f KB",b/1024.0); return String.format(Locale.ROOT,"%.1f MB",b/1048576.0); }
    void renderConexoes() {
        LinearLayout c = card("Conexões ativas agora");
        c.addView(tv(SentinelVpnService.running
            ? "Ao vivo pela VPN local (atualiza a cada 2s). Bloquear corta a sessão na hora e vale para as próximas."
            : "Ligue a captura para ver conexões ao vivo por app/IP e bloquear na hora.", 14, MUT, false));
        Button b = button(SentinelVpnService.running ? "Desligar VPN" : "Ligar captura");
        b.setOnClickListener(v -> { if (SentinelVpnService.running) stopVpn(); else startVpn(false); });
        c.addView(b);
        connList = col(); c.addView(connList); fillConns();
        LinearLayout bl = card("IPs bloqueados");
        Set<String> ips = Policy.blockedIps(this);
        if (ips.isEmpty()) bl.addView(tv("Nenhum IP bloqueado.", 14, MUT, false));
        for (String ip : ips) {
            LinearLayout row = new LinearLayout(this); row.setOrientation(LinearLayout.HORIZONTAL);
            row.addView(tv(ip, 15, BAD, true));
            Button un = button("Liberar");
            un.setOnClickListener(v -> { Policy.setBlockedIp(this, ip, false); toast("IP liberado: "+ip); render(); });
            row.addView(un); bl.addView(row);
        }
        EditText manual = new EditText(this); manual.setHint("Bloquear IP manual (ex.: 203.0.113.10 ou 203.0.113.0/24)");
        manual.setTextColor(TXT); manual.setHintTextColor(MUT); bl.addView(manual);
        Button add = button("Bloquear este IP");
        add.setOnClickListener(v -> {
            String v2 = manual.getText().toString().trim();
            if (v2.isEmpty()) { toast("Digite um IP"); return; }
            Policy.setBlockedIp(this, v2, true);
            if (SentinelVpnService.instance != null) SentinelVpnService.instance.killSessions(v2.replace("/24","").replace("/16",""), null);
            toast("Bloqueado: "+v2); render();
        });
        bl.addView(add);
    }
    void fillConns() {
        if (connList == null) return;
        connList.removeAllViews();
        List<ConnRegistry.Conn> conns = ConnRegistry.snapshot();
        connList.addView(tv(conns.size() + " conexão(ões) recente(s)", 15, ACC, true));
        if (conns.isEmpty()) { connList.addView(tv("Nada ainda — ligue a captura e navegue.", 14, MUT, false)); return; }
        PackageManager pm = getPackageManager();
        int shown = 0;
        for (ConnRegistry.Conn cn : conns) {
            if (++shown > 60) break;
            String label = cn.pkg;
            try { label = pm.getApplicationLabel(pm.getApplicationInfo(cn.pkg, 0)).toString(); } catch (Exception ignored) {}
            long ageS = (System.currentTimeMillis() - cn.last) / 1000;
            boolean ipBlocked = GuardLogic.ipBlocked(Policy.blockedIps(this), cn.dstIp);
            boolean appBlocked = Policy.blocked(this).contains(cn.pkg);
            LinearLayout row = col();
            GradientDrawable g = new GradientDrawable(); g.setColor(0xFF0F1D33); g.setCornerRadius(dp(10));
            g.setStroke(dp(1), (cn.blocked||ipBlocked||appBlocked) ? BAD : 0xFF1E3A5F);
            row.setBackground(g); row.setPadding(dp(10), dp(6), dp(10), dp(8));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1,-2); lp.setMargins(0,dp(5),0,dp(5)); row.setLayoutParams(lp);
            row.addView(tv((cn.blocked||ipBlocked||appBlocked ? "⛔ " : "● ") + label + "  " + cn.proto + " → " + cn.dstIp + ":" + cn.dstPort
                + (cn.dns.isEmpty() ? "" : "\n" + cn.dns)
                + "\n↑ " + fmtBytes(cn.upBytes) + "  ↓ " + fmtBytes(cn.downBytes) + "  · " + cn.packets + " pacotes · há " + ageS + "s"
                + (TrackerDetector.suspiciousPort(cn.dstPort) ? "\n⚠ porta de risco" : ""), 14, TXT, false));
            LinearLayout btns = new LinearLayout(this); btns.setOrientation(LinearLayout.HORIZONTAL);
            Button bip = button(ipBlocked ? "Liberar IP" : "Bloquear IP");
            bip.setOnClickListener(v -> {
                Policy.setBlockedIp(this, cn.dstIp, !ipBlocked);
                if (!ipBlocked && SentinelVpnService.instance != null) SentinelVpnService.instance.killSessions(cn.dstIp, null);
                toast((ipBlocked ? "IP liberado: " : "IP bloqueado e sessão cortada: ") + cn.dstIp); fillConns();
            });
            btns.addView(bip);
            Button bapp = button(appBlocked ? "Liberar app" : "Bloquear app");
            bapp.setOnClickListener(v -> {
                Policy.setBlocked(this, cn.pkg, !appBlocked);
                if (!appBlocked && SentinelVpnService.instance != null) SentinelVpnService.instance.killSessions(null, cn.pkg);
                toast((appBlocked ? "App liberado: " : "App bloqueado e sessões cortadas: ") + cn.pkg); fillConns();
            });
            btns.addView(bapp);
            row.addView(btns);
            connList.addView(row);
        }
    }
    // ---------- Vigia / invasor ----------
    void renderVigia() {
        LinearLayout c = card("Vigia anti-invasor");
        SharedPreferences p = Policy.prefs(this);
        c.addView(tv("A cada 3 minutos: procura dispositivo novo no Wi-Fi (possível invasor), troca de MAC do roteador (ARP spoofing) e rastreador Bluetooth perto. Alerta por notificação, tudo local.\n\n"
            + "Estado: " + (GuardService.running ? "● LIGADO" : "○ desligado")
            + "\nRede base: " + p.getString("guardSsid","(nenhuma ainda)")
            + "\nDispositivos confiáveis: " + Policy.knownDevices(this).size()
            + "\nÚltima checagem: " + p.getString("guardLastCheck","—")
            + " · dispositivos vistos: " + p.getInt("guardDeviceCount",0), 15, TXT, false));
        Button on = button(GuardService.running ? "Desligar Vigia" : "Ligar Vigia");
        on.setOnClickListener(v -> {
            Intent i = new Intent(this, GuardService.class);
            if (GuardService.running) { i.setAction(GuardService.ACTION_STOP); startService(i); }
            else { i.setAction(GuardService.ACTION_START); if (Build.VERSION.SDK_INT>=26) startForegroundService(i); else startService(i); }
            new Handler(Looper.getMainLooper()).postDelayed(this::render, 900);
        });
        c.addView(on);
        Button reset = button("Esquecer base (recriar na próxima checagem)");
        reset.setOnClickListener(v -> {
            Policy.prefs(this).edit().remove("knownDevices").remove("guardSsid").remove("gatewayMac").apply();
            toast("Base apagada — próxima checagem confia nos atuais"); render();
        });
        c.addView(reset);
        LinearLayout a = card("Como reconhecer invasor");
        a.addView(tv("1) Dispositivo 🆕 que você não reconhece na aba Rede.\n2) Portas 23/445/3389 abertas em aparelho desconhecido.\n3) Rastreador Bluetooth seguindo você (aba Bluetooth).\n4) Gateway com MAC trocado sem você trocar o roteador.\n\nSe confirmar: troque a senha do Wi-Fi (WPA2/WPA3), reinicie o roteador, ative rede de convidados e confira aparelhos conectados no painel do roteador. O Sentinel detecta e alerta — expulsar do Wi-Fi só o roteador faz.", 14, MUT, false));
        LinearLayout al = card("Alertas recentes");
        if (FlowLog.alerts.isEmpty()) al.addView(tv("Nenhum alerta ainda.", 14, MUT, false));
        synchronized (FlowLog.alerts) { for (String s2 : FlowLog.alerts) al.addView(tv(s2, 14, WARN, false)); }
    }

    // ---------- Campo: laboratório autorizado ----------
    String fieldAuthType() {
        return fieldAuth == null || fieldAuth.getSelectedItem() == null
            ? FieldLogic.AUTH_TYPES[3] : fieldAuth.getSelectedItem().toString();
    }
    String fieldTargetText() { return fieldTarget == null ? "" : fieldTarget.getText().toString().trim(); }
    void fieldLog(String target, String module, String result) {
        SharedPreferences p = Policy.prefs(this);
        String when = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT).format(new Date());
        String line = FieldLogic.logLine(when, target, module, fieldAuthType(), result);
        String old = p.getString("fieldLog", "");
        String next = line + (old.isEmpty() ? "" : "\n" + old);
        String[] lines = next.split("\n");
        if (lines.length > 200) next = String.join("\n", Arrays.copyOf(lines, 200));
        p.edit().putString("fieldLog", next).apply();
    }
    /** Gate: returns true when allowed; otherwise shows + logs one-line refusal. */
    boolean fieldGate(String module) {
        String refusal = FieldLogic.refusal(fieldTargetText(), fieldAuthType(), module,
            fieldDeclared != null && fieldDeclared.isChecked());
        if (refusal != null) {
            if (fieldOut != null) fieldOut.setText(refusal);
            fieldLog(fieldTargetText(), module, "RECUSADO: " + refusal);
            toast(refusal);
            return false;
        }
        return true;
    }
    void fieldRun(String module, java.util.function.Supplier<String> job) {
        if (!fieldGate(module)) return;
        String target = fieldTargetText();
        fieldLog(target, module, "início");
        if (fieldOut != null) fieldOut.setText(module + " em " + (target.isEmpty() ? "aparelho local" : target) + "…");
        pool.execute(() -> {
            String result;
            try { result = job.get(); } catch (Exception e) { result = "erro: " + e.getMessage(); }
            final String r = result;
            fieldLog(target, module, "concluído");
            runOnUiThread(() -> { if (fieldOut != null) fieldOut.setText(r); });
        });
    }
    void renderFerramentas() {
        LinearLayout c = card("Módulo de campo — laboratório");
        c.addView(tv("Escopo: seus aparelhos e redes, e alvos de laboratório declarados por você (LAN, Wi-Fi, loopback; externo só com declaração escrita). Cada execução exige alvo + tipo de autorização e fica registrada (alvo, módulo, horário). Fora do escopo, o Sentinel recusa em uma linha. Sem alvo confirmado, só teoria.", 14, WARN, true));
        fieldTarget = new EditText(this);
        fieldTarget.setHint("Alvo: IP ou domínio (ex.: 192.168.0.1)");
        fieldTarget.setTextColor(TXT); fieldTarget.setHintTextColor(MUT);
        try {
            WifiManager wm=(WifiManager)getApplicationContext().getSystemService(WIFI_SERVICE);
            DhcpInfo d=wm.getDhcpInfo(); if(d!=null&&d.gateway!=0) fieldTarget.setText(intIp(d.gateway));
        } catch(Exception ignored){}
        c.addView(fieldTarget);
        c.addView(tv("Tipo de autorização:", 14, MUT, false));
        fieldAuth = new Spinner(this);
        ArrayAdapter<String> ad = new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, FieldLogic.AUTH_TYPES);
        fieldAuth.setAdapter(ad);
        fieldAuth.setSelection(0);
        c.addView(fieldAuth);
        fieldDeclared = new CheckBox(this);
        fieldDeclared.setText("Declaro que o alvo é meu ou laboratório autorizado por escrito, para fins internos.");
        fieldDeclared.setTextColor(TXT);
        c.addView(fieldDeclared);
        fieldOut = tv("Resultado aparece aqui. Módulos intrusivos (fuzzer/PoC/proxy/handshake) só em loopback/LAN.", 14, TXT, false);

        LinearLayout net = card("Rede do alvo");
        addFieldButtons(net, new String[][]{
            {"Recon", "recon"}, {"Scan de portas", "scan"}, {"Fingerprint", "fingerprint"},
            {"DNS", "dns"}, {"Ping", "ping"}, {"Traceroute", "trace"}, {"TLS/certificado", "tls"},
            {"Discovery IoT (MQTT/Telnet/UPnP)", "iot"},
            {"Fuzzer HTTP limitado (lab)", "fuzz"}, {"PoC público: exposição (sem executar)", "poc"}
        });
        LinearLayout cap = card("Captura, proxy e arquivos");
        addFieldButtons(cap, new String[][]{
            {"Captura de tráfego (VPN + .pcap)", "capture"},
            {"Handshake Wi-Fi: auditoria (sem quebra)", "handshake"},
            {"Proxy interceptador local (127.0.0.1:8080)", "proxy"},
            {"Parar proxy", "proxyStop"}, {"Log do proxy", "proxyLog"},
            {"Análise de APK (arquivo)", "apk"}, {"Análise de PCAP (arquivo)", "pcap"}
        });
        LinearLayout hw = card("Hardware do aparelho");
        addFieldButtons(hw, new String[][]{
            {"NFC: ler etiqueta", "nfc"}, {"Infravermelho: testar emissor", "ir"},
            {"BLE: escanear ao redor", "ble"}, {"Câmera: verificar", "camera"},
            {"Microfone: nível (sem gravar)", "mic"}
        });
        LinearLayout r = card("Resultado"); r.addView(fieldOut);
        LinearLayout logCard = card("Registro de execuções");
        String log = Policy.prefs(this).getString("fieldLog", "");
        TextView logView = tv(log.isEmpty() ? "Nenhuma execução registrada ainda." : log, 13, MUT, false);
        logCard.addView(logView);
        Button share = button("Exportar registro");
        share.setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_SEND);
            i.setType("text/plain");
            i.putExtra(Intent.EXTRA_SUBJECT, "Sentinel — registro de campo");
            i.putExtra(Intent.EXTRA_TEXT, Policy.prefs(this).getString("fieldLog", ""));
            startActivity(Intent.createChooser(i, "Exportar registro"));
        });
        logCard.addView(share);
        Button clear = button("Limpar registro");
        clear.setOnClickListener(v -> { Policy.prefs(this).edit().remove("fieldLog").apply(); render(); });
        logCard.addView(clear);
        LinearLayout guide = card("Limites do módulo");
        guide.addView(tv("• Sem exploit, força bruta, DoS, deauth ou quebra de senha — PoC é só checagem de exposição por banner/versão.\n• Proxy é local (loopback) e não descriptografa HTTPS de terceiros.\n• Android sem root não tem modo monitor Wi-Fi: handshake não é capturado/quebrado; a auditoria mostra segurança das redes.\n• Fuzzer limitado: 4 requisições espaçadas, só LAN/loopback.\n• Câmera/microfone/NFC/IR/BLE só no seu aparelho, com permissão.", 14, MUT, false));
    }
    void addFieldButtons(LinearLayout host, String[][] defs) {
        LinearLayout row = null;
        for (int i = 0; i < defs.length; i++) {
            if (i % 2 == 0) { row = new LinearLayout(this); row.setOrientation(LinearLayout.HORIZONTAL); host.addView(row); }
            final String label = defs[i][0], key = defs[i][1];
            Button b = button(label);
            b.setOnClickListener(v -> fieldAction(label, key));
            row.addView(b);
        }
    }
    void fieldAction(String label, String key) {
        String target = fieldTargetText();
        switch (key) {
            case "recon": fieldRun(label, () -> FieldTools.recon(target)); break;
            case "scan": fieldRun(label, () -> {
                List<Integer> open = NetTools.portScan(target, NetTools.COMMON_PORTS, 350);
                StringBuilder sb = new StringBuilder("Portas abertas em " + target + ": " + open.size() + "\n");
                for (int port : open) sb.append(port).append("/tcp ").append(NetTools.serviceName(port)).append("\n");
                int risk = GuardLogic.portRisk(open);
                sb.append("Risco: ").append(GuardLogic.riskLabel(risk)).append(" (").append(risk).append("/100)");
                return sb.toString();
            }); break;
            case "fingerprint": fieldRun(label, () -> FieldTools.fingerprint(target)); break;
            case "dns": fieldRun(label, () -> "DNS " + target + "\n" + NetTools.dnsLookup(target)); break;
            case "ping": fieldRun(label, () -> NetTools.ping(target, 4)); break;
            case "trace": fieldRun(label, () -> "Rota até " + target + "\n" + NetTools.traceroute(target, 15)); break;
            case "tls": fieldRun(label, () -> NetTools.tlsCheck(target, 443)); break;
            case "iot": fieldRun(label, () -> FieldTools.iotDiscovery(target)); break;
            case "fuzz": fieldRun(label, () -> FieldTools.httpRobustness(target)); break;
            case "poc": fieldRun(label, () -> FieldTools.pocExposure(target)); break;
            case "capture":
                if (!fieldGate(label)) return;
                fieldLog(target, label, "captura solicitada");
                startVpn(false);
                fieldOut.setText("Captura ligada pela VPN local; .pcap gravado no aparelho (aba Captura).");
                break;
            case "handshake":
                if (!fieldGate(label)) return;
                fieldLog(target, label, "auditoria Wi-Fi");
                tab = "rede"; render();
                toast("Auditoria de segurança Wi-Fi na aba Rede — sem captura/quebra de handshake");
                break;
            case "proxy": fieldRun(label, () -> FieldTools.startProxy(8080)); break;
            case "proxyStop": fieldRun(label, () -> FieldTools.stopProxy()); break;
            case "proxyLog":
                if (!fieldGate(label)) return;
                fieldLog(target, label, "consulta");
                synchronized (FieldTools.proxyLog) {
                    fieldOut.setText(FieldTools.proxyLog.isEmpty() ? "Proxy sem requisições ainda."
                        : String.join("\n", FieldTools.proxyLog));
                }
                break;
            case "apk": case "pcap":
                if (!fieldGate(label)) return;
                pendingFieldModule = label;
                Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                pick.addCategory(Intent.CATEGORY_OPENABLE);
                pick.setType("*/*");
                startActivityForResult(pick, key.equals("apk") ? 77 : 78);
                break;
            case "nfc": fieldNfc(label); break;
            case "ir": fieldIr(label); break;
            case "ble":
                if (!fieldGate(label)) return;
                fieldLog(target, label, "scan BLE");
                tab = "bluetooth"; render(); startBle();
                break;
            case "camera": fieldCamera(label); break;
            case "mic": fieldMic(label); break;
            default: fieldOut.setText("Fora do escopo: módulo desconhecido.");
        }
    }
    void analyzePickedFile(boolean isApk, Uri uri) {
        String module = pendingFieldModule == null ? (isApk ? "Análise de APK" : "Análise de PCAP") : pendingFieldModule;
        fieldLog(uri.toString(), module, "início");
        if (fieldOut != null) fieldOut.setText("Analisando arquivo…");
        pool.execute(() -> {
            String result;
            try {
                long size = -1;
                try (android.database.Cursor cur = getContentResolver().query(uri, null, null, null, null)) {
                    if (cur != null && cur.moveToFirst()) {
                        int idx = cur.getColumnIndex(android.provider.OpenableColumns.SIZE);
                        if (idx >= 0) size = cur.getLong(idx);
                    }
                }
                String hash;
                try (InputStream in = getContentResolver().openInputStream(uri)) { hash = FieldTools.sha256(in); }
                StringBuilder sb = new StringBuilder(module).append("\nSHA-256: ").append(hash).append("\n");
                if (isApk) {
                    // metadados sem instalar/executar: copia temporária para o PackageManager ler
                    File tmp = new File(getCacheDir(), "analise.apk");
                    try (InputStream in = getContentResolver().openInputStream(uri);
                         OutputStream out = new FileOutputStream(tmp)) {
                        byte[] buf = new byte[8192]; int n;
                        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                    }
                    PackageInfo pi = getPackageManager().getPackageArchiveInfo(tmp.getAbsolutePath(),
                        PackageManager.GET_PERMISSIONS | PackageManager.GET_SERVICES | PackageManager.GET_RECEIVERS);
                    if (pi != null) {
                        sb.append("Pacote: ").append(pi.packageName)
                          .append("\nVersão: ").append(pi.versionName).append(" (").append(pi.getLongVersionCode()).append(")\n");
                        sb.append("Permissões pedidas:\n");
                        if (pi.requestedPermissions != null)
                            for (String perm : pi.requestedPermissions) sb.append("• ").append(perm).append("\n");
                    } else sb.append("PackageManager não reconheceu como APK válido.\n");
                    try (InputStream in = getContentResolver().openInputStream(uri)) {
                        sb.append(FieldTools.apkInventory(in, size));
                    }
                    tmp.delete();
                } else {
                    try (InputStream in = getContentResolver().openInputStream(uri)) {
                        sb.append(FieldTools.pcapSummary(in));
                    }
                }
                result = sb.toString();
            } catch (Exception e) { result = "erro: " + e.getMessage(); }
            final String r = result;
            fieldLog(uri.toString(), module, "concluído");
            runOnUiThread(() -> { if (fieldOut != null) fieldOut.setText(r); else toast("Análise concluída"); });
        });
    }
    void fieldNfc(String label) {
        if (!fieldGate(label)) return;
        NfcAdapter adapter = NfcAdapter.getDefaultAdapter(this);
        if (adapter == null) { fieldOut.setText("Este aparelho não tem NFC."); fieldLog("", label, "sem NFC"); return; }
        if (!adapter.isEnabled()) { fieldOut.setText("Ligue o NFC nas configurações e aproxime a etiqueta."); return; }
        fieldLog("", label, "leitura aguardando etiqueta");
        fieldOut.setText("Aproxime a etiqueta NFC da traseira do aparelho…");
        adapter.enableReaderMode(this, tag -> {
            StringBuilder sb = new StringBuilder("Etiqueta NFC\nID: ");
            for (byte b : tag.getId()) sb.append(String.format(Locale.ROOT, "%02X", b));
            sb.append("\nTecnologias: ").append(Arrays.toString(tag.getTechList()));
            try {
                Ndef ndef = Ndef.get(tag);
                if (ndef != null) {
                    ndef.connect();
                    NdefMessage msg = ndef.getNdefMessage();
                    if (msg != null) for (NdefRecord rec : msg.getRecords())
                        sb.append("\nRegistro: ").append(new String(rec.getPayload(), "UTF-8"));
                    ndef.close();
                }
            } catch (Exception e) { sb.append("\nNDEF: ").append(e.getMessage()); }
            final String r = sb.toString();
            fieldLog("", label, "etiqueta lida");
            runOnUiThread(() -> { if (fieldOut != null) fieldOut.setText(r); });
        }, NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_NFC_B
            | NfcAdapter.FLAG_READER_NFC_F | NfcAdapter.FLAG_READER_NFC_V, null);
    }
    void fieldIr(String label) {
        if (!fieldGate(label)) return;
        ConsumerIrManager ir = getSystemService(ConsumerIrManager.class);
        if (ir == null || !ir.hasIrEmitter()) {
            fieldOut.setText("Este aparelho não tem emissor infravermelho.");
            fieldLog("", label, "sem emissor IR");
            return;
        }
        StringBuilder sb = new StringBuilder("Emissor IR presente. Frequências: ");
        for (ConsumerIrManager.CarrierFrequencyRange r : ir.getCarrierFrequencies())
            sb.append(r.getMinFrequency()).append("–").append(r.getMaxFrequency()).append(" Hz ");
        fieldOut.setText(sb.toString());
        fieldLog("", label, "emissor verificado");
    }
    void fieldCamera(String label) {
        if (!fieldGate(label)) return;
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, 91);
            fieldOut.setText("Libere a câmera e toque de novo.");
            return;
        }
        try {
            android.hardware.camera2.CameraManager cm = getSystemService(android.hardware.camera2.CameraManager.class);
            String[] ids = cm.getCameraIdList();
            fieldOut.setText("Câmeras do aparelho: " + ids.length + " " + Arrays.toString(ids)
                + "\nNenhuma imagem é capturada ou enviada pelo Sentinel.");
            fieldLog("", label, ids.length + " câmera(s)");
        } catch (Exception e) { fieldOut.setText("erro câmera: " + e.getMessage()); }
    }
    void fieldMic(String label) {
        if (!fieldGate(label)) return;
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, 92);
            fieldOut.setText("Libere o microfone e toque de novo.");
            return;
        }
        fieldLog("", label, "nível 3s sem gravar");
        fieldOut.setText("Medindo nível do microfone por 3s (nada é gravado)…");
        pool.execute(() -> {
            String result;
            AudioRecord rec = null;
            try {
                int rate = 16000;
                int min = AudioRecord.getMinBufferSize(rate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT);
                rec = new AudioRecord(MediaRecorder.AudioSource.MIC, rate, AudioFormat.CHANNEL_IN_MONO,
                    AudioFormat.ENCODING_PCM_16BIT, Math.max(min, 4096));
                short[] buf = new short[1024];
                rec.startRecording();
                long peak = 0; long end = System.currentTimeMillis() + 3000;
                while (System.currentTimeMillis() < end) {
                    int n = rec.read(buf, 0, buf.length);
                    for (int i = 0; i < n; i++) peak = Math.max(peak, Math.abs((int) buf[i]));
                }
                double db = peak == 0 ? -90 : 20 * Math.log10(peak / 32767.0);
                result = String.format(Locale.ROOT, "Pico do microfone: %.1f dBFS (3s, sem gravar arquivo).", db);
            } catch (Exception e) { result = "erro microfone: " + e.getMessage(); }
            finally { if (rec != null) { try { rec.stop(); } catch (Exception ignored) {} rec.release(); } }
            final String r = result;
            runOnUiThread(() -> { if (fieldOut != null) fieldOut.setText(r); });
        });
    }
    // ---------- Permissões ----------
    void renderPermissoes() {
        LinearLayout c = card("Permissões do Sentinel");
        String[][] perms = {
            {Manifest.permission.POST_NOTIFICATIONS, "Notificações — alertas de rastreador e status da VPN"},
            {Manifest.permission.BLUETOOTH_SCAN, "Bluetooth (scan) — achar rastreadores"},
            {Manifest.permission.BLUETOOTH_CONNECT, "Bluetooth (conectar) — nomes dos dispositivos"},
            {Manifest.permission.ACCESS_FINE_LOCATION, "Localização — exigida pelo Android para scan Wi-Fi/BLE"},
            {Manifest.permission.NEARBY_WIFI_DEVICES, "Wi-Fi próximo — scan de redes"},
        };
        for (String[] p : perms) {
            boolean ok = checkSelfPermission(p[0]) == PackageManager.PERMISSION_GRANTED;
            c.addView(tv((ok ? "✅ " : "❌ ") + p[1], 14, ok ? OK : BAD, false));
        }
        c.addView(tv((SentinelVpnService.running ? "✅ " : "○ ") + "VPN local — consentimento aparece ao ligar captura/firewall", 14, TXT, false));
        Button req = button("Pedir permissões");
        req.setOnClickListener(v -> { requestNeededPermissions(); new Handler(Looper.getMainLooper()).postDelayed(this::render, 800); });
        c.addView(req);
        Button set = button("Configurações do app");
        set.setOnClickListener(v -> openAppSettings(getPackageName()));
        c.addView(set);
        Button batt = button("Bateria sem restrição (monitor contínuo)");
        batt.setOnClickListener(v -> {
            try {
                Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:" + getPackageName()));
                startActivity(i);
            } catch (Exception e) { toast("Abra Configurações > Bateria e libere o Sentinel"); }
        });
        c.addView(batt);
        LinearLayout l = card("Para que serve cada uma");
        l.addView(tv("Localização não é rastreada nem enviada — o Android exige para enxergar redes/dispositivos ao redor. QUERY_ALL_PACKAGES serve para listar apps no firewall/auditoria. Nada sai do aparelho: sem conta, sem servidor, sem telemetria.", 14, MUT, false));
    }
    void requestNeededPermissions() {
        List<String> want = new ArrayList<>();
        String[] all = {Manifest.permission.POST_NOTIFICATIONS, Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.NEARBY_WIFI_DEVICES};
        for (String p : all)
            if (checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) want.add(p);
        if (!want.isEmpty()) requestPermissions(want.toArray(new String[0]), 10);
    }
}
