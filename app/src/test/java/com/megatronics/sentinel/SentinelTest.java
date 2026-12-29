package com.megatronics.sentinel;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.*;
public class SentinelTest {
    @Test public void udpRoundTrip() {
        byte[] src = {10,0,0,2}, dst = {1,1,1,1};
        byte[] pkt = Packet.udp(src, dst, 12345, 53, new byte[]{1,2,3});
        Packet p = Packet.parse(pkt, pkt.length);
        assertNotNull(p);
        assertEquals(17, p.protocol); assertEquals(12345, p.srcPort); assertEquals(53, p.dstPort);
        assertEquals(3, p.payload.length);
        assertEquals("1.1.1.1", Packet.ip(p.dstIp));
    }
    @Test public void tcpSynAck() {
        byte[] src = {93,(byte)184,(byte)216,34}, dst = {10,0,0,2};
        byte[] pkt = Packet.tcp(src, dst, 443, 40000, 1000, 5001, 0x12, new byte[0]);
        Packet p = Packet.parse(pkt, pkt.length);
        assertNotNull(p); assertEquals(6, p.protocol);
        assertEquals(0x12, p.tcpFlags); assertEquals(1000, p.seq); assertEquals(5001, p.ack);
    }
    @Test public void trackerDetection() {
        Map<Integer,byte[]> m = new HashMap<>();
        m.put(0x004C, new byte[]{0x12, 0x19});
        assertTrue(TrackerDetector.detect(m, null, null).contains("Rastreador BLE"));
        assertTrue(TrackerDetector.detect(null, Arrays.asList("0000fd5a-0000-1000-8000-00805f9b34fb"), null).contains("Rastreador BLE"));
        assertNull(TrackerDetector.detect(null, Arrays.asList("0000180d-0000-1000-8000-00805f9b34fb"), "Pulseira"));
    }
    @Test public void ipAndDomainBlock() {
        Set<String> ips=new HashSet<>(Arrays.asList("203.0.113.10","198.51.100.0/24"));
        assertTrue(GuardLogic.ipBlocked(ips,"203.0.113.10"));
        assertTrue(GuardLogic.ipBlocked(ips,"198.51.100.77"));
        assertFalse(GuardLogic.ipBlocked(ips,"198.51.101.77"));
        Set<String> doms=new HashSet<>(Arrays.asList("doubleclick.net"));
        assertTrue(GuardLogic.domainBlocked(doms,"ads.doubleclick.net"));
        assertFalse(GuardLogic.domainBlocked(doms,"example.com"));
        assertTrue(GuardLogic.isTrackerDomain("www.google-analytics.com"));
        assertTrue(GuardLogic.validIp("192.168.0.1")); assertFalse(GuardLogic.validIp("999.1.1.1"));
    }
    @Test public void intruderDiffAndRisk() {
        Set<String> known=new HashSet<>(Arrays.asList("aa:bb","192.168.0.5"));
        assertEquals(Arrays.asList("cc:dd"), GuardLogic.newDevices(known, Arrays.asList("aa:bb","cc:dd")));
        assertEquals(70, GuardLogic.portRisk(Arrays.asList(23,445)));
        assertEquals("ALTO", GuardLogic.riskLabel(70));
        ConnRegistry.touch("com.x","TCP","1.2.3.4",443,100,false);
        assertEquals(1, ConnRegistry.snapshot().size());
        ConnRegistry.clear();
    }
    @Test public void fieldGate() {
        assertNull(FieldLogic.refusal("192.168.0.1", FieldLogic.AUTH_TYPES[0], "Recon", true));
        assertNotNull(FieldLogic.refusal("192.168.0.1", FieldLogic.AUTH_TYPES[3], "Recon", true));
        assertNotNull(FieldLogic.refusal("", FieldLogic.AUTH_TYPES[0], "Recon", true));
        assertNotNull(FieldLogic.refusal("8.8.8.8", FieldLogic.AUTH_TYPES[0], "Recon", true));
        assertNull(FieldLogic.refusal("example.com", FieldLogic.AUTH_TYPES[2], "Recon", true));
        assertNotNull(FieldLogic.refusal("example.com", FieldLogic.AUTH_TYPES[2], "Fuzzer HTTP limitado (lab)", true));
        assertNull(FieldLogic.refusal("192.168.0.10", FieldLogic.AUTH_TYPES[1], "Fuzzer HTTP limitado (lab)", true));
        assertNull(FieldLogic.refusal("", FieldLogic.AUTH_TYPES[0], "NFC: ler etiqueta", true));
        assertTrue(FieldLogic.isPrivateOrLoopback("10.0.0.5"));
        assertFalse(FieldLogic.isPrivateOrLoopback("8.8.8.8"));
        String line = FieldLogic.logLine("2026-12-29 16:00:00", "192.168.0.1", "Recon", FieldLogic.AUTH_TYPES[0], "início");
        assertTrue(line.contains("alvo=192.168.0.1") && line.contains("módulo=Recon"));
    }
    @Test public void firewallSuggestions() {
        List<String> r = FieldLogic.suggestionReasons(true, false, true, false, false, false, false, false, true);
        assertEquals(3, r.size());
        assertTrue(r.get(0).contains("microfone"));
        assertTrue(r.get(1).contains("acessibilidade"));
        assertTrue(FieldLogic.trackerName("Ads Analytics", "com.x"));
        assertFalse(FieldLogic.trackerName("Banco", "com.banco.app"));
        assertTrue(FieldLogic.TRACKER_DOMAINS.length >= 10);
    }
    @Test public void wifiRisk() {
        assertTrue(TrackerDetector.wifiRisk("[ESS]").startsWith("ABERTA"));
        assertTrue(TrackerDetector.wifiRisk("[WEP][ESS]").startsWith("WEP"));
        assertTrue(TrackerDetector.wifiRisk("[RSN-SAE-CCMP][ESS]").startsWith("WPA3"));
        assertTrue(TrackerDetector.suspiciousPort(23));
        assertFalse(TrackerDetector.suspiciousPort(443));
    }
}
