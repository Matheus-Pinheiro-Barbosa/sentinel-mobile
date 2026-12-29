package com.megatronics.sentinel;
import java.util.*;
public final class TrackerDetector {
    public static String detect(Map<Integer, byte[]> mfr, List<String> serviceUuids, String name) {
        if (mfr != null) {
            byte[] apple = mfr.get(0x004C);
            if (apple != null && apple.length >= 2 && (apple[0] & 0xFF) == 0x12)
                return "Rastreador BLE tipo A (rede de localização)";
            if (mfr.containsKey(0x00E0)) return "Rastreador BLE tipo B (rede de localização)";
        }
        if (serviceUuids != null) for (String u : serviceUuids) {
            String s = u.toLowerCase(Locale.ROOT);
            if (s.contains("fd44")) return "Rastreador BLE tipo A (rede de localização)";
            if (s.contains("feed") || s.contains("feec")) return "Rastreador BLE tipo C";
            if (s.contains("fd5a")) return "Rastreador BLE tipo D";
            if (s.contains("fdf2")) return "Rastreador BLE tipo B (rede de localização)";
            if (s.contains("fe59")) return "Rastreador BLE tipo E (rede de localização)";
        }
        return null;
    }
    public static String wifiRisk(String capabilities) {
        if (capabilities == null) return "Desconhecido";
        String c = capabilities.toUpperCase(Locale.ROOT);
        if (!c.contains("WPA") && !c.contains("WEP") && !c.contains("SAE")) return "ABERTA — sem senha";
        if (c.contains("WEP")) return "WEP — quebrável, insegura";
        if (c.contains("WPA3") || c.contains("SAE")) return "WPA3 — forte";
        if (c.contains("WPA2")) return "WPA2 — ok se senha forte";
        if (c.contains("WPA")) return "WPA antigo — fraca";
        return "Verificar";
    }
    public static boolean suspiciousPort(int port) {
        switch (port) { case 23: case 2323: case 445: case 3389: case 5900: case 4444: case 1337: case 31337: case 6667: return true; default: return false; }
    }
}
