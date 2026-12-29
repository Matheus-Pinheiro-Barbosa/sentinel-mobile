package com.megatronics.sentinel;
import java.util.*;
/** Authorization gate and pure helpers for the field module. Original implementation. */
public final class FieldLogic {
    public static final String[] AUTH_TYPES = {
        "Meu aparelho / minha rede",
        "Laboratório interno declarado",
        "Externo declarado por escrito",
        "Sem autorização"
    };
    public static final String[] TRACKER_DOMAINS = {
        "doubleclick.net","googlesyndication.com","google-analytics.com",
        "graph.facebook.com","connect.facebook.net","scorecardresearch.com",
        "hotjar.com","mixpanel.com","segment.io","amplitude.com",
        "appsflyer.com","adjust.com","branch.io","adservice.google.com"
    };
    /** Intrusive modules stay on loopback/private/link-local targets. */
    public static boolean intrusive(String module) {
        return module != null && (module.startsWith("Fuzzer") || module.startsWith("PoC")
            || module.startsWith("Proxy") || module.startsWith("Handshake"));
    }
    public static boolean localOnlyModule(String module) {
        return module != null && (module.startsWith("Proxy") || module.startsWith("NFC")
            || module.startsWith("Infravermelho") || module.startsWith("Câmera")
            || module.startsWith("Microfone") || module.startsWith("Análise de APK")
            || module.startsWith("Análise de PCAP") || module.startsWith("Captura de tráfego"));
    }
    /**
     * Returns null when execution is allowed, otherwise a one-line refusal.
     * Every execution needs a target (or local device) plus an authorization type.
     */
    public static String refusal(String target, String authType, String module, boolean declared) {
        if (module == null || module.trim().isEmpty()) return "Fora do escopo: módulo não informado.";
        if (authType == null || authType.equals(AUTH_TYPES[3]))
            return "Fora do escopo: sem autorização declarada, só teoria.";
        if (!declared) return "Fora do escopo: confirme a declaração de autorização.";
        if (localOnlyModule(module)) return null;
        if (target == null || target.trim().isEmpty())
            return "Fora do escopo: informe o alvo antes de executar.";
        String t = target.trim();
        if (t.contains(" ") || t.contains("/") || t.contains("@"))
            return "Fora do escopo: alvo deve ser um IP ou domínio único, sem caminho.";
        if (intrusive(module) && !isPrivateOrLoopback(t))
            return "Fora do escopo: módulo intrusivo só em loopback/LAN de laboratório.";
        if (authType.equals(AUTH_TYPES[0]) && !isPrivateOrLoopback(t) && !t.equalsIgnoreCase("localhost"))
            return "Fora do escopo: 'minha rede' só aceita LAN/loopback; externo exige declaração escrita.";
        return null;
    }
    public static boolean isPrivateOrLoopback(String host) {
        if (host == null) return false;
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.equals("localhost") || h.endsWith(".local") || h.endsWith(".lan") || h.endsWith(".home")) return true;
        if (!GuardLogic.validIp(h)) return false;
        String[] a = h.split("\\.");
        int o1 = Integer.parseInt(a[0]), o2 = Integer.parseInt(a[1]);
        return o1 == 10 || o1 == 127 || (o1 == 192 && o2 == 168)
            || (o1 == 172 && o2 >= 16 && o2 <= 31) || (o1 == 169 && o2 == 254) || o1 == 0;
    }
    public static String logLine(String when, String target, String module, String authType, String result) {
        return when + " | alvo=" + safe(target) + " | módulo=" + safe(module)
            + " | autorização=" + safe(authType) + " | " + safe(result);
    }
    private static String safe(String s) {
        if (s == null || s.trim().isEmpty()) return "-";
        return s.replace("\n", " ").trim();
    }
    /** Suggestion categories for an app that has internet access. */
    public static List<String> suggestionReasons(boolean mic, boolean camera, boolean accessibility,
            boolean location, boolean sms, boolean contacts, boolean callLog,
            boolean trackerName, boolean unused) {
        List<String> out = new ArrayList<>();
        if (mic) out.add("internet remota + microfone");
        if (camera) out.add("internet remota + câmera");
        if (accessibility) out.add("internet remota + acessibilidade/leitura de tela");
        if (location) out.add("internet remota + localização");
        if (sms) out.add("internet remota + SMS");
        if (contacts) out.add("internet remota + contatos");
        if (callLog) out.add("internet remota + histórico de chamadas");
        if (trackerName) out.add("nome/pacote indica rastreador/ads/analytics");
        if (unused) out.add("sem uso recente observado");
        return out;
    }
    public static boolean trackerName(String label, String pkg) {
        String s = ((label == null ? "" : label) + " " + (pkg == null ? "" : pkg)).toLowerCase(Locale.ROOT);
        String[] keys = {"analytics","tracker","tracking","telemetry","ads.","adservice","advertising","metrics"};
        for (String k : keys) if (s.contains(k)) return true;
        return false;
    }
}
