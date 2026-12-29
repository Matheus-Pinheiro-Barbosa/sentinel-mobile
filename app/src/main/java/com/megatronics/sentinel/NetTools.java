package com.megatronics.sentinel;
import java.io.*;
import java.net.*;
import java.security.cert.*;
import java.util.*;
import javax.net.ssl.*;
/**
 * Authorized pentest/audit tools for the user's OWN network/devices.
 * Original implementation. No exploits, no credential attacks, no DoS.
 * Concepts comparable to open-source network utilities (see README credits).
 */
public final class NetTools {
    public static final int[] COMMON_PORTS = {21,22,23,25,53,80,110,135,139,143,443,445,554,993,995,1723,3306,3389,5000,5060,5900,8000,8080,8443,9100};
    public static String serviceName(int port){
        switch(port){case 21:return "FTP";case 22:return "SSH";case 23:return "Telnet ⚠";case 25:return "SMTP";
        case 53:return "DNS";case 80:return "HTTP";case 110:return "POP3";case 135:return "MS-RPC";case 139:return "NetBIOS";
        case 143:return "IMAP";case 443:return "HTTPS";case 445:return "SMB ⚠";case 554:return "RTSP (câmera)";
        case 993:return "IMAPS";case 995:return "POP3S";case 1723:return "PPTP";case 3306:return "MySQL";
        case 3389:return "RDP ⚠";case 5000:return "UPnP/HTTP-alt";case 5060:return "SIP";case 5900:return "VNC ⚠";
        case 8000:case 8080:return "HTTP-alt";case 8443:return "HTTPS-alt";case 9100:return "Impressora (JetDirect)";
        default:return "";}
    }
    /** TCP connect scan (polite, sequential batches handled by caller). */
    public static List<Integer> portScan(String host,int[] ports,int timeoutMs){
        List<Integer> open=new ArrayList<>();
        for(int port:ports){
            try(Socket s=new Socket()){ s.connect(new InetSocketAddress(host,port),timeoutMs); open.add(port); }
            catch(Exception ignored){}
        }
        return open;
    }
    /** Read service banner (first bytes) without sending credentials. */
    public static String banner(String host,int port){
        try(Socket s=new Socket()){
            s.connect(new InetSocketAddress(host,port),2500); s.setSoTimeout(2500);
            if(port==80||port==8080||port==8000){
                OutputStream o=s.getOutputStream();
                o.write(("HEAD / HTTP/1.0\r\nHost: "+host+"\r\n\r\n").getBytes("UTF-8")); o.flush();
            }
            byte[] buf=new byte[1024]; int n=s.getInputStream().read(buf);
            if(n<=0) return "(sem banner)";
            return new String(buf,0,n,"UTF-8").replaceAll("[\\r\\n]+"," | ").trim();
        }catch(Exception e){ return "erro: "+e.getMessage(); }
    }
    public static String dnsLookup(String host){
        StringBuilder sb=new StringBuilder();
        try{
            InetAddress[] all=InetAddress.getAllByName(host);
            for(InetAddress a:all) sb.append(a.getHostAddress()).append(a instanceof Inet6Address?" (IPv6)":" (IPv4)").append("\n");
            sb.append("Reverso: ").append(all[0].getCanonicalHostName());
        }catch(Exception e){ sb.append("erro: ").append(e.getMessage()); }
        return sb.toString();
    }
    public static String ping(String host,int count){
        StringBuilder sb=new StringBuilder();
        try{
            Process p=new ProcessBuilder("/system/bin/ping","-c",String.valueOf(count),"-W","2",host)
                .redirectErrorStream(true).start();
            try(BufferedReader r=new BufferedReader(new InputStreamReader(p.getInputStream()))){
                String line; while((line=r.readLine())!=null) sb.append(line).append("\n");
            }
            p.waitFor();
        }catch(Exception e){
            // fallback: TCP timing to 443/80
            long t0=System.currentTimeMillis();
            try(Socket s=new Socket()){ s.connect(new InetSocketAddress(host,443),3000);
                sb.append("ping indisponível; TCP 443 respondeu em ").append(System.currentTimeMillis()-t0).append(" ms");
            }catch(Exception e2){ sb.append("sem resposta: ").append(e2.getMessage()); }
        }
        return sb.toString().trim();
    }
    /** Traceroute via ICMP TTL steps using system ping -t (best effort, no root). */
    public static String traceroute(String host,int maxHops){
        StringBuilder sb=new StringBuilder();
        String targetIp=host;
        try{ targetIp=InetAddress.getByName(host).getHostAddress(); }catch(Exception ignored){}
        for(int ttl=1;ttl<=maxHops;ttl++){
            String hop="*";
            try{
                Process p=new ProcessBuilder("/system/bin/ping","-c","1","-W","1","-t",String.valueOf(ttl),host)
                    .redirectErrorStream(true).start();
                try(BufferedReader r=new BufferedReader(new InputStreamReader(p.getInputStream()))){
                    String line;
                    while((line=r.readLine())!=null){
                        if(line.contains("From ")||line.contains("from ")){
                            String[] parts=line.split("\\s+");
                            for(String part:parts) if(GuardLogic.validIp(part.replace(":",""))) hop=part.replace(":","");
                        }
                        if(line.contains("bytes from")){ hop=targetIp; }
                    }
                }
                p.waitFor();
            }catch(Exception e){ break; }
            sb.append(ttl).append("  ").append(hop).append("\n");
            if(hop.equals(targetIp)) break;
        }
        return sb.toString().trim();
    }
    /** TLS certificate audit: expiry, issuer, protocol, hostname validity. */
    public static String tlsCheck(String host,int port){
        StringBuilder sb=new StringBuilder();
        try{
            SSLSocketFactory f=(SSLSocketFactory)SSLSocketFactory.getDefault();
            try(SSLSocket s=(SSLSocket)f.createSocket()){
                s.connect(new InetSocketAddress(host,port),5000); s.setSoTimeout(5000);
                SSLParameters params=s.getSSLParameters(); params.setServerNames(Collections.singletonList(new SNIHostName(host)));
                s.setSSLParameters(params); s.startHandshake();
                SSLSession sess=s.getSession();
                sb.append("Protocolo: ").append(sess.getProtocol()).append("\n");
                sb.append("Cifra: ").append(sess.getCipherSuite()).append("\n");
                for(java.security.cert.Certificate c:sess.getPeerCertificates()){
                    if(c instanceof X509Certificate){
                        X509Certificate x=(X509Certificate)c;
                        long days=(x.getNotAfter().getTime()-System.currentTimeMillis())/86400000L;
                        sb.append("Certificado: ").append(x.getSubjectX500Principal().getName()).append("\n");
                        sb.append("Emissor: ").append(x.getIssuerX500Principal().getName()).append("\n");
                        sb.append("Validade: até ").append(x.getNotAfter()).append(" (").append(days).append(" dias")
                          .append(days<0?" — EXPIRADO ⚠":days<30?" — expira logo ⚠":"").append(")\n");
                        break;
                    }
                }
                boolean hostOk=HttpsURLConnection.getDefaultHostnameVerifier().verify(host,sess);
                sb.append("Hostname confere: ").append(hostOk?"sim":"NÃO ⚠");
            }
        }catch(Exception e){ sb.append("erro TLS: ").append(e.getMessage()); }
        return sb.toString();
    }
}
