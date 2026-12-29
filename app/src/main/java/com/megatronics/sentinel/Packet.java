package com.megatronics.sentinel;
import java.nio.ByteBuffer;
public final class Packet {
    public int version, headerLen, totalLen, protocol, srcPort, dstPort, tcpFlags;
    public long seq, ack;
    public byte[] srcIp, dstIp, payload;
    public static Packet parse(byte[] data, int len) {
        if (len < 20) return null;
        Packet p = new Packet();
        p.version = (data[0] >> 4) & 0xF;
        if (p.version != 4) return null;
        p.headerLen = (data[0] & 0xF) * 4;
        if (p.headerLen < 20 || len < p.headerLen) return null;
        p.totalLen = u16(data, 2);
        if (p.totalLen > len) p.totalLen = len;
        p.protocol = data[9] & 0xFF;
        p.srcIp = new byte[]{data[12],data[13],data[14],data[15]};
        p.dstIp = new byte[]{data[16],data[17],data[18],data[19]};
        int off = p.headerLen;
        if (p.protocol == 6 && len >= off + 20) {
            p.srcPort = u16(data, off); p.dstPort = u16(data, off + 2);
            p.seq = u32(data, off + 4); p.ack = u32(data, off + 8);
            int tcpLen = ((data[off + 12] >> 4) & 0xF) * 4;
            p.tcpFlags = data[off + 13] & 0xFF;
            int po = off + tcpLen;
            int pl = Math.max(0, p.totalLen - po);
            p.payload = new byte[pl];
            if (pl > 0) System.arraycopy(data, po, p.payload, 0, pl);
        } else if (p.protocol == 17 && len >= off + 8) {
            p.srcPort = u16(data, off); p.dstPort = u16(data, off + 2);
            int pl = Math.max(0, p.totalLen - (off + 8));
            p.payload = new byte[pl];
            if (pl > 0) System.arraycopy(data, off + 8, p.payload, 0, pl);
        } else {
            p.payload = new byte[0];
        }
        return p;
    }
    public static int u16(byte[] d, int o) { return ((d[o] & 0xFF) << 8) | (d[o+1] & 0xFF); }
    public static long u32(byte[] d, int o) { return ((long)(d[o]&0xFF)<<24)|((d[o+1]&0xFF)<<16)|((d[o+2]&0xFF)<<8)|(d[o+3]&0xFF); }
    public static String ip(byte[] b) { return (b[0]&0xFF)+"."+(b[1]&0xFF)+"."+(b[2]&0xFF)+"."+(b[3]&0xFF); }
    public String protoName() { return protocol==6?"TCP":protocol==17?"UDP":protocol==1?"ICMP":"IP"+protocol; }
    public static byte[] build(byte[] src, byte[] dst, int proto, byte[] l4) {
        int total = 20 + l4.length;
        ByteBuffer b = ByteBuffer.allocate(total);
        b.put((byte)0x45); b.put((byte)0); b.putShort((short)total);
        b.putShort((short)(System.nanoTime() & 0xFFFF));
        b.putShort((short)0x4000); b.put((byte)64); b.put((byte)proto);
        b.putShort((short)0); b.put(src); b.put(dst);
        byte[] arr = b.array();
        int c = checksum(arr, 0, 20);
        arr[10] = (byte)(c >> 8); arr[11] = (byte)c;
        System.arraycopy(l4, 0, arr, 20, l4.length);
        return arr;
    }
    public static byte[] udp(byte[] src, byte[] dst, int sport, int dport, byte[] payload) {
        ByteBuffer b = ByteBuffer.allocate(8 + payload.length);
        b.putShort((short)sport); b.putShort((short)dport);
        b.putShort((short)(8 + payload.length)); b.putShort((short)0);
        b.put(payload);
        byte[] l4 = b.array();
        int c = pseudoChecksum(src, dst, 17, l4);
        if (c == 0) c = 0xFFFF;
        l4[6] = (byte)(c >> 8); l4[7] = (byte)c;
        return build(src, dst, 17, l4);
    }
    public static byte[] tcp(byte[] src, byte[] dst, int sport, int dport, long seq, long ack, int flags, byte[] payload) {
        ByteBuffer b = ByteBuffer.allocate(20 + payload.length);
        b.putShort((short)sport); b.putShort((short)dport);
        b.putInt((int)seq); b.putInt((int)ack);
        b.put((byte)0x50); b.put((byte)flags); b.putShort((short)65535);
        b.putShort((short)0); b.putShort((short)0);
        b.put(payload);
        byte[] l4 = b.array();
        int c = pseudoChecksum(src, dst, 6, l4);
        l4[16] = (byte)(c >> 8); l4[17] = (byte)c;
        return build(src, dst, 6, l4);
    }
    static int pseudoChecksum(byte[] src, byte[] dst, int proto, byte[] l4) {
        long sum = 0;
        sum += u16(src,0) + u16(src,2) + u16(dst,0) + u16(dst,2) + proto + l4.length;
        sum += sumWords(l4);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int)(~sum & 0xFFFF);
    }
    static int checksum(byte[] d, int off, int len) {
        long sum = 0;
        for (int i = off; i + 1 < off + len; i += 2) sum += u16(d, i);
        if ((len & 1) == 1) sum += (d[off+len-1] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int)(~sum & 0xFFFF);
    }
    static long sumWords(byte[] d) {
        long sum = 0;
        for (int i = 0; i + 1 < d.length; i += 2) sum += u16(d, i);
        if ((d.length & 1) == 1) sum += (d[d.length-1] & 0xFF) << 8;
        return sum;
    }
}
