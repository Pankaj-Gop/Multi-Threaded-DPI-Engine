package com.dpi.parser;

import com.dpi.model.FiveTuple;
import com.dpi.pcap.RawPacket;

/**
 * Parses raw Ethernet frames into Ethernet, IPv4, TCP/UDP, and Payload layers.
 */
public final class PacketParser {

    // EtherType constants
    public static final int ETHERTYPE_IPV4 = 0x0800;
    public static final int ETHERTYPE_IPV6 = 0x86DD;
    public static final int ETHERTYPE_ARP = 0x0806;

    // Protocol constants
    public static final int PROTOCOL_ICMP = 1;
    public static final int PROTOCOL_TCP = 6;
    public static final int PROTOCOL_UDP = 17;

    // TCP flag bitmasks
    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;
    public static final int TCP_URG = 0x20;

    private static final int ETH_HEADER_LEN = 14;
    private static final int MIN_IP_HEADER_LEN = 20;
    private static final int MIN_TCP_HEADER_LEN = 20;
    private static final int UDP_HEADER_LEN = 8;

    private PacketParser() {
    }

    /**
     * Parses a RawPacket into a ParsedPacket, or returns null if malformed/truncated.
     */
    public static ParsedPacket parse(RawPacket raw) {
        if (raw == null || raw.data() == null) {
            return null;
        }
        byte[] data = raw.data();
        ParsedPacket parsed = new ParsedPacket();
        parsed.setTimestampSec(raw.header().tsSec());
        parsed.setTimestampUsec(raw.header().tsUsec());
        parsed.setRawData(data);

        int offset = parseEthernet(data, parsed);
        if (offset < 0) {
            return null;
        }

        if (parsed.getEtherType() == ETHERTYPE_IPV4) {
            parsed.setIpOffset(offset);
            offset = parseIPv4(data, offset, parsed);
            if (offset < 0) {
                return null;
            }

            parsed.setTransportOffset(offset);
            if (parsed.getProtocol() == PROTOCOL_TCP) {
                offset = parseTCP(data, offset, parsed);
                if (offset < 0) {
                    return null;
                }
            } else if (parsed.getProtocol() == PROTOCOL_UDP) {
                offset = parseUDP(data, offset, parsed);
                if (offset < 0) {
                    return null;
                }
            }
        }

        if (offset < data.length) {
            parsed.setPayloadOffset(offset);
            parsed.setPayloadLength(data.length - offset);
        } else {
            parsed.setPayloadOffset(data.length);
            parsed.setPayloadLength(0);
        }

        return parsed;
    }

    private static int parseEthernet(byte[] data, ParsedPacket parsed) {
        if (data.length < ETH_HEADER_LEN) {
            return -1;
        }
        parsed.setDestMac(macToString(data, 0));
        parsed.setSrcMac(macToString(data, 6));
        parsed.setEtherType(readUint16BE(data, 12));
        return ETH_HEADER_LEN;
    }

    private static int parseIPv4(byte[] data, int offset, ParsedPacket parsed) {
        if (data.length < offset + MIN_IP_HEADER_LEN) {
            return -1;
        }

        int versionIhl = data[offset] & 0xFF;
        int version = (versionIhl >>> 4) & 0x0F;
        int ihl = versionIhl & 0x0F;
        if (version != 4) {
            return -1;
        }

        int ipHeaderLen = ihl * 4;
        if (ipHeaderLen < MIN_IP_HEADER_LEN || data.length < offset + ipHeaderLen) {
            return -1;
        }

        parsed.setIpVersion(version);
        parsed.setTtl(data[offset + 8] & 0xFF);
        parsed.setProtocol(data[offset + 9] & 0xFF);

        int srcIp = readInt32BE(data, offset + 12);
        int dstIp = readInt32BE(data, offset + 16);
        parsed.setSrcIpRaw(srcIp);
        parsed.setDestIpRaw(dstIp);
        parsed.setSrcIp(FiveTuple.formatIp(srcIp));
        parsed.setDestIp(FiveTuple.formatIp(dstIp));
        parsed.setHasIp(true);

        return offset + ipHeaderLen;
    }

    private static int parseTCP(byte[] data, int offset, ParsedPacket parsed) {
        if (data.length < offset + MIN_TCP_HEADER_LEN) {
            return -1;
        }

        parsed.setSrcPort(readUint16BE(data, offset));
        parsed.setDestPort(readUint16BE(data, offset + 2));
        parsed.setSeqNumber(readUint32BE(data, offset + 4));
        parsed.setAckNumber(readUint32BE(data, offset + 8));

        int dataOffset = (data[offset + 12] >>> 4) & 0x0F;
        int tcpHeaderLen = dataOffset * 4;
        if (tcpHeaderLen < MIN_TCP_HEADER_LEN || data.length < offset + tcpHeaderLen) {
            return -1;
        }

        parsed.setTcpFlags(data[offset + 13] & 0xFF);
        parsed.setHasTcp(true);
        return offset + tcpHeaderLen;
    }

    private static int parseUDP(byte[] data, int offset, ParsedPacket parsed) {
        if (data.length < offset + UDP_HEADER_LEN) {
            return -1;
        }

        parsed.setSrcPort(readUint16BE(data, offset));
        parsed.setDestPort(readUint16BE(data, offset + 2));
        parsed.setHasUdp(true);
        return offset + UDP_HEADER_LEN;
    }

    public static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    public static int readInt32BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 24)
                | ((data[offset + 1] & 0xFF) << 16)
                | ((data[offset + 2] & 0xFF) << 8)
                | (data[offset + 3] & 0xFF);
    }

    public static long readUint32BE(byte[] data, int offset) {
        return readInt32BE(data, offset) & 0xFFFFFFFFL;
    }

    public static String macToString(byte[] data, int offset) {
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(String.format("%02x", data[offset + i] & 0xFF));
        }
        return sb.toString();
    }

    public static String protocolToString(int protocol) {
        return switch (protocol) {
            case PROTOCOL_ICMP -> "ICMP";
            case PROTOCOL_TCP -> "TCP";
            case PROTOCOL_UDP -> "UDP";
            default -> "Unknown(" + protocol + ")";
        };
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & TCP_SYN) != 0) sb.append("SYN ");
        if ((flags & TCP_ACK) != 0) sb.append("ACK ");
        if ((flags & TCP_FIN) != 0) sb.append("FIN ");
        if ((flags & TCP_RST) != 0) sb.append("RST ");
        if ((flags & TCP_PSH) != 0) sb.append("PSH ");
        if ((flags & TCP_URG) != 0) sb.append("URG ");
        String result = sb.toString().trim();
        return result.isEmpty() ? "none" : result;
    }
}
