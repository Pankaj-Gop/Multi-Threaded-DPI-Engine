package com.dpi.model;

import java.util.Objects;

/**
 * Uniquely identifies a network connection (flow) using five fields:
 * source IP, destination IP, source port, destination port, and protocol.
 */
public final class FiveTuple {
    public static final int PROTOCOL_ICMP = 1;
    public static final int PROTOCOL_TCP = 6;
    public static final int PROTOCOL_UDP = 17;

    private final int srcIp;
    private final int dstIp;
    private final int srcPort;
    private final int dstPort;
    private final int protocol;

    public FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort & 0xFFFF;
        this.dstPort = dstPort & 0xFFFF;
        this.protocol = protocol & 0xFF;
    }

    public int getSrcIp() {
        return srcIp;
    }

    public int getDstIp() {
        return dstIp;
    }

    public int getSrcPort() {
        return srcPort;
    }

    public int getDstPort() {
        return dstPort;
    }

    public int getProtocol() {
        return protocol;
    }

    /**
     * Returns the reverse 5-tuple for matching bidirectional flows.
     */
    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    /**
     * Parses a dotted-decimal IPv4 string (e.g., "192.168.1.100") into a 32-bit big-endian int.
     */
    public static int parseIp(String ip) {
        if (ip == null || ip.isBlank()) {
            throw new IllegalArgumentException("IP address cannot be null or blank");
        }
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + ip);
        }
        int result = 0;
        for (int i = 0; i < 4; i++) {
            int octet;
            try {
                octet = Integer.parseInt(parts[i]);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid IPv4 octet in: " + ip, e);
            }
            if (octet < 0 || octet > 255) {
                throw new IllegalArgumentException("IPv4 octet out of range (0-255): " + ip);
            }
            result = (result << 8) | octet;
        }
        return result;
    }

    /**
     * Formats a 32-bit big-endian IPv4 int into dotted-decimal notation.
     */
    public static String formatIp(int ip) {
        return ((ip >>> 24) & 0xFF) + "."
                + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "."
                + (ip & 0xFF);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple that)) return false;
        return srcIp == that.srcIp
                && dstIp == that.dstIp
                && srcPort == that.srcPort
                && dstPort == that.dstPort
                && protocol == that.protocol;
    }

    @Override
    public int hashCode() {
        int h = Integer.hashCode(srcIp);
        h = 31 * h + Integer.hashCode(dstIp);
        h = 31 * h + srcPort;
        h = 31 * h + dstPort;
        h = 31 * h + protocol;
        return h;
    }

    @Override
    public String toString() {
        String protoName = switch (protocol) {
            case PROTOCOL_TCP -> "TCP";
            case PROTOCOL_UDP -> "UDP";
            case PROTOCOL_ICMP -> "ICMP";
            default -> "?";
        };
        return formatIp(srcIp) + ":" + srcPort + " -> " + formatIp(dstIp) + ":" + dstPort + " (" + protoName + ")";
    }
}
