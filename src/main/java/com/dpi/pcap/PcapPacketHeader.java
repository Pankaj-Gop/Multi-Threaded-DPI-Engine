package com.dpi.pcap;

/**
 * Represents the 16-byte per-packet header in a .pcap file.
 */
public record PcapPacketHeader(
        long tsSec,
        long tsUsec,
        long inclLen,
        long origLen
) {
    public static final int HEADER_SIZE = 16;
}
