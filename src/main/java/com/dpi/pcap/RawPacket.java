package com.dpi.pcap;

/**
 * A raw captured packet containing its PCAP packet header and raw link-layer bytes.
 */
public record RawPacket(PcapPacketHeader header, byte[] data) {
}
