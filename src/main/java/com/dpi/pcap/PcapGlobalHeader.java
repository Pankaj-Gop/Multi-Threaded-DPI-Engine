package com.dpi.pcap;

/**
 * Represents the 24-byte PCAP Global Header at the start of a .pcap file.
 */
public record PcapGlobalHeader(
        int magicNumber,
        int versionMajor,
        int versionMinor,
        int thisZone,
        long sigFigs,
        long snapLen,
        long network
) {
    public static final int MAGIC_LITTLE_ENDIAN = 0xa1b2c3d4;
    public static final int MAGIC_BIG_ENDIAN = 0xd4c3b2a1;
    public static final int HEADER_SIZE = 24;
    public static final int LINKTYPE_ETHERNET = 1;
}
