package com.dpi.model;

/**
 * Self-contained packet job passed between Reader, LoadBalancer, FastPath, and Output threads.
 */
public final class PacketJob {
    private final long packetId;
    private final FiveTuple tuple;
    private final byte[] data;
    private final int ethOffset;
    private final int ipOffset;
    private final int transportOffset;
    private final int payloadOffset;
    private final int payloadLength;
    private final int tcpFlags;
    private final long tsSec;
    private final long tsUsec;

    public PacketJob(
            long packetId,
            FiveTuple tuple,
            byte[] data,
            int ethOffset,
            int ipOffset,
            int transportOffset,
            int payloadOffset,
            int payloadLength,
            int tcpFlags,
            long tsSec,
            long tsUsec) {
        this.packetId = packetId;
        this.tuple = tuple;
        this.data = data;
        this.ethOffset = ethOffset;
        this.ipOffset = ipOffset;
        this.transportOffset = transportOffset;
        this.payloadOffset = payloadOffset;
        this.payloadLength = payloadLength;
        this.tcpFlags = tcpFlags & 0xFF;
        this.tsSec = tsSec;
        this.tsUsec = tsUsec;
    }

    public long getPacketId() {
        return packetId;
    }

    public FiveTuple getTuple() {
        return tuple;
    }

    public byte[] getData() {
        return data;
    }

    public int getEthOffset() {
        return ethOffset;
    }

    public int getIpOffset() {
        return ipOffset;
    }

    public int getTransportOffset() {
        return transportOffset;
    }

    public int getPayloadOffset() {
        return payloadOffset;
    }

    public int getPayloadLength() {
        return payloadLength;
    }

    public int getTcpFlags() {
        return tcpFlags;
    }

    public long getTsSec() {
        return tsSec;
    }

    public long getTsUsec() {
        return tsUsec;
    }
}
