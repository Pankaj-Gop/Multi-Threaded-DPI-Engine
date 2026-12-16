package com.dpi.model;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe global packet and filtering statistics.
 */
public class DPIStats {
    private final AtomicLong totalPackets = new AtomicLong(0);
    private final AtomicLong totalBytes = new AtomicLong(0);
    private final AtomicLong forwardedPackets = new AtomicLong(0);
    private final AtomicLong droppedPackets = new AtomicLong(0);
    private final AtomicLong tcpPackets = new AtomicLong(0);
    private final AtomicLong udpPackets = new AtomicLong(0);
    private final AtomicLong otherPackets = new AtomicLong(0);
    private final AtomicLong activeConnections = new AtomicLong(0);

    public void incrementTotalPackets() {
        totalPackets.incrementAndGet();
    }

    public void addTotalBytes(long bytes) {
        totalBytes.addAndGet(bytes);
    }

    public void incrementForwardedPackets() {
        forwardedPackets.incrementAndGet();
    }

    public void incrementDroppedPackets() {
        droppedPackets.incrementAndGet();
    }

    public void incrementTcpPackets() {
        tcpPackets.incrementAndGet();
    }

    public void incrementUdpPackets() {
        udpPackets.incrementAndGet();
    }

    public void incrementOtherPackets() {
        otherPackets.incrementAndGet();
    }

    public void setActiveConnections(long count) {
        activeConnections.set(count);
    }

    public long getTotalPackets() {
        return totalPackets.get();
    }

    public long getTotalBytes() {
        return totalBytes.get();
    }

    public long getForwardedPackets() {
        return forwardedPackets.get();
    }

    public long getDroppedPackets() {
        return droppedPackets.get();
    }

    public long getTcpPackets() {
        return tcpPackets.get();
    }

    public long getUdpPackets() {
        return udpPackets.get();
    }

    public long getOtherPackets() {
        return otherPackets.get();
    }

    public long getActiveConnections() {
        return activeConnections.get();
    }
}
