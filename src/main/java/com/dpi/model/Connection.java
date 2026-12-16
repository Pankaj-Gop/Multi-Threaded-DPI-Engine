package com.dpi.model;

import java.time.Instant;

/**
 * Represents a tracked network connection/flow and its classification state.
 */
public class Connection {
    private final FiveTuple tuple;
    private ConnectionState state = ConnectionState.NEW;
    private AppType appType = AppType.UNKNOWN;
    private String sni = "";

    private long packetsIn = 0;
    private long packetsOut = 0;
    private long bytesIn = 0;
    private long bytesOut = 0;

    private final Instant firstSeen;
    private Instant lastSeen;

    private PacketAction action = PacketAction.FORWARD;

    private boolean synSeen = false;
    private boolean synAckSeen = false;
    private boolean finSeen = false;

    public Connection(FiveTuple tuple) {
        this.tuple = tuple;
        this.firstSeen = Instant.now();
        this.lastSeen = this.firstSeen;
    }

    public FiveTuple getTuple() {
        return tuple;
    }

    public ConnectionState getState() {
        return state;
    }

    public void setState(ConnectionState state) {
        this.state = state;
    }

    public AppType getAppType() {
        return appType;
    }

    public void setAppType(AppType appType) {
        this.appType = appType;
    }

    public String getSni() {
        return sni;
    }

    public void setSni(String sni) {
        this.sni = sni == null ? "" : sni;
    }

    public long getPacketsIn() {
        return packetsIn;
    }

    public long getPacketsOut() {
        return packetsOut;
    }

    public long getBytesIn() {
        return bytesIn;
    }

    public long getBytesOut() {
        return bytesOut;
    }

    public void recordPacket(long packetSize, boolean outbound) {
        this.lastSeen = Instant.now();
        if (outbound) {
            this.packetsOut++;
            this.bytesOut += packetSize;
        } else {
            this.packetsIn++;
            this.bytesIn += packetSize;
        }
    }

    public Instant getFirstSeen() {
        return firstSeen;
    }

    public Instant getLastSeen() {
        return lastSeen;
    }

    public PacketAction getAction() {
        return action;
    }

    public void setAction(PacketAction action) {
        this.action = action;
    }

    public boolean isSynSeen() {
        return synSeen;
    }

    public void setSynSeen(boolean synSeen) {
        this.synSeen = synSeen;
    }

    public boolean isSynAckSeen() {
        return synAckSeen;
    }

    public void setSynAckSeen(boolean synAckSeen) {
        this.synAckSeen = synAckSeen;
    }

    public boolean isFinSeen() {
        return finSeen;
    }

    public void setFinSeen(boolean finSeen) {
        this.finSeen = finSeen;
    }
}
