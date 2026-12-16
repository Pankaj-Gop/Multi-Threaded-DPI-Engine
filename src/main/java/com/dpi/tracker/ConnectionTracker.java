package com.dpi.tracker;

import com.dpi.model.AppType;
import com.dpi.model.Connection;
import com.dpi.model.ConnectionState;
import com.dpi.model.FiveTuple;
import com.dpi.model.PacketAction;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Maintains the flow table for a single Fast Path processor thread.
 */
public class ConnectionTracker {

    public record TrackerStats(
            int activeConnections,
            long totalConnectionsSeen,
            long classifiedConnections,
            long blockedConnections
    ) {
    }

    private final int fpId;
    private final int maxConnections;
    private final Map<FiveTuple, Connection> connections = new ConcurrentHashMap<>();

    private final AtomicLong totalSeen = new AtomicLong(0);
    private final AtomicLong classifiedCount = new AtomicLong(0);
    private final AtomicLong blockedCount = new AtomicLong(0);

    public ConnectionTracker(int fpId) {
        this(fpId, 100_000);
    }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    public int getFpId() {
        return fpId;
    }

    public Connection getOrCreateConnection(FiveTuple tuple) {
        Connection existing = connections.get(tuple);
        if (existing != null) {
            return existing;
        }

        if (connections.size() >= maxConnections) {
            evictOldest();
        }

        Connection created = new Connection(tuple);
        Connection previous = connections.putIfAbsent(tuple, created);
        if (previous == null) {
            totalSeen.incrementAndGet();
            return created;
        }
        return previous;
    }

    public Connection getConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            return conn;
        }
        return connections.get(tuple.reverse());
    }

    public void updateConnection(Connection conn, long packetSize, boolean isOutbound) {
        if (conn == null) return;
        conn.recordPacket(packetSize, isOutbound);
    }

    public void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn == null) return;
        if (conn.getState() != ConnectionState.CLASSIFIED) {
            conn.setAppType(app);
            conn.setSni(sni);
            conn.setState(ConnectionState.CLASSIFIED);
            classifiedCount.incrementAndGet();
        }
    }

    public void blockConnection(Connection conn) {
        if (conn == null) return;
        if (conn.getState() != ConnectionState.BLOCKED) {
            conn.setState(ConnectionState.BLOCKED);
            conn.setAction(PacketAction.DROP);
            blockedCount.incrementAndGet();
        }
    }

    public void closeConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            conn.setState(ConnectionState.CLOSED);
        }
    }

    public int cleanupStale(Duration timeout) {
        Instant now = Instant.now();
        int removed = 0;
        Iterator<Map.Entry<FiveTuple, Connection>> it = connections.entrySet().iterator();
        while (it.hasNext()) {
            Connection conn = it.next().getValue();
            Duration age = Duration.between(conn.getLastSeen(), now);
            if (age.compareTo(timeout) > 0 || conn.getState() == ConnectionState.CLOSED) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    public List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    public int getActiveCount() {
        return connections.size();
    }

    public TrackerStats getStats() {
        return new TrackerStats(
                connections.size(),
                totalSeen.get(),
                classifiedCount.get(),
                blockedCount.get()
        );
    }

    public void clear() {
        connections.clear();
    }

    public void forEach(Consumer<Connection> callback) {
        for (Connection conn : connections.values()) {
            callback.accept(conn);
        }
    }

    private void evictOldest() {
        FiveTuple oldestKey = null;
        Instant oldestTime = null;
        for (Map.Entry<FiveTuple, Connection> entry : connections.entrySet()) {
            Instant lastSeen = entry.getValue().getLastSeen();
            if (oldestTime == null || lastSeen.isBefore(oldestTime)) {
                oldestTime = lastSeen;
                oldestKey = entry.getKey();
            }
        }
        if (oldestKey != null) {
            connections.remove(oldestKey);
        }
    }
}
