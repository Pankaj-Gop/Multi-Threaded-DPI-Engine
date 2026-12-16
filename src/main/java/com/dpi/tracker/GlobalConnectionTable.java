package com.dpi.tracker;

import com.dpi.model.AppType;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Aggregates connection statistics across all Fast Path ConnectionTracker instances.
 */
public class GlobalConnectionTable {

    public record GlobalStats(
            long totalActiveConnections,
            long totalConnectionsSeen,
            Map<AppType, Long> appDistribution,
            List<Map.Entry<String, Long>> topDomains
    ) {
    }

    private final ConnectionTracker[] trackers;

    public GlobalConnectionTable(int numFps) {
        this.trackers = new ConnectionTracker[numFps];
    }

    public synchronized void registerTracker(int fpId, ConnectionTracker tracker) {
        if (fpId >= 0 && fpId < trackers.length) {
            trackers[fpId] = tracker;
        }
    }

    public synchronized GlobalStats getGlobalStats() {
        long totalActive = 0;
        long totalSeen = 0;
        Map<AppType, Long> appDist = new EnumMap<>(AppType.class);
        Map<String, Long> domainCounts = new HashMap<>();

        for (ConnectionTracker tracker : trackers) {
            if (tracker == null) continue;
            ConnectionTracker.TrackerStats stats = tracker.getStats();
            totalActive += stats.activeConnections();
            totalSeen += stats.totalConnectionsSeen();

            tracker.forEach(conn -> {
                appDist.merge(conn.getAppType(), 1L, Long::sum);
                String sni = conn.getSni();
                if (sni != null && !sni.isEmpty()) {
                    domainCounts.merge(sni, 1L, Long::sum);
                }
            });
        }

        List<Map.Entry<String, Long>> sortedDomains = new ArrayList<>(domainCounts.entrySet());
        sortedDomains.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        if (sortedDomains.size() > 20) {
            sortedDomains = new ArrayList<>(sortedDomains.subList(0, 20));
        }

        return new GlobalStats(totalActive, totalSeen, appDist, sortedDomains);
    }

    public String generateReport() {
        GlobalStats stats = getGlobalStats();
        StringBuilder sb = new StringBuilder();
        sb.append("\n================================================================\n");
        sb.append("               CONNECTION STATISTICS REPORT\n");
        sb.append("================================================================\n");
        sb.append(String.format("  Active Connections:     %10d%n", stats.totalActiveConnections()));
        sb.append(String.format("  Total Connections Seen: %10d%n", stats.totalConnectionsSeen()));
        sb.append("----------------------------------------------------------------\n");
        sb.append("                    APPLICATION BREAKDOWN\n");
        sb.append("----------------------------------------------------------------\n");

        long total = stats.appDistribution().values().stream().mapToLong(Long::longValue).sum();
        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(stats.appDistribution().entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0.0;
            sb.append(String.format("  %-20s %10d (%5.1f%%)%n",
                    entry.getKey().getDisplayName(), entry.getValue(), pct));
        }

        if (!stats.topDomains().isEmpty()) {
            sb.append("----------------------------------------------------------------\n");
            sb.append("                      TOP DOMAINS\n");
            sb.append("----------------------------------------------------------------\n");
            for (Map.Entry<String, Long> entry : stats.topDomains()) {
                String domain = entry.getKey();
                if (domain.length() > 35) {
                    domain = domain.substring(0, 32) + "...";
                }
                sb.append(String.format("  %-40s %10d%n", domain, entry.getValue()));
            }
        }
        sb.append("================================================================\n");
        return sb.toString();
    }
}
