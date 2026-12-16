package com.dpi.engine;

import com.dpi.model.AppType;
import com.dpi.model.PacketAction;
import com.dpi.model.PacketJob;
import com.dpi.rules.RuleManager;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;

/**
 * Manages the pool of FastPathProcessor worker threads.
 */
public class FPManager {

    public record AggregatedStats(
            long totalProcessed,
            long totalForwarded,
            long totalDropped,
            long totalConnections
    ) {
    }

    private final List<FastPathProcessor> fps;

    public FPManager(int numFps, RuleManager ruleManager, BiConsumer<PacketJob, PacketAction> outputCallback, int queueSize) {
        this.fps = new ArrayList<>(numFps);
        for (int i = 0; i < numFps; i++) {
            fps.add(new FastPathProcessor(i, ruleManager, outputCallback, queueSize));
        }
        System.out.println("[FPManager] Created " + numFps + " fast path processors");
    }

    public void startAll() {
        for (FastPathProcessor fp : fps) {
            fp.start();
        }
    }

    public void stopAll() {
        for (FastPathProcessor fp : fps) {
            fp.stop();
        }
    }

    public void waitUntilDrained() {
        for (FastPathProcessor fp : fps) {
            while (!fp.getInputQueue().isEmpty()) {
                try {
                    Thread.sleep(10);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    public FastPathProcessor getFp(int id) {
        return fps.get(id);
    }

    public List<FastPathProcessor> getProcessors() {
        return fps;
    }

    public List<ThreadSafeQueue<PacketJob>> getInputQueues() {
        List<ThreadSafeQueue<PacketJob>> queues = new ArrayList<>(fps.size());
        for (FastPathProcessor fp : fps) {
            queues.add(fp.getInputQueue());
        }
        return queues;
    }

    public int getNumFps() {
        return fps.size();
    }

    public AggregatedStats getAggregatedStats() {
        long processed = 0;
        long forwarded = 0;
        long dropped = 0;
        long connections = 0;

        for (FastPathProcessor fp : fps) {
            FastPathProcessor.FPStats stats = fp.getStats();
            processed += stats.packetsProcessed();
            forwarded += stats.packetsForwarded();
            dropped += stats.packetsDropped();
            connections += stats.connectionsTracked();
        }

        return new AggregatedStats(processed, forwarded, dropped, connections);
    }

    public String generateClassificationReport() {
        Map<AppType, Long> appCounts = new EnumMap<>(AppType.class);
        Map<String, AppType> detectedDomains = new HashMap<>();
        long totalClassified = 0;
        long totalUnknown = 0;

        for (FastPathProcessor fp : fps) {
            for (var conn : fp.getConnectionTracker().getAllConnections()) {
                AppType app = conn.getAppType();
                appCounts.merge(app, 1L, Long::sum);
                if (app == AppType.UNKNOWN) {
                    totalUnknown++;
                } else {
                    totalClassified++;
                }
                if (!conn.getSni().isEmpty()) {
                    detectedDomains.putIfAbsent(conn.getSni(), app);
                }
            }
        }

        long totalFlows = totalClassified + totalUnknown;
        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appCounts.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        StringBuilder sb = new StringBuilder();
        sb.append("\n================================================================\n");
        sb.append("                   APPLICATION BREAKDOWN\n");
        sb.append("================================================================\n");

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = totalFlows > 0 ? (100.0 * entry.getValue() / totalFlows) : 0.0;
            int bars = (int) (pct / 5.0);
            String barStr = "#".repeat(Math.max(0, bars));
            sb.append(String.format("  %-16s %8d  %5.1f%%  %-20s%n",
                    entry.getKey().getDisplayName(), entry.getValue(), pct, barStr));
        }
        sb.append("================================================================\n");

        if (!detectedDomains.isEmpty()) {
            sb.append("\n[Detected Domains/SNIs]\n");
            detectedDomains.entrySet().stream()
                    .sorted(Map.Entry.comparingByKey())
                    .forEach(e -> sb.append("  - ").append(e.getKey())
                            .append(" -> ").append(e.getValue().getDisplayName()).append("\n"));
        }

        return sb.toString();
    }
}
