package com.dpi.engine;

import com.dpi.model.FiveTuple;

import java.util.ArrayList;
import java.util.List;

/**
 * Manages the pool of LoadBalancer threads.
 */
public class LBManager {

    public record AggregatedStats(long totalReceived, long totalDispatched) {
    }

    private final List<LoadBalancer> lbs;

    public LBManager(int numLbs, int fpsPerLb, List<ThreadSafeQueue<com.dpi.model.PacketJob>> fpQueues, int queueSize) {
        this.lbs = new ArrayList<>(numLbs);
        for (int lbId = 0; lbId < numLbs; lbId++) {
            int fpStart = lbId * fpsPerLb;
            List<ThreadSafeQueue<com.dpi.model.PacketJob>> slice = new ArrayList<>(fpsPerLb);
            for (int i = 0; i < fpsPerLb; i++) {
                slice.add(fpQueues.get(fpStart + i));
            }
            lbs.add(new LoadBalancer(lbId, slice, fpStart, queueSize));
        }
        System.out.println("[LBManager] Created " + numLbs + " load balancers, " + fpsPerLb + " FPs each");
    }

    public void startAll() {
        for (LoadBalancer lb : lbs) {
            lb.start();
        }
    }

    public void stopAll() {
        for (LoadBalancer lb : lbs) {
            lb.stop();
        }
    }

    public void waitUntilDrained() {
        for (LoadBalancer lb : lbs) {
            while (!lb.getInputQueue().isEmpty()) {
                try {
                    Thread.sleep(10);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    public LoadBalancer getLbForPacket(FiveTuple tuple) {
        int hash = tuple.hashCode() & 0x7FFFFFFF;
        int lbIndex = hash % lbs.size();
        return lbs.get(lbIndex);
    }

    public LoadBalancer getLb(int id) {
        return lbs.get(id);
    }

    public int getNumLbs() {
        return lbs.size();
    }

    public List<LoadBalancer> getLoadBalancers() {
        return lbs;
    }

    public AggregatedStats getAggregatedStats() {
        long received = 0;
        long dispatched = 0;
        for (LoadBalancer lb : lbs) {
            LoadBalancer.LBStats stats = lb.getStats();
            received += stats.packetsReceived();
            dispatched += stats.packetsDispatched();
        }
        return new AggregatedStats(received, dispatched);
    }
}
