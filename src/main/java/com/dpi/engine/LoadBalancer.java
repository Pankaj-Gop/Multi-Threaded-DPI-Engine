package com.dpi.engine;

import com.dpi.model.FiveTuple;
import com.dpi.model.PacketJob;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicLongArray;

/**
 * Load Balancer worker thread.
 * Receives packets from its input queue and dispatches them to a consistent
 * Fast Path processor queue using five-tuple hashing.
 */
public class LoadBalancer {

    public record LBStats(long packetsReceived, long packetsDispatched, long[] perFpPackets) {
    }

    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;

    private final AtomicLong packetsReceived = new AtomicLong(0);
    private final AtomicLong packetsDispatched = new AtomicLong(0);
    private final AtomicLongArray perFpCounts;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public LoadBalancer(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId, int queueSize) {
        this.lbId = lbId;
        this.fpQueues = fpQueues;
        this.fpStartId = fpStartId;
        this.numFps = fpQueues.size();
        this.inputQueue = new ThreadSafeQueue<>(queueSize);
        this.perFpCounts = new AtomicLongArray(numFps);
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        thread = new Thread(this::run, "LB-" + lbId);
        thread.start();
        System.out.println("[LB" + lbId + "] Started (serving FP" + fpStartId + "-FP" + (fpStartId + numFps - 1) + ")");
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        inputQueue.shutdown();
        if (thread != null) {
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        System.out.println("[LB" + lbId + "] Stopped");
    }

    private void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            try {
                PacketJob job = inputQueue.popWithTimeout(50);
                if (job == null) {
                    continue;
                }
                packetsReceived.incrementAndGet();
                int fpIndex = selectFp(job.getTuple());
                fpQueues.get(fpIndex).push(job);
                packetsDispatched.incrementAndGet();
                perFpCounts.incrementAndGet(fpIndex);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private int selectFp(FiveTuple tuple) {
        // Mix upper bits so LB selection (hash % numLbs) and FP selection are independent
        int hash = tuple.hashCode();
        int mixed = (hash ^ (hash >>> 16)) & 0x7FFFFFFF;
        return mixed % numFps;
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public int getId() {
        return lbId;
    }

    public boolean isRunning() {
        return running.get();
    }

    public LBStats getStats() {
        long[] counts = new long[numFps];
        for (int i = 0; i < numFps; i++) {
            counts[i] = perFpCounts.get(i);
        }
        return new LBStats(packetsReceived.get(), packetsDispatched.get(), counts);
    }
}
