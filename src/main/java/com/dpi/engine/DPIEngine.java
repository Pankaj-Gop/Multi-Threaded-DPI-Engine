package com.dpi.engine;

import com.dpi.model.AppType;
import com.dpi.model.DPIStats;
import com.dpi.model.FiveTuple;
import com.dpi.model.PacketAction;
import com.dpi.model.PacketJob;
import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.PcapWriter;
import com.dpi.pcap.RawPacket;
import com.dpi.rules.RuleManager;
import com.dpi.tracker.GlobalConnectionTable;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Main orchestrator for the multi-threaded Deep Packet Inspection (DPI) pipeline:
 * Reader -> Load Balancers -> Fast Path Processors -> Output Writer.
 */
public class DPIEngine implements AutoCloseable {

    public static class Config {
        private int numLoadBalancers = 2;
        private int fpsPerLb = 2;
        private int queueSize = 10_000;
        private String rulesFile = "";
        private boolean verbose = false;

        public int getNumLoadBalancers() {
            return numLoadBalancers;
        }

        public void setNumLoadBalancers(int numLoadBalancers) {
            if (numLoadBalancers < 1) {
                throw new IllegalArgumentException("numLoadBalancers must be >= 1");
            }
            this.numLoadBalancers = numLoadBalancers;
        }

        public int getFpsPerLb() {
            return fpsPerLb;
        }

        public void setFpsPerLb(int fpsPerLb) {
            if (fpsPerLb < 1) {
                throw new IllegalArgumentException("fpsPerLb must be >= 1");
            }
            this.fpsPerLb = fpsPerLb;
        }

        public int getQueueSize() {
            return queueSize;
        }

        public void setQueueSize(int queueSize) {
            if (queueSize < 1) {
                throw new IllegalArgumentException("queueSize must be >= 1");
            }
            this.queueSize = queueSize;
        }

        public String getRulesFile() {
            return rulesFile;
        }

        public void setRulesFile(String rulesFile) {
            this.rulesFile = rulesFile == null ? "" : rulesFile;
        }

        public boolean isVerbose() {
            return verbose;
        }

        public void setVerbose(boolean verbose) {
            this.verbose = verbose;
        }
    }

    private final Config config;
    private RuleManager ruleManager;
    private GlobalConnectionTable globalConnTable;
    private FPManager fpManager;
    private LBManager lbManager;

    private final ThreadSafeQueue<PacketJob> outputQueue;
    private final PcapWriter pcapWriter = new PcapWriter();
    private final DPIStats stats = new DPIStats();

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread outputThread;
    private Thread readerThread;

    public DPIEngine(Config config) {
        this.config = config;
        this.outputQueue = new ThreadSafeQueue<>(config.getQueueSize());

        int totalFps = config.getNumLoadBalancers() * config.getFpsPerLb();
        System.out.println();
        System.out.println("================================================================");
        System.out.println("           DPI ENGINE v2.0 (Multi-Threaded Java)");
        System.out.println("================================================================");
        System.out.printf("  Load Balancers:    %3d%n", config.getNumLoadBalancers());
        System.out.printf("  FPs per LB:        %3d%n", config.getFpsPerLb());
        System.out.printf("  Total FP threads:  %3d%n", totalFps);
        System.out.println("================================================================");
    }

    public boolean initialize() {
        ruleManager = new RuleManager();
        if (!config.getRulesFile().isEmpty()) {
            ruleManager.loadRules(config.getRulesFile());
        }

        int totalFps = config.getNumLoadBalancers() * config.getFpsPerLb();
        fpManager = new FPManager(totalFps, ruleManager, this::handleOutput, config.getQueueSize());
        lbManager = new LBManager(config.getNumLoadBalancers(), config.getFpsPerLb(),
                fpManager.getInputQueues(), config.getQueueSize());

        globalConnTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnTable.registerTracker(i, fpManager.getFp(i).getConnectionTracker());
        }

        System.out.println("[DPIEngine] Initialized successfully");
        return true;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        outputThread = new Thread(this::outputThreadFunc, "Output-Writer");
        outputThread.start();
        fpManager.startAll();
        lbManager.startAll();
        System.out.println("[DPIEngine] All threads started");
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        if (lbManager != null) {
            lbManager.stopAll();
        }
        if (fpManager != null) {
            fpManager.stopAll();
        }
        outputQueue.shutdown();
        if (outputThread != null) {
            try {
                outputThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        System.out.println("[DPIEngine] All threads stopped");
    }

    public boolean processFile(String inputFile, String outputFile) {
        System.out.println("\n[DPIEngine] Processing: " + inputFile);
        System.out.println("[DPIEngine] Output to:  " + outputFile + "\n");

        if (ruleManager == null && !initialize()) {
            return false;
        }

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(inputFile)) {
                return false;
            }
            if (!pcapWriter.open(outputFile, reader.getGlobalHeader())) {
                return false;
            }

            start();

            readerThread = new Thread(() -> readerThreadFunc(reader), "PCAP-Reader");
            readerThread.start();
            readerThread.join();

            // Drain pipeline stages deterministically in order
            lbManager.waitUntilDrained();
            lbManager.stopAll();

            fpManager.waitUntilDrained();
            fpManager.stopAll();

            while (!outputQueue.isEmpty()) {
                Thread.sleep(10);
            }
            stop();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            stop();
            return false;
        } finally {
            pcapWriter.close();
        }

        System.out.println(generateReport());
        System.out.println(fpManager.generateClassificationReport());
        return true;
    }

    private void readerThreadFunc(PcapReader reader) {
        long packetId = 0;
        System.out.println("[Reader] Starting packet processing...");

        RawPacket raw;
        while ((raw = reader.readNextPacket()) != null) {
            ParsedPacket parsed = PacketParser.parse(raw);
            if (parsed == null || !parsed.isHasIp() || (!parsed.isHasTcp() && !parsed.isHasUdp())) {
                continue;
            }

            PacketJob job = createPacketJob(raw, parsed, packetId++);
            stats.incrementTotalPackets();
            stats.addTotalBytes(raw.data().length);

            if (parsed.isHasTcp()) {
                stats.incrementTcpPackets();
            } else if (parsed.isHasUdp()) {
                stats.incrementUdpPackets();
            }

            try {
                LoadBalancer lb = lbManager.getLbForPacket(job.getTuple());
                lb.getInputQueue().push(job);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }

        System.out.println("[Reader] Finished reading " + packetId + " packets");
    }

    private PacketJob createPacketJob(RawPacket raw, ParsedPacket parsed, long packetId) {
        FiveTuple tuple = new FiveTuple(
                parsed.getSrcIpRaw(),
                parsed.getDestIpRaw(),
                parsed.getSrcPort(),
                parsed.getDestPort(),
                parsed.getProtocol()
        );

        return new PacketJob(
                packetId,
                tuple,
                raw.data(),
                0,
                parsed.getIpOffset(),
                parsed.getTransportOffset(),
                parsed.getPayloadOffset(),
                parsed.getPayloadLength(),
                parsed.getTcpFlags(),
                raw.header().tsSec(),
                raw.header().tsUsec()
        );
    }

    private void outputThreadFunc() {
        while (running.get() || !outputQueue.isEmpty()) {
            try {
                PacketJob job = outputQueue.popWithTimeout(50);
                if (job != null) {
                    pcapWriter.writePacket(job.getTsSec(), job.getTsUsec(), job.getData());
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (IOException e) {
                System.err.println("[Output] Error writing packet: " + e.getMessage());
            }
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action == PacketAction.DROP) {
            stats.incrementDroppedPackets();
            return;
        }
        stats.incrementForwardedPackets();
        try {
            outputQueue.push(job);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // ========== Rule Management API ==========

    public void blockIp(String ip) {
        if (ruleManager != null) ruleManager.blockIp(ip);
    }

    public void unblockIp(String ip) {
        if (ruleManager != null) ruleManager.unblockIp(ip);
    }

    public void blockApp(AppType app) {
        if (ruleManager != null) ruleManager.blockApp(app);
    }

    public void blockApp(String appName) {
        if (ruleManager != null) ruleManager.blockApp(appName);
    }

    public void unblockApp(AppType app) {
        if (ruleManager != null) ruleManager.unblockApp(app);
    }

    public void blockDomain(String domain) {
        if (ruleManager != null) ruleManager.blockDomain(domain);
    }

    public void unblockDomain(String domain) {
        if (ruleManager != null) ruleManager.unblockDomain(domain);
    }

    public void blockPort(int port) {
        if (ruleManager != null) ruleManager.blockPort(port);
    }

    public boolean loadRules(String filename) {
        return ruleManager != null && ruleManager.loadRules(filename);
    }

    public boolean saveRules(String filename) {
        return ruleManager != null && ruleManager.saveRules(filename);
    }

    // ========== Reporting ==========

    public String generateReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("\n================================================================\n");
        sb.append("                    DPI ENGINE STATISTICS\n");
        sb.append("================================================================\n");
        sb.append("  PACKET STATISTICS\n");
        sb.append(String.format("    Total Packets:      %12d%n", stats.getTotalPackets()));
        sb.append(String.format("    Total Bytes:        %12d%n", stats.getTotalBytes()));
        sb.append(String.format("    TCP Packets:        %12d%n", stats.getTcpPackets()));
        sb.append(String.format("    UDP Packets:        %12d%n", stats.getUdpPackets()));
        sb.append("----------------------------------------------------------------\n");
        sb.append("  FILTERING STATISTICS\n");
        sb.append(String.format("    Forwarded:          %12d%n", stats.getForwardedPackets()));
        sb.append(String.format("    Dropped/Blocked:    %12d%n", stats.getDroppedPackets()));

        if (stats.getTotalPackets() > 0) {
            double dropRate = 100.0 * stats.getDroppedPackets() / stats.getTotalPackets();
            sb.append(String.format("    Drop Rate:          %11.2f%%%n", dropRate));
        }

        if (lbManager != null) {
            LBManager.AggregatedStats lbStats = lbManager.getAggregatedStats();
            sb.append("----------------------------------------------------------------\n");
            sb.append("  LOAD BALANCER STATISTICS\n");
            sb.append(String.format("    LB Received:        %12d%n", lbStats.totalReceived()));
            sb.append(String.format("    LB Dispatched:      %12d%n", lbStats.totalDispatched()));
            for (LoadBalancer lb : lbManager.getLoadBalancers()) {
                sb.append(String.format("      LB%-2d dispatched:  %12d%n", lb.getId(), lb.getStats().packetsDispatched()));
            }
        }

        if (fpManager != null) {
            FPManager.AggregatedStats fpStats = fpManager.getAggregatedStats();
            sb.append("----------------------------------------------------------------\n");
            sb.append("  FAST PATH STATISTICS\n");
            sb.append(String.format("    FP Processed:       %12d%n", fpStats.totalProcessed()));
            sb.append(String.format("    FP Forwarded:       %12d%n", fpStats.totalForwarded()));
            sb.append(String.format("    FP Dropped:         %12d%n", fpStats.totalDropped()));
            sb.append(String.format("    Active Connections: %12d%n", fpStats.totalConnections()));
            for (FastPathProcessor fp : fpManager.getProcessors()) {
                sb.append(String.format("      FP%-2d processed:   %12d%n", fp.getId(), fp.getStats().packetsProcessed()));
            }
        }

        if (ruleManager != null) {
            RuleManager.RuleStats ruleStats = ruleManager.getStats();
            sb.append("----------------------------------------------------------------\n");
            sb.append("  BLOCKING RULES\n");
            sb.append(String.format("    Blocked IPs:        %12d%n", ruleStats.blockedIps()));
            sb.append(String.format("    Blocked Apps:       %12d%n", ruleStats.blockedApps()));
            sb.append(String.format("    Blocked Domains:    %12d%n", ruleStats.blockedDomains()));
            sb.append(String.format("    Blocked Ports:      %12d%n", ruleStats.blockedPorts()));
        }

        sb.append("================================================================\n");
        return sb.toString();
    }

    public String generateClassificationReport() {
        return fpManager != null ? fpManager.generateClassificationReport() : "";
    }

    public DPIStats getStats() {
        return stats;
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    public Config getConfig() {
        return config;
    }

    public boolean isRunning() {
        return running.get();
    }

    @Override
    public void close() {
        stop();
    }
}
