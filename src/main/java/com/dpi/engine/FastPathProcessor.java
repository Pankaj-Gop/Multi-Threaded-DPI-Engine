package com.dpi.engine;

import com.dpi.inspector.DnsExtractor;
import com.dpi.inspector.HttpHostExtractor;
import com.dpi.inspector.QuicSniExtractor;
import com.dpi.inspector.SNIExtractor;
import com.dpi.model.AppType;
import com.dpi.model.Connection;
import com.dpi.model.ConnectionState;
import com.dpi.model.FiveTuple;
import com.dpi.model.PacketAction;
import com.dpi.model.PacketJob;
import com.dpi.parser.PacketParser;
import com.dpi.rules.RuleManager;
import com.dpi.tracker.ConnectionTracker;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;

/**
 * Fast Path Processor worker thread.
 * Performs connection tracking, deep packet inspection (TLS SNI, HTTP Host, DNS, QUIC),
 * rule matching, and forwarding/dropping decisions.
 */
public class FastPathProcessor {

    public record FPStats(
            long packetsProcessed,
            long packetsForwarded,
            long packetsDropped,
            int connectionsTracked,
            long sniExtractions,
            long classificationHits
    ) {
    }

    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final BiConsumer<PacketJob, PacketAction> outputCallback;

    private final AtomicLong packetsProcessed = new AtomicLong(0);
    private final AtomicLong packetsForwarded = new AtomicLong(0);
    private final AtomicLong packetsDropped = new AtomicLong(0);
    private final AtomicLong sniExtractions = new AtomicLong(0);
    private final AtomicLong classificationHits = new AtomicLong(0);

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public FastPathProcessor(
            int fpId,
            RuleManager ruleManager,
            BiConsumer<PacketJob, PacketAction> outputCallback,
            int queueSize) {
        this.fpId = fpId;
        this.inputQueue = new ThreadSafeQueue<>(queueSize);
        this.connTracker = new ConnectionTracker(fpId);
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        thread = new Thread(this::run, "FP-" + fpId);
        thread.start();
        System.out.println("[FP" + fpId + "] Started");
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
        System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed.get() + " packets)");
    }

    private void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            try {
                PacketJob job = inputQueue.popWithTimeout(50);
                if (job == null) {
                    connTracker.cleanupStale(Duration.ofSeconds(300));
                    continue;
                }

                packetsProcessed.incrementAndGet();
                PacketAction action = processPacket(job);

                if (outputCallback != null) {
                    outputCallback.accept(job, action);
                }

                if (action == PacketAction.DROP) {
                    packetsDropped.incrementAndGet();
                } else {
                    packetsForwarded.incrementAndGet();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private PacketAction processPacket(PacketJob job) {
        Connection conn = connTracker.getOrCreateConnection(job.getTuple());
        if (conn == null) {
            return PacketAction.FORWARD;
        }

        connTracker.updateConnection(conn, job.getData().length, true);

        if (job.getTuple().getProtocol() == FiveTuple.PROTOCOL_TCP) {
            updateTcpState(conn, job.getTcpFlags());
        }

        if (conn.getState() == ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }

        if (conn.getState() != ConnectionState.CLASSIFIED && job.getPayloadLength() > 0) {
            inspectPayload(job, conn);
        }

        return checkRules(job, conn);
    }

    private void inspectPayload(PacketJob job, Connection conn) {
        byte[] data = job.getData();
        int payloadOffset = job.getPayloadOffset();
        int payloadLen = job.getPayloadLength();
        if (payloadLen <= 0 || payloadOffset < 0 || payloadOffset + payloadLen > data.length) {
            return;
        }

        // 1. Try TLS SNI extraction
        if (tryExtractSni(job, conn)) {
            return;
        }

        // 2. Try HTTP Host extraction
        if (tryExtractHttpHost(job, conn)) {
            return;
        }

        // 3. Try DNS query extraction (port 53)
        int dstPort = job.getTuple().getDstPort();
        int srcPort = job.getTuple().getSrcPort();
        if (dstPort == 53 || srcPort == 53) {
            Optional<String> domain = DnsExtractor.extractQuery(data, payloadOffset, payloadLen);
            if (domain.isPresent()) {
                connTracker.classifyConnection(conn, AppType.DNS, domain.get());
                return;
            }
        }

        // 4. Try QUIC SNI extraction (UDP port 443)
        if (job.getTuple().getProtocol() == FiveTuple.PROTOCOL_UDP && dstPort == 443) {
            Optional<String> quicSni = QuicSniExtractor.extract(data, payloadOffset, payloadLen);
            if (quicSni.isPresent()) {
                sniExtractions.incrementAndGet();
                AppType app = AppType.fromSni(quicSni.get());
                connTracker.classifyConnection(conn, app, quicSni.get());
                if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                    classificationHits.incrementAndGet();
                }
                return;
            }
            connTracker.classifyConnection(conn, AppType.QUIC, "");
            return;
        }

        // 5. Fallback port-based classification
        if (dstPort == 80) {
            connTracker.classifyConnection(conn, AppType.HTTP, "");
        } else if (dstPort == 443) {
            connTracker.classifyConnection(conn, AppType.HTTPS, "");
        }
    }

    private boolean tryExtractSni(PacketJob job, Connection conn) {
        if (job.getTuple().getDstPort() != 443 && job.getPayloadLength() < 50) {
            return false;
        }
        Optional<String> sni = SNIExtractor.extract(job.getData(), job.getPayloadOffset(), job.getPayloadLength());
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();
            AppType app = AppType.fromSni(sni.get());
            connTracker.classifyConnection(conn, app, sni.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private boolean tryExtractHttpHost(PacketJob job, Connection conn) {
        if (job.getTuple().getDstPort() != 80) {
            return false;
        }
        Optional<String> host = HttpHostExtractor.extract(job.getData(), job.getPayloadOffset(), job.getPayloadLength());
        if (host.isPresent()) {
            AppType app = AppType.fromSni(host.get());
            if (app == AppType.HTTPS) {
                app = AppType.HTTP;
            }
            connTracker.classifyConnection(conn, app, host.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTP) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) {
            return PacketAction.FORWARD;
        }
        Optional<RuleManager.BlockReason> reason = ruleManager.shouldBlock(
                job.getTuple().getSrcIp(),
                job.getTuple().getDstPort(),
                conn.getAppType(),
                conn.getSni()
        );
        if (reason.isPresent()) {
            RuleManager.BlockReason blockReason = reason.get();
            String label = switch (blockReason.type()) {
                case IP -> "IP ";
                case APP -> "App ";
                case DOMAIN -> "Domain ";
                case PORT -> "Port ";
            };
            System.out.println("[FP" + fpId + "] BLOCKED packet: " + label + blockReason.detail());
            connTracker.blockConnection(conn);
            return PacketAction.DROP;
        }
        return PacketAction.FORWARD;
    }

    private void updateTcpState(Connection conn, int tcpFlags) {
        if ((tcpFlags & PacketParser.TCP_SYN) != 0) {
            if ((tcpFlags & PacketParser.TCP_ACK) != 0) {
                conn.setSynAckSeen(true);
            } else {
                conn.setSynSeen(true);
            }
        }
        if (conn.isSynSeen() && conn.isSynAckSeen() && (tcpFlags & PacketParser.TCP_ACK) != 0) {
            if (conn.getState() == ConnectionState.NEW) {
                conn.setState(ConnectionState.ESTABLISHED);
            }
        }
        if ((tcpFlags & PacketParser.TCP_FIN) != 0) {
            conn.setFinSeen(true);
        }
        if ((tcpFlags & PacketParser.TCP_RST) != 0) {
            conn.setState(ConnectionState.CLOSED);
        }
        if (conn.isFinSeen() && (tcpFlags & PacketParser.TCP_ACK) != 0) {
            conn.setState(ConnectionState.CLOSED);
        }
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public ConnectionTracker getConnectionTracker() {
        return connTracker;
    }

    public int getId() {
        return fpId;
    }

    public boolean isRunning() {
        return running.get();
    }

    public FPStats getStats() {
        return new FPStats(
                packetsProcessed.get(),
                packetsForwarded.get(),
                packetsDropped.get(),
                connTracker.getActiveCount(),
                sniExtractions.get(),
                classificationHits.get()
        );
    }
}
