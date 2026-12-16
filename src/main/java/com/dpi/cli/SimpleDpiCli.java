package com.dpi.cli;

import com.dpi.inspector.DnsExtractor;
import com.dpi.inspector.HttpHostExtractor;
import com.dpi.inspector.SNIExtractor;
import com.dpi.model.AppType;
import com.dpi.model.FiveTuple;
import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.PcapWriter;
import com.dpi.pcap.RawPacket;
import com.dpi.rules.RuleManager;

import java.io.IOException;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Single-threaded DPI Engine CLI for learning and small PCAP captures.
 */
public class SimpleDpiCli {

    private static class Flow {
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
    }

    private static void printUsage() {
        System.out.println("""
                DPI Engine - Simple Single-Threaded Mode
                =========================================

                Usage: java -cp target/dpi-engine.jar com.dpi.cli.SimpleDpiCli <input.pcap> <output.pcap> [options]

                Options:
                  --block-ip <ip>        Block traffic from source IP
                  --block-app <app>      Block application (YouTube, Facebook, etc.)
                  --block-domain <dom>   Block domain (exact, substring, or *.domain.com)
                """);
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        RuleManager rules = new RuleManager();
        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--block-ip" -> {
                    if (i + 1 < args.length) rules.blockIp(args[++i]);
                }
                case "--block-app" -> {
                    if (i + 1 < args.length) rules.blockApp(args[++i]);
                }
                case "--block-domain" -> {
                    if (i + 1 < args.length) rules.blockDomain(args[++i]);
                }
                default -> System.err.println("Warning: Unknown option ignored: " + args[i]);
            }
        }

        System.out.println("\n================================================================");
        System.out.println("              DPI ENGINE v1.0 (Single-Threaded)");
        System.out.println("================================================================\n");

        Map<FiveTuple, Flow> flows = new HashMap<>();
        Map<AppType, Long> appStats = new EnumMap<>(AppType.class);
        long totalPackets = 0;
        long forwarded = 0;
        long dropped = 0;

        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {

            if (!reader.open(inputFile)) {
                System.exit(1);
            }
            if (!writer.open(outputFile, reader.getGlobalHeader())) {
                System.exit(1);
            }

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                ParsedPacket parsed = PacketParser.parse(raw);
                if (parsed == null || !parsed.isHasIp() || (!parsed.isHasTcp() && !parsed.isHasUdp())) {
                    continue;
                }

                totalPackets++;
                FiveTuple tuple = new FiveTuple(
                        parsed.getSrcIpRaw(),
                        parsed.getDestIpRaw(),
                        parsed.getSrcPort(),
                        parsed.getDestPort(),
                        parsed.getProtocol()
                );

                Flow flow = flows.computeIfAbsent(tuple, k -> new Flow());
                flow.packets++;
                flow.bytes += raw.data().length;

                if (flow.appType == AppType.UNKNOWN && parsed.getPayloadLength() > 0) {
                    if (parsed.getDestPort() == 443) {
                        Optional<String> sni = SNIExtractor.extract(
                                raw.data(), parsed.getPayloadOffset(), parsed.getPayloadLength());
                        if (sni.isPresent()) {
                            flow.sni = sni.get();
                            flow.appType = AppType.fromSni(flow.sni);
                        }
                    } else if (parsed.getDestPort() == 80) {
                        Optional<String> host = HttpHostExtractor.extract(
                                raw.data(), parsed.getPayloadOffset(), parsed.getPayloadLength());
                        if (host.isPresent()) {
                            flow.sni = host.get();
                            AppType app = AppType.fromSni(flow.sni);
                            flow.appType = (app == AppType.HTTPS) ? AppType.HTTP : app;
                        }
                    } else if (parsed.getDestPort() == 53 || parsed.getSrcPort() == 53) {
                        Optional<String> query = DnsExtractor.extractQuery(
                                raw.data(), parsed.getPayloadOffset(), parsed.getPayloadLength());
                        if (query.isPresent()) {
                            flow.sni = query.get();
                            flow.appType = AppType.DNS;
                        }
                    }
                }

                if (!flow.blocked) {
                    boolean isBlocked = rules.shouldBlock(
                            tuple.getSrcIp(), tuple.getDstPort(), flow.appType, flow.sni).isPresent();
                    if (isBlocked) {
                        flow.blocked = true;
                        System.out.println("[BLOCKED] " + tuple + " (" + flow.appType + " " + flow.sni + ")");
                    }
                }

                appStats.merge(flow.appType, 1L, Long::sum);

                if (flow.blocked) {
                    dropped++;
                } else {
                    forwarded++;
                    writer.writePacket(raw.header().tsSec(), raw.header().tsUsec(), raw.data());
                }
            }
        } catch (IOException e) {
            System.err.println("I/O Error: " + e.getMessage());
            System.exit(1);
        }

        System.out.println("\n================================================================");
        System.out.println("                      PROCESSING REPORT");
        System.out.println("================================================================");
        System.out.printf("  Total Packets: %10d%n", totalPackets);
        System.out.printf("  Forwarded:     %10d%n", forwarded);
        System.out.printf("  Dropped:       %10d%n", dropped);
        System.out.println("----------------------------------------------------------------");
        List<Map.Entry<AppType, Long>> sorted = new ArrayList<>(appStats.entrySet());
        sorted.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        for (Map.Entry<AppType, Long> entry : sorted) {
            System.out.printf("  %-16s %8d%n", entry.getKey().getDisplayName(), entry.getValue());
        }
        System.out.println("================================================================");
    }
}
