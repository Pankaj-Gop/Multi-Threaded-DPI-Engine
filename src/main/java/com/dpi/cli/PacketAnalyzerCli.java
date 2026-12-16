package com.dpi.cli;

import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.RawPacket;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * Packet-by-packet PCAP inspector CLI.
 */
public class PacketAnalyzerCli {

    private static final DateTimeFormatter TIME_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private static void printPacketSummary(ParsedPacket pkt, int packetNum) {
        String formattedTime = TIME_FORMATTER.format(Instant.ofEpochSecond(pkt.getTimestampSec()));

        System.out.println("\n========== Packet #" + packetNum + " ==========");
        System.out.printf("Time: %s.%06d%n", formattedTime, pkt.getTimestampUsec());

        System.out.println("\n[Ethernet]");
        System.out.println("  Source MAC:      " + pkt.getSrcMac());
        System.out.println("  Destination MAC: " + pkt.getDestMac());
        String etherLabel = switch (pkt.getEtherType()) {
            case PacketParser.ETHERTYPE_IPV4 -> " (IPv4)";
            case PacketParser.ETHERTYPE_IPV6 -> " (IPv6)";
            case PacketParser.ETHERTYPE_ARP -> " (ARP)";
            default -> "";
        };
        System.out.printf("  EtherType:       0x%04x%s%n", pkt.getEtherType(), etherLabel);

        if (pkt.isHasIp()) {
            System.out.println("\n[IPv" + pkt.getIpVersion() + "]");
            System.out.println("  Source IP:      " + pkt.getSrcIp());
            System.out.println("  Destination IP: " + pkt.getDestIp());
            System.out.println("  Protocol:       " + PacketParser.protocolToString(pkt.getProtocol()));
            System.out.println("  TTL:            " + pkt.getTtl());
        }

        if (pkt.isHasTcp()) {
            System.out.println("\n[TCP]");
            System.out.println("  Source Port:      " + pkt.getSrcPort());
            System.out.println("  Destination Port: " + pkt.getDestPort());
            System.out.println("  Sequence Number:  " + pkt.getSeqNumber());
            System.out.println("  Ack Number:       " + pkt.getAckNumber());
            System.out.println("  Flags:            " + PacketParser.tcpFlagsToString(pkt.getTcpFlags()));
        }

        if (pkt.isHasUdp()) {
            System.out.println("\n[UDP]");
            System.out.println("  Source Port:      " + pkt.getSrcPort());
            System.out.println("  Destination Port: " + pkt.getDestPort());
        }

        if (pkt.getPayloadLength() > 0) {
            System.out.println("\n[Payload]");
            System.out.println("  Length: " + pkt.getPayloadLength() + " bytes");
            System.out.print("  Preview: ");
            int previewLen = Math.min(pkt.getPayloadLength(), 32);
            byte[] raw = pkt.getRawData();
            int base = pkt.getPayloadOffset();
            for (int i = 0; i < previewLen; i++) {
                System.out.printf("%02x ", raw[base + i] & 0xFF);
            }
            if (pkt.getPayloadLength() > 32) {
                System.out.print("...");
            }
            System.out.println();
        }
    }

    public static void main(String[] args) {
        System.out.println("====================================");
        System.out.println("     Packet Analyzer v1.0");
        System.out.println("====================================\n");

        if (args.length < 1) {
            System.out.println("Usage: java -cp target/dpi-engine.jar com.dpi.cli.PacketAnalyzerCli <pcap_file> [max_packets]");
            System.exit(1);
        }

        String filename = args[0];
        int maxPackets = args.length >= 2 ? Integer.parseInt(args[1]) : -1;

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(filename)) {
                System.exit(1);
            }

            System.out.println("\n--- Reading packets ---");
            int packetCount = 0;
            int parseErrors = 0;
            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                packetCount++;
                ParsedPacket parsed = PacketParser.parse(raw);
                if (parsed != null) {
                    printPacketSummary(parsed, packetCount);
                } else {
                    System.err.println("Warning: Failed to parse packet #" + packetCount);
                    parseErrors++;
                }

                if (maxPackets > 0 && packetCount >= maxPackets) {
                    System.out.println("\n(Stopped after " + maxPackets + " packets)");
                    break;
                }
            }

            System.out.println("\n====================================");
            System.out.println("Summary:");
            System.out.println("  Total packets read:  " + packetCount);
            System.out.println("  Parse errors:        " + parseErrors);
            System.out.println("====================================");
        }
    }
}
