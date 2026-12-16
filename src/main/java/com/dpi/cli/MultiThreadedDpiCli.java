package com.dpi.cli;

import com.dpi.engine.DPIEngine;

import java.util.ArrayList;
import java.util.List;

/**
 * Primary multi-threaded DPI Engine CLI entry point.
 */
public class MultiThreadedDpiCli {

    private static void printUsage() {
        System.out.println("""

                ================================================================
                           DPI ENGINE v2.0 (Multi-Threaded)
                         Deep Packet Inspection System
                ================================================================

                Usage: java -jar target/dpi-engine.jar <input.pcap> <output.pcap> [options]

                Arguments:
                  input.pcap     Input PCAP file (captured user traffic)
                  output.pcap    Output PCAP file (filtered traffic)

                Options:
                  --block-ip <ip>        Block packets from source IP
                  --block-app <app>      Block application (e.g., YouTube, Facebook)
                  --block-domain <dom>   Block domain (exact, substring, or *.domain.com)
                  --block-port <port>    Block destination port
                  --rules <file>         Load blocking rules from file
                  --lbs <n>              Number of load balancer threads (default: 2)
                  --fps <n>              FP threads per LB (default: 2)
                  --verbose              Enable verbose output
                  --help, -h             Show this help message

                Examples:
                  java -jar target/dpi-engine.jar test_dpi.pcap output.pcap
                  java -jar target/dpi-engine.jar test_dpi.pcap output.pcap --block-app YouTube
                  java -jar target/dpi-engine.jar test_dpi.pcap output.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com
                  java -jar target/dpi-engine.jar test_dpi.pcap output.pcap --lbs 4 --fps 4

                Supported Apps for Blocking:
                  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
                  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub, Cloudflare
                """);
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            if (args.length == 1 && ("--help".equals(args[0]) || "-h".equals(args[0]))) {
                printUsage();
                System.exit(0);
            }
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        DPIEngine.Config config = new DPIEngine.Config();
        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();
        List<Integer> blockPorts = new ArrayList<>();
        String rulesFile = "";

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "--block-ip" -> {
                    if (i + 1 < args.length) blockIps.add(args[++i]);
                }
                case "--block-app" -> {
                    if (i + 1 < args.length) blockApps.add(args[++i]);
                }
                case "--block-domain" -> {
                    if (i + 1 < args.length) blockDomains.add(args[++i]);
                }
                case "--block-port" -> {
                    if (i + 1 < args.length) blockPorts.add(Integer.parseInt(args[++i]));
                }
                case "--rules" -> {
                    if (i + 1 < args.length) rulesFile = args[++i];
                }
                case "--lbs" -> {
                    if (i + 1 < args.length) config.setNumLoadBalancers(Integer.parseInt(args[++i]));
                }
                case "--fps" -> {
                    if (i + 1 < args.length) config.setFpsPerLb(Integer.parseInt(args[++i]));
                }
                case "--verbose" -> config.setVerbose(true);
                case "--help", "-h" -> {
                    printUsage();
                    return;
                }
                default -> System.err.println("Warning: Unknown option ignored: " + arg);
            }
        }

        config.setRulesFile(rulesFile);

        try (DPIEngine engine = new DPIEngine(config)) {
            if (!engine.initialize()) {
                System.err.println("Failed to initialize DPI engine");
                System.exit(1);
            }

            for (String ip : blockIps) {
                engine.blockIp(ip);
            }
            for (String app : blockApps) {
                engine.blockApp(app);
            }
            for (String domain : blockDomains) {
                engine.blockDomain(domain);
            }
            for (int port : blockPorts) {
                engine.blockPort(port);
            }

            if (!engine.processFile(inputFile, outputFile)) {
                System.err.println("Failed to process file");
                System.exit(1);
            }

            System.out.println("\nOutput written to: " + outputFile);
        }
    }
}
