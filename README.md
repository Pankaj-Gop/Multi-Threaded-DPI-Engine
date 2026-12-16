# Multi-Threaded DPI Engine — Deep Packet Inspection System

This document explains **everything** about this project — from foundational networking concepts to the complete multi-threaded **Java 17** architecture. After reading this, you will understand how packets flow through the system, how encrypted HTTPS traffic is classified via TLS SNI, and how rule-based filtering is enforced at line rate across worker threads.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Single-Threaded Mode)](#5-the-journey-of-a-packet-simple-single-threaded-mode)
6. [The Journey of a Packet (Multi-Threaded Mode)](#6-the-journey-of-a-packet-multi-threaded-mode)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)
12. [Extending the Project](#12-extending-the-project)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technique used to examine the contents of network packets as they pass through an inspection checkpoint. Unlike basic packet filters that only inspect L3/L4 headers (source/destination IP and port), DPI looks *inside* the application payload.

### Real-World Uses
- **ISPs**: Shape, throttle, or filter specific protocols (e.g., peer-to-peer or streaming).
- **Enterprises**: Enforce acceptable-use policies on corporate networks.
- **Parental Controls**: Block inappropriate websites or applications.
- **Security**: Detect anomalous traffic, unauthorized services, or intrusion attempts.

### What This DPI Engine Does
```
User Traffic (PCAP) ──► [DPI Engine] ──► Filtered Traffic (PCAP)
                              │
                              ├── Parses Ethernet / IPv4 / TCP / UDP headers
                              ├── Extracts TLS SNI, HTTP Host, DNS queries, QUIC SNI
                              ├── Identifies apps (YouTube, GitHub, Netflix, etc.)
                              ├── Enforces IP, Port, App, and Domain blocking rules
                              └── Generates per-thread & application reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple encapsulated layers:

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS, QUIC         │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IPv4 addresses (routing)     │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local link)   │
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** — headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IPv4 Header (20+ bytes)                                      │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20+ bytes) / UDP Header (8 bytes)            │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or **flow**) is uniquely identified by 5 values (`com.dpi.model.FiveTuple`):

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | `192.168.1.100` | Who is sending |
| Destination IP | `142.250.185.110` | Where it is going |
| Source Port | `54321` | Sender's ephemeral port |
| Destination Port | `443` | Service being accessed (`443` = HTTPS, `80` = HTTP, `53` = DNS) |
| Protocol | `TCP (6)` / `UDP (17)` | Transport protocol |

**Why is this important?**
- All packets with the same 5-tuple belong to the same connection.
- If we block a connection once it is classified, all subsequent packets on that 5-tuple are dropped immediately.
- Consistent hashing on the 5-tuple guarantees that all packets of a flow are routed to the same worker thread.

### What is SNI?

**Server Name Indication (SNI)** is an extension in the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a **TLS Client Hello** message.
2. This message includes the destination domain name in **plaintext** (before encryption begins).
3. The server uses this hostname to select the right TLS certificate.

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension (0x0000):
        └── Server Name: "www.youtube.com"  ◄── We extract THIS!
```

**This is the key to DPI**: even though HTTPS payloads are encrypted, the domain name is visible in the initial handshake packet.

---

## 3. Project Overview

### What This Project Does

```
┌──────────────┐     ┌──────────────────┐     ┌──────────────┐
│ Capture File │ ──► │    DPI Engine    │ ──► │ Output PCAP  │
│ (input.pcap) │     │ - Parse headers  │     │ (filtered)   │
└──────────────┘     │ - Classify flows │     └──────────────┘
                     │ - Enforce rules  │
                     │ - Print reports  │
                     └──────────────────┘
```

### Three CLI Modes

| Mode | Main Class | Use Case |
|------|------------|----------|
| **Multi-Threaded DPI** (Default) | `com.dpi.cli.MultiThreadedDpiCli` | Parallel pipeline with Load Balancers, Fast Path workers & deterministic draining |
| **Simple (Single-Threaded)** | `com.dpi.cli.SimpleDpiCli` | Sequential flow inspection for learning & small captures |
| **Packet Inspector** | `com.dpi.cli.PacketAnalyzerCli` | Detailed layer-by-layer packet dump for `.pcap` debugging |

---

## 4. File Structure

```
Multi-Threaded-DPI-Engine/
├── pom.xml                                  # Maven build, Java 17 & JUnit 5 configuration
├── .github/workflows/ci.yml                 # Automated CI build & test workflow
├── generate_test_pcap.py                    # Python script to generate sample test_dpi.pcap
├── test_dpi.pcap                            # Sample capture with TLS, HTTP, DNS & blocked IP traffic
├── README.md                                # This documentation
└── src/
    ├── main/java/com/dpi/
    │   ├── model/                           # Core domain models & enums
    │   │   ├── FiveTuple.java               # Immutable 5-tuple + IPv4 parse/format helpers
    │   │   ├── AppType.java                 # Application enum & boundary-safe SNI classifier
    │   │   ├── ConnectionState.java         # NEW, ESTABLISHED, CLASSIFIED, BLOCKED, CLOSED
    │   │   ├── PacketAction.java            # FORWARD, DROP, INSPECT, LOG_ONLY
    │   │   ├── Connection.java              # Per-flow state, TCP flags & byte/packet counters
    │   │   ├── PacketJob.java               # Self-contained packet job for queue passing
    │   │   └── DPIStats.java                # Atomic global packet & filtering counters
    │   ├── pcap/                            # Binary PCAP I/O
    │   │   ├── PcapGlobalHeader.java        # 24-byte PCAP global header record
    │   │   ├── PcapPacketHeader.java        # 16-byte PCAP packet header record
    │   │   ├── RawPacket.java               # Packet header + raw byte[] frame
    │   │   ├── PcapReader.java              # Endian-aware PCAP reader (LE & BE)
    │   │   └── PcapWriter.java              # Standard little-endian PCAP writer
    │   ├── parser/                          # L2/L3/L4 protocol decoding
    │   │   ├── ParsedPacket.java            # Decoded Ethernet, IPv4, TCP/UDP & payload offsets
    │   │   └── PacketParser.java            # Bounds-checked protocol parser
    │   ├── inspector/                       # L7 deep packet inspection
    │   │   ├── SNIExtractor.java            # TLS Client Hello SNI & extension parser
    │   │   ├── HttpHostExtractor.java       # HTTP/1.x Host header parser
    │   │   ├── DnsExtractor.java            # DNS query domain name parser
    │   │   └── QuicSniExtractor.java        # QUIC Initial SNI parser
    │   ├── rules/
    │   │   └── RuleManager.java             # Thread-safe IP, App, Domain & Port rule engine
    │   ├── tracker/
    │   │   ├── ConnectionTracker.java       # Per-FP flow table with LRU eviction & TTL cleanup
    │   │   └── GlobalConnectionTable.java   # Aggregates stats across all FP trackers
    │   ├── engine/                          # Multi-threaded pipeline
    │   │   ├── ThreadSafeQueue.java         # Bounded blocking queue with graceful shutdown
    │   │   ├── LoadBalancer.java            # Consistent-hash packet dispatcher thread
    │   │   ├── LBManager.java               # Load Balancer pool manager
    │   │   ├── FastPathProcessor.java       # DPI, connection tracking & rule enforcement worker
    │   │   ├── FPManager.java               # Fast Path pool manager & report generator
    │   │   └── DPIEngine.java               # Main pipeline orchestrator
    │   └── cli/                             # CLI entry points
    │       ├── MultiThreadedDpiCli.java     # ★ MULTI-THREADED VERSION (Default) ★
    │       ├── SimpleDpiCli.java            # ★ SIMPLE SINGLE-THREADED VERSION ★
    │       └── PacketAnalyzerCli.java       # Packet-by-packet PCAP inspector
    └── test/java/com/dpi/                     # JUnit 5 unit & integration tests
        ├── PacketParserTest.java
        ├── SNIExtractorTest.java
        ├── RuleManagerTest.java
        └── DPIEngineIntegrationTest.java
```

---

## 5. The Journey of a Packet (Simple Single-Threaded Mode)

Let's trace a single packet through `SimpleDpiCli`:

### Step 1: Read the PCAP Global Header
```java
try (PcapReader reader = new PcapReader()) {
    reader.open("test_dpi.pcap");
    // Reads the 24-byte global header and detects byte order (0xa1b2c3d4 / 0xd4c3b2a1)
}
```

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ◄── Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ◄── Timestamp, incl_len, orig_len
│ Packet Data (variable)     │  ◄── Raw Ethernet frame bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
└────────────────────────────┘
```

### Step 2: Read Each Packet
```java
RawPacket raw;
while ((raw = reader.readNextPacket()) != null) {
    // raw.header() contains tsSec, tsUsec, inclLen, origLen
    // raw.data() contains the raw Ethernet bytes
}
```

### Step 3: Parse Protocol Headers
```java
ParsedPacket parsed = PacketParser.parse(raw);
```
`PacketParser` decodes:
- **Ethernet (14 bytes)**: Destination MAC, Source MAC, EtherType (`0x0800` = IPv4).
- **IPv4 (20+ bytes)**: Version, IHL, TTL, Protocol (`6` = TCP, `17` = UDP), Source IP, Destination IP.
- **TCP (20+ bytes) / UDP (8 bytes)**: Source Port, Destination Port, TCP Flags (`SYN`, `ACK`, `FIN`, `RST`), and Payload offset/length.

### Step 4: Create Five-Tuple and Look Up Flow
```java
FiveTuple tuple = new FiveTuple(
        parsed.getSrcIpRaw(),
        parsed.getDestIpRaw(),
        parsed.getSrcPort(),
        parsed.getDestPort(),
        parsed.getProtocol()
);
Flow flow = flows.computeIfAbsent(tuple, k -> new Flow());
```

### Step 5: Extract SNI / Host / DNS (Deep Packet Inspection)
```java
if (parsed.getDestPort() == 443) {
    Optional<String> sni = SNIExtractor.extract(
            raw.data(), parsed.getPayloadOffset(), parsed.getPayloadLength());
    if (sni.isPresent()) {
        flow.sni = sni.get();                    // "www.youtube.com"
        flow.appType = AppType.fromSni(flow.sni); // AppType.YOUTUBE
    }
}
```

### Step 6: Evaluate Blocking Rules & Write Output
```java
if (rules.shouldBlock(tuple.getSrcIp(), tuple.getDstPort(), flow.appType, flow.sni).isPresent()) {
    flow.blocked = true;
}
if (!flow.blocked) {
    writer.writePacket(raw.header().tsSec(), raw.header().tsUsec(), raw.data());
}
```

---

## 6. The Journey of a Packet (Multi-Threaded Mode)

`DPIEngine` scales processing using a multi-stage producer-consumer pipeline with **two-level consistent hashing**.

```
                  ┌──────────────────┐
                  │   PCAP Reader    │  Reads & parses packets
                  └────────┬─────────┘
                           │ hash(5-tuple) % numLoadBalancers
            ┌──────────────┴──────────────┐
            ▼                             ▼
   ┌─────────────────┐           ┌─────────────────┐
   │  LoadBalancer 0 │           │  LoadBalancer 1 │
   └────────┬────────┘           └────────┬────────┘
            │ mixedHash % fpsPerLb        │ mixedHash % fpsPerLb
      ┌─────┴─────┐                 ┌─────┴─────┐
      ▼           ▼                 ▼           ▼
   ┌─────┐     ┌─────┐           ┌─────┐     ┌─────┐
   │ FP0 │     │ FP1 │           │ FP2 │     │ FP3 │  ConnectionTracker + DPI + Rules
   └──┬──┘     └──┬──┘           └──┬──┘     └──┬──┘
      └───────────┴────────┬────────┴───────────┘
                           ▼
                  ┌──────────────────┐
                  │   Output Queue   │  Forwarded packets only
                  └────────┬─────────┘
                           ▼
                  ┌──────────────────┐
                  │   PcapWriter     │  Writes standard LE output.pcap
                  └──────────────────┘
```

### Why Two-Level Independent Hashing Matters
1. `LBManager.getLbForPacket(tuple)` selects a Load Balancer using ` (tuple.hashCode() & 0x7FFFFFFF) % numLbs`.
2. `LoadBalancer.selectFp(tuple)` mixes the upper bits (`(hash ^ (hash >>> 16)) & 0x7FFFFFFF`) before taking `% numFps`.
   - This prevents modular correlation (where `LB0` would only ever hit `FP0` and `LB1` would only hit `FP3`), ensuring **even distribution across all Fast Path threads** while preserving strict per-flow affinity.

### Deterministic Graceful Draining
When `PCAP-Reader` finishes reading all packets, `DPIEngine.processFile(...)` drains the pipeline in strict stage order so **zero packets are lost**:
1. Wait for `readerThread` to finish.
2. `lbManager.waitUntilDrained()` → `lbManager.stopAll()`.
3. `fpManager.waitUntilDrained()` → `fpManager.stopAll()`.
4. Wait until `outputQueue.isEmpty()`, then stop the output writer thread and close `PcapWriter`.

---

## 7. Deep Dive: Each Component

| Component | Package | Responsibility |
|-----------|---------|----------------|
| `PcapReader` / `PcapWriter` | `com.dpi.pcap` | Reads both little-endian (`0xa1b2c3d4`) and big-endian (`0xd4c3b2a1`) PCAP files via `ByteBuffer`; writes standard little-endian output PCAPs. |
| `PacketParser` | `com.dpi.parser` | Bounds-checked L2/L3/L4 header parsing with unsigned masking (`& 0xFF`) and direct raw IPv4 integer extraction. |
| `SNIExtractor`, `HttpHostExtractor`, `DnsExtractor`, `QuicSniExtractor` | `com.dpi.inspector` | Extracts TLS SNI, HTTP `Host` headers, DNS query domains, and QUIC Initial SNI payloads. |
| `RuleManager` | `com.dpi.rules` | Thread-safe (`ReentrantReadWriteLock`) IP, App, Domain (exact, substring, and `*.domain.com` wildcard), and Port rules with `[BLOCKED_*]` file persistence. |
| `ConnectionTracker` & `GlobalConnectionTable` | `com.dpi.tracker` | Per-FP `ConcurrentHashMap` flow table with TCP state tracking, oldest-flow eviction (`maxConnections`), and stale flow cleanup. |
| `ThreadSafeQueue<T>` | `com.dpi.engine` | Bounded queue backed by `ReentrantLock` and `notEmpty` / `notFull` `Condition`s with clean `shutdown()` signaling. |
| `DPIEngine` | `com.dpi.engine` | Coordinates threads, queues, rules, and formatted reporting. |

---

## 8. How SNI Extraction Works

`SNIExtractor.extract(byte[] payload, int baseOffset, int length)` inspects TLS Client Hello messages safely with bounds checks at every step:

1. **TLS Record Layer (5 bytes)**: Verifies Content Type `0x16` (Handshake), TLS version `0x0300`–`0x0304`, and record length.
2. **Handshake Layer (4 bytes)**: Verifies Handshake Type `0x01` (Client Hello).
3. **Skip Fixed & Variable Fields**: Advances past Client Version (2B), Random (32B), Session ID, Cipher Suites, and Compression Methods.
4. **Scan Extensions**: Iterates `(extensionType, extensionLength)` pairs until `0x0000` (SNI) is found.
5. **Read Hostname**: Validates `sniType == 0x00` (hostname), extracts the ASCII server name, and classifies it via `AppType.fromSni(sni)` (with boundary checks on short domains like `x.com` and `t.co` so unrelated domains such as `netflix.com` or `microsoft.com` are never misclassified).

---

## 9. How Blocking Works

### Rule Types

| Rule Type | CLI Flag | Example | What It Blocks |
|-----------|----------|---------|----------------|
| Source IP | `--block-ip` | `192.168.1.50` | All traffic from this source IP |
| Destination Port | `--block-port` | `80` | All traffic targeting this port |
| Application | `--block-app` | `YouTube` | All flows classified as YouTube |
| Domain / Wildcard | `--block-domain` | `*.tiktok.com` | Any SNI/Host matching the domain or wildcard |

### Flow-Based Blocking
```
Connection to YouTube:
  Packet 1 (SYN)           ──► No SNI yet ──► FORWARD
  Packet 2 (SYN-ACK)       ──► No SNI yet ──► FORWARD
  Packet 3 (ACK)           ──► No SNI yet ──► FORWARD
  Packet 4 (Client Hello)  ──► SNI: www.youtube.com (App: YOUTUBE -> BLOCKED)
                           ──► Mark flow as ConnectionState.BLOCKED ──► DROP
  Packet 5+ (Data)         ──► Flow already BLOCKED ──► DROP immediately
```

---

## 10. Building and Running

### Prerequisites
- **Java 17** or newer (JDK)
- **Apache Maven 3.8+**
- **Python 3** (optional, only needed to regenerate `test_dpi.pcap`)

### Build & Run All Tests

```bash
mvn clean package
```
This compiles all 30 main classes and 4 test classes, runs the full JUnit 5 suite (`PacketParserTest`, `SNIExtractorTest`, `RuleManagerTest`, `DPIEngineIntegrationTest`), and packages `target/dpi-engine.jar`.

### Running the Multi-Threaded DPI Engine

**Basic usage:**
```bash
java -jar target/dpi-engine.jar test_dpi.pcap output.pcap
```

**With blocking rules:**
```bash
java -jar target/dpi-engine.jar test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-ip 192.168.1.50
```

**With wildcard domain, app, and port rules + custom thread pool:**
```bash
# 4 Load Balancer threads × 4 Fast Path threads = 16 worker threads
java -jar target/dpi-engine.jar test_dpi.pcap output.pcap \
    --lbs 4 --fps 4 \
    --block-domain "*.tiktok.com" \
    --block-app Netflix \
    --block-port 80
```

**Load rules from a file:**
```bash
java -jar target/dpi-engine.jar test_dpi.pcap output.pcap --rules blocking_rules.txt
```

### Running Other Modes

**Single-Threaded Mode:**
```bash
java -cp target/dpi-engine.jar com.dpi.cli.SimpleDpiCli test_dpi.pcap output.pcap --block-app TikTok
```

**Packet Inspector Mode:**
```bash
java -cp target/dpi-engine.jar com.dpi.cli.PacketAnalyzerCli test_dpi.pcap 10
```

### Regenerating Sample Test Data
```bash
python3 generate_test_pcap.py
```

---

## 11. Understanding the Output

### Sample Output (`--block-ip 192.168.1.50 --block-app YouTube`)

```text
================================================================
           DPI ENGINE v2.0 (Multi-Threaded Java)
================================================================
  Load Balancers:      2
  FPs per LB:          2
  Total FP threads:    4
================================================================
[FPManager] Created 4 fast path processors
[LBManager] Created 2 load balancers, 2 FPs each
[DPIEngine] Initialized successfully
[RuleManager] Blocked IP: 192.168.1.50
[RuleManager] Blocked app: YouTube

[DPIEngine] Processing: test_dpi.pcap
[DPIEngine] Output to:  output.pcap

Opened PCAP file: test_dpi.pcap
  Version: 2.4
  Snaplen: 65535 bytes
  Link type: 1 (Ethernet)
[FP0] Started
[FP1] Started
[FP2] Started
[FP3] Started
[LB0] Started (serving FP0-FP1)
[LB1] Started (serving FP2-FP3)
[DPIEngine] All threads started
[Reader] Starting packet processing...
[FP0] BLOCKED packet: App YouTube
[FP1] BLOCKED packet: IP 192.168.1.50
[FP3] BLOCKED packet: IP 192.168.1.50
[FP2] BLOCKED packet: IP 192.168.1.50
[Reader] Finished reading 77 packets
[FP0] BLOCKED packet: IP 192.168.1.50
[FP0] BLOCKED packet: IP 192.168.1.50
[LB0] Stopped
[LB1] Stopped
[FP0] Stopped (processed 28 packets)
[FP1] Stopped (processed 19 packets)
[FP2] Stopped (processed 18 packets)
[FP3] Stopped (processed 12 packets)
[DPIEngine] All threads stopped

================================================================
                    DPI ENGINE STATISTICS
================================================================
  PACKET STATISTICS
    Total Packets:                77
    Total Bytes:                5738
    TCP Packets:                  73
    UDP Packets:                   4
----------------------------------------------------------------
  FILTERING STATISTICS
    Forwarded:                    71
    Dropped/Blocked:               6
    Drop Rate:                 7.79%
----------------------------------------------------------------
  LOAD BALANCER STATISTICS
    LB Received:                  77
    LB Dispatched:                77
      LB0  dispatched:            47
      LB1  dispatched:            30
----------------------------------------------------------------
  FAST PATH STATISTICS
    FP Processed:                 77
    FP Forwarded:                 71
    FP Dropped:                    6
    Active Connections:           43
      FP0  processed:             28
      FP1  processed:             19
      FP2  processed:             18
      FP3  processed:             12
----------------------------------------------------------------
  BLOCKING RULES
    Blocked IPs:                   1
    Blocked Apps:                  1
    Blocked Domains:               0
    Blocked Ports:                 0
================================================================

================================================================
                   APPLICATION BREAKDOWN
================================================================
  Unknown                21   48.8%  #########
  DNS                     4    9.3%  #
  HTTP                    2    4.7%
  Google                  1    2.3%
  Facebook                1    2.3%
  YouTube                 1    2.3%
  Twitter/X               1    2.3%
  Instagram               1    2.3%
  Netflix                 1    2.3%
  Amazon                  1    2.3%
  Microsoft               1    2.3%
  Apple                   1    2.3%
  Telegram                1    2.3%
  TikTok                  1    2.3%
  Spotify                 1    2.3%
  Zoom                    1    2.3%
  Discord                 1    2.3%
  GitHub                  1    2.3%
  Cloudflare              1    2.3%
================================================================

[Detected Domains/SNIs]
  - api.twitter.com -> DNS
  - discord.com -> Discord
  - example.com -> HTTP
  - github.com -> GitHub
  - httpbin.org -> HTTP
  - open.spotify.com -> Spotify
  - twitter.com -> Twitter/X
  - web.telegram.org -> Telegram
  - www.amazon.com -> Amazon
  - www.apple.com -> Apple
  - www.cloudflare.com -> Cloudflare
  - www.facebook.com -> DNS
  - www.google.com -> DNS
  - www.instagram.com -> Instagram
  - www.microsoft.com -> Microsoft
  - www.netflix.com -> Netflix
  - www.tiktok.com -> TikTok
  - www.youtube.com -> YouTube
  - zoom.us -> Zoom
```

---

## 12. Extending the Project

1. **Add More App Signatures**: Add a new enum constant in `AppType` and match its domain pattern inside `AppType.fromSni(String sni)` (`src/main/java/com/dpi/model/AppType.java`).
2. **Add Bandwidth Throttling**: Extend `PacketAction` with a `THROTTLE` action and apply rate limiting in `DPIEngine.outputThreadFunc()`.
3. **Add Live Statistics Reporting**: Schedule a periodic `ScheduledExecutorService` task in `DPIEngine` to print `DPIStats` snapshots every second during long captures.
4. **Persist Rules**: Use `RuleManager.saveRules(filename)` and `RuleManager.loadRules(filename)` with `[BLOCKED_IPS]`, `[BLOCKED_APPS]`, `[BLOCKED_DOMAINS]`, and `[BLOCKED_PORTS]` sections.
