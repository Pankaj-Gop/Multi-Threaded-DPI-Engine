package com.dpi;

import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.PcapPacketHeader;
import com.dpi.pcap.RawPacket;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PacketParserTest {

    @Test
    void parsesEthernetIpv4TcpPacket() {
        byte[] packet = new byte[54];
        // Dest MAC: aa:bb:cc:dd:ee:ff
        packet[0] = (byte) 0xaa; packet[1] = (byte) 0xbb; packet[2] = (byte) 0xcc;
        packet[3] = (byte) 0xdd; packet[4] = (byte) 0xee; packet[5] = (byte) 0xff;
        // Src MAC: 00:11:22:33:44:55
        packet[6] = 0x00; packet[7] = 0x11; packet[8] = 0x22;
        packet[9] = 0x33; packet[10] = 0x44; packet[11] = 0x55;
        // EtherType IPv4 (0x0800)
        packet[12] = 0x08; packet[13] = 0x00;

        // IPv4 Header (20 bytes at offset 14)
        packet[14] = 0x45; // Version 4, IHL 5
        packet[22] = 64;   // TTL
        packet[23] = 6;    // TCP
        // Src IP: 192.168.1.100
        packet[26] = (byte) 192; packet[27] = (byte) 168; packet[28] = 1; packet[29] = 100;
        // Dst IP: 142.250.185.110
        packet[30] = (byte) 142; packet[31] = (byte) 250; packet[32] = (byte) 185; packet[33] = 110;

        // TCP Header (20 bytes at offset 34)
        // Src Port: 54321 (0xD431)
        packet[34] = (byte) 0xD4; packet[35] = 0x31;
        // Dst Port: 443 (0x01BB)
        packet[36] = 0x01; packet[37] = (byte) 0xBB;
        // Data offset: 5 (20 bytes)
        packet[46] = 0x50;
        // Flags: SYN (0x02)
        packet[47] = 0x02;

        RawPacket raw = new RawPacket(new PcapPacketHeader(1700000000L, 123456L, 54L, 54L), packet);
        ParsedPacket parsed = PacketParser.parse(raw);

        assertNotNull(parsed);
        assertEquals("00:11:22:33:44:55", parsed.getSrcMac());
        assertEquals("aa:bb:cc:dd:ee:ff", parsed.getDestMac());
        assertEquals(PacketParser.ETHERTYPE_IPV4, parsed.getEtherType());
        assertTrue(parsed.isHasIp());
        assertEquals("192.168.1.100", parsed.getSrcIp());
        assertEquals("142.250.185.110", parsed.getDestIp());
        assertTrue(parsed.isHasTcp());
        assertEquals(54321, parsed.getSrcPort());
        assertEquals(443, parsed.getDestPort());
        assertEquals(PacketParser.TCP_SYN, parsed.getTcpFlags());
        assertEquals(0, parsed.getPayloadLength());
    }

    @Test
    void returnsNullForTruncatedPacket() {
        RawPacket raw = new RawPacket(new PcapPacketHeader(0, 0, 10, 10), new byte[10]);
        assertNull(PacketParser.parse(raw));
    }
}
