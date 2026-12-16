package com.dpi.pcap;

import java.io.BufferedInputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads packets sequentially from a libpcap (.pcap) capture file.
 * Automatically detects little-endian vs big-endian byte order from the global magic number.
 */
public class PcapReader implements AutoCloseable {
    private static final int MAX_SANITY_PACKET_LEN = 65535;

    private InputStream inputStream;
    private PcapGlobalHeader globalHeader;
    private ByteOrder byteOrder = ByteOrder.LITTLE_ENDIAN;
    private boolean open = false;

    public boolean open(String filename) {
        close();
        try {
            inputStream = new BufferedInputStream(new FileInputStream(filename));
            byte[] headerBytes = readExactly(PcapGlobalHeader.HEADER_SIZE);
            if (headerBytes == null) {
                System.err.println("Error: Could not read PCAP global header from: " + filename);
                close();
                return false;
            }

            // Read first 4 bytes in little-endian to identify the magic number
            ByteBuffer magicBuf = ByteBuffer.wrap(headerBytes, 0, 4).order(ByteOrder.LITTLE_ENDIAN);
            int magic = magicBuf.getInt();

            if (magic == PcapGlobalHeader.MAGIC_LITTLE_ENDIAN) {
                byteOrder = ByteOrder.LITTLE_ENDIAN;
            } else if (magic == PcapGlobalHeader.MAGIC_BIG_ENDIAN) {
                byteOrder = ByteOrder.BIG_ENDIAN;
            } else {
                System.err.printf("Error: Invalid PCAP magic number: 0x%08x%n", magic);
                close();
                return false;
            }

            ByteBuffer buf = ByteBuffer.wrap(headerBytes).order(byteOrder);
            int readMagic = buf.getInt();
            int versionMajor = buf.getShort() & 0xFFFF;
            int versionMinor = buf.getShort() & 0xFFFF;
            int thisZone = buf.getInt();
            long sigFigs = buf.getInt() & 0xFFFFFFFFL;
            long snapLen = buf.getInt() & 0xFFFFFFFFL;
            long network = buf.getInt() & 0xFFFFFFFFL;

            globalHeader = new PcapGlobalHeader(
                    readMagic, versionMajor, versionMinor, thisZone, sigFigs, snapLen, network);
            open = true;

            System.out.println("Opened PCAP file: " + filename);
            System.out.println("  Version: " + versionMajor + "." + versionMinor);
            System.out.println("  Snaplen: " + snapLen + " bytes");
            System.out.println("  Link type: " + network + (network == 1 ? " (Ethernet)" : ""));
            return true;
        } catch (IOException e) {
            System.err.println("Error: Could not open file: " + filename + " (" + e.getMessage() + ")");
            close();
            return false;
        }
    }

    /**
     * Reads the next packet from the PCAP file, or returns null at EOF.
     */
    public RawPacket readNextPacket() {
        if (!open || inputStream == null) {
            return null;
        }

        try {
            byte[] pktHeaderBytes = readExactly(PcapPacketHeader.HEADER_SIZE);
            if (pktHeaderBytes == null) {
                return null; // Clean EOF
            }

            ByteBuffer buf = ByteBuffer.wrap(pktHeaderBytes).order(byteOrder);
            long tsSec = buf.getInt() & 0xFFFFFFFFL;
            long tsUsec = buf.getInt() & 0xFFFFFFFFL;
            long inclLen = buf.getInt() & 0xFFFFFFFFL;
            long origLen = buf.getInt() & 0xFFFFFFFFL;

            long maxAllowed = globalHeader.snapLen() > 0
                    ? Math.min(globalHeader.snapLen(), MAX_SANITY_PACKET_LEN)
                    : MAX_SANITY_PACKET_LEN;
            if (inclLen > maxAllowed) {
                System.err.println("Error: Invalid packet length: " + inclLen);
                return null;
            }

            byte[] data = readExactly((int) inclLen);
            if (data == null) {
                System.err.println("Error: Unexpected EOF while reading packet data");
                return null;
            }

            PcapPacketHeader header = new PcapPacketHeader(tsSec, tsUsec, inclLen, origLen);
            return new RawPacket(header, data);
        } catch (IOException e) {
            System.err.println("Error reading packet: " + e.getMessage());
            return null;
        }
    }

    private byte[] readExactly(int length) throws IOException {
        if (length == 0) {
            return new byte[0];
        }
        byte[] buffer = new byte[length];
        int totalRead = 0;
        while (totalRead < length) {
            int read = inputStream.read(buffer, totalRead, length - totalRead);
            if (read == -1) {
                if (totalRead == 0) {
                    return null; // Normal EOF on boundary
                }
                throw new EOFException("Truncated PCAP record");
            }
            totalRead += read;
        }
        return buffer;
    }

    public PcapGlobalHeader getGlobalHeader() {
        return globalHeader;
    }

    public boolean isOpen() {
        return open;
    }

    public ByteOrder getByteOrder() {
        return byteOrder;
    }

    @Override
    public void close() {
        open = false;
        if (inputStream != null) {
            try {
                inputStream.close();
            } catch (IOException ignored) {
            }
            inputStream = null;
        }
    }
}
