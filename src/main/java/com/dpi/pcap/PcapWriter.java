package com.dpi.pcap;

import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Writes packets to a standard little-endian libpcap (.pcap) file.
 */
public class PcapWriter implements AutoCloseable {
    private OutputStream outputStream;
    private boolean open = false;

    public boolean open(String filename, PcapGlobalHeader sourceHeader) {
        close();
        try {
            outputStream = new BufferedOutputStream(new FileOutputStream(filename));
            writeGlobalHeader(sourceHeader);
            open = true;
            return true;
        } catch (IOException e) {
            System.err.println("Error: Could not open output PCAP file: " + filename + " (" + e.getMessage() + ")");
            close();
            return false;
        }
    }

    private void writeGlobalHeader(PcapGlobalHeader header) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(PcapGlobalHeader.HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(PcapGlobalHeader.MAGIC_LITTLE_ENDIAN);
        buf.putShort((short) header.versionMajor());
        buf.putShort((short) header.versionMinor());
        buf.putInt(header.thisZone());
        buf.putInt((int) header.sigFigs());
        buf.putInt((int) header.snapLen());
        buf.putInt((int) header.network());
        outputStream.write(buf.array());
    }

    public synchronized void writePacket(long tsSec, long tsUsec, byte[] data) throws IOException {
        if (!open || outputStream == null) {
            return;
        }
        ByteBuffer buf = ByteBuffer.allocate(PcapPacketHeader.HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt((int) tsSec);
        buf.putInt((int) tsUsec);
        buf.putInt(data.length);
        buf.putInt(data.length);
        outputStream.write(buf.array());
        outputStream.write(data);
    }

    public boolean isOpen() {
        return open;
    }

    @Override
    public void close() {
        open = false;
        if (outputStream != null) {
            try {
                outputStream.flush();
                outputStream.close();
            } catch (IOException ignored) {
            }
            outputStream = null;
        }
    }
}
