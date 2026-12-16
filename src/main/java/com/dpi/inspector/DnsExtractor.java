package com.dpi.inspector;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts queried domain names from DNS query packets.
 */
public final class DnsExtractor {

    private DnsExtractor() {
    }

    public static Optional<String> extractQuery(byte[] payload) {
        if (payload == null) {
            return Optional.empty();
        }
        return extractQuery(payload, 0, payload.length);
    }

    public static boolean isDnsQuery(byte[] payload, int baseOffset, int length) {
        if (payload == null || baseOffset < 0 || length < 12 || baseOffset + length > payload.length) {
            return false;
        }
        // QR bit (byte 2, bit 7) must be 0 for a query
        int flags = payload[baseOffset + 2] & 0xFF;
        if ((flags & 0x80) != 0) {
            return false;
        }
        // QDCOUNT (bytes 4-5) must be > 0
        int qdcount = ((payload[baseOffset + 4] & 0xFF) << 8) | (payload[baseOffset + 5] & 0xFF);
        return qdcount > 0;
    }

    public static Optional<String> extractQuery(byte[] payload, int baseOffset, int length) {
        if (!isDnsQuery(payload, baseOffset, length)) {
            return Optional.empty();
        }

        int offset = baseOffset + 12;
        int endLimit = baseOffset + length;
        StringBuilder domain = new StringBuilder();

        while (offset < endLimit) {
            int labelLength = payload[offset] & 0xFF;
            if (labelLength == 0) {
                break;
            }
            if (labelLength > 63) {
                // Compression pointer or invalid label length
                break;
            }
            offset++;
            if (offset + labelLength > endLimit) {
                break;
            }
            if (!domain.isEmpty()) {
                domain.append('.');
            }
            domain.append(new String(payload, offset, labelLength, StandardCharsets.US_ASCII));
            offset += labelLength;
        }

        return domain.isEmpty() ? Optional.empty() : Optional.of(domain.toString());
    }
}
