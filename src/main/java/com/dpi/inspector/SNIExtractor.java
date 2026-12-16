package com.dpi.inspector;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Extracts the Server Name Indication (SNI) and TLS extensions from TLS Client Hello payloads.
 */
public final class SNIExtractor {

    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    private SNIExtractor() {
    }

    public static Optional<String> extract(byte[] payload) {
        if (payload == null) {
            return Optional.empty();
        }
        return extract(payload, 0, payload.length);
    }

    public static boolean isTLSClientHello(byte[] payload, int baseOffset, int length) {
        if (payload == null || baseOffset < 0 || length < 9 || baseOffset + length > payload.length) {
            return false;
        }

        // TLS record layer: Content Type (0x16 = Handshake)
        if ((payload[baseOffset] & 0xFF) != CONTENT_TYPE_HANDSHAKE) {
            return false;
        }

        // TLS record version (0x0300 SSL 3.0 through 0x0304 TLS 1.3)
        int version = readUint16BE(payload, baseOffset + 1);
        if (version < 0x0300 || version > 0x0304) {
            return false;
        }

        // Record length
        int recordLength = readUint16BE(payload, baseOffset + 3);
        if (recordLength > length - 5) {
            return false;
        }

        // Handshake Type (0x01 = Client Hello)
        return (payload[baseOffset + 5] & 0xFF) == HANDSHAKE_CLIENT_HELLO;
    }

    /**
     * Extracts the SNI hostname from a TLS Client Hello payload slice.
     */
    public static Optional<String> extract(byte[] payload, int baseOffset, int length) {
        if (!isTLSClientHello(payload, baseOffset, length)) {
            return Optional.empty();
        }

        int endLimit = baseOffset + length;
        // Skip TLS record header (5 bytes) + handshake header (4 bytes)
        int offset = baseOffset + 5 + 4;

        // Client Version (2 bytes) + Random (32 bytes)
        offset += 2 + 32;

        // Session ID
        if (offset >= endLimit) {
            return Optional.empty();
        }
        int sessionIdLength = payload[offset] & 0xFF;
        offset += 1 + sessionIdLength;

        // Cipher Suites
        if (offset + 2 > endLimit) {
            return Optional.empty();
        }
        int cipherSuitesLength = readUint16BE(payload, offset);
        offset += 2 + cipherSuitesLength;

        // Compression Methods
        if (offset >= endLimit) {
            return Optional.empty();
        }
        int compressionMethodsLength = payload[offset] & 0xFF;
        offset += 1 + compressionMethodsLength;

        // Extensions
        if (offset + 2 > endLimit) {
            return Optional.empty();
        }
        int extensionsLength = readUint16BE(payload, offset);
        offset += 2;

        int extensionsEnd = Math.min(offset + extensionsLength, endLimit);

        while (offset + 4 <= extensionsEnd) {
            int extensionType = readUint16BE(payload, offset);
            int extensionLength = readUint16BE(payload, offset + 2);
            offset += 4;

            if (offset + extensionLength > extensionsEnd) {
                break;
            }

            if (extensionType == EXTENSION_SNI) {
                if (extensionLength < 5) {
                    break;
                }
                int sniListLength = readUint16BE(payload, offset);
                if (sniListLength < 3) {
                    break;
                }

                int sniType = payload[offset + 2] & 0xFF;
                int sniLength = readUint16BE(payload, offset + 3);

                if (sniType != SNI_TYPE_HOSTNAME || sniLength > extensionLength - 5) {
                    break;
                }

                String sni = new String(payload, offset + 5, sniLength, StandardCharsets.US_ASCII);
                return Optional.of(sni);
            }

            offset += extensionLength;
        }

        return Optional.empty();
    }

    /**
     * Extracts all TLS extension type IDs and raw sizes/values for debugging.
     */
    public static List<ExtensionEntry> extractExtensions(byte[] payload, int baseOffset, int length) {
        List<ExtensionEntry> extensions = new ArrayList<>();
        if (!isTLSClientHello(payload, baseOffset, length)) {
            return extensions;
        }

        int endLimit = baseOffset + length;
        int offset = baseOffset + 5 + 4 + 2 + 32;

        if (offset >= endLimit) return extensions;
        offset += 1 + (payload[offset] & 0xFF);

        if (offset + 2 > endLimit) return extensions;
        offset += 2 + readUint16BE(payload, offset);

        if (offset >= endLimit) return extensions;
        offset += 1 + (payload[offset] & 0xFF);

        if (offset + 2 > endLimit) return extensions;
        int extensionsLength = readUint16BE(payload, offset);
        offset += 2;

        int extensionsEnd = Math.min(offset + extensionsLength, endLimit);
        while (offset + 4 <= extensionsEnd) {
            int extType = readUint16BE(payload, offset);
            int extLen = readUint16BE(payload, offset + 2);
            offset += 4;
            if (offset + extLen > extensionsEnd) {
                break;
            }
            extensions.add(new ExtensionEntry(extType, extLen));
            offset += extLen;
        }

        return extensions;
    }

    public record ExtensionEntry(int type, int length) {
    }

    private static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }
}
