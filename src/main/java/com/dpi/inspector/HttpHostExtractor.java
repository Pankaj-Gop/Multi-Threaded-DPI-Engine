package com.dpi.inspector;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts the Host header from unencrypted HTTP/1.x requests.
 */
public final class HttpHostExtractor {

    private static final String[] HTTP_METHODS = {
            "GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI"
    };

    private HttpHostExtractor() {
    }

    public static Optional<String> extract(byte[] payload) {
        if (payload == null) {
            return Optional.empty();
        }
        return extract(payload, 0, payload.length);
    }

    public static boolean isHttpRequest(byte[] payload, int baseOffset, int length) {
        if (payload == null || baseOffset < 0 || length < 4 || baseOffset + length > payload.length) {
            return false;
        }
        String prefix = new String(payload, baseOffset, 4, StandardCharsets.US_ASCII);
        for (String method : HTTP_METHODS) {
            if (prefix.equals(method)) {
                return true;
            }
        }
        return false;
    }

    public static Optional<String> extract(byte[] payload, int baseOffset, int length) {
        if (!isHttpRequest(payload, baseOffset, length)) {
            return Optional.empty();
        }

        int endLimit = baseOffset + length;
        for (int i = baseOffset; i + 5 < endLimit; i++) {
            byte b0 = payload[i];
            byte b1 = payload[i + 1];
            byte b2 = payload[i + 2];
            byte b3 = payload[i + 3];
            byte b4 = payload[i + 4];

            if ((b0 == 'H' || b0 == 'h')
                    && (b1 == 'O' || b1 == 'o')
                    && (b2 == 'S' || b2 == 's')
                    && (b3 == 'T' || b3 == 't')
                    && b4 == ':') {

                // Ensure it is at start of line (or preceded by '\n')
                if (i > baseOffset && payload[i - 1] != '\n') {
                    continue;
                }

                int start = i + 5;
                while (start < endLimit && (payload[start] == ' ' || payload[start] == '\t')) {
                    start++;
                }

                int end = start;
                while (end < endLimit && payload[end] != '\r' && payload[end] != '\n') {
                    end++;
                }

                if (end > start) {
                    String host = new String(payload, start, end - start, StandardCharsets.US_ASCII).trim();
                    int colonIdx = host.indexOf(':');
                    if (colonIdx > 0) {
                        host = host.substring(0, colonIdx);
                    }
                    if (!host.isEmpty()) {
                        return Optional.of(host);
                    }
                }
            }
        }

        return Optional.empty();
    }
}
