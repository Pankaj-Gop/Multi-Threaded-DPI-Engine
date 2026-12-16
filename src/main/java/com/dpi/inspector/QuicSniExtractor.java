package com.dpi.inspector;

import java.util.Optional;

/**
 * Extracts SNI from QUIC Initial packets containing embedded TLS Client Hello frames.
 */
public final class QuicSniExtractor {

    private QuicSniExtractor() {
    }

    public static boolean isQuicInitial(byte[] payload, int baseOffset, int length) {
        if (payload == null || baseOffset < 0 || length < 5 || baseOffset + length > payload.length) {
            return false;
        }
        int firstByte = payload[baseOffset] & 0xFF;
        // Long header form bit (0x80)
        return (firstByte & 0x80) != 0;
    }

    public static Optional<String> extract(byte[] payload, int baseOffset, int length) {
        if (!isQuicInitial(payload, baseOffset, length)) {
            return Optional.empty();
        }

        int endLimit = baseOffset + length;
        // Start at baseOffset + 5 so (i - 5) never underflows below baseOffset
        for (int i = baseOffset + 5; i + 50 < endLimit; i++) {
            if ((payload[i] & 0xFF) == 0x01) {
                int candidateOffset = i - 5;
                int remaining = endLimit - candidateOffset;
                Optional<String> result = SNIExtractor.extract(payload, candidateOffset, remaining);
                if (result.isPresent()) {
                    return result;
                }
            }
        }

        return Optional.empty();
    }
}
