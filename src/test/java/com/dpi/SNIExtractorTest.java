package com.dpi;

import com.dpi.inspector.DnsExtractor;
import com.dpi.inspector.HttpHostExtractor;
import com.dpi.inspector.SNIExtractor;
import com.dpi.model.AppType;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class SNIExtractorTest {

    @Test
    void extractsSniFromTlsClientHello() throws Exception {
        byte[] clientHello = buildTlsClientHello("www.youtube.com");
        Optional<String> sni = SNIExtractor.extract(clientHello);

        assertTrue(sni.isPresent());
        assertEquals("www.youtube.com", sni.get());
        assertEquals(AppType.YOUTUBE, AppType.fromSni(sni.get()));
    }

    @Test
    void extractsHostFromHttpRequest() {
        byte[] http = "GET / HTTP/1.1\r\nHost: github.com:80\r\nUser-Agent: Test\r\n\r\n"
                .getBytes(StandardCharsets.US_ASCII);
        Optional<String> host = HttpHostExtractor.extract(http);

        assertTrue(host.isPresent());
        assertEquals("github.com", host.get());
    }

    @Test
    void extractsDomainFromDnsQuery() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // 12-byte DNS header: TxID(2), Flags(2)=0x0100, QDCOUNT(2)=1, AN(2)=0, NS(2)=0, AR(2)=0
        out.write(new byte[]{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
        // Question: 3www6google3com0
        out.write(3); out.write("www".getBytes(StandardCharsets.US_ASCII));
        out.write(6); out.write("google".getBytes(StandardCharsets.US_ASCII));
        out.write(3); out.write("com".getBytes(StandardCharsets.US_ASCII));
        out.write(0);
        out.write(new byte[]{0x00, 0x01, 0x00, 0x01});

        Optional<String> query = DnsExtractor.extractQuery(out.toByteArray());
        assertTrue(query.isPresent());
        assertEquals("www.google.com", query.get());
    }

    @Test
    void classifiesYouTubeCdnBeforeGoogleAndAvoidsDomainFalsePositives() {
        assertEquals(AppType.YOUTUBE, AppType.fromSni("yt3.ggpht.com"));
        assertEquals(AppType.GOOGLE, AppType.fromSni("www.google.com"));
        assertEquals(AppType.MICROSOFT, AppType.fromSni("www.microsoft.com"));
        assertEquals(AppType.NETFLIX, AppType.fromSni("www.netflix.com"));
        assertEquals(AppType.TWITTER, AppType.fromSni("x.com"));
        assertEquals(AppType.TWITTER, AppType.fromSni("t.co"));
    }

    private static byte[] buildTlsClientHello(String sni) throws Exception {
        byte[] sniBytes = sni.getBytes(StandardCharsets.US_ASCII);

        ByteArrayOutputStream sniExt = new ByteArrayOutputStream();
        int listLen = 3 + sniBytes.length;
        int extLen = 2 + listLen;
        sniExt.write(0x00); sniExt.write(0x00); // Extension type: SNI
        sniExt.write((extLen >> 8) & 0xFF); sniExt.write(extLen & 0xFF);
        sniExt.write((listLen >> 8) & 0xFF); sniExt.write(listLen & 0xFF);
        sniExt.write(0x00); // Hostname type
        sniExt.write((sniBytes.length >> 8) & 0xFF); sniExt.write(sniBytes.length & 0xFF);
        sniExt.write(sniBytes);

        byte[] extensions = sniExt.toByteArray();

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x03); body.write(0x03); // TLS 1.2
        body.write(new byte[32]);           // Random
        body.write(0x00);                   // Session ID len = 0
        body.write(0x00); body.write(0x02); // Cipher suites len = 2
        body.write(0x13); body.write(0x01); // TLS_AES_128_GCM_SHA256
        body.write(0x01); body.write(0x00); // Compression methods
        body.write((extensions.length >> 8) & 0xFF);
        body.write(extensions.length & 0xFF);
        body.write(extensions);

        byte[] bodyBytes = body.toByteArray();

        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        handshake.write(0x01); // Client Hello
        handshake.write((bodyBytes.length >> 16) & 0xFF);
        handshake.write((bodyBytes.length >> 8) & 0xFF);
        handshake.write(bodyBytes.length & 0xFF);
        handshake.write(bodyBytes);

        byte[] hsBytes = handshake.toByteArray();

        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(0x16); // Handshake
        record.write(0x03); record.write(0x01); // TLS 1.0 record version
        record.write((hsBytes.length >> 8) & 0xFF);
        record.write(hsBytes.length & 0xFF);
        record.write(hsBytes);

        return record.toByteArray();
    }
}
