package com.dpi;

import com.dpi.engine.DPIEngine;
import com.dpi.pcap.PcapReader;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class DPIEngineIntegrationTest {

    @Test
    void processesSampleTestPcapAndFiltersBlockedIp(@TempDir Path tempDir) {
        Path samplePcap = Path.of("test_dpi.pcap");
        if (!Files.exists(samplePcap)) {
            return; // Skip if sample PCAP is not present
        }

        Path outputPcap = tempDir.resolve("filtered.pcap");
        DPIEngine.Config config = new DPIEngine.Config();
        config.setNumLoadBalancers(2);
        config.setFpsPerLb(2);

        try (DPIEngine engine = new DPIEngine(config)) {
            assertTrue(engine.initialize());
            engine.blockIp("192.168.1.50");
            engine.blockApp("YouTube");

            assertTrue(engine.processFile(samplePcap.toString(), outputPcap.toString()));
            assertTrue(Files.exists(outputPcap));
            assertTrue(engine.getStats().getTotalPackets() > 0);
            assertTrue(engine.getStats().getDroppedPackets() >= 5);
            assertEquals(
                    engine.getStats().getTotalPackets(),
                    engine.getStats().getForwardedPackets() + engine.getStats().getDroppedPackets()
            );
        }

        // Verify output PCAP is readable
        try (PcapReader reader = new PcapReader()) {
            assertTrue(reader.open(outputPcap.toString()));
            int count = 0;
            while (reader.readNextPacket() != null) {
                count++;
            }
            assertTrue(count > 0);
        }
    }
}
