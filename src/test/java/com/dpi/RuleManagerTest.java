package com.dpi;

import com.dpi.model.AppType;
import com.dpi.model.FiveTuple;
import com.dpi.rules.RuleManager;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class RuleManagerTest {

    @Test
    void blocksIpAppDomainAndWildcardsCaseInsensitively() {
        RuleManager rules = new RuleManager();
        rules.blockIp("192.168.1.50");
        rules.blockApp(AppType.YOUTUBE);
        rules.blockDomain("*.TikTok.com");
        rules.blockPort(23);

        int blockedIp = FiveTuple.parseIp("192.168.1.50");
        int allowedIp = FiveTuple.parseIp("192.168.1.100");

        assertTrue(rules.shouldBlock(blockedIp, 443, AppType.HTTPS, "example.com").isPresent());
        assertTrue(rules.shouldBlock(allowedIp, 23, AppType.UNKNOWN, "").isPresent());
        assertTrue(rules.shouldBlock(allowedIp, 443, AppType.YOUTUBE, "www.youtube.com").isPresent());
        assertTrue(rules.shouldBlock(allowedIp, 443, AppType.HTTPS, "m.tiktok.com").isPresent());
        assertTrue(rules.shouldBlock(allowedIp, 443, AppType.HTTPS, "tiktok.com").isPresent());

        assertTrue(rules.shouldBlock(allowedIp, 443, AppType.GITHUB, "github.com").isEmpty());
    }
}
