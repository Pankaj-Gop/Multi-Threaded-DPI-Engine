package com.dpi.rules;

import com.dpi.model.AppType;
import com.dpi.model.FiveTuple;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe manager for IP, application, domain, and port blocking rules.
 */
public class RuleManager {

    public enum BlockType {
        IP, APP, DOMAIN, PORT
    }

    public record BlockReason(BlockType type, String detail) {
    }

    public record RuleStats(int blockedIps, int blockedApps, int blockedDomains, int blockedPorts) {
    }

    private final ReentrantReadWriteLock ipLock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedIps = new HashSet<>();

    private final ReentrantReadWriteLock appLock = new ReentrantReadWriteLock();
    private final Set<AppType> blockedApps = new HashSet<>();

    private final ReentrantReadWriteLock domainLock = new ReentrantReadWriteLock();
    private final Set<String> blockedDomains = new HashSet<>();
    private final List<String> domainPatterns = new ArrayList<>();

    private final ReentrantReadWriteLock portLock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedPorts = new HashSet<>();

    // ========== IP Blocking ==========

    public void blockIp(int ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.add(ip);
            System.out.println("[RuleManager] Blocked IP: " + FiveTuple.formatIp(ip));
        } finally {
            ipLock.writeLock().unlock();
        }
    }

    public void blockIp(String ip) {
        blockIp(FiveTuple.parseIp(ip));
    }

    public void unblockIp(int ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.remove(ip);
            System.out.println("[RuleManager] Unblocked IP: " + FiveTuple.formatIp(ip));
        } finally {
            ipLock.writeLock().unlock();
        }
    }

    public void unblockIp(String ip) {
        unblockIp(FiveTuple.parseIp(ip));
    }

    public boolean isIpBlocked(int ip) {
        ipLock.readLock().lock();
        try {
            return blockedIps.contains(ip);
        } finally {
            ipLock.readLock().unlock();
        }
    }

    public List<String> getBlockedIps() {
        ipLock.readLock().lock();
        try {
            List<String> result = new ArrayList<>(blockedIps.size());
            for (int ip : blockedIps) {
                result.add(FiveTuple.formatIp(ip));
            }
            return result;
        } finally {
            ipLock.readLock().unlock();
        }
    }

    // ========== Application Blocking ==========

    public void blockApp(AppType app) {
        if (app == null) return;
        appLock.writeLock().lock();
        try {
            blockedApps.add(app);
            System.out.println("[RuleManager] Blocked app: " + app.getDisplayName());
        } finally {
            appLock.writeLock().unlock();
        }
    }

    public void blockApp(String appName) {
        AppType app = AppType.fromName(appName);
        if (app == null) {
            System.err.println("[RuleManager] Unknown app: " + appName);
            return;
        }
        blockApp(app);
    }

    public void unblockApp(AppType app) {
        if (app == null) return;
        appLock.writeLock().lock();
        try {
            blockedApps.remove(app);
            System.out.println("[RuleManager] Unblocked app: " + app.getDisplayName());
        } finally {
            appLock.writeLock().unlock();
        }
    }

    public boolean isAppBlocked(AppType app) {
        if (app == null) return false;
        appLock.readLock().lock();
        try {
            return blockedApps.contains(app);
        } finally {
            appLock.readLock().unlock();
        }
    }

    public List<AppType> getBlockedApps() {
        appLock.readLock().lock();
        try {
            return new ArrayList<>(blockedApps);
        } finally {
            appLock.readLock().unlock();
        }
    }

    // ========== Domain Blocking ==========

    public void blockDomain(String domain) {
        if (domain == null || domain.isBlank()) return;
        String normalized = domain.trim().toLowerCase(Locale.ROOT);

        domainLock.writeLock().lock();
        try {
            if (normalized.contains("*")) {
                if (!domainPatterns.contains(normalized)) {
                    domainPatterns.add(normalized);
                }
            } else {
                blockedDomains.add(normalized);
            }
            System.out.println("[RuleManager] Blocked domain: " + normalized);
        } finally {
            domainLock.writeLock().unlock();
        }
    }

    public void unblockDomain(String domain) {
        if (domain == null || domain.isBlank()) return;
        String normalized = domain.trim().toLowerCase(Locale.ROOT);

        domainLock.writeLock().lock();
        try {
            if (normalized.contains("*")) {
                domainPatterns.remove(normalized);
            } else {
                blockedDomains.remove(normalized);
            }
            System.out.println("[RuleManager] Unblocked domain: " + normalized);
        } finally {
            domainLock.writeLock().unlock();
        }
    }

    public boolean isDomainBlocked(String domain) {
        if (domain == null || domain.isBlank()) return false;
        String lowerDomain = domain.trim().toLowerCase(Locale.ROOT);

        domainLock.readLock().lock();
        try {
            if (blockedDomains.contains(lowerDomain)) {
                return true;
            }
            for (String blocked : blockedDomains) {
                if (lowerDomain.contains(blocked)) {
                    return true;
                }
            }
            for (String pattern : domainPatterns) {
                if (domainMatchesPattern(lowerDomain, pattern)) {
                    return true;
                }
            }
            return false;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    static boolean domainMatchesPattern(String domain, String pattern) {
        if (pattern.startsWith("*.")) {
            String suffix = pattern.substring(1); // ".example.com"
            String bareDomain = pattern.substring(2); // "example.com"
            return domain.endsWith(suffix) || domain.equals(bareDomain);
        }
        return domain.equals(pattern);
    }

    public List<String> getBlockedDomains() {
        domainLock.readLock().lock();
        try {
            List<String> result = new ArrayList<>(blockedDomains.size() + domainPatterns.size());
            result.addAll(blockedDomains);
            result.addAll(domainPatterns);
            return result;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    // ========== Port Blocking ==========

    public void blockPort(int port) {
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("Port out of range (0-65535): " + port);
        }
        portLock.writeLock().lock();
        try {
            blockedPorts.add(port);
            System.out.println("[RuleManager] Blocked port: " + port);
        } finally {
            portLock.writeLock().unlock();
        }
    }

    public void unblockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.remove(port);
        } finally {
            portLock.writeLock().unlock();
        }
    }

    public boolean isPortBlocked(int port) {
        portLock.readLock().lock();
        try {
            return blockedPorts.contains(port);
        } finally {
            portLock.readLock().unlock();
        }
    }

    public List<Integer> getBlockedPorts() {
        portLock.readLock().lock();
        try {
            return new ArrayList<>(blockedPorts);
        } finally {
            portLock.readLock().unlock();
        }
    }

    // ========== Combined Check ==========

    public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
        if (isIpBlocked(srcIp)) {
            return Optional.of(new BlockReason(BlockType.IP, FiveTuple.formatIp(srcIp)));
        }
        if (isPortBlocked(dstPort)) {
            return Optional.of(new BlockReason(BlockType.PORT, String.valueOf(dstPort)));
        }
        if (isAppBlocked(app)) {
            return Optional.of(new BlockReason(BlockType.APP, app.getDisplayName()));
        }
        if (domain != null && !domain.isEmpty() && isDomainBlocked(domain)) {
            return Optional.of(new BlockReason(BlockType.DOMAIN, domain));
        }
        return Optional.empty();
    }

    // ========== Rule Persistence ==========

    public boolean saveRules(String filename) {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(filename))) {
            writer.write("[BLOCKED_IPS]\n");
            for (String ip : getBlockedIps()) {
                writer.write(ip);
                writer.newLine();
            }

            writer.write("\n[BLOCKED_APPS]\n");
            for (AppType app : getBlockedApps()) {
                writer.write(app.getDisplayName());
                writer.newLine();
            }

            writer.write("\n[BLOCKED_DOMAINS]\n");
            for (String domain : getBlockedDomains()) {
                writer.write(domain);
                writer.newLine();
            }

            writer.write("\n[BLOCKED_PORTS]\n");
            for (int port : getBlockedPorts()) {
                writer.write(String.valueOf(port));
                writer.newLine();
            }

            System.out.println("[RuleManager] Rules saved to: " + filename);
            return true;
        } catch (IOException e) {
            System.err.println("[RuleManager] Failed to save rules: " + e.getMessage());
            return false;
        }
    }

    public boolean loadRules(String filename) {
        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line;
            String currentSection = "";
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                if (line.startsWith("[") && line.endsWith("]")) {
                    currentSection = line;
                    continue;
                }

                switch (currentSection) {
                    case "[BLOCKED_IPS]" -> blockIp(line);
                    case "[BLOCKED_APPS]" -> blockApp(line);
                    case "[BLOCKED_DOMAINS]" -> blockDomain(line);
                    case "[BLOCKED_PORTS]" -> {
                        try {
                            blockPort(Integer.parseInt(line));
                        } catch (NumberFormatException e) {
                            System.err.println("[RuleManager] Invalid port in rules file: " + line);
                        }
                    }
                    default -> {
                        // Ignore lines outside recognized sections
                    }
                }
            }
            System.out.println("[RuleManager] Rules loaded from: " + filename);
            return true;
        } catch (IOException e) {
            System.err.println("[RuleManager] Failed to load rules from " + filename + ": " + e.getMessage());
            return false;
        }
    }

    public void clearAll() {
        ipLock.writeLock().lock();
        try {
            blockedIps.clear();
        } finally {
            ipLock.writeLock().unlock();
        }
        appLock.writeLock().lock();
        try {
            blockedApps.clear();
        } finally {
            appLock.writeLock().unlock();
        }
        domainLock.writeLock().lock();
        try {
            blockedDomains.clear();
            domainPatterns.clear();
        } finally {
            domainLock.writeLock().unlock();
        }
        portLock.writeLock().lock();
        try {
            blockedPorts.clear();
        } finally {
            portLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] All rules cleared");
    }

    public RuleStats getStats() {
        int ips, apps, domains, ports;
        ipLock.readLock().lock();
        try {
            ips = blockedIps.size();
        } finally {
            ipLock.readLock().unlock();
        }
        appLock.readLock().lock();
        try {
            apps = blockedApps.size();
        } finally {
            appLock.readLock().unlock();
        }
        domainLock.readLock().lock();
        try {
            domains = blockedDomains.size() + domainPatterns.size();
        } finally {
            domainLock.readLock().unlock();
        }
        portLock.readLock().lock();
        try {
            ports = blockedPorts.size();
        } finally {
            portLock.readLock().unlock();
        }
        return new RuleStats(ips, apps, domains, ports);
    }
}
