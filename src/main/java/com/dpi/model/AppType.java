package com.dpi.model;

import java.util.Locale;

/**
 * Supported application classifications detected via protocol inspection, SNI, or HTTP Host.
 */
public enum AppType {
    UNKNOWN("Unknown"),
    HTTP("HTTP"),
    HTTPS("HTTPS"),
    DNS("DNS"),
    TLS("TLS"),
    QUIC("QUIC"),
    GOOGLE("Google"),
    FACEBOOK("Facebook"),
    YOUTUBE("YouTube"),
    TWITTER("Twitter/X"),
    INSTAGRAM("Instagram"),
    NETFLIX("Netflix"),
    AMAZON("Amazon"),
    MICROSOFT("Microsoft"),
    APPLE("Apple"),
    WHATSAPP("WhatsApp"),
    TELEGRAM("Telegram"),
    TIKTOK("TikTok"),
    SPOTIFY("Spotify"),
    ZOOM("Zoom"),
    DISCORD("Discord"),
    GITHUB("GitHub"),
    CLOUDFLARE("Cloudflare");

    private final String displayName;

    AppType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    @Override
    public String toString() {
        return displayName;
    }

    /**
     * Parses an application name (case-insensitive) into an AppType, or null if not recognized.
     */
    public static AppType fromName(String name) {
        if (name == null || name.isBlank()) {
            return null;
        }
        String normalized = name.trim();
        for (AppType type : values()) {
            if (type.displayName.equalsIgnoreCase(normalized) || type.name().equalsIgnoreCase(normalized)) {
                return type;
            }
        }
        if ("twitter".equalsIgnoreCase(normalized) || "x".equalsIgnoreCase(normalized)) {
            return TWITTER;
        }
        return null;
    }

    /**
     * Maps an SNI or HTTP Host string to a known AppType.
     * More specific services (e.g., YouTube) are checked before parent companies (e.g., Google).
     */
    public static AppType fromSni(String sni) {
        if (sni == null || sni.isBlank()) {
            return UNKNOWN;
        }

        String lower = sni.toLowerCase(Locale.ROOT);

        // YouTube (checked before Google so yt3.ggpht / googlevideo match YouTube)
        if (lower.contains("youtube") || lower.contains("ytimg")
                || lower.contains("youtu.be") || lower.contains("yt3.ggpht")
                || lower.contains("googlevideo")) {
            return YOUTUBE;
        }

        // Google
        if (lower.contains("google") || lower.contains("gstatic")
                || lower.contains("googleapis") || lower.contains("ggpht")
                || lower.contains("gvt1")) {
            return GOOGLE;
        }

        // Instagram & WhatsApp (checked before Meta/Facebook)
        if (lower.contains("instagram") || lower.contains("cdninstagram")) {
            return INSTAGRAM;
        }
        if (lower.contains("whatsapp") || lower.contains("wa.me")) {
            return WHATSAPP;
        }

        // Facebook / Meta
        if (lower.contains("facebook") || lower.contains("fbcdn")
                || lower.contains("fb.com") || lower.contains("fbsbx")
                || lower.contains("meta.com")) {
            return FACEBOOK;
        }

        // Twitter / X (match x.com and t.co at domain boundaries to avoid false positives like netflix.com or microsoft.com)
        if (lower.contains("twitter") || lower.contains("twimg")
                || lower.equals("x.com") || lower.endsWith(".x.com")
                || lower.equals("t.co") || lower.endsWith(".t.co")) {
            return TWITTER;
        }

        // Netflix
        if (lower.contains("netflix") || lower.contains("nflxvideo") || lower.contains("nflximg")) {
            return NETFLIX;
        }

        // Amazon
        if (lower.contains("amazon") || lower.contains("amazonaws")
                || lower.contains("cloudfront") || lower.contains("aws")) {
            return AMAZON;
        }

        // Microsoft
        if (lower.contains("microsoft") || lower.contains("msn.com")
                || lower.contains("office") || lower.contains("azure")
                || lower.contains("live.com") || lower.contains("outlook")
                || lower.contains("bing")) {
            return MICROSOFT;
        }

        // Apple
        if (lower.contains("apple") || lower.contains("icloud")
                || lower.contains("mzstatic") || lower.contains("itunes")) {
            return APPLE;
        }

        // Telegram
        if (lower.contains("telegram") || lower.contains("t.me")) {
            return TELEGRAM;
        }

        // TikTok
        if (lower.contains("tiktok") || lower.contains("tiktokcdn")
                || lower.contains("musical.ly") || lower.contains("bytedance")) {
            return TIKTOK;
        }

        // Spotify
        if (lower.contains("spotify") || lower.contains("scdn.co")) {
            return SPOTIFY;
        }

        // Zoom
        if (lower.contains("zoom")) {
            return ZOOM;
        }

        // Discord
        if (lower.contains("discord") || lower.contains("discordapp")) {
            return DISCORD;
        }

        // GitHub
        if (lower.contains("github") || lower.contains("githubusercontent")) {
            return GITHUB;
        }

        // Cloudflare
        if (lower.contains("cloudflare") || lower.contains("cf-")) {
            return CLOUDFLARE;
        }

        return HTTPS;
    }
}
