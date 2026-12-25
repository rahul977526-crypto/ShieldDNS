package com.shielddns.app.data

enum class SinkholeMode(val code: Int, val label: String, val description: String) {
    ZERO_IP(0, "Zero IP (0.0.0.0 / ::)", "Fastest response, recommended for most apps"),
    NXDOMAIN(1, "NXDOMAIN", "Reports domain does not exist (good for aggressive SDK retries)")
}

data class UpstreamPreset(
    val id: String,
    val name: String,
    val dohUrl: String,
    val fallbackUdpIp: String,
    val subtitle: String
)

object UpstreamPresets {
    val ALL = listOf(
        UpstreamPreset(
            id = "adguard",
            name = "AdGuard DNS",
            dohUrl = "https://dns.adguard-dns.com/dns-query",
            fallbackUdpIp = "94.140.14.14",
            subtitle = "Double-layer filtering (DoH + local engine)"
        ),
        UpstreamPreset(
            id = "quad9",
            name = "Quad9 Malware Shield",
            dohUrl = "https://dns.quad9.net/dns-query",
            fallbackUdpIp = "9.9.9.9",
            subtitle = "Blocks malware, phishing & scam domains"
        ),
        UpstreamPreset(
            id = "cloudflare",
            name = "Cloudflare (1.1.1.1)",
            dohUrl = "https://cloudflare-dns.com/dns-query",
            fallbackUdpIp = "1.1.1.1",
            subtitle = "Fastest global encrypted DNS"
        ),
        UpstreamPreset(
            id = "control_d_ads",
            name = "Control D Ads+Trackers",
            dohUrl = "https://freedns.controld.com/p2",
            fallbackUdpIp = "76.76.2.2",
            subtitle = "Blocks ads, trackers & analytics"
        )
    )

    fun byId(id: String): UpstreamPreset = ALL.find { it.id == id } ?: ALL.first()
}

data class BlocklistSource(
    val id: String,
    val name: String,
    val url: String,
    val description: String,
    val defaultEnabled: Boolean,
    val approxRules: String
)

object DefaultBlocklists {
    val ALL = listOf(
        BlocklistSource(
            id = "oisd_big",
            name = "OISD Big",
            url = "https://big.oisd.nl/domainswild",
            description = "Best all-round ad, tracker & mobile game SDK blocker",
            defaultEnabled = true,
            approxRules = "~200k"
        ),
        BlocklistSource(
            id = "adguard_dns",
            name = "AdGuard DNS Filter",
            url = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            description = "Comprehensive web, app & analytics ad rules",
            defaultEnabled = true,
            approxRules = "~90k"
        ),
        BlocklistSource(
            id = "stevenblack",
            name = "StevenBlack Unified",
            url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            description = "Classic unified adware & malware hosts list",
            defaultEnabled = false,
            approxRules = "~75k"
        ),
        BlocklistSource(
            id = "hagezi_multi",
            name = "HaGeZi Multi Pro",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt",
            description = "Strong protection against ads, telemetry & OEM bloat",
            defaultEnabled = true,
            approxRules = "~250k"
        ),
        BlocklistSource(
            id = "1hosts_lite",
            name = "1Hosts (Lite)",
            url = "https://badmojr.github.io/1Hosts/Lite/domains.txt",
            description = "Lightweight aggressive ad & tracker list",
            defaultEnabled = false,
            approxRules = "~100k"
        )
    )
}

data class DnsQueryLog(
    val id: Long,
    val timestampMs: Long,
    val domain: String,
    val qtype: String,
    val blocked: Boolean,
    val explicitlyAllowed: Boolean = false
)

data class AppInfoEntry(
    val packageName: String,
    val appName: String,
    val isSystem: Boolean,
    val bypassed: Boolean
)

data class EngineStats(
    val blockRules: Long = 0,
    val allowRules: Long = 0,
    val arenaBytes: Long = 0,
    val tableCapacity: Long = 0
)

data class ShieldMetrics(
    val isRunning: Boolean = false,
    val isPaused: Boolean = false,
    val totalQueries: Long = 0,
    val blockedQueries: Long = 0,
    val blockedToday: Long = 0,
    val engineStats: EngineStats = EngineStats(),
    val lastUpdatedMs: Long = 0,
    val statusMessage: String = "Idle"
) {
    val blockPercent: Int
        get() = if (totalQueries == 0L) 0 else ((blockedQueries * 100L) / totalQueries).toInt()
}
