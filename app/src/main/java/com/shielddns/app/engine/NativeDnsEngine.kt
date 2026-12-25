package com.shielddns.app.engine

import com.shielddns.app.data.EngineStats

/**
 * JNI bridge to ShieldDNS's high-speed C blocklist and RFC 1035 DNS packet engine
 * (app/src/main/cpp/blocklist_engine.c & dns_packet.c).
 */
class NativeDnsEngine {
    init {
        System.loadLibrary("shielddns_engine")
        nativeInit()
    }

    fun reset() = nativeReset()
    fun destroy() = nativeDestroy()

    fun loadFile(path: String): Long = nativeLoadFile(path)
    fun addRuleLine(line: String): Boolean = nativeAddRuleLine(line) > 0
    fun addDomain(domain: String, isAllow: Boolean): Boolean = nativeAddDomain(domain, isAllow) > 0

    fun checkDomain(domain: String): Int = nativeCheckDomain(domain)
    fun parseQueryDomain(packet: ByteArray, length: Int = packet.size): String? =
        nativeParseQueryDomain(packet, length)

    fun buildBlockResponse(
        packet: ByteArray,
        length: Int = packet.size,
        sinkholeMode: Int = SINKHOLE_IP
    ): ByteArray? = nativeBuildBlockResponse(packet, length, sinkholeMode)

    fun getStats(): EngineStats {
        val raw = nativeGetStats()
        return if (raw.size >= 4) {
            EngineStats(
                blockRules = raw[0],
                allowRules = raw[1],
                arenaBytes = raw[2],
                tableCapacity = raw[3]
            )
        } else {
            EngineStats()
        }
    }

    private external fun nativeInit(): Boolean
    private external fun nativeReset()
    private external fun nativeDestroy()
    private external fun nativeLoadFile(filePath: String): Long
    private external fun nativeAddRuleLine(line: String): Int
    private external fun nativeAddDomain(domain: String, isAllow: Boolean): Int
    private external fun nativeCheckDomain(domain: String): Int
    private external fun nativeParseQueryDomain(packet: ByteArray, length: Int): String?
    private external fun nativeBuildBlockResponse(
        packet: ByteArray,
        length: Int,
        sinkholeMode: Int
    ): ByteArray?
    private external fun nativeGetStats(): LongArray

    companion object {
        const val DECISION_DEFAULT = 0
        const val DECISION_BLOCKED = 1
        const val DECISION_ALLOWED = 2

        const val SINKHOLE_IP = 0
        const val SINKHOLE_NXDOMAIN = 1
    }
}
