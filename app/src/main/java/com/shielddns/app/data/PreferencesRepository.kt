package com.shielddns.app.data

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class PreferencesRepository(context: Context) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _upstreamId = MutableStateFlow(prefs.getString(KEY_UPSTREAM, "adguard") ?: "adguard")
    val upstreamId: StateFlow<String> = _upstreamId.asStateFlow()

    private val _sinkholeMode = MutableStateFlow(
        SinkholeMode.entries.find { it.code == prefs.getInt(KEY_SINKHOLE, 0) } ?: SinkholeMode.ZERO_IP
    )
    val sinkholeMode: StateFlow<SinkholeMode> = _sinkholeMode.asStateFlow()

    private val _strictPublicDnsTrap = MutableStateFlow(prefs.getBoolean(KEY_DNS_TRAP, true))
    val strictPublicDnsTrap: StateFlow<Boolean> = _strictPublicDnsTrap.asStateFlow()

    private val _blockDotBypass = MutableStateFlow(prefs.getBoolean(KEY_BLOCK_DOT, true))
    val blockDotBypass: StateFlow<Boolean> = _blockDotBypass.asStateFlow()

    private val _autoStartOnBoot = MutableStateFlow(prefs.getBoolean(KEY_AUTO_BOOT, true))
    val autoStartOnBoot: StateFlow<Boolean> = _autoStartOnBoot.asStateFlow()

    private val _enabledLists = MutableStateFlow(loadEnabledLists())
    val enabledLists: StateFlow<Set<String>> = _enabledLists.asStateFlow()

    private val _bypassedApps = MutableStateFlow(prefs.getStringSet(KEY_BYPASSED_APPS, emptySet())?.toSet() ?: emptySet())
    val bypassedApps: StateFlow<Set<String>> = _bypassedApps.asStateFlow()

    private val _customAllowlist = MutableStateFlow(prefs.getStringSet(KEY_ALLOWLIST, emptySet())?.toSet() ?: emptySet())
    val customAllowlist: StateFlow<Set<String>> = _customAllowlist.asStateFlow()

    private val _customBlocklist = MutableStateFlow(prefs.getStringSet(KEY_BLOCKLIST, emptySet())?.toSet() ?: emptySet())
    val customBlocklist: StateFlow<Set<String>> = _customBlocklist.asStateFlow()

    private val _lastListUpdateMs = MutableStateFlow(prefs.getLong(KEY_LAST_UPDATE, 0L))
    val lastListUpdateMs: StateFlow<Long> = _lastListUpdateMs.asStateFlow()

    private fun loadEnabledLists(): Set<String> {
        val saved = prefs.getStringSet(KEY_ENABLED_LISTS, null)
        if (saved != null) return saved.toSet()
        return DefaultBlocklists.ALL.filter { it.defaultEnabled }.map { it.id }.toSet()
    }

    fun setUpstream(id: String) {
        prefs.edit().putString(KEY_UPSTREAM, id).apply()
        _upstreamId.value = id
    }

    fun setSinkholeMode(mode: SinkholeMode) {
        prefs.edit().putInt(KEY_SINKHOLE, mode.code).apply()
        _sinkholeMode.value = mode
    }

    fun setStrictPublicDnsTrap(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_DNS_TRAP, enabled).apply()
        _strictPublicDnsTrap.value = enabled
    }

    fun setBlockDotBypass(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_BLOCK_DOT, enabled).apply()
        _blockDotBypass.value = enabled
    }

    fun setAutoStartOnBoot(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AUTO_BOOT, enabled).apply()
        _autoStartOnBoot.value = enabled
    }

    fun setVpnShouldBeActive(active: Boolean) {
        prefs.edit().putBoolean(KEY_VPN_ACTIVE, active).apply()
    }

    fun wasVpnActive(): Boolean = prefs.getBoolean(KEY_VPN_ACTIVE, false)

    fun toggleBlocklist(id: String, enabled: Boolean) {
        val updated = _enabledLists.value.toMutableSet()
        if (enabled) updated.add(id) else updated.remove(id)
        prefs.edit().putStringSet(KEY_ENABLED_LISTS, updated).apply()
        _enabledLists.value = updated
    }

    fun toggleBypassApp(packageName: String, bypass: Boolean) {
        val updated = _bypassedApps.value.toMutableSet()
        if (bypass) updated.add(packageName) else updated.remove(packageName)
        prefs.edit().putStringSet(KEY_BYPASSED_APPS, updated).apply()
        _bypassedApps.value = updated
    }

    fun addAllowDomain(domain: String) {
        val clean = domain.trim().lowercase().trimEnd('.')
        if (clean.isEmpty()) return
        val updated = _customAllowlist.value.toMutableSet().apply { add(clean) }
        val updatedBlock = _customBlocklist.value.toMutableSet().apply { remove(clean) }
        prefs.edit()
            .putStringSet(KEY_ALLOWLIST, updated)
            .putStringSet(KEY_BLOCKLIST, updatedBlock)
            .apply()
        _customAllowlist.value = updated
        _customBlocklist.value = updatedBlock
    }

    fun addBlockDomain(domain: String) {
        val clean = domain.trim().lowercase().trimEnd('.')
        if (clean.isEmpty()) return
        val updated = _customBlocklist.value.toMutableSet().apply { add(clean) }
        val updatedAllow = _customAllowlist.value.toMutableSet().apply { remove(clean) }
        prefs.edit()
            .putStringSet(KEY_BLOCKLIST, updated)
            .putStringSet(KEY_ALLOWLIST, updatedAllow)
            .apply()
        _customBlocklist.value = updated
        _customAllowlist.value = updatedAllow
    }

    fun removeCustomAllow(domain: String) {
        val updated = _customAllowlist.value.toMutableSet().apply { remove(domain) }
        prefs.edit().putStringSet(KEY_ALLOWLIST, updated).apply()
        _customAllowlist.value = updated
    }

    fun removeCustomBlock(domain: String) {
        val updated = _customBlocklist.value.toMutableSet().apply { remove(domain) }
        prefs.edit().putStringSet(KEY_BLOCKLIST, updated).apply()
        _customBlocklist.value = updated
    }

    fun setLastListUpdateMs(ms: Long) {
        prefs.edit().putLong(KEY_LAST_UPDATE, ms).apply()
        _lastListUpdateMs.value = ms
    }

    fun incrementBlockedToday(delta: Long = 1L): Long {
        val today = todayKey()
        val storedDay = prefs.getString(KEY_STATS_DAY, today)
        val current = if (storedDay == today) prefs.getLong(KEY_BLOCKED_TODAY, 0L) else 0L
        val next = current + delta
        prefs.edit()
            .putString(KEY_STATS_DAY, today)
            .putLong(KEY_BLOCKED_TODAY, next)
            .apply()
        return next
    }

    fun getBlockedToday(): Long {
        val today = todayKey()
        return if (prefs.getString(KEY_STATS_DAY, "") == today) {
            prefs.getLong(KEY_BLOCKED_TODAY, 0L)
        } else 0L
    }

    private fun todayKey(): String =
        SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())

    companion object {
        const val PREFS_NAME = "shielddns_prefs"
        private const val KEY_UPSTREAM = "upstream_id"
        private const val KEY_SINKHOLE = "sinkhole_mode"
        private const val KEY_DNS_TRAP = "strict_public_dns_trap"
        private const val KEY_BLOCK_DOT = "block_dot_bypass"
        private const val KEY_AUTO_BOOT = "auto_start_boot"
        private const val KEY_VPN_ACTIVE = "vpn_was_active"
        private const val KEY_ENABLED_LISTS = "enabled_lists"
        private const val KEY_BYPASSED_APPS = "bypassed_apps"
        private const val KEY_ALLOWLIST = "custom_allowlist"
        private const val KEY_BLOCKLIST = "custom_blocklist"
        private const val KEY_LAST_UPDATE = "last_list_update_ms"
        private const val KEY_STATS_DAY = "stats_day"
        private const val KEY_BLOCKED_TODAY = "blocked_today"
    }
}
