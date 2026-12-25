package com.shielddns.app.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicLong

class StatsStore(initialBlockedToday: Long) {
    private val nextId = AtomicLong(1L)
    private val maxLogs = 300

    private val _metrics = MutableStateFlow(
        ShieldMetrics(blockedToday = initialBlockedToday)
    )
    val metrics: StateFlow<ShieldMetrics> = _metrics.asStateFlow()

    private val _logs = MutableStateFlow<List<DnsQueryLog>>(emptyList())
    val logs: StateFlow<List<DnsQueryLog>> = _logs.asStateFlow()

    fun setRunning(running: Boolean, paused: Boolean = false, message: String = "") {
        _metrics.update {
            it.copy(
                isRunning = running,
                isPaused = paused,
                statusMessage = message.ifEmpty {
                    when {
                        !running -> "Protection Off"
                        paused -> "Paused"
                        else -> "Active"
                    }
                }
            )
        }
    }

    fun setEngineStats(stats: EngineStats, updatedMs: Long = _metrics.value.lastUpdatedMs) {
        _metrics.update { it.copy(engineStats = stats, lastUpdatedMs = updatedMs) }
    }

    fun setStatusMessage(message: String) {
        _metrics.update { it.copy(statusMessage = message) }
    }

    fun recordQuery(
        domain: String,
        qtype: String,
        blocked: Boolean,
        explicitlyAllowed: Boolean,
        blockedTodayCount: Long
    ) {
        val entry = DnsQueryLog(
            id = nextId.getAndIncrement(),
            timestampMs = System.currentTimeMillis(),
            domain = domain,
            qtype = qtype,
            blocked = blocked,
            explicitlyAllowed = explicitlyAllowed
        )
        _logs.update { current ->
            buildList(minOf(current.size + 1, maxLogs)) {
                add(entry)
                val takeCount = minOf(current.size, maxLogs - 1)
                for (i in 0 until takeCount) add(current[i])
            }
        }
        _metrics.update {
            it.copy(
                totalQueries = it.totalQueries + 1,
                blockedQueries = if (blocked) it.blockedQueries + 1 else it.blockedQueries,
                blockedToday = if (blocked) blockedTodayCount else it.blockedToday
            )
        }
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }
}
