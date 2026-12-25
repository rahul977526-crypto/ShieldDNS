package com.shielddns.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.shielddns.app.MainActivity
import com.shielddns.app.R
import com.shielddns.app.ShieldDnsApp
import com.shielddns.app.data.UpstreamPresets
import com.shielddns.app.engine.IpPacketCodec
import com.shielddns.app.engine.NativeDnsEngine
import com.shielddns.app.engine.UpstreamResolver
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicBoolean

class ShieldVpnService : VpnService() {
    private val app get() = application as ShieldDnsApp
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private var tunInterface: ParcelFileDescriptor? = null
    private var upstreamResolver: UpstreamResolver? = null
    private val running = AtomicBoolean(false)
    private val paused = AtomicBoolean(false)
    private val writeLock = Any()

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                app.prefs.setVpnShouldBeActive(false)
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_TOGGLE_PAUSE -> {
                val nowPaused = !paused.get()
                paused.set(nowPaused)
                app.statsStore.setRunning(running.get(), nowPaused)
                updateNotification()
                return START_STICKY
            }
            ACTION_RELOAD -> {
                if (running.get()) {
                    scope.launch {
                        val stats = app.blocklistManager.loadAllIntoEngine()
                        app.statsStore.setEngineStats(stats)
                    }
                    restartTunnel()
                }
                return START_STICKY
            }
            else -> {
                app.prefs.setVpnShouldBeActive(true)
                startForegroundCompat(buildNotification())
                if (!running.get()) {
                    startVpn()
                }
                return START_STICKY
            }
        }
    }

    private fun startVpn() {
        running.set(true)
        paused.set(false)
        app.statsStore.setRunning(true, false, "Loading rules...")

        scope.launch {
            val stats = app.blocklistManager.loadAllIntoEngine()
            app.statsStore.setEngineStats(stats, app.prefs.lastListUpdateMs.value)

            if (!establishTunnel()) {
                app.statsStore.setRunning(false, false, "Failed to establish VPN")
                running.set(false)
                stopSelf()
                return@launch
            }

            upstreamResolver = UpstreamResolver(this@ShieldVpnService)
            app.statsStore.setRunning(true, false, "Protected")
            updateNotification()
            runPacketLoop()
        }
    }

    private fun restartTunnel() {
        scope.launch {
            closeTunnel()
            if (running.get()) {
                establishTunnel()
                updateNotification()
            }
        }
    }

    private fun establishTunnel(): Boolean {
        return try {
            val builder = Builder()
                .setSession("ShieldDNS")
                .setMtu(1500)
                .addAddress(TUN_IPV4_CLIENT, 32)
                .addDnsServer(TUN_IPV4_DNS)
                .addRoute(TUN_IPV4_DNS, 32)
                .addAddress(TUN_IPV6_CLIENT, 128)
                .addDnsServer(TUN_IPV6_DNS)
                .addRoute(TUN_IPV6_DNS, 128)
                .setBlocking(true)

            // Trap hardcoded public DNS resolvers so apps can't bypass local filtering
            if (app.prefs.strictPublicDnsTrap.value) {
                PUBLIC_DNS_IPV4.forEach { builder.addRoute(it, 32) }
                PUBLIC_DNS_IPV6.forEach { builder.addRoute(it, 128) }
            }

            // Never route ShieldDNS itself through the VPN (prevents loops)
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: PackageManager.NameNotFoundException) {
                // Ignore
            }

            // Apply user per-app VPN bypass list (e.g., banking/UPI apps)
            for (pkg in app.prefs.bypassedApps.value) {
                if (pkg == packageName) continue
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                    // App uninstalled
                }
            }

            tunInterface = builder.establish()
            tunInterface != null
        } catch (_: Exception) {
            false
        }
    }

    private fun runPacketLoop() {
        val pfd = tunInterface ?: return
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(4096)

        try {
            while (running.get()) {
                val readLen = input.read(buffer)
                if (readLen <= 0) {
                    if (readLen < 0) break
                    continue
                }

                // Optionally drop DNS-over-TLS (port 853) to public resolvers to prevent bypass
                val proto = IpPacketCodec.readTransportProtocol(buffer, readLen)
                if (proto == IpPacketCodec.PROTO_TCP &&
                    app.prefs.blockDotBypass.value &&
                    IpPacketCodec.readDstPort(buffer, readLen) == 853
                ) {
                    continue
                }

                if (proto != IpPacketCodec.PROTO_UDP) continue
                val udp = IpPacketCodec.parseUdp(buffer, readLen) ?: continue
                if (udp.dstPort != 53) continue

                val dnsQuery = udp.copyPayload(buffer)
                handleDnsQuery(udp, dnsQuery, output)
            }
        } catch (_: Exception) {
            // Normal exit when TUN fd is closed on stop
        } finally {
            closeTunnel()
            if (running.getAndSet(false)) {
                app.statsStore.setRunning(false, false, "Protection Off")
            }
        }
    }

    private fun handleDnsQuery(
        udp: IpPacketCodec.UdpPacket,
        dnsQuery: ByteArray,
        output: FileOutputStream
    ) {
        val domain = app.engine.parseQueryDomain(dnsQuery) ?: run {
            forwardAsync(udp, dnsQuery, output, null, false)
            return
        }
        val qtype = extractQTypeLabel(dnsQuery)

        if (!paused.get()) {
            val decision = app.engine.checkDomain(domain)
            if (decision == NativeDnsEngine.DECISION_BLOCKED) {
                val mode = app.prefs.sinkholeMode.value.code
                val resp = app.engine.buildBlockResponse(dnsQuery, dnsQuery.size, mode)
                if (resp != null) {
                    val ipResp = IpPacketCodec.buildUdpResponse(udp, resp)
                    writeTun(output, ipResp)
                }
                val todayCount = app.prefs.incrementBlockedToday(1L)
                app.statsStore.recordQuery(
                    domain = domain,
                    qtype = qtype,
                    blocked = true,
                    explicitlyAllowed = false,
                    blockedTodayCount = todayCount
                )
                return
            }

            forwardAsync(
                udp = udp,
                dnsQuery = dnsQuery,
                output = output,
                domain = domain,
                explicitlyAllowed = (decision == NativeDnsEngine.DECISION_ALLOWED),
                qtype = qtype
            )
            return
        }

        forwardAsync(udp, dnsQuery, output, domain, false, qtype)
    }

    private fun forwardAsync(
        udp: IpPacketCodec.UdpPacket,
        dnsQuery: ByteArray,
        output: FileOutputStream,
        domain: String?,
        explicitlyAllowed: Boolean,
        qtype: String = "DNS"
    ) {
        scope.launch {
            val preset = UpstreamPresets.byId(app.prefs.upstreamId.value)
            val answer = upstreamResolver?.resolve(dnsQuery, preset) ?: return@launch
            val ipResp = IpPacketCodec.buildUdpResponse(udp, answer)
            writeTun(output, ipResp)
            if (domain != null) {
                app.statsStore.recordQuery(
                    domain = domain,
                    qtype = qtype,
                    blocked = false,
                    explicitlyAllowed = explicitlyAllowed,
                    blockedTodayCount = app.statsStore.metrics.value.blockedToday
                )
            }
        }
    }

    private fun writeTun(output: FileOutputStream, packet: ByteArray) {
        synchronized(writeLock) {
            try {
                output.write(packet)
            } catch (_: Exception) {
                // Tunnel may have closed concurrently
            }
        }
    }

    private fun extractQTypeLabel(dnsQuery: ByteArray): String {
        if (dnsQuery.size < 17) return "?"
        var pos = 12
        while (pos < dnsQuery.size) {
            val len = dnsQuery[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if ((len and 0xC0) == 0xC0) {
                pos += 2
                break
            }
            pos += 1 + len
        }
        if (pos + 2 > dnsQuery.size) return "?"
        val qtype = ((dnsQuery[pos].toInt() and 0xFF) shl 8) or (dnsQuery[pos + 1].toInt() and 0xFF)
        return when (qtype) {
            1 -> "A"
            28 -> "AAAA"
            5 -> "CNAME"
            16 -> "TXT"
            64 -> "SVCB"
            65 -> "HTTPS"
            else -> "T$qtype"
        }
    }

    private fun closeTunnel() {
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
    }

    private fun stopVpn() {
        running.set(false)
        paused.set(false)
        closeTunnel()
        upstreamResolver?.shutdown()
        upstreamResolver = null
        app.statsStore.setRunning(false, false, "Protection Off")
    }

    override fun onDestroy() {
        stopVpn()
        scope.cancel()
        super.onDestroy()
    }

    override fun onRevoke() {
        app.prefs.setVpnShouldBeActive(false)
        stopVpn()
        super.onRevoke()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
                description = "Shows ShieldDNS local ad-blocking status"
            }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val pauseIntent = PendingIntent.getService(
            this, 1, Intent(this, ShieldVpnService::class.java).setAction(ACTION_TOGGLE_PAUSE),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 2, Intent(this, ShieldVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val stats = app.statsStore.metrics.value
        val title = if (paused.get()) "ShieldDNS Paused" else "ShieldDNS Active"
        val text = if (paused.get()) {
            "Filtering temporarily paused"
        } else {
            "${stats.engineStats.blockRules} rules • ${stats.blockedToday} blocked today"
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, if (paused.get()) "Resume" else getString(R.string.vpn_notification_pause), pauseIntent)
            .addAction(0, getString(R.string.vpn_notification_stop), stopIntent)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun updateNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIFICATION_ID, buildNotification())
    }

    companion object {
        const val ACTION_START = "com.shielddns.app.action.START"
        const val ACTION_STOP = "com.shielddns.app.action.STOP"
        const val ACTION_TOGGLE_PAUSE = "com.shielddns.app.action.TOGGLE_PAUSE"
        const val ACTION_RELOAD = "com.shielddns.app.action.RELOAD"

        private const val CHANNEL_ID = "shielddns_vpn_channel"
        private const val NOTIFICATION_ID = 1001

        private const val TUN_IPV4_CLIENT = "10.111.222.1"
        private const val TUN_IPV4_DNS = "10.111.222.2"
        private const val TUN_IPV6_CLIENT = "fd00:111:222::1"
        private const val TUN_IPV6_DNS = "fd00:111:222::2"

        private val PUBLIC_DNS_IPV4 = listOf(
            "8.8.8.8", "8.8.4.4",
            "1.1.1.1", "1.0.0.1",
            "9.9.9.9", "149.112.112.112",
            "208.67.222.222", "208.67.220.220"
        )
        private val PUBLIC_DNS_IPV6 = listOf(
            "2001:4860:4860::8888", "2001:4860:4860::8844",
            "2606:4700:4700::1111", "2606:4700:4700::1001",
            "2620:fe::fe", "2620:fe::9"
        )
    }
}
