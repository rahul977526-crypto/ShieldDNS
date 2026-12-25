package com.shielddns.app.service

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.shielddns.app.MainActivity
import com.shielddns.app.ShieldDnsApp

class ShieldTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val app = application as ShieldDnsApp
        val metrics = app.statsStore.metrics.value

        if (metrics.isRunning) {
            val stop = Intent(this, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_STOP)
            startService(stop)
        } else {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                // Need user consent dialog inside Activity
                val launch = Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = PendingIntent.getActivity(
                        this, 0, launch,
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(launch)
                }
            } else {
                val start = Intent(this, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_START)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    startForegroundService(start)
                } else {
                    startService(start)
                }
            }
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val metrics = (application as ShieldDnsApp).statsStore.metrics.value
        tile.state = when {
            metrics.isRunning && !metrics.isPaused -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.label = "ShieldDNS"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                metrics.isRunning && metrics.isPaused -> "Paused"
                metrics.isRunning -> "${metrics.blockedToday} blocked"
                else -> "Off"
            }
        }
        tile.updateTile()
    }
}
