package com.shielddns.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import com.shielddns.app.ShieldDnsApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != "android.intent.action.QUICKBOOT_POWERON") {
            return
        }
        val app = context.applicationContext as? ShieldDnsApp ?: return
        if (!app.prefs.autoStartOnBoot.value || !app.prefs.wasVpnActive()) {
            return
        }
        if (VpnService.prepare(context) != null) {
            return
        }
        val startIntent = Intent(context, ShieldVpnService::class.java)
            .setAction(ShieldVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(startIntent)
        } else {
            context.startService(startIntent)
        }
    }
}
