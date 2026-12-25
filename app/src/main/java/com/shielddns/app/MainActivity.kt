package com.shielddns.app

import android.Manifest
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ListAlt
import androidx.compose.material.icons.rounded.Rule
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import com.shielddns.app.data.AppInfoEntry
import com.shielddns.app.data.UpstreamPresets
import com.shielddns.app.service.ShieldVpnService
import com.shielddns.app.ui.screens.BlocklistsScreen
import com.shielddns.app.ui.screens.HomeScreen
import com.shielddns.app.ui.screens.LogsScreen
import com.shielddns.app.ui.screens.SettingsScreen
import com.shielddns.app.ui.theme.BgDeep
import com.shielddns.app.ui.theme.ShieldDnsTheme
import com.shielddns.app.ui.theme.SurfaceCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private val app get() = application as ShieldDnsApp

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            ShieldDnsTheme {
                val scope = rememberCoroutineScope()
                val metrics by app.statsStore.metrics.collectAsState()
                val logs by app.statsStore.logs.collectAsState()
                val upstreamId by app.prefs.upstreamId.collectAsState()
                val sinkholeMode by app.prefs.sinkholeMode.collectAsState()
                val strictDnsTrap by app.prefs.strictPublicDnsTrap.collectAsState()
                val blockDot by app.prefs.blockDotBypass.collectAsState()
                val autoBoot by app.prefs.autoStartOnBoot.collectAsState()
                val enabledLists by app.prefs.enabledLists.collectAsState()
                val customAllow by app.prefs.customAllowlist.collectAsState()
                val customBlock by app.prefs.customBlocklist.collectAsState()
                val bypassedApps by app.prefs.bypassedApps.collectAsState()

                var selectedTab by remember { mutableIntStateOf(0) }
                var isUpdatingLists by remember { mutableStateOf(false) }
                var updateStatus by remember { mutableStateOf("") }
                var rawApps by remember { mutableStateOf<List<Pair<String, Pair<String, Boolean>>>>(emptyList()) }

                val notifPermissionLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.RequestPermission()
                ) { /* Proceed regardless */ }

                val vpnConsentLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.StartActivityForResult()
                ) { result ->
                    if (result.resultCode == RESULT_OK) {
                        startShieldVpn()
                    }
                }

                // Preload offline blocklist stats & installed app list
                LaunchedEffect(Unit) {
                    val stats = app.blocklistManager.loadAllIntoEngine()
                    app.statsStore.setEngineStats(stats, app.prefs.lastListUpdateMs.value)

                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        ContextCompat.checkSelfPermission(
                            this@MainActivity,
                            Manifest.permission.POST_NOTIFICATIONS
                        ) != PackageManager.PERMISSION_GRANTED
                    ) {
                        notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    }

                    rawApps = withContext(Dispatchers.IO) {
                        val pm = packageManager
                        pm.getInstalledApplications(0)
                            .filter { it.packageName != packageName }
                            .map { info ->
                                val label = pm.getApplicationLabel(info).toString()
                                val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                                info.packageName to (label to isSystem)
                            }
                            .sortedWith(compareBy({ it.second.second }, { it.second.first.lowercase() }))
                    }
                }

                val appEntries = remember(rawApps, bypassedApps) {
                    rawApps.map { (pkg, pair) ->
                        AppInfoEntry(
                            packageName = pkg,
                            appName = pair.first,
                            isSystem = pair.second,
                            bypassed = pkg in bypassedApps
                        )
                    }
                }

                val triggerUpdate: () -> Unit = {
                    if (!isUpdatingLists) {
                        isUpdatingLists = true
                        updateStatus = "Starting..."
                        scope.launch {
                            val result = app.blocklistManager.updateRemoteBlocklists { msg ->
                                updateStatus = msg
                            }
                            result.onSuccess { stats ->
                                app.statsStore.setEngineStats(stats, System.currentTimeMillis())
                            }
                            isUpdatingLists = false
                            updateStatus = ""
                        }
                    }
                }

                val toggleVpn: () -> Unit = {
                    if (metrics.isRunning) {
                        stopShieldVpn()
                    } else {
                        val prepareIntent = VpnService.prepare(this@MainActivity)
                        if (prepareIntent != null) {
                            vpnConsentLauncher.launch(prepareIntent)
                        } else {
                            startShieldVpn()
                        }
                    }
                }

                Scaffold(
                    containerColor = BgDeep,
                    bottomBar = {
                        NavigationBar(containerColor = SurfaceCard) {
                            NavigationBarItem(
                                selected = selectedTab == 0,
                                onClick = { selectedTab = 0 },
                                icon = { Icon(Icons.Rounded.Shield, contentDescription = null) },
                                label = { Text("Shield") }
                            )
                            NavigationBarItem(
                                selected = selectedTab == 1,
                                onClick = { selectedTab = 1 },
                                icon = { Icon(Icons.Rounded.ListAlt, contentDescription = null) },
                                label = { Text("Logs") }
                            )
                            NavigationBarItem(
                                selected = selectedTab == 2,
                                onClick = { selectedTab = 2 },
                                icon = { Icon(Icons.Rounded.Rule, contentDescription = null) },
                                label = { Text("Lists") }
                            )
                            NavigationBarItem(
                                selected = selectedTab == 3,
                                onClick = { selectedTab = 3 },
                                icon = { Icon(Icons.Rounded.Settings, contentDescription = null) },
                                label = { Text("Settings") }
                            )
                        }
                    }
                ) { innerPadding ->
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding)
                    ) {
                        when (selectedTab) {
                            0 -> HomeScreen(
                                metrics = metrics,
                                upstreamName = UpstreamPresets.byId(upstreamId).name,
                                isUpdatingLists = isUpdatingLists,
                                updateStatus = updateStatus,
                                onToggleVpn = toggleVpn,
                                onTogglePause = {
                                    startService(
                                        Intent(this@MainActivity, ShieldVpnService::class.java)
                                            .setAction(ShieldVpnService.ACTION_TOGGLE_PAUSE)
                                    )
                                },
                                onUpdateLists = triggerUpdate
                            )
                            1 -> LogsScreen(
                                logs = logs,
                                onQuickAllow = { domain ->
                                    app.blocklistManager.applySingleCustomRule(domain, isAllow = true)
                                },
                                onQuickBlock = { domain ->
                                    app.blocklistManager.applySingleCustomRule(domain, isAllow = false)
                                },
                                onClearLogs = { app.statsStore.clearLogs() }
                            )
                            2 -> BlocklistsScreen(
                                enabledLists = enabledLists,
                                customBlocklist = customBlock,
                                customAllowlist = customAllow,
                                onToggleList = { id, enabled ->
                                    app.prefs.toggleBlocklist(id, enabled)
                                    scope.launch {
                                        val stats = app.blocklistManager.loadAllIntoEngine()
                                        app.statsStore.setEngineStats(stats)
                                    }
                                },
                                onAddCustomBlock = { domain ->
                                    app.blocklistManager.applySingleCustomRule(domain, isAllow = false)
                                    app.statsStore.setEngineStats(app.engine.getStats())
                                },
                                onAddCustomAllow = { domain ->
                                    app.blocklistManager.applySingleCustomRule(domain, isAllow = true)
                                    app.statsStore.setEngineStats(app.engine.getStats())
                                },
                                onRemoveCustomBlock = { domain ->
                                    app.prefs.removeCustomBlock(domain)
                                    scope.launch {
                                        app.statsStore.setEngineStats(app.blocklistManager.loadAllIntoEngine())
                                    }
                                },
                                onRemoveCustomAllow = { domain ->
                                    app.prefs.removeCustomAllow(domain)
                                    scope.launch {
                                        app.statsStore.setEngineStats(app.blocklistManager.loadAllIntoEngine())
                                    }
                                },
                                onUpdateAll = triggerUpdate
                            )
                            3 -> SettingsScreen(
                                selectedUpstreamId = upstreamId,
                                sinkholeMode = sinkholeMode,
                                strictPublicDnsTrap = strictDnsTrap,
                                blockDotBypass = blockDot,
                                autoStartOnBoot = autoBoot,
                                installedApps = appEntries,
                                onSelectUpstream = { app.prefs.setUpstream(it) },
                                onSelectSinkholeMode = { app.prefs.setSinkholeMode(it) },
                                onToggleDnsTrap = {
                                    app.prefs.setStrictPublicDnsTrap(it)
                                    reloadVpnIfRunning()
                                },
                                onToggleDotBlock = { app.prefs.setBlockDotBypass(it) },
                                onToggleAutoBoot = { app.prefs.setAutoStartOnBoot(it) },
                                onToggleBypassApp = { pkg, bypass ->
                                    app.prefs.toggleBypassApp(pkg, bypass)
                                    reloadVpnIfRunning()
                                }
                            )
                        }
                    }
                }
            }
        }
    }

    private fun startShieldVpn() {
        val intent = Intent(this, ShieldVpnService::class.java)
            .setAction(ShieldVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun stopShieldVpn() {
        startService(
            Intent(this, ShieldVpnService::class.java)
                .setAction(ShieldVpnService.ACTION_STOP)
        )
    }

    private fun reloadVpnIfRunning() {
        if (app.statsStore.metrics.value.isRunning) {
            startService(
                Intent(this, ShieldVpnService::class.java)
                    .setAction(ShieldVpnService.ACTION_RELOAD)
            )
        }
    }
}
