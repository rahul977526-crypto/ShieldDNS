package com.shielddns.app.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.shielddns.app.data.AppInfoEntry
import com.shielddns.app.data.SinkholeMode
import com.shielddns.app.data.UpstreamPresets
import com.shielddns.app.ui.theme.Emerald
import com.shielddns.app.ui.theme.SurfaceCard
import com.shielddns.app.ui.theme.TextPrimary
import com.shielddns.app.ui.theme.TextSecondary

@Composable
fun SettingsScreen(
    selectedUpstreamId: String,
    sinkholeMode: SinkholeMode,
    strictPublicDnsTrap: Boolean,
    blockDotBypass: Boolean,
    autoStartOnBoot: Boolean,
    installedApps: List<AppInfoEntry>,
    onSelectUpstream: (String) -> Unit,
    onSelectSinkholeMode: (SinkholeMode) -> Unit,
    onToggleDnsTrap: (Boolean) -> Unit,
    onToggleDotBlock: (Boolean) -> Unit,
    onToggleAutoBoot: (Boolean) -> Unit,
    onToggleBypassApp: (String, Boolean) -> Unit
) {
    var appSearch by remember { mutableStateOf("") }
    val filteredApps = remember(installedApps, appSearch) {
        if (appSearch.isBlank()) installedApps
        else installedApps.filter {
            it.appName.contains(appSearch, ignoreCase = true) ||
                it.packageName.contains(appSearch, ignoreCase = true)
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Text(
                "Settings & App Bypass",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = TextPrimary
            )
            Spacer(Modifier.height(6.dp))
            SectionHeader("Encrypted Upstream Resolver (DoH)")
        }

        items(UpstreamPresets.ALL, key = { it.id }) { preset ->
            Card(
                colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onSelectUpstream(preset.id) }
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RadioButton(
                        selected = preset.id == selectedUpstreamId,
                        onClick = { onSelectUpstream(preset.id) }
                    )
                    Spacer(Modifier.width(8.dp))
                    Column {
                        Text(preset.name, color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                        Text(preset.subtitle, color = TextSecondary, fontSize = 12.sp)
                    }
                }
            }
        }

        item {
            Spacer(Modifier.height(6.dp))
            SectionHeader("Blocking Mode")
        }

        items(SinkholeMode.entries, key = { it.name }) { mode ->
            Card(
                colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onSelectSinkholeMode(mode) }
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RadioButton(
                        selected = mode == sinkholeMode,
                        onClick = { onSelectSinkholeMode(mode) }
                    )
                    Spacer(Modifier.width(8.dp))
                    Column {
                        Text(mode.label, color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                        Text(mode.description, color = TextSecondary, fontSize = 12.sp)
                    }
                }
            }
        }

        item {
            Spacer(Modifier.height(6.dp))
            SectionHeader("Strict Anti-Bypass Protection")
            Spacer(Modifier.height(4.dp))
            ToggleRow(
                title = "Trap hardcoded public DNS",
                subtitle = "Intercepts apps calling 8.8.8.8 / 1.1.1.1 / 9.9.9.9 directly",
                checked = strictPublicDnsTrap,
                onCheckedChange = onToggleDnsTrap
            )
            Spacer(Modifier.height(8.dp))
            ToggleRow(
                title = "Block DNS-over-TLS bypass (port 853)",
                subtitle = "Forces apps to fall back to ShieldDNS filtering",
                checked = blockDotBypass,
                onCheckedChange = onToggleDotBlock
            )
            Spacer(Modifier.height(8.dp))
            ToggleRow(
                title = "Auto-start on boot",
                subtitle = "Resume protection automatically after phone restart",
                checked = autoStartOnBoot,
                onCheckedChange = onToggleAutoBoot
            )
        }

        item {
            Spacer(Modifier.height(8.dp))
            SectionHeader("Bypass VPN for Trusted Apps")
            Text(
                "Check any banking/UPI or sensitive app that should skip ShieldDNS.",
                color = TextSecondary,
                fontSize = 12.sp
            )
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = appSearch,
                onValueChange = { appSearch = it },
                placeholder = { Text("Search installed apps...") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }

        items(filteredApps, key = { it.packageName }) { appEntry ->
            Card(
                colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onToggleBypassApp(appEntry.packageName, !appEntry.bypassed) }
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(appEntry.appName, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                        Text(appEntry.packageName, color = TextSecondary, fontSize = 11.sp)
                    }
                    Checkbox(
                        checked = appEntry.bypassed,
                        onCheckedChange = { onToggleBypassApp(appEntry.packageName, it) }
                    )
                }
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun SectionHeader(title: String) {
    Text(
        text = title,
        color = Emerald,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.sp
    )
}

@Composable
private fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = SurfaceCard),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, color = TextPrimary, fontWeight = FontWeight.Medium, fontSize = 14.sp)
                Text(subtitle, color = TextSecondary, fontSize = 12.sp)
            }
            Spacer(Modifier.width(8.dp))
            Switch(checked = checked, onCheckedChange = onCheckedChange)
        }
    }
}
