package com.shielddns.app.ui.screens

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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.shielddns.app.data.DnsQueryLog
import com.shielddns.app.ui.theme.Crimson
import com.shielddns.app.ui.theme.Emerald
import com.shielddns.app.ui.theme.SurfaceCard
import com.shielddns.app.ui.theme.TextPrimary
import com.shielddns.app.ui.theme.TextSecondary
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LogsScreen(
    logs: List<DnsQueryLog>,
    onQuickAllow: (String) -> Unit,
    onQuickBlock: (String) -> Unit,
    onClearLogs: () -> Unit
) {
    var filterMode by remember { mutableStateOf(0) } // 0=All, 1=Blocked, 2=Allowed
    val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    val filtered = remember(logs, filterMode) {
        when (filterMode) {
            1 -> logs.filter { it.blocked }
            2 -> logs.filter { !it.blocked }
            else -> logs
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    "Live Query Log",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = TextPrimary
                )
                Text(
                    "On-device only • zero tracking",
                    fontSize = 12.sp,
                    color = TextSecondary
                )
            }
            IconButton(onClick = onClearLogs) {
                Icon(Icons.Rounded.DeleteSweep, contentDescription = "Clear logs", tint = TextSecondary)
            }
        }

        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = filterMode == 0, onClick = { filterMode = 0 }, label = { Text("All") })
            FilterChip(selected = filterMode == 1, onClick = { filterMode = 1 }, label = { Text("Blocked") })
            FilterChip(selected = filterMode == 2, onClick = { filterMode = 2 }, label = { Text("Allowed") })
        }

        Spacer(Modifier.height(10.dp))
        if (filtered.isEmpty()) {
            Column(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text("No DNS queries yet", color = TextSecondary)
                Text("Turn ShieldDNS ON to see live activity", color = TextSecondary, fontSize = 12.sp)
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(filtered, key = { it.id }) { entry ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = if (entry.blocked) Icons.Rounded.Block else Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = if (entry.blocked) Crimson else Emerald
                            )
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = entry.domain,
                                    color = TextPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${timeFmt.format(Date(entry.timestampMs))} • ${entry.qtype} • ${if (entry.blocked) "BLOCKED" else if (entry.explicitlyAllowed) "WHITELISTED" else "ALLOWED"}",
                                    color = TextSecondary,
                                    fontSize = 11.sp
                                )
                            }
                            TextButton(
                                onClick = {
                                    if (entry.blocked) onQuickAllow(entry.domain) else onQuickBlock(entry.domain)
                                }
                            ) {
                                Text(
                                    text = if (entry.blocked) "Allow" else "Block",
                                    color = if (entry.blocked) Emerald else Crimson,
                                    fontSize = 12.sp
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
