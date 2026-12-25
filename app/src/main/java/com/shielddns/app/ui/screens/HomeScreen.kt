package com.shielddns.app.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.shielddns.app.data.ShieldMetrics
import com.shielddns.app.ui.theme.Amber
import com.shielddns.app.ui.theme.Emerald
import com.shielddns.app.ui.theme.SurfaceCard
import com.shielddns.app.ui.theme.SurfaceElevated
import com.shielddns.app.ui.theme.TextPrimary
import com.shielddns.app.ui.theme.TextSecondary

@Composable
fun HomeScreen(
    metrics: ShieldMetrics,
    upstreamName: String,
    isUpdatingLists: Boolean,
    updateStatus: String,
    onToggleVpn: () -> Unit,
    onTogglePause: () -> Unit,
    onUpdateLists: () -> Unit
) {
    val activeColor by animateColorAsState(
        targetValue = when {
            metrics.isRunning && !metrics.isPaused -> Emerald
            metrics.isRunning && metrics.isPaused -> Amber
            else -> Color(0xFF475569)
        },
        label = "shield_color"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = "ShieldDNS",
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold,
            color = TextPrimary
        )
        Text(
            text = "Native C + Kotlin Local Ad-Blocker",
            style = MaterialTheme.typography.bodySmall,
            color = TextSecondary
        )

        Spacer(Modifier.height(28.dp))

        // Main circular shield toggle
        Box(
            modifier = Modifier
                .size(184.dp)
                .clip(CircleShape)
                .background(
                    Brush.radialGradient(
                        listOf(activeColor.copy(alpha = 0.28f), SurfaceCard)
                    )
                )
                .clickable(onClick = onToggleVpn),
            contentAlignment = Alignment.Center
        ) {
            Box(
                modifier = Modifier
                    .size(136.dp)
                    .clip(CircleShape)
                    .background(activeColor.copy(alpha = 0.16f)),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = "Toggle Shield",
                        tint = activeColor,
                        modifier = Modifier.size(56.dp)
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = when {
                            metrics.isRunning && !metrics.isPaused -> "ON"
                            metrics.isRunning && metrics.isPaused -> "PAUSED"
                            else -> "OFF"
                        },
                        fontWeight = FontWeight.Bold,
                        fontSize = 18.sp,
                        color = activeColor
                    )
                }
            }
        }

        Spacer(Modifier.height(14.dp))
        Text(
            text = when {
                metrics.isRunning && !metrics.isPaused -> "System-wide DNS protection active"
                metrics.isRunning && metrics.isPaused -> "Tap Resume to continue blocking"
                else -> "Tap shield to activate zero-root protection"
            },
            color = TextSecondary,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center
        )

        if (metrics.isRunning) {
            Spacer(Modifier.height(14.dp))
            OutlinedButton(onClick = onTogglePause) {
                Icon(
                    imageVector = if (metrics.isPaused) Icons.Rounded.PlayArrow else Icons.Rounded.Pause,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.width(6.dp))
                Text(if (metrics.isPaused) "Resume Filtering" else "Pause Filtering")
            }
        }

        Spacer(Modifier.height(24.dp))

        // Stats grid
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            StatCard(
                modifier = Modifier.weight(1f),
                label = "Blocked Today",
                value = metrics.blockedToday.toString(),
                accent = Emerald
            )
            StatCard(
                modifier = Modifier.weight(1f),
                label = "Blocked Rate",
                value = "${metrics.blockPercent}%",
                accent = Color(0xFF38BDF8)
            )
        }
        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            StatCard(
                modifier = Modifier.weight(1f),
                label = "Rules Loaded",
                value = formatCompact(metrics.engineStats.blockRules),
                accent = Amber
            )
            StatCard(
                modifier = Modifier.weight(1f),
                label = "Total Queries",
                value = formatCompact(metrics.totalQueries),
                accent = TextPrimary
            )
        }

        Spacer(Modifier.height(16.dp))

        // Engine + Upstream card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = SurfaceCard),
            shape = RoundedCornerShape(16.dp)
        ) {
            Column(Modifier.padding(16.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text("Encrypted Upstream (DoH)", color = TextSecondary, fontSize = 12.sp)
                        Text(upstreamName, color = TextPrimary, fontWeight = FontWeight.SemiBold)
                    }
                    Text(
                        text = String.format("%.1f MB RAM", metrics.engineStats.arenaBytes / (1024f * 1024f)),
                        color = Emerald,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium
                    )
                }

                Spacer(Modifier.height(14.dp))
                Button(
                    onClick = onUpdateLists,
                    enabled = !isUpdatingLists,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = SurfaceElevated)
                ) {
                    if (isUpdatingLists) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = Emerald
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(updateStatus.ifEmpty { "Updating lists..." }, color = TextPrimary)
                    } else {
                        Icon(
                            imageVector = Icons.Rounded.Refresh,
                            contentDescription = null,
                            tint = Emerald,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Update Blocklists Now", color = TextPrimary)
                    }
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        // Honest limitations info card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = SurfaceCard.copy(alpha = 0.85f)),
            shape = RoundedCornerShape(16.dp)
        ) {
            Row(
                modifier = Modifier.padding(14.dp),
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector = Icons.Rounded.Info,
                    contentDescription = null,
                    tint = Amber,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(Modifier.width(10.dp))
                Column {
                    Text(
                        text = "What ShieldDNS blocks",
                        color = TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Blocks ads, pop-ups, trackers, telemetry & game ad SDKs across all apps and browsers. Note: same-server in-app video/feed ads inside official YouTube, Instagram & Facebook apps cannot be separated by DNS alone — use Brave/Firefox web shortcuts (Add to Home Screen) for those.",
                        color = TextSecondary,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
            }
        }

        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun StatCard(
    modifier: Modifier,
    label: String,
    value: String,
    accent: Color
) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = SurfaceCard),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(Modifier.padding(14.dp)) {
            Text(text = label, color = TextSecondary, fontSize = 12.sp)
            Spacer(Modifier.height(4.dp))
            Text(
                text = value,
                color = accent,
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

private fun formatCompact(n: Long): String = when {
    n >= 1_000_000 -> String.format("%.1fM", n / 1_000_000f)
    n >= 1_000 -> String.format("%.1fk", n / 1_000f)
    else -> n.toString()
}
