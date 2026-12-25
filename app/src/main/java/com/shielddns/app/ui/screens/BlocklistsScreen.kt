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
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import com.shielddns.app.data.DefaultBlocklists
import com.shielddns.app.ui.theme.Crimson
import com.shielddns.app.ui.theme.Emerald
import com.shielddns.app.ui.theme.SurfaceCard
import com.shielddns.app.ui.theme.TextPrimary
import com.shielddns.app.ui.theme.TextSecondary

@Composable
fun BlocklistsScreen(
    enabledLists: Set<String>,
    customBlocklist: Set<String>,
    customAllowlist: Set<String>,
    onToggleList: (String, Boolean) -> Unit,
    onAddCustomBlock: (String) -> Unit,
    onAddCustomAllow: (String) -> Unit,
    onRemoveCustomBlock: (String) -> Unit,
    onRemoveCustomAllow: (String) -> Unit,
    onUpdateAll: () -> Unit
) {
    var domainInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        "Blocklists & Rules",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = TextPrimary
                    )
                    Text(
                        "Built-in starter list is always active offline",
                        fontSize = 12.sp,
                        color = TextSecondary
                    )
                }
                Button(
                    onClick = onUpdateAll,
                    colors = ButtonDefaults.buttonColors(containerColor = Emerald)
                ) {
                    Text("Sync", fontWeight = FontWeight.Bold)
                }
            }
            Spacer(Modifier.height(6.dp))
        }

        items(DefaultBlocklists.ALL, key = { it.id }) { source ->
            val enabled = source.id in enabledLists
            Card(
                colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = source.name,
                                color = TextPrimary,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 15.sp
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = source.approxRules,
                                color = Emerald,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                        Spacer(Modifier.height(2.dp))
                        Text(source.description, color = TextSecondary, fontSize = 12.sp)
                    }
                    Switch(
                        checked = enabled,
                        onCheckedChange = { onToggleList(source.id, it) }
                    )
                }
            }
        }

        item {
            Spacer(Modifier.height(8.dp))
            Text(
                "Custom Domain Rule",
                color = TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 15.sp
            )
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = domainInput,
                onValueChange = { domainInput = it },
                placeholder = { Text("e.g. ads.example.com") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = {
                        if (domainInput.isNotBlank()) {
                            onAddCustomBlock(domainInput)
                            domainInput = ""
                        }
                    },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = Crimson)
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Block")
                }
                OutlinedButton(
                    onClick = {
                        if (domainInput.isNotBlank()) {
                            onAddCustomAllow(domainInput)
                            domainInput = ""
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Allow (Whitelist)", color = Emerald)
                }
            }
        }

        if (customBlocklist.isNotEmpty()) {
            item {
                Text("Custom Blocked (${customBlocklist.size})", color = Crimson, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            }
            items(customBlocklist.sorted()) { domain ->
                CustomRuleRow(domain = domain, onDelete = { onRemoveCustomBlock(domain) })
            }
        }

        if (customAllowlist.isNotEmpty()) {
            item {
                Text("Custom Allowed (${customAllowlist.size})", color = Emerald, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            }
            items(customAllowlist.sorted()) { domain ->
                CustomRuleRow(domain = domain, onDelete = { onRemoveCustomAllow(domain) })
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun CustomRuleRow(domain: String, onDelete: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = SurfaceCard),
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 14.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(domain, color = TextPrimary, fontSize = 13.sp)
            IconButton(onClick = onDelete) {
                Icon(Icons.Rounded.Close, contentDescription = "Remove rule", tint = TextSecondary)
            }
        }
    }
}
