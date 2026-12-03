package com.xshare.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.xshare.app.ui.theme.*

enum class XShareTab(val label: String) {
    Home("Home"),
    Discover("Discover"),
    Send("Send"),
    Transfers("Transfers"),
    History("History"),
    Settings("Settings")
}

@Composable
fun XShareAppShell(
    state: XShareUiState,
    onRefreshDiscovery: () -> Unit,
    onAddManualPeer: (String) -> Unit,
    onPickFiles: () -> Unit,
    onPickFolder: () -> Unit,
    onTogglePeer: (String) -> Unit,
    onSendNow: () -> Unit,
    onRespondOffer: (Boolean) -> Unit,
    onUpdateDeviceName: (String) -> Unit,
    onToggleDiscoverable: (Boolean) -> Unit,
    onToggleAutoAccept: (Boolean) -> Unit
) {
    var activeTab by remember { mutableStateOf(XShareTab.Home) }

    Scaffold(
        containerColor = XShareBg,
        bottomBar = {
            NavigationBar(containerColor = XShareSurface) {
                XShareTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = activeTab == tab,
                        onClick = { activeTab = tab },
                        label = { Text(tab.label, maxLines = 1) },
                        icon = {
                            val icon = when (tab) {
                                XShareTab.Home -> Icons.Default.Home
                                XShareTab.Discover -> Icons.Default.Radar
                                XShareTab.Send -> Icons.AutoMirrored.Filled.Send
                                XShareTab.Transfers -> Icons.Default.SwapVert
                                XShareTab.History -> Icons.Default.History
                                XShareTab.Settings -> Icons.Default.Settings
                            }
                            Icon(icon, contentDescription = tab.label)
                        }
                    )
                }
            }
        }
    ) { padding ->
        Box(modifier = Modifier.fillMaxSize().padding(padding).padding(16.dp)) {
            when (activeTab) {
                XShareTab.Home -> HomeDashboardScreen(
                    state = state,
                    onSendClick = { activeTab = XShareTab.Send },
                    onReceiveClick = { activeTab = XShareTab.Discover },
                    onAddManualPeer = onAddManualPeer,
                    onTogglePeer = onTogglePeer
                )
                XShareTab.Discover -> DiscoveryScreen(state, onRefreshDiscovery, onAddManualPeer, onTogglePeer)
                XShareTab.Send -> SendFilesScreen(state, onPickFiles, onPickFolder, onTogglePeer, onSendNow)
                XShareTab.Transfers -> TransferDashboardScreen(state)
                XShareTab.History -> TransferHistoryScreen(state)
                XShareTab.Settings -> SettingsScreen(state, onUpdateDeviceName, onToggleDiscoverable, onToggleAutoAccept)
            }
        }
    }

    // Receive Files Confirmation Modal (Screen 4: explicit user approval required)
    state.pendingOffer?.let { offer ->
        AlertDialog(
            onDismissRequest = { onRespondOffer(false) },
            containerColor = XShareSurface,
            title = { Text("Incoming XShare Transfer", fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("From: ${offer.senderName}", color = XShareTextPrimary)
                    Text("ID: ${offer.senderDeviceIdHex.take(12)}...", color = XShareTextMuted)
                    Text("${offer.totalFiles} file(s) • ${formatBytes(offer.totalBytes)}", color = XShareCyan)
                    offer.fileNames.take(5).forEach { name ->
                        Text("• $name", color = XShareTextMuted)
                    }
                }
            },
            confirmButton = {
                Button(onClick = { onRespondOffer(true) }) { Text("Accept") }
            },
            dismissButton = {
                OutlinedButton(onClick = { onRespondOffer(false) }) { Text("Reject") }
            }
        )
    }
}

@Composable
private fun HomeDashboardScreen(
    state: XShareUiState,
    onSendClick: () -> Unit,
    onReceiveClick: () -> Unit,
    onAddManualPeer: (String) -> Unit,
    onTogglePeer: (String) -> Unit
) {
    var manualIp by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(24.dp))
                .background(XShareAccentGradient)
                .padding(20.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("XShare", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold, color = Color.White)
                Text(state.statusBanner, color = Color.White.copy(alpha = 0.88f))
                Text(
                    "My IP: ${state.localIp} • BLE: ${if (state.bleAvailable) "On" else "Off"} • Wi-Fi Direct: ${if (state.wifiDirectAvailable) "Ready" else "LAN"}",
                    style = MaterialTheme.typography.labelMedium,
                    color = Color.White.copy(alpha = 0.78f)
                )
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
            Button(
                onClick = onSendClick,
                modifier = Modifier.weight(1f).height(54.dp),
                shape = RoundedCornerShape(16.dp)
            ) {
                Icon(Icons.Default.Upload, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Send Files")
            }
            OutlinedButton(
                onClick = onReceiveClick,
                modifier = Modifier.weight(1f).height(54.dp),
                shape = RoundedCornerShape(16.dp)
            ) {
                Icon(Icons.Default.Download, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Receive")
            }
        }

        Text("Nearby Devices (${state.peers.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        if (state.peers.isEmpty()) {
            Card(colors = CardDefaults.cardColors(containerColor = XShareSurface), shape = RoundedCornerShape(18.dp)) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Searching via BLE & Wi-Fi. If your router blocks broadcast, enter your PC's IP shown in XShare Windows:",
                        color = XShareTextMuted
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = manualIp,
                            onValueChange = { manualIp = it },
                            label = { Text("Peer IP (e.g. 192.168.1.9)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        Button(onClick = { if (manualIp.isNotBlank()) { onAddManualPeer(manualIp); manualIp = "" } }) {
                            Text("Add")
                        }
                    }
                }
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(state.peers, key = { it.deviceIdHex }) { peer ->
                    PeerCard(peer, peer.deviceIdHex in state.selectedPeerIds) { onTogglePeer(peer.deviceIdHex) }
                }
            }
        }
    }
}

@Composable
private fun DiscoveryScreen(
    state: XShareUiState,
    onRefresh: () -> Unit,
    onAddManualPeer: (String) -> Unit,
    onTogglePeer: (String) -> Unit
) {
    var manualIp by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Device Discovery", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            IconButton(onClick = onRefresh) { Icon(Icons.Default.Refresh, contentDescription = "Refresh") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = manualIp,
                onValueChange = { manualIp = it },
                label = { Text("Direct Peer IP (e.g. 192.168.1.9)") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            Button(onClick = { if (manualIp.isNotBlank()) { onAddManualPeer(manualIp); manualIp = "" } }) {
                Text("Add")
            }
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items(state.peers, key = { it.deviceIdHex }) { peer ->
                PeerCard(peer, peer.deviceIdHex in state.selectedPeerIds) { onTogglePeer(peer.deviceIdHex) }
            }
        }
    }
}

@Composable
private fun SendFilesScreen(
    state: XShareUiState,
    onPickFiles: () -> Unit,
    onPickFolder: () -> Unit,
    onTogglePeer: (String) -> Unit,
    onSendNow: () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Send Files & Folders", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
            Button(onClick = onPickFiles, modifier = Modifier.weight(1f)) { Text("Pick Files") }
            OutlinedButton(onClick = onPickFolder, modifier = Modifier.weight(1f)) { Text("Pick Folder") }
        }
        Text("Selected items: ${state.stagedPaths.size}", color = XShareTextMuted)
        Text("Select Recipients (${state.selectedPeerIds.size})", fontWeight = FontWeight.SemiBold)
        LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(state.peers, key = { it.deviceIdHex }) { peer ->
                PeerCard(peer, peer.deviceIdHex in state.selectedPeerIds) { onTogglePeer(peer.deviceIdHex) }
            }
        }
        Button(
            onClick = onSendNow,
            enabled = state.stagedPaths.isNotEmpty() && state.selectedPeerIds.isNotEmpty(),
            modifier = Modifier.fillMaxWidth().height(54.dp),
            shape = RoundedCornerShape(16.dp)
        ) {
            Text("Send to ${state.selectedPeerIds.size} Device(s)")
        }
    }
}

@Composable
private fun TransferDashboardScreen(state: XShareUiState) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Transfer Dashboard", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items(state.activeTransfers.values.toList(), key = { "${it.transferIdHex}:${it.peerIdHex}" }) { item ->
                val pct = if (item.totalBytes > 0) (item.bytesTransferred.toFloat() / item.totalBytes).coerceIn(0f, 1f) else 0f
                Card(colors = CardDefaults.cardColors(containerColor = XShareSurface), shape = RoundedCornerShape(18.dp)) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(item.fileName, fontWeight = FontWeight.SemiBold)
                        LinearProgressIndicator(progress = { pct }, modifier = Modifier.fillMaxWidth())
                        Text(
                            "${formatBytes(item.bytesTransferred)} / ${formatBytes(item.totalBytes)} • ${formatBytes(item.speedBps)}/s • ${item.state}",
                            color = XShareTextMuted
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TransferHistoryScreen(state: XShareUiState) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Transfer History", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items(state.history) { h ->
                Card(colors = CardDefaults.cardColors(containerColor = XShareSurface), shape = RoundedCornerShape(16.dp)) {
                    Column(modifier = Modifier.fillMaxWidth().padding(14.dp)) {
                        Text("${h.direction} • ${h.peerName}", fontWeight = FontWeight.SemiBold)
                        Text("${h.fileCount} item(s) • ${h.status}", color = XShareTextMuted)
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    state: XShareUiState,
    onUpdateDeviceName: (String) -> Unit,
    onToggleDiscoverable: (Boolean) -> Unit,
    onToggleAutoAccept: (Boolean) -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text("Settings", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        OutlinedTextField(
            value = state.deviceName,
            onValueChange = onUpdateDeviceName,
            label = { Text("Device Name") },
            modifier = Modifier.fillMaxWidth()
        )
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Discoverable to Nearby Devices")
            Switch(checked = state.discoverable, onCheckedChange = onToggleDiscoverable)
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Column {
                Text("Auto-Accept from Trusted Devices")
                Text("Disabled by default for safety", style = MaterialTheme.typography.labelSmall, color = XShareTextMuted)
            }
            Switch(checked = state.autoAcceptTrusted, onCheckedChange = onToggleAutoAccept)
        }
    }
}

@Composable
private fun PeerCard(peer: PeerUiModel, selected: Boolean, onClick: () -> Unit) {
    val borderColor = if (selected) XShareBlue else Color.Transparent
    Card(
        colors = CardDefaults.cardColors(containerColor = XShareSurface),
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier.fillMaxWidth().border(2.dp, borderColor, RoundedCornerShape(18.dp)).clickable(onClick = onClick)
    ) {
        Row(modifier = Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(
                when (peer.osType) {
                    2 -> Icons.Default.Computer
                    3 -> Icons.Default.LaptopMac
                    4 -> Icons.Default.PhoneIphone
                    else -> Icons.Default.Smartphone
                },
                contentDescription = null,
                tint = XShareCyan
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(peer.name, fontWeight = FontWeight.SemiBold)
                Text("${peer.transportLabel} • Signal ${peer.signalQuality}%", style = MaterialTheme.typography.labelMedium, color = XShareTextMuted)
            }
            if (selected) {
                Icon(Icons.Default.CheckCircle, contentDescription = "Selected", tint = XShareBlue)
            }
        }
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024) return "%.1f KB".format(kb)
    val mb = kb / 1024.0
    if (mb < 1024) return "%.1f MB".format(mb)
    return "%.2f GB".format(mb / 1024.0)
}
