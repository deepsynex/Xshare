package com.xshare.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.xshare.app.ui.theme.*

enum class XShareTab(val label: String) {
    Connect("Connect"),
    Share("Share"),
    History("History"),
    Settings("Settings")
}

@Composable
fun XShareAppShell(
    state: XShareUiState,
    onRefreshDiscovery: () -> Unit,
    onRegeneratePin: () -> Unit,
    onConnectPeer: (String, String) -> Unit,
    onDisconnectPeer: () -> Unit,
    onConnectManualIp: (String, String) -> Unit,
    onPickFiles: () -> Unit,
    onPickFolder: () -> Unit,
    onClearStaged: () -> Unit,
    onSendNow: () -> Unit,
    onRespondOffer: (Boolean) -> Unit,
    onUpdateDeviceName: (String) -> Unit,
    onToggleDiscoverable: (Boolean) -> Unit,
    onToggleAutoAccept: (Boolean) -> Unit
) {
    var activeTab by remember { mutableStateOf(XShareTab.Connect) }
    var lastConnectedId by remember { mutableStateOf<String?>(null) }
    var pinPromptTitle by remember { mutableStateOf<String?>(null) }
    var pinPromptPeerId by remember { mutableStateOf<String?>(null) }
    var pinPromptManualIp by remember { mutableStateOf<String?>(null) }
    var pinInput by remember { mutableStateOf("") }

    LaunchedEffect(state.connectedPeer?.deviceIdHex) {
        val currentId = state.connectedPeer?.deviceIdHex
        if (currentId != null && currentId != lastConnectedId) {
            activeTab = XShareTab.Share
        }
        lastConnectedId = currentId
    }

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
                                XShareTab.Connect -> Icons.Default.Radar
                                XShareTab.Share -> Icons.AutoMirrored.Filled.Send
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
        Column(modifier = Modifier.fillMaxSize().padding(padding).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ConnectionStatusBanner(
                state = state,
                onDisconnect = onDisconnectPeer,
                onGoToShare = { activeTab = XShareTab.Share }
            )

            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                when (activeTab) {
                    XShareTab.Connect -> ConnectDeviceScreen(
                        state = state,
                        onRefresh = onRefreshDiscovery,
                        onRegeneratePin = onRegeneratePin,
                        onRequestConnectPeer = { idHex, name ->
                            pinPromptTitle = name
                            pinPromptPeerId = idHex
                            pinPromptManualIp = null
                            pinInput = ""
                        },
                        onDisconnectPeer = onDisconnectPeer,
                        onRequestManualIp = { ip ->
                            pinPromptTitle = ip
                            pinPromptPeerId = null
                            pinPromptManualIp = ip
                            pinInput = ""
                        },
                        onGoToShare = { activeTab = XShareTab.Share }
                    )
                    XShareTab.Share -> ShareWorkspaceScreen(
                        state = state,
                        onPickFiles = onPickFiles,
                        onPickFolder = onPickFolder,
                        onClearStaged = onClearStaged,
                        onSendNow = onSendNow,
                        onGoToConnect = { activeTab = XShareTab.Connect }
                    )
                    XShareTab.History -> TransferHistoryScreen(state)
                    XShareTab.Settings -> SettingsScreen(state, onUpdateDeviceName, onToggleDiscoverable, onToggleAutoAccept)
                }
            }
        }
    }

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

    pinPromptTitle?.let { targetName ->
        AlertDialog(
            onDismissRequest = { pinPromptTitle = null },
            containerColor = XShareSurface,
            title = { Text("4-Digit P2P Pair PIN", fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Enter the 4-digit PIN shown on $targetName to authenticate this connection:",
                        color = XShareTextPrimary
                    )
                    OutlinedTextField(
                        value = pinInput,
                        onValueChange = { raw ->
                            pinInput = raw.filter { it.isDigit() }.take(4)
                        },
                        label = { Text("4-Digit PIN") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = pinInput.length == 4,
                    onClick = {
                        val pin = pinInput
                        val pid = pinPromptPeerId
                        val mip = pinPromptManualIp
                        pinPromptTitle = null
                        if (pid != null) onConnectPeer(pid, pin)
                        else if (mip != null) onConnectManualIp(mip, pin)
                    }
                ) {
                    Text("Verify & Connect")
                }
            },
            dismissButton = {
                OutlinedButton(onClick = { pinPromptTitle = null }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun ConnectionStatusBanner(
    state: XShareUiState,
    onDisconnect: () -> Unit,
    onGoToShare: () -> Unit
) {
    val conn = state.connectedPeer
    val bgColor = if (conn != null) Color(0xFF0E2E26) else XShareSurface
    val borderColor = if (conn != null) XShareGreen else XShareSurfaceAlt
    Card(
        colors = CardDefaults.cardColors(containerColor = bgColor),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().border(1.5.dp, borderColor, RoundedCornerShape(16.dp))
    ) {
        Row(
            modifier = Modifier.padding(14.dp).fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                if (conn != null) {
                    Text("● Connected: ${conn.name}", fontWeight = FontWeight.Bold, color = Color(0xFFECFDF5))
                    Text("${conn.transportLabel} • Code ${conn.sasCode}", style = MaterialTheme.typography.labelMedium, color = Color(0xFFA7F3D0))
                } else {
                    Text(
                        if (state.isConnecting) "Connecting..." else "Step 1: Connect a Device",
                        fontWeight = FontWeight.Bold,
                        color = XShareTextPrimary
                    )
                    Text("My IP: ${state.localIp} (Hidden from list)", style = MaterialTheme.typography.labelSmall, color = XShareTextMuted)
                }
            }
            if (conn != null) {
                TextButton(onClick = onGoToShare) { Text("Share") }
                OutlinedButton(onClick = onDisconnect, contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)) {
                    Text("Disconnect", color = XShareRed)
                }
            }
        }
    }
}

@Composable
private fun ConnectDeviceScreen(
    state: XShareUiState,
    onRefresh: () -> Unit,
    onRegeneratePin: () -> Unit,
    onRequestConnectPeer: (String, String) -> Unit,
    onDisconnectPeer: () -> Unit,
    onRequestManualIp: (String) -> Unit,
    onGoToShare: () -> Unit
) {
    var manualIp by remember { mutableStateOf("") }
    Column(verticalArrangement = Arrangement.spacedBy(14.dp), modifier = Modifier.fillMaxSize()) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(XShareAccentGradient)
                .padding(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Your Device: ${state.deviceName}", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = Color.White)
                        Text("IP: ${state.localIp} • BLE: ${if (state.bleAvailable) "Active" else "Off"}", style = MaterialTheme.typography.labelMedium, color = Color.White.copy(alpha = 0.85f))
                    }
                    IconButton(onClick = onRefresh) {
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh", tint = Color.White)
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(Color(0x40000000))
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column {
                        Text("YOUR 4-DIGIT PAIR PIN", style = MaterialTheme.typography.labelSmall, color = Color.White.copy(alpha = 0.78f))
                        Text(state.pairingPin, fontSize = 22.sp, letterSpacing = 4.sp, fontWeight = FontWeight.ExtraBold, color = Color.White)
                    }
                    FilledTonalButton(onClick = onRegeneratePin) {
                        Text("New PIN")
                    }
                }
            }
        }

        state.connectedPeer?.let { conn ->
            Button(
                onClick = onGoToShare,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = XShareGreen)
            ) {
                Text("2. Share Files with ${conn.name} →", color = Color.White, fontWeight = FontWeight.SemiBold)
            }
        }

        Text("Nearby Devices (${state.peers.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)

        if (state.peers.isEmpty()) {
            Card(colors = CardDefaults.cardColors(containerColor = XShareSurface), shape = RoundedCornerShape(16.dp)) {
                Text(
                    "Searching for nearby XShare devices via Bluetooth BLE (works even with Wi-Fi OFF) and local Wi-Fi. Your own device is hidden.",
                    color = XShareTextMuted,
                    modifier = Modifier.padding(14.dp)
                )
            }
        } else {
            LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(state.peers, key = { it.deviceIdHex }) { peer ->
                    val isConnected = state.connectedPeer?.deviceIdHex == peer.deviceIdHex
                    PeerConnectCard(
                        peer = peer,
                        isConnected = isConnected,
                        isBusy = state.isConnecting,
                        onConnect = { onRequestConnectPeer(peer.deviceIdHex, peer.name) },
                        onDisconnect = onDisconnectPeer
                    )
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = manualIp,
                onValueChange = { manualIp = it },
                label = { Text("Connect by IP (e.g. 192.168.1.25)") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            Button(
                onClick = { if (manualIp.isNotBlank()) { onRequestManualIp(manualIp); manualIp = "" } },
                enabled = !state.isConnecting && manualIp.isNotBlank()
            ) {
                Text("Connect")
            }
        }
    }
}

@Composable
private fun ShareWorkspaceScreen(
    state: XShareUiState,
    onPickFiles: () -> Unit,
    onPickFolder: () -> Unit,
    onClearStaged: () -> Unit,
    onSendNow: () -> Unit,
    onGoToConnect: () -> Unit
) {
    val conn = state.connectedPeer
    Column(verticalArrangement = Arrangement.spacedBy(14.dp), modifier = Modifier.fillMaxSize()) {
        if (conn == null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = XShareSurfaceAlt),
                shape = RoundedCornerShape(18.dp)
            ) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("No Device Connected", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text("Connect to one device in Step 1 first so all transfers go over a verified static connection.", color = XShareTextMuted)
                    Button(onClick = onGoToConnect, shape = RoundedCornerShape(12.dp)) {
                        Text("← Go to Connect Device")
                    }
                }
            }
        } else {
            Card(colors = CardDefaults.cardColors(containerColor = XShareSurface), shape = RoundedCornerShape(18.dp)) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Send to ${conn.name}", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(onClick = onPickFiles, modifier = Modifier.weight(1f)) { Text("Pick Files") }
                        OutlinedButton(onClick = onPickFolder, modifier = Modifier.weight(1f)) { Text("Pick Folder") }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Staged items: ${state.stagedPaths.size}", color = XShareCyan)
                        if (state.stagedPaths.isNotEmpty()) {
                            TextButton(onClick = onClearStaged) { Text("Clear") }
                        }
                    }
                    Button(
                        onClick = onSendNow,
                        enabled = state.stagedPaths.isNotEmpty(),
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text("Send ${state.stagedPaths.size} Item(s) to ${conn.name}")
                    }
                }
            }
        }

        val transfersList = state.activeTransfers.values.toList()
        if (transfersList.isNotEmpty()) {
            val totalAllBytes = transfersList.sumOf { it.totalBytes }
            val doneAllBytes = transfersList.sumOf { minOf(it.bytesTransferred, it.totalBytes) }
            val activeSpeed = transfersList.filter { it.state != "Completed" && !it.state.startsWith("Failed") }.sumOf { it.speedBps }
            val allCompleted = transfersList.all { it.state == "Completed" }
            val rawMasterPct = if (totalAllBytes > 0) (doneAllBytes.toFloat() / totalAllBytes).coerceIn(0f, 1f) else 0f
            val masterPct = if (allCompleted) 1f else rawMasterPct.coerceAtMost(0.99f)

            Card(
                colors = CardDefaults.cardColors(containerColor = if (allCompleted) Color(0xFF0E2E26) else XShareSurfaceAlt),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().border(
                    1.5.dp,
                    if (allCompleted) XShareGreen else XShareBlue,
                    RoundedCornerShape(18.dp)
                )
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        if (transfersList.size > 1) "Master Progress (${transfersList.size} transfers at once)" else "Master Progress",
                        fontWeight = FontWeight.Bold,
                        color = Color.White
                    )
                    LinearProgressIndicator(progress = { masterPct }, modifier = Modifier.fillMaxWidth().height(10.dp))
                    Text(
                        when {
                            allCompleted -> "Completed • ${formatBytes(totalAllBytes)} (SHA-256 Verified)"
                            rawMasterPct >= 0.99f && doneAllBytes >= totalAllBytes && totalAllBytes > 0 ->
                                "Verifying SHA-256... (99%)"
                            else ->
                                "${(masterPct * 100).toInt()}% • ${formatBytes(doneAllBytes)} / ${formatBytes(totalAllBytes)} • ${formatBytes(activeSpeed)}/s"
                        },
                        color = if (allCompleted) Color(0xFFA7F3D0) else XShareCyan
                    )
                }
            }
        } else {
            Text("Live Transfers", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        }

        LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(transfersList, key = { "${it.transferIdHex}:${it.peerIdHex}" }) { item ->
                val rawPct = if (item.totalBytes > 0) (item.bytesTransferred.toFloat() / item.totalBytes).coerceIn(0f, 1f) else 0f
                val pct = if (item.state == "Completed") 1f else rawPct.coerceAtMost(0.99f)
                Card(colors = CardDefaults.cardColors(containerColor = XShareSurface), shape = RoundedCornerShape(14.dp)) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(item.fileName, fontWeight = FontWeight.SemiBold)
                        LinearProgressIndicator(progress = { pct }, modifier = Modifier.fillMaxWidth())
                        Text(
                            if (item.state == "Completed") "Completed (${formatBytes(item.totalBytes)})"
                            else "${(pct * 100).toInt()}% • ${formatBytes(item.bytesTransferred)} / ${formatBytes(item.totalBytes)} • ${item.state}",
                            style = MaterialTheme.typography.labelMedium,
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
private fun PeerConnectCard(
    peer: PeerUiModel,
    isConnected: Boolean,
    isBusy: Boolean,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit
) {
    val borderColor = if (isConnected) XShareGreen else Color.Transparent
    Card(
        colors = CardDefaults.cardColors(containerColor = XShareSurface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().border(1.5.dp, borderColor, RoundedCornerShape(16.dp))
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                when (peer.osType) {
                    2 -> Icons.Default.Computer
                    3 -> Icons.Default.LaptopMac
                    4 -> Icons.Default.PhoneIphone
                    else -> Icons.Default.Smartphone
                },
                contentDescription = null,
                tint = if (isConnected) XShareGreen else XShareCyan
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(peer.name, fontWeight = FontWeight.SemiBold)
                Text(
                    if (peer.endpointSummary.isNotEmpty()) "${peer.endpointSummary} • ${peer.transportLabel}" else peer.transportLabel,
                    style = MaterialTheme.typography.labelMedium,
                    color = XShareTextMuted
                )
            }
            if (isConnected) {
                OutlinedButton(onClick = onDisconnect, contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)) {
                    Text("Connected", color = XShareGreen)
                }
            } else {
                Button(
                    onClick = onConnect,
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                ) {
                    Text("Connect")
                }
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
