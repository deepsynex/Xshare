package com.xshare.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.xshare.app.ui.theme.*
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class XShareTab(val label: String) {
    Home("Home"),
    History("History"),
    Files("Files"),
    Profile("Profile")
}

@Composable
fun XShareAppShell(
    state: XShareUiState,
    onRefreshDiscovery: () -> Unit,
    onRefreshFiles: () -> Unit,
    onRegeneratePin: () -> Unit,
    onConnectPeer: (String, String) -> Unit,
    onDisconnectPeer: () -> Unit,
    onConnectManualIp: (String, String) -> Unit,
    onPickFiles: () -> Unit,
    onPickFolder: () -> Unit,
    onClearStaged: () -> Unit,
    onSendNow: () -> Unit,
    onQuickShareFile: (String) -> Unit,
    onRespondOffer: (Boolean) -> Unit,
    onUpdateDeviceName: (String) -> Unit,
    onToggleDiscoverable: (Boolean) -> Unit,
    onToggleAutoAccept: (Boolean) -> Unit
) {
    var activeTab by remember { mutableStateOf(XShareTab.Home) }
    var showSendSheet by remember { mutableStateOf(false) }
    var showReceiveSheet by remember { mutableStateOf(false) }
    var showNotificationsSheet by remember { mutableStateOf(false) }
    var showManualIpDialog by remember { mutableStateOf(false) }
    var manualIpDraft by remember { mutableStateOf("") }

    var pinPromptTitle by remember { mutableStateOf<String?>(null) }
    var pinPromptPeerId by remember { mutableStateOf<String?>(null) }
    var pinPromptManualIp by remember { mutableStateOf<String?>(null) }
    var pinInput by remember { mutableStateOf("") }

    val openPinPromptForPeer: (String, String) -> Unit = { idHex, name ->
        pinPromptTitle = name
        pinPromptPeerId = idHex
        pinPromptManualIp = null
        pinInput = ""
    }

    Scaffold(
        containerColor = XShareBgDeep,
        bottomBar = {
            XShareBottomNavBar(
                activeTab = activeTab,
                onSelectTab = {
                    activeTab = it
                    if (it == XShareTab.Files) onRefreshFiles()
                }
            )
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(XShareScreenBgGradient)
                .padding(padding)
        ) {
            when (activeTab) {
                XShareTab.Home -> HomeDashboardScreen(
                    state = state,
                    onBellClick = {
                        if (state.pendingOffer != null) Unit else showNotificationsSheet = true
                    },
                    onSettingsClick = { activeTab = XShareTab.Profile },
                    onRegeneratePin = onRegeneratePin,
                    onOpenSend = { showSendSheet = true },
                    onOpenReceive = { showReceiveSheet = true },
                    onSeeAllFiles = {
                        onRefreshFiles()
                        activeTab = XShareTab.Files
                    },
                    onQuickShareFile = { path ->
                        if (state.connectedPeer != null) {
                            onQuickShareFile(path)
                        } else {
                            onQuickShareFile(path)
                            showSendSheet = true
                        }
                    },
                    onRefreshDiscovery = onRefreshDiscovery,
                    onPeerTap = { peer ->
                        if (state.connectedPeer?.deviceIdHex == peer.deviceIdHex) {
                            showSendSheet = true
                        } else {
                            openPinPromptForPeer(peer.deviceIdHex, peer.name)
                        }
                    },
                    onDisconnectPeer = onDisconnectPeer,
                    onOpenManualIp = { showManualIpDialog = true }
                )

                XShareTab.History -> TransferHistoryScreen(state = state)

                XShareTab.Files -> FilesBrowserScreen(
                    state = state,
                    onPickFiles = onPickFiles,
                    onPickFolder = onPickFolder,
                    onClearStaged = onClearStaged,
                    onSendNow = {
                        if (state.connectedPeer != null) {
                            onSendNow()
                        } else {
                            showSendSheet = true
                        }
                    },
                    onRefreshFiles = onRefreshFiles,
                    onQuickShareFile = { path ->
                        onQuickShareFile(path)
                        if (state.connectedPeer == null) showSendSheet = true
                    }
                )

                XShareTab.Profile -> ProfileSettingsScreen(
                    state = state,
                    onRegeneratePin = onRegeneratePin,
                    onDisconnectPeer = onDisconnectPeer,
                    onOpenManualIp = { showManualIpDialog = true },
                    onUpdateDeviceName = onUpdateDeviceName,
                    onToggleDiscoverable = onToggleDiscoverable,
                    onToggleAutoAccept = onToggleAutoAccept
                )
            }
        }
    }

    if (showSendSheet) {
        SendFilesModal(
            state = state,
            onDismiss = { showSendSheet = false },
            onPickFiles = onPickFiles,
            onPickFolder = onPickFolder,
            onClearStaged = onClearStaged,
            onSendNow = {
                onSendNow()
                showSendSheet = false
            },
            onConnectPeer = { peer ->
                showSendSheet = false
                openPinPromptForPeer(peer.deviceIdHex, peer.name)
            },
            onRefreshDiscovery = onRefreshDiscovery
        )
    }

    if (showReceiveSheet) {
        ReceiveModeModal(
            state = state,
            onRegeneratePin = onRegeneratePin,
            onToggleDiscoverable = onToggleDiscoverable,
            onDismiss = { showReceiveSheet = false }
        )
    }

    if (showNotificationsSheet) {
        AlertDialog(
            onDismissRequest = { showNotificationsSheet = false },
            containerColor = XShareSurface,
            title = { Text("Activity & Connection", fontWeight = FontWeight.Bold, color = XShareTextPrimary) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(state.statusBanner, color = XShareCyan)
                    Text("IP: ${state.localIp}", style = MaterialTheme.typography.bodySmall, color = XShareTextMuted)
                    Text(
                        "BLE Offline P2P: ${if (state.bleAvailable) "Active" else "Off"} • Active Transfers: ${state.activeTransfers.size}",
                        style = MaterialTheme.typography.bodySmall,
                        color = XShareTextMuted
                    )
                }
            },
            confirmButton = {
                Button(onClick = { showNotificationsSheet = false }) { Text("Done") }
            }
        )
    }

    if (showManualIpDialog) {
        AlertDialog(
            onDismissRequest = { showManualIpDialog = false },
            containerColor = XShareSurface,
            title = { Text("Connect Directly by IP", fontWeight = FontWeight.Bold, color = XShareTextPrimary) },
            text = {
                OutlinedTextField(
                    value = manualIpDraft,
                    onValueChange = { manualIpDraft = it },
                    label = { Text("Peer IP (e.g. 192.168.1.25)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                Button(
                    enabled = manualIpDraft.isNotBlank(),
                    onClick = {
                        val ip = manualIpDraft.trim()
                        manualIpDraft = ""
                        showManualIpDialog = false
                        pinPromptTitle = ip
                        pinPromptPeerId = null
                        pinPromptManualIp = ip
                        pinInput = ""
                    }
                ) { Text("Next: Enter PIN") }
            },
            dismissButton = {
                OutlinedButton(onClick = { showManualIpDialog = false }) { Text("Cancel") }
            }
        )
    }

    state.pendingOffer?.let { offer ->
        AlertDialog(
            onDismissRequest = { onRespondOffer(false) },
            containerColor = XShareSurface,
            title = { Text("Incoming XShare Transfer", fontWeight = FontWeight.Bold, color = XShareTextPrimary) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("From: ${offer.senderName}", color = XShareTextPrimary, fontWeight = FontWeight.SemiBold)
                    Text("ID: ${offer.senderDeviceIdHex.take(12)}...", color = XShareTextMuted, fontSize = 12.sp)
                    Text("${offer.totalFiles} file(s) • ${formatBytes(offer.totalBytes)}", color = XShareCyan)
                    offer.fileNames.take(5).forEach { name ->
                        Text("• $name", color = XShareTextMuted, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = { onRespondOffer(true) },
                    colors = ButtonDefaults.buttonColors(containerColor = XShareGreen)
                ) { Text("Accept") }
            },
            dismissButton = {
                OutlinedButton(onClick = { onRespondOffer(false) }) { Text("Reject", color = XShareRed) }
            }
        )
    }

    pinPromptTitle?.let { targetName ->
        AlertDialog(
            onDismissRequest = { pinPromptTitle = null },
            containerColor = XShareSurface,
            title = { Text("4-Digit P2P Pair PIN", fontWeight = FontWeight.Bold, color = XShareTextPrimary) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Enter the 4-digit PIN displayed on $targetName to authenticate:",
                        color = XShareTextMuted
                    )
                    OutlinedTextField(
                        value = pinInput,
                        onValueChange = { raw -> pinInput = raw.filter { it.isDigit() }.take(4) },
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
private fun HomeDashboardScreen(
    state: XShareUiState,
    onBellClick: () -> Unit,
    onSettingsClick: () -> Unit,
    onRegeneratePin: () -> Unit,
    onOpenSend: () -> Unit,
    onOpenReceive: () -> Unit,
    onSeeAllFiles: () -> Unit,
    onQuickShareFile: (String) -> Unit,
    onRefreshDiscovery: () -> Unit,
    onPeerTap: (PeerUiModel) -> Unit,
    onDisconnectPeer: () -> Unit,
    onOpenManualIp: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        // 1. Top Header Bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            XShareLogoMark(modifier = Modifier.size(38.dp))
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "xShare",
                    fontSize = 23.sp,
                    fontWeight = FontWeight.ExtraBold,
                    color = Color.White,
                    letterSpacing = (-0.5).sp
                )
                Text(
                    text = "Share • Connect • Transfer",
                    fontSize = 11.5.sp,
                    color = XShareTextMuted
                )
            }

            Box {
                IconButton(onClick = onBellClick) {
                    Icon(
                        Icons.Default.NotificationsNone,
                        contentDescription = "Notifications",
                        tint = Color.White,
                        modifier = Modifier.size(25.dp)
                    )
                }
                if (state.pendingOffer != null || state.activeTransfers.isNotEmpty()) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.TopEnd)
                            .padding(top = 10.dp, end = 10.dp)
                            .size(9.dp)
                            .clip(CircleShape)
                            .background(XShareRed)
                    )
                }
            }
            IconButton(onClick = onSettingsClick) {
                Icon(
                    Icons.Default.Settings,
                    contentDescription = "Settings",
                    tint = Color.White,
                    modifier = Modifier.size(24.dp)
                )
            }
        }

        // 2. Hero Section ("Share Files Across Devices" + Glowing Graphic)
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier.weight(1.08f),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Share Files\nAcross Devices",
                    fontSize = 26.sp,
                    lineHeight = 31.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.White
                )
                Text(
                    text = "Fast. Secure. Anywhere.",
                    fontSize = 13.sp,
                    color = XShareTextMuted
                )
                // Compact PIN / Connected pill
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(12.dp))
                        .background(XShareSurface)
                        .border(1.dp, XShareBorder, RoundedCornerShape(12.dp))
                        .clickable(onClick = onRegeneratePin)
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text("PIN", fontSize = 11.sp, color = XShareTextMuted, fontWeight = FontWeight.SemiBold)
                    Text(
                        state.pairingPin,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.ExtraBold,
                        color = XShareCyan,
                        letterSpacing = 1.8.sp
                    )
                    Icon(
                        Icons.Default.Refresh,
                        contentDescription = "Regenerate PIN",
                        tint = XShareCyan,
                        modifier = Modifier.size(14.dp)
                    )
                }
            }

            HeroDeviceIllustration(
                modifier = Modifier
                    .weight(0.95f)
                    .height(145.dp)
            )
        }

        // Connected Status Strip (when actively paired to a peer)
        state.connectedPeer?.let { conn ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(Color(0xFF0C2A24))
                    .border(1.dp, XShareGreen.copy(alpha = 0.65f), RoundedCornerShape(16.dp))
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(modifier = Modifier.size(9.dp).clip(CircleShape).background(XShareGreen))
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        "Connected: ${conn.name}",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        "${conn.transportLabel} • Code ${conn.sasCode}",
                        fontSize = 11.sp,
                        color = Color(0xFF86EFAC)
                    )
                }
                TextButton(onClick = onDisconnectPeer, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)) {
                    Text("Disconnect", color = XShareRed, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // 3. Two Gradient Action Cards: Send Files | Receive Files
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            HeroActionGradientCard(
                modifier = Modifier.weight(1f),
                title = "Send Files",
                subtitle = "Share to nearby devices",
                icon = Icons.AutoMirrored.Filled.Send,
                brush = XShareAccentGradient,
                onClick = onOpenSend
            )
            HeroActionGradientCard(
                modifier = Modifier.weight(1f),
                title = "Receive Files",
                subtitle = "Get files from others",
                icon = Icons.Default.Download,
                brush = XShareReceiveGradient,
                onClick = onOpenReceive
            )
        }

        // Unified Master Progress Card (visible while transferring multiple files)
        if (state.activeTransfers.isNotEmpty()) {
            MasterProgressCard(state = state)
        }

        // 4. Recent Files Section
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text("Recent Files", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Color.White)
                Row(
                    modifier = Modifier.clickable(onClick = onSeeAllFiles),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("See All", fontSize = 13.5.sp, color = XShareBlue, fontWeight = FontWeight.Medium)
                    Icon(
                        Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = null,
                        tint = XShareBlue,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }

            Card(
                colors = CardDefaults.cardColors(containerColor = XShareSurface),
                shape = RoundedCornerShape(20.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, XShareBorder, RoundedCornerShape(20.dp))
            ) {
                if (state.recentFiles.isEmpty()) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text("No recent files yet", color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                        Text(
                            "Files you receive or stage appear here for quick 1-tap sharing.",
                            color = XShareTextMuted,
                            fontSize = 12.sp
                        )
                    }
                } else {
                    Column(modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
                        val items = state.recentFiles.take(4)
                        items.forEachIndexed { index, file ->
                            RecentFileRow(
                                file = file,
                                onShare = { onQuickShareFile(file.path) }
                            )
                            if (index < items.lastIndex) {
                                HorizontalDivider(
                                    color = XShareBorder.copy(alpha = 0.55f),
                                    modifier = Modifier.padding(horizontal = 16.dp)
                                )
                            }
                        }
                    }
                }
            }
        }

        // 5. Nearby Devices Strip
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Nearby Devices", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = Color.White)
                Spacer(Modifier.width(10.dp))
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(if (state.peers.isNotEmpty() || state.bleAvailable) XShareGreen else XShareOrange)
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = if (state.peers.isEmpty()) "Scanning BLE & Wi-Fi" else "${state.peers.size} device(s) found",
                    fontSize = 12.5.sp,
                    color = XShareTextMuted,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = onOpenManualIp, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)) {
                    Text("+ IP", color = XShareCyan, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
                IconButton(onClick = onRefreshDiscovery, modifier = Modifier.size(32.dp)) {
                    Icon(Icons.Default.Refresh, contentDescription = "Refresh Devices", tint = XShareBlue)
                }
            }

            if (state.peers.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .background(XShareSurface)
                        .border(1.dp, XShareBorder, RoundedCornerShape(16.dp))
                        .padding(14.dp)
                ) {
                    Text(
                        text = if (state.bleAvailable)
                            "Scanning Bluetooth BLE (works even with Wi-Fi OFF) and Wi-Fi for other XShare devices. Your device is excluded."
                        else
                            "Turn on Bluetooth or Wi-Fi to discover nearby devices (or tap + IP).",
                        color = XShareTextMuted,
                        fontSize = 12.5.sp
                    )
                }
            } else {
                LazyRow(
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    contentPadding = PaddingValues(vertical = 2.dp)
                ) {
                    items(state.peers, key = { it.deviceIdHex }) { peer ->
                        NearbyDeviceCompactCard(
                            peer = peer,
                            isConnected = state.connectedPeer?.deviceIdHex == peer.deviceIdHex,
                            isBusy = state.isConnecting,
                            onClick = { onPeerTap(peer) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun HeroActionGradientCard(
    modifier: Modifier,
    title: String,
    subtitle: String,
    icon: ImageVector,
    brush: Brush,
    onClick: () -> Unit
) {
    Box(
        modifier = modifier
            .height(114.dp)
            .clip(RoundedCornerShape(22.dp))
            .background(brush)
            .clickable(onClick = onClick)
            .padding(15.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Icon(icon, contentDescription = title, tint = Color.White, modifier = Modifier.size(28.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Bottom
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(title, fontSize = 16.sp, fontWeight = FontWeight.Bold, color = Color.White, maxLines = 1)
                    Text(
                        subtitle,
                        fontSize = 11.sp,
                        color = Color.White.copy(alpha = 0.85f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Box(
                    modifier = Modifier
                        .size(28.dp)
                        .clip(CircleShape)
                        .background(Color.White.copy(alpha = 0.22f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun RecentFileRow(
    file: LocalFileUiModel,
    onShare: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onShare)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        FileTypeBadge(fileName = file.name)
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                file.name,
                color = Color.White,
                fontWeight = FontWeight.SemiBold,
                fontSize = 14.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                "${formatBytes(file.sizeBytes)} • ${formatShortDate(file.modifiedMs)}",
                color = XShareTextMuted,
                fontSize = 12.sp,
                maxLines = 1
            )
        }
        IconButton(
            onClick = onShare,
            modifier = Modifier
                .size(36.dp)
                .clip(CircleShape)
                .background(XShareSurfaceAlt)
        ) {
            Icon(
                Icons.Default.Share,
                contentDescription = "Share file",
                tint = XShareTextMuted,
                modifier = Modifier.size(18.dp)
            )
        }
    }
}

@Composable
private fun FileTypeBadge(fileName: String) {
    val ext = fileName.substringAfterLast('.', "").lowercase()
    val (bg, label, icon) = when (ext) {
        "pdf" -> Triple(Color(0xFFEF4444), "PDF", null)
        "xls", "xlsx", "csv" -> Triple(Color(0xFF16A34A), "X", null)
        "jpg", "jpeg", "png", "webp", "heic" -> Triple(Color(0xFF0EA5E9), null, Icons.Default.Image)
        "mp4", "mov", "mkv", "avi" -> Triple(Color(0xFF8B5CF6), null, Icons.Default.PlayArrow)
        "mp3", "wav", "m4a", "flac" -> Triple(Color(0xFFF59E0B), null, Icons.Default.MusicNote)
        else -> Triple(Color(0xFF3B82F6), null, Icons.Default.Description)
    }
    Box(
        modifier = Modifier
            .size(44.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(bg),
        contentAlignment = Alignment.Center
    ) {
        if (label != null) {
            Text(label, color = Color.White, fontWeight = FontWeight.ExtraBold, fontSize = if (label.length > 1) 12.sp else 18.sp)
        } else if (icon != null) {
            Icon(icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(22.dp))
        }
    }
}

@Composable
private fun NearbyDeviceCompactCard(
    peer: PeerUiModel,
    isConnected: Boolean,
    isBusy: Boolean,
    onClick: () -> Unit
) {
    val borderColor = if (isConnected) XShareGreen else XShareBorder
    Row(
        modifier = Modifier
            .width(198.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(XShareSurface)
            .border(1.2.dp, borderColor, RoundedCornerShape(16.dp))
            .clickable(enabled = !isBusy, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(modifier = Modifier.size(36.dp), contentAlignment = Alignment.Center) {
            Icon(
                imageVector = when (peer.osType) {
                    2 -> Icons.Default.Computer
                    3 -> Icons.Default.LaptopMac
                    4 -> Icons.Default.PhoneIphone
                    else -> Icons.Default.Smartphone
                },
                contentDescription = null,
                tint = if (isConnected) XShareGreen else XShareBlue,
                modifier = Modifier.size(28.dp)
            )
            Box(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .size(9.dp)
                    .clip(CircleShape)
                    .background(XShareGreen)
                    .border(1.5.dp, XShareSurface, CircleShape)
            )
        }
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                peer.name,
                color = Color.White,
                fontWeight = FontWeight.SemiBold,
                fontSize = 13.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                when {
                    isConnected -> "Connected • Send"
                    peer.endpointSummary.startsWith("BLE") -> "Offline BLE • PIN"
                    else -> "Tap to connect"
                },
                color = if (isConnected) XShareGreen else XShareTextMuted,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Icon(
            Icons.AutoMirrored.Filled.KeyboardArrowRight,
            contentDescription = null,
            tint = XShareTextMuted,
            modifier = Modifier.size(18.dp)
        )
    }
}

@Composable
private fun MasterProgressCard(state: XShareUiState) {
    val list = state.activeTransfers.values.toList()
    if (list.isEmpty()) return
    val totalAll = list.sumOf { it.totalBytes }
    val doneAll = list.sumOf { minOf(it.bytesTransferred, it.totalBytes) }
    val speedAll = list.filter { it.state != "Completed" && !it.state.startsWith("Failed") }.sumOf { it.speedBps }
    val allDone = list.all { it.state == "Completed" }
    val rawPct = if (totalAll > 0) (doneAll.toFloat() / totalAll).coerceIn(0f, 1f) else 0f
    val shownPct = if (allDone) 1f else rawPct.coerceAtMost(0.99f)

    Card(
        colors = CardDefaults.cardColors(containerColor = if (allDone) Color(0xFF0C2A24) else XShareSurfaceAlt),
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, if (allDone) XShareGreen else XShareBlue, RoundedCornerShape(18.dp))
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                if (list.size > 1) "Master Progress (${list.size} transfers at once)" else "Master Progress • ${list.first().fileName}",
                fontWeight = FontWeight.Bold,
                color = Color.White,
                fontSize = 14.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            LinearProgressIndicator(
                progress = { shownPct },
                modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp)),
                color = if (allDone) XShareGreen else XShareBlue,
                trackColor = XShareBg
            )
            Text(
                when {
                    allDone -> "Completed • ${formatBytes(totalAll)} (SHA-256 Verified)"
                    rawPct >= 0.99f && doneAll >= totalAll && totalAll > 0 -> "Verifying SHA-256... (99%)"
                    else -> "${(shownPct * 100).toInt()}% • ${formatBytes(doneAll)} / ${formatBytes(totalAll)} • ${formatBytes(speedAll)}/s"
                },
                color = if (allDone) Color(0xFF86EFAC) else XShareCyan,
                fontSize = 12.sp
            )
        }
    }
}

@Composable
private fun SendFilesModal(
    state: XShareUiState,
    onDismiss: () -> Unit,
    onPickFiles: () -> Unit,
    onPickFolder: () -> Unit,
    onClearStaged: () -> Unit,
    onSendNow: () -> Unit,
    onConnectPeer: (PeerUiModel) -> Unit,
    onRefreshDiscovery: () -> Unit
) {
    Dialog(onDismissRequest = onDismiss) {
        Card(
            colors = CardDefaults.cardColors(containerColor = XShareSurface),
            shape = RoundedCornerShape(22.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, XShareBorder, RoundedCornerShape(22.dp))
        ) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Send Files", fontSize = 19.sp, fontWeight = FontWeight.Bold, color = Color.White)
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = XShareTextMuted)
                    }
                }

                if (state.connectedPeer == null) {
                    Text(
                        "Tap a nearby device below to verify its 4-digit PIN first:",
                        color = XShareTextMuted,
                        fontSize = 12.5.sp
                    )
                    if (state.peers.isEmpty()) {
                        OutlinedButton(onClick = onRefreshDiscovery, modifier = Modifier.fillMaxWidth()) {
                            Icon(Icons.Default.Refresh, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("Scan Nearby Devices")
                        }
                    } else {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            state.peers.take(3).forEach { peer ->
                                NearbyDeviceCompactCard(
                                    peer = peer,
                                    isConnected = false,
                                    isBusy = state.isConnecting,
                                    onClick = { onConnectPeer(peer) }
                                )
                            }
                        }
                    }
                } else {
                    Text(
                        "Connected to ${state.connectedPeer.name} (${state.connectedPeer.transportLabel})",
                        color = XShareGreen,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(onClick = onPickFiles, modifier = Modifier.weight(1f)) { Text("Pick Files") }
                    OutlinedButton(onClick = onPickFolder, modifier = Modifier.weight(1f)) { Text("Pick Folder") }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Staged items: ${state.stagedPaths.size}", color = XShareCyan, fontSize = 13.sp)
                    if (state.stagedPaths.isNotEmpty()) {
                        TextButton(onClick = onClearStaged) { Text("Clear") }
                    }
                }

                Button(
                    onClick = onSendNow,
                    enabled = state.connectedPeer != null && state.stagedPaths.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text(
                        if (state.connectedPeer == null) "Connect Device Above First"
                        else "Send ${state.stagedPaths.size} Item(s) Now"
                    )
                }
            }
        }
    }
}

@Composable
private fun ReceiveModeModal(
    state: XShareUiState,
    onRegeneratePin: () -> Unit,
    onToggleDiscoverable: (Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    Dialog(onDismissRequest = onDismiss) {
        Card(
            colors = CardDefaults.cardColors(containerColor = XShareSurface),
            shape = RoundedCornerShape(22.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, XShareBorder, RoundedCornerShape(22.dp))
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Receive Files", fontSize = 19.sp, fontWeight = FontWeight.Bold, color = Color.White)
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = XShareTextMuted)
                    }
                }
                Text(
                    "Ask the sender to select '${state.deviceName}' and enter your 4-digit Pair PIN:",
                    color = XShareTextMuted,
                    fontSize = 13.sp
                )
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .background(XShareSurfaceAlt)
                        .border(1.dp, XSharePurple.copy(alpha = 0.6f), RoundedCornerShape(16.dp))
                        .padding(vertical = 14.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        state.pairingPin,
                        fontSize = 34.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 8.sp,
                        color = Color.White
                    )
                }
                Text(
                    "IP: ${state.localIp} • BLE: ${if (state.bleAvailable) "Ready (Offline P2P)" else "Off"}",
                    color = XShareCyan,
                    fontSize = 12.sp
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Discoverable", color = Color.White, fontWeight = FontWeight.Medium)
                    Switch(checked = state.discoverable, onCheckedChange = onToggleDiscoverable)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(onClick = onRegeneratePin, modifier = Modifier.weight(1f)) {
                        Text("New PIN")
                    }
                    Button(onClick = onDismiss, modifier = Modifier.weight(1f)) {
                        Text("Ready")
                    }
                }
            }
        }
    }
}

@Composable
private fun FilesBrowserScreen(
    state: XShareUiState,
    onPickFiles: () -> Unit,
    onPickFolder: () -> Unit,
    onClearStaged: () -> Unit,
    onSendNow: () -> Unit,
    onRefreshFiles: () -> Unit,
    onQuickShareFile: (String) -> Unit
) {
    Column(
        modifier = Modifier.fillMaxSize().padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Files", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = Color.White)
            IconButton(onClick = onRefreshFiles) {
                Icon(Icons.Default.Refresh, contentDescription = "Refresh Files", tint = XShareBlue)
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = XShareSurface),
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().border(1.dp, XShareBorder, RoundedCornerShape(18.dp))
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(onClick = onPickFiles, modifier = Modifier.weight(1f)) { Text("Pick Files") }
                    OutlinedButton(onClick = onPickFolder, modifier = Modifier.weight(1f)) { Text("Pick Folder") }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Queued to send: ${state.stagedPaths.size}", color = XShareCyan, fontSize = 13.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (state.stagedPaths.isNotEmpty()) {
                            TextButton(onClick = onClearStaged) { Text("Clear") }
                            Button(onClick = onSendNow) {
                                Text(if (state.connectedPeer != null) "Send" else "Pick Peer")
                            }
                        }
                    }
                }
            }
        }

        if (state.activeTransfers.isNotEmpty()) {
            MasterProgressCard(state = state)
        }

        Text("Downloads/XShare (${state.recentFiles.size})", color = XShareTextMuted, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)

        if (state.recentFiles.isEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = XShareSurface),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, XShareBorder, RoundedCornerShape(18.dp))
            ) {
                Text("No received files yet.", color = XShareTextMuted, modifier = Modifier.padding(18.dp))
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(20.dp))
                    .background(XShareSurface)
                    .border(1.dp, XShareBorder, RoundedCornerShape(20.dp))
            ) {
                items(state.recentFiles, key = { it.path }) { f ->
                    RecentFileRow(file = f, onShare = { onQuickShareFile(f.path) })
                    HorizontalDivider(color = XShareBorder.copy(alpha = 0.5f), modifier = Modifier.padding(horizontal = 14.dp))
                }
            }
        }
    }
}

@Composable
private fun TransferHistoryScreen(state: XShareUiState) {
    Column(
        modifier = Modifier.fillMaxSize().padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Transfer History", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = Color.White)
        if (state.history.isEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = XShareSurface),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, XShareBorder, RoundedCornerShape(18.dp))
            ) {
                Text("No transfers recorded yet.", color = XShareTextMuted, modifier = Modifier.padding(18.dp))
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.weight(1f)) {
                items(state.history) { h ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = XShareSurface),
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth().border(1.dp, XShareBorder, RoundedCornerShape(16.dp))
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("${h.direction} • ${h.peerName}", fontWeight = FontWeight.SemiBold, color = Color.White)
                            Text("${h.fileCount} item(s) • ${h.status}", color = XShareTextMuted, fontSize = 12.5.sp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ProfileSettingsScreen(
    state: XShareUiState,
    onRegeneratePin: () -> Unit,
    onDisconnectPeer: () -> Unit,
    onOpenManualIp: () -> Unit,
    onUpdateDeviceName: (String) -> Unit,
    onToggleDiscoverable: (Boolean) -> Unit,
    onToggleAutoAccept: (Boolean) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text("Profile & Settings", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = Color.White)

        Card(
            colors = CardDefaults.cardColors(containerColor = XShareSurface),
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().border(1.dp, XShareBorder, RoundedCornerShape(18.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = state.deviceName,
                    onValueChange = onUpdateDeviceName,
                    label = { Text("Device Name") },
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text("4-Digit P2P Pair PIN", color = Color.White, fontWeight = FontWeight.SemiBold)
                        Text(state.pairingPin, color = XShareCyan, fontSize = 20.sp, fontWeight = FontWeight.ExtraBold, letterSpacing = 3.sp)
                    }
                    OutlinedButton(onClick = onRegeneratePin) { Text("New PIN") }
                }
                Text("IP Address: ${state.localIp}", color = XShareTextMuted, fontSize = 12.5.sp)
                Text("BLE Offline P2P: ${if (state.bleAvailable) "Active" else "Off"}", color = XShareTextMuted, fontSize = 12.5.sp)
                Text("Device ID: ${state.myDeviceIdHex}", color = XShareTextMuted, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = XShareSurface),
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().border(1.dp, XShareBorder, RoundedCornerShape(18.dp))
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Discoverable to Nearby Devices", color = Color.White)
                    Switch(checked = state.discoverable, onCheckedChange = onToggleDiscoverable)
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Auto-Accept Trusted Devices", color = Color.White)
                        Text("Requires explicit confirmation by default", fontSize = 11.sp, color = XShareTextMuted)
                    }
                    Switch(checked = state.autoAcceptTrusted, onCheckedChange = onToggleAutoAccept)
                }
                OutlinedButton(onClick = onOpenManualIp, modifier = Modifier.fillMaxWidth()) {
                    Text("Connect Manually by IP (4-Digit PIN)")
                }
                if (state.connectedPeer != null) {
                    Button(
                        onClick = onDisconnectPeer,
                        colors = ButtonDefaults.buttonColors(containerColor = XShareRed),
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Disconnect Active Peer") }
                }
            }
        }
    }
}

@Composable
private fun XShareBottomNavBar(
    activeTab: XShareTab,
    onSelectTab: (XShareTab) -> Unit
) {
    Surface(
        color = Color(0xFF0A1228),
        tonalElevation = 8.dp,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, XShareBorder.copy(alpha = 0.55f), RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp))
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 8.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceEvenly
        ) {
            XShareTab.entries.forEach { tab ->
                val selected = activeTab == tab
                val tint = if (selected) XShareBlue else XShareTextMuted
                val icon = when (tab) {
                    XShareTab.Home -> Icons.Default.Home
                    XShareTab.History -> Icons.Default.History
                    XShareTab.Files -> Icons.Default.Folder
                    XShareTab.Profile -> Icons.Default.Person
                }
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(12.dp))
                        .clickable { onSelectTab(tab) }
                        .padding(vertical = 4.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Icon(icon, contentDescription = tab.label, tint = tint, modifier = Modifier.size(22.dp))
                    Text(
                        tab.label,
                        fontSize = 11.5.sp,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                        color = tint
                    )
                    Box(
                        modifier = Modifier
                            .width(42.dp)
                            .height(2.5.dp)
                            .clip(RoundedCornerShape(2.dp))
                            .background(if (selected) XShareBlue else Color.Transparent)
                    )
                }
            }
        }
    }
}

@Composable
private fun XShareLogoMark(modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val strokeW = w * 0.19f
        // Stylized gradient X with signal arcs
        drawLine(
            brush = Brush.linearGradient(listOf(Color(0xFF00D2FF), Color(0xFF2563EB))),
            start = Offset(w * 0.16f, h * 0.22f),
            end = Offset(w * 0.78f, h * 0.84f),
            strokeWidth = strokeW,
            cap = StrokeCap.Round
        )
        drawLine(
            brush = Brush.linearGradient(listOf(Color(0xFF60A5FA), Color(0xFF1D4ED8))),
            start = Offset(w * 0.78f, h * 0.22f),
            end = Offset(w * 0.16f, h * 0.84f),
            strokeWidth = strokeW,
            cap = StrokeCap.Round
        )
        drawArc(
            color = Color(0xFF22D3EE),
            startAngle = -65f,
            sweepAngle = 55f,
            useCenter = false,
            topLeft = Offset(w * 0.56f, h * 0.04f),
            size = Size(w * 0.36f, h * 0.36f),
            style = Stroke(width = w * 0.07f, cap = StrokeCap.Round)
        )
        drawArc(
            color = Color(0xFF38BDF8),
            startAngle = -65f,
            sweepAngle = 55f,
            useCenter = false,
            topLeft = Offset(w * 0.48f, h * 0.0f),
            size = Size(w * 0.50f, h * 0.50f),
            style = Stroke(width = w * 0.06f, cap = StrokeCap.Round)
        )
    }
}

@Composable
private fun HeroDeviceIllustration(modifier: Modifier = Modifier) {
    Box(modifier = modifier) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height

            // Soft blue radial glow
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(Color(0x551D6BFF), Color.Transparent),
                    center = Offset(w * 0.55f, h * 0.55f),
                    radius = w * 0.58f
                ),
                radius = w * 0.58f,
                center = Offset(w * 0.55f, h * 0.55f)
            )

            // Glowing wave ribbon beneath devices
            val wave1 = Path().apply {
                moveTo(0f, h * 0.85f)
                cubicTo(w * 0.25f, h * 0.72f, w * 0.65f, h * 0.96f, w, h * 0.78f)
            }
            drawPath(wave1, color = Color(0x8838BDF8), style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round))
            val wave2 = Path().apply {
                moveTo(w * 0.05f, h * 0.92f)
                cubicTo(w * 0.35f, h * 0.80f, w * 0.70f, h * 1.0f, w, h * 0.86f)
            }
            drawPath(wave2, color = Color(0x552563EB), style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round))

            // Orbital dotted arc for floating file icons
            val arcPath = Path().apply {
                moveTo(w * 0.14f, h * 0.36f)
                cubicTo(w * 0.32f, h * 0.04f, w * 0.74f, h * 0.02f, w * 0.94f, h * 0.34f)
            }
            drawPath(arcPath, color = Color(0x4438BDF8), style = Stroke(width = 1.5.dp.toPx()))

            // Tilted smartphone on left
            rotate(degrees = -12f, pivot = Offset(w * 0.26f, h * 0.58f)) {
                drawRoundRect(
                    color = Color(0xFF0A142D),
                    topLeft = Offset(w * 0.13f, h * 0.34f),
                    size = Size(w * 0.26f, h * 0.46f),
                    cornerRadius = CornerRadius(10.dp.toPx(), 10.dp.toPx())
                )
                drawRoundRect(
                    color = Color(0xFF38BDF8),
                    topLeft = Offset(w * 0.13f, h * 0.34f),
                    size = Size(w * 0.26f, h * 0.46f),
                    cornerRadius = CornerRadius(10.dp.toPx(), 10.dp.toPx()),
                    style = Stroke(width = 1.6.dp.toPx())
                )
                // Mini X on phone screen
                drawLine(
                    color = Color(0xFF22D3EE),
                    start = Offset(w * 0.21f, h * 0.51f),
                    end = Offset(w * 0.31f, h * 0.63f),
                    strokeWidth = 3.dp.toPx(),
                    cap = StrokeCap.Round
                )
                drawLine(
                    color = Color(0xFF3B82F6),
                    start = Offset(w * 0.31f, h * 0.51f),
                    end = Offset(w * 0.21f, h * 0.63f),
                    strokeWidth = 3.dp.toPx(),
                    cap = StrokeCap.Round
                )
            }

            // Central Wi-Fi icon between devices
            for (i in 0..2) {
                val inset = (2 - i) * w * 0.04f
                drawArc(
                    color = Color.White,
                    startAngle = -135f,
                    sweepAngle = 90f,
                    useCenter = false,
                    topLeft = Offset(w * 0.40f - inset, h * 0.42f - inset),
                    size = Size(w * 0.16f + inset * 2, w * 0.16f + inset * 2),
                    style = Stroke(width = 2.4.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                )
            }
            drawCircle(color = Color.White, radius = 2.5.dp.toPx(), center = Offset(w * 0.48f, h * 0.55f))

            // Open Laptop on right
            drawRoundRect(
                color = Color(0xFF0A142D),
                topLeft = Offset(w * 0.55f, h * 0.40f),
                size = Size(w * 0.38f, h * 0.35f),
                cornerRadius = CornerRadius(7.dp.toPx(), 7.dp.toPx())
            )
            drawRoundRect(
                color = Color(0xFF38BDF8),
                topLeft = Offset(w * 0.55f, h * 0.40f),
                size = Size(w * 0.38f, h * 0.35f),
                cornerRadius = CornerRadius(7.dp.toPx(), 7.dp.toPx()),
                style = Stroke(width = 1.6.dp.toPx())
            )
            // Laptop base
            drawRoundRect(
                color = Color(0xFF38BDF8),
                topLeft = Offset(w * 0.48f, h * 0.76f),
                size = Size(w * 0.48f, h * 0.045f),
                cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx())
            )
            // Mini X on laptop screen
            drawLine(
                color = Color(0xFF22D3EE),
                start = Offset(w * 0.69f, h * 0.51f),
                end = Offset(w * 0.79f, h * 0.63f),
                strokeWidth = 3.dp.toPx(),
                cap = StrokeCap.Round
            )
            drawLine(
                color = Color(0xFF3B82F6),
                start = Offset(w * 0.79f, h * 0.51f),
                end = Offset(w * 0.69f, h * 0.63f),
                strokeWidth = 3.dp.toPx(),
                cap = StrokeCap.Round
            )
        }

        // 4 floating file-type tiles matching mockup arc
        FloatingMiniBadge(
            color = Color(0xFF0EA5E9),
            icon = Icons.Default.Image,
            modifier = Modifier.offset(x = 22.dp, y = 10.dp)
        )
        FloatingMiniBadge(
            color = Color(0xFF8B5CF6),
            icon = Icons.Default.PlayArrow,
            modifier = Modifier.offset(x = 64.dp, y = 2.dp)
        )
        FloatingMiniBadge(
            color = Color(0xFF22C55E),
            icon = Icons.Default.Description,
            modifier = Modifier.offset(x = 104.dp, y = 8.dp)
        )
        FloatingMiniBadge(
            color = Color(0xFFF59E0B),
            icon = Icons.Default.MusicNote,
            modifier = Modifier.offset(x = 138.dp, y = 24.dp)
        )
    }
}

@Composable
private fun FloatingMiniBadge(
    color: Color,
    icon: ImageVector,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .size(28.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(color),
        contentAlignment = Alignment.Center
    ) {
        Icon(icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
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

private fun formatShortDate(millis: Long): String {
    if (millis <= 0L) return "Recent"
    return SimpleDateFormat("MMM d, h:mm a", Locale.getDefault()).format(Date(millis))
}
