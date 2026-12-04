package com.xshare.app

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import com.xshare.app.network.XShareForegroundService
import com.xshare.app.ui.XShareAppShell
import com.xshare.app.ui.XShareViewModel
import com.xshare.app.ui.theme.XShareTheme

class MainActivity : ComponentActivity() {
    private val viewModel: XShareViewModel by viewModels()

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        runCatching {
            ContextCompat.startForegroundService(this, Intent(this, XShareForegroundService::class.java))
        }
        viewModel.initializeEngine()
    }

    private val filePickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        viewModel.addSelectedUris(uris)
    }

    private val folderPickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { treeUri ->
        treeUri?.let { viewModel.addSelectedFolderTree(it) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        requestPlatformPermissions()

        setContent {
            val state by viewModel.state.collectAsState()
            XShareTheme {
                XShareAppShell(
                    state = state,
                    onRefreshDiscovery = viewModel::refreshDiscovery,
                    onRefreshFiles = viewModel::refreshRecentFiles,
                    onRegeneratePin = viewModel::regeneratePairPin,
                    onConnectPeer = viewModel::connectPeer,
                    onDisconnectPeer = viewModel::disconnectPeer,
                    onConnectManualIp = viewModel::addManualPeerAndConnect,
                    onPickFiles = { filePickerLauncher.launch(arrayOf("*/*")) },
                    onPickFolder = { folderPickerLauncher.launch(null) },
                    onClearStaged = viewModel::clearStagedFiles,
                    onSendNow = viewModel::sendStagedFiles,
                    onQuickShareFile = viewModel::stageAndQuickShareFile,
                    onRespondOffer = viewModel::respondToOffer,
                    onUpdateDeviceName = viewModel::updateDeviceName,
                    onToggleDiscoverable = viewModel::setDiscoverable,
                    onToggleAutoAccept = viewModel::setAutoAcceptTrusted
                )
            }
        }
    }

    private fun requestPlatformPermissions() {
        val perms = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms += Manifest.permission.NEARBY_WIFI_DEVICES
            perms += Manifest.permission.POST_NOTIFICATIONS
        } else {
            perms += Manifest.permission.ACCESS_FINE_LOCATION
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            perms += Manifest.permission.BLUETOOTH_SCAN
            perms += Manifest.permission.BLUETOOTH_ADVERTISE
            perms += Manifest.permission.BLUETOOTH_CONNECT
        }
        permissionLauncher.launch(perms.toTypedArray())
    }
}
