package com.xshare.app.ui

import android.app.Application
import android.net.Uri
import android.os.Build
import android.os.Environment
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.xshare.app.nativebridge.XShareEventListener
import com.xshare.app.nativebridge.XShareNative
import com.xshare.app.network.BleDiscoveryManager
import com.xshare.app.network.WifiDiscoveryManager
import com.xshare.app.storage.SafStagingHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

data class PeerUiModel(
    val deviceIdHex: String,
    val name: String,
    val model: String,
    val osType: Int,
    val transportLabel: String,
    val signalQuality: Int,
    val trusted: Boolean
)

data class IncomingOfferUiModel(
    val transferIdHex: String,
    val senderName: String,
    val senderDeviceIdHex: String,
    val totalFiles: Int,
    val totalBytes: Long,
    val fileNames: List<String>,
    val trustedPeer: Boolean
)

data class TransferProgressUiModel(
    val transferIdHex: String,
    val peerIdHex: String,
    val fileName: String,
    val bytesTransferred: Long,
    val totalBytes: Long,
    val speedBps: Long,
    val state: String,
    val paused: Boolean = false
)

data class HistoryItemUiModel(
    val transferIdHex: String,
    val peerName: String,
    val direction: String,
    val fileCount: Int,
    val totalBytes: Long,
    val timestampMs: Long,
    val status: String
)

data class XShareUiState(
    val deviceName: String = Build.MODEL ?: "Android Device",
    val localIp: String = "Checking Wi-Fi...",
    val discoveryActive: Boolean = false,
    val discoverable: Boolean = true,
    val autoAcceptTrusted: Boolean = false,
    val wifiDirectAvailable: Boolean = false,
    val wifiAwareAvailable: Boolean = false,
    val bleAvailable: Boolean = false,
    val peers: List<PeerUiModel> = emptyList(),
    val selectedPeerIds: Set<String> = emptySet(),
    val stagedPaths: List<String> = emptyList(),
    val pendingOffer: IncomingOfferUiModel? = null,
    val activeTransfers: Map<String, TransferProgressUiModel> = emptyMap(),
    val history: List<HistoryItemUiModel> = emptyList(),
    val statusBanner: String = "Initializing XShare engine..."
)

class XShareViewModel(app: Application) : AndroidViewModel(app), XShareEventListener {
    private val _state = MutableStateFlow(XShareUiState())
    val state: StateFlow<XShareUiState> = _state

    private var nativeHandle: Long = 0L
    private lateinit var bleManager: BleDiscoveryManager
    private lateinit var wifiManager: WifiDiscoveryManager

    fun initializeEngine() {
        if (nativeHandle != 0L) return
        val ctx = getApplication<Application>()
        val dataDir = ctx.filesDir
        val publicDownloads = File(
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
            "XShare"
        )
        val downloadsDir = if (publicDownloads.exists() || publicDownloads.mkdirs()) {
            publicDownloads
        } else {
            File(ctx.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "XShare").apply { mkdirs() }
        }

        val configJson = JSONObject().apply {
            put("device_name", _state.value.deviceName)
            put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}")
            put("os_type", "Android")
            put("identity_path", File(dataDir, "identity.json").absolutePath)
            put("trust_store_path", File(dataDir, "trusted_peers.json").absolutePath)
            put("download_dir", downloadsDir.absolutePath)
            put("discovery_port", 48554)
            put("quic_port", 48555)
            put("tcp_port", 48556)
            put("max_streams_per_peer", 8)
            put("max_in_flight_mb", 16)
            put("discoverable", true)
        }.toString()

        nativeHandle = XShareNative.nativeCreate(configJson)
        val started = nativeHandle != 0L && XShareNative.nativeStart(nativeHandle, this)

        wifiManager = WifiDiscoveryManager(
            ctx,
            onNsdEndpointFound = { name, ip, port ->
                if (nativeHandle != 0L) {
                    val syntheticId = name.padEnd(32, '0').take(32)
                        .toByteArray().joinToString("") { "%02x".format(it) }.take(32)
                    XShareNative.nativeInjectPeer(nativeHandle, syntheticId, name, "$ip:$port", false)
                }
            },
            onWifiDirectGroupReady = { ssid, _, goIp ->
                _state.update { it.copy(statusBanner = "Wi-Fi Direct Group ready ($ssid @ $goIp)") }
            }
        )
        bleManager = BleDiscoveryManager(ctx) { beacon ->
            if (nativeHandle != 0L && beacon.ipv4 != null && beacon.port > 0) {
                val fullHex = beacon.deviceIdPrefixHex.padEnd(32, '0')
                XShareNative.nativeInjectPeer(
                    nativeHandle,
                    fullHex,
                    "BLE Peer (${beacon.deviceIdPrefixHex.take(6)})",
                    "${beacon.ipv4}:${beacon.port}",
                    true
                )
            }
        }

        val wifiCaps = wifiManager.detectCapabilities()
        val localIpv4 = wifiManager.getLocalIpv4()
        val devIdHex = if (started) XShareNative.nativeGetDeviceIdHex(nativeHandle) else ""
        val devIdBytes = devIdHex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()

        _state.update {
            it.copy(
                localIp = localIpv4?.hostAddress ?: "No Wi-Fi IPv4",
                discoveryActive = started,
                wifiDirectAvailable = wifiCaps.wifiDirectSupported,
                wifiAwareAvailable = wifiCaps.wifiAwareSupported,
                bleAvailable = bleManager.isSupported(),
                statusBanner = if (started) "Discovering nearby devices over Wi-Fi & BLE" else "Native engine failed to start"
            )
        }
        if (started) {
            wifiManager.startNsd(_state.value.deviceName, 48556)
            runCatching {
                bleManager.startAdvertising(devIdBytes, 48555, localIpv4)
                bleManager.startScanning()
            }
        }
    }

    fun refreshDiscovery() {
        val localIpv4 = wifiManager.getLocalIpv4()
        val devIdHex = if (nativeHandle != 0L) XShareNative.nativeGetDeviceIdHex(nativeHandle) else ""
        val devIdBytes = devIdHex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()
        wifiManager.stop()
        bleManager.stop()
        wifiManager.startNsd(_state.value.deviceName, 48556)
        runCatching {
            bleManager.startAdvertising(devIdBytes, 48555, localIpv4)
            bleManager.startScanning()
        }
        _state.update {
            it.copy(
                localIp = localIpv4?.hostAddress ?: "No Wi-Fi IPv4",
                statusBanner = "Refreshing nearby devices..."
            )
        }
    }

    fun addManualPeer(ipPortRaw: String) {
        val trimmed = ipPortRaw.trim()
        if (trimmed.isEmpty() || nativeHandle == 0L) return
        val hasPort = trimmed.contains(":")
        val endpoint = if (hasPort) trimmed else "$trimmed:48555"
        val hostOnly = endpoint.substringBefore(":")
        val idBytes = java.security.MessageDigest.getInstance("SHA-256")
            .digest(endpoint.toByteArray()).copyOf(16)
        val idHex = idBytes.joinToString("") { "%02x".format(it) }
        XShareNative.nativeInjectPeer(nativeHandle, idHex, "Windows PC ($hostOnly)", endpoint, true)
        _state.update { it.copy(statusBanner = "Added direct peer $endpoint") }
    }

    fun togglePeerSelection(deviceIdHex: String) {
        _state.update { cur ->
            val next = if (deviceIdHex in cur.selectedPeerIds) {
                cur.selectedPeerIds - deviceIdHex
            } else {
                cur.selectedPeerIds + deviceIdHex
            }
            cur.copy(selectedPeerIds = next)
        }
    }

    fun addSelectedUris(uris: List<Uri>) {
        if (uris.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            val staged = SafStagingHelper.stageFiles(getApplication(), uris)
            _state.update { it.copy(stagedPaths = (it.stagedPaths + staged).distinct()) }
        }
    }

    fun addSelectedFolderTree(treeUri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            val staged = SafStagingHelper.stageFolderTree(getApplication(), treeUri)
            _state.update { it.copy(stagedPaths = (it.stagedPaths + staged).distinct()) }
        }
    }

    fun clearStagedFiles() {
        _state.update { it.copy(stagedPaths = emptyList()) }
    }

    fun sendStagedFiles() {
        val cur = _state.value
        if (nativeHandle == 0L || cur.selectedPeerIds.isEmpty() || cur.stagedPaths.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            val peersJson = JSONArray(cur.selectedPeerIds.toList()).toString()
            val pathsJson = JSONArray(cur.stagedPaths).toString()
            val tid = XShareNative.nativeSendFiles(nativeHandle, peersJson, pathsJson)
            if (tid.isNotEmpty()) {
                _state.update {
                    it.copy(
                        statusBanner = "Transfer started ($tid)",
                        history = listOf(
                            HistoryItemUiModel(
                                tid,
                                "${cur.selectedPeerIds.size} device(s)",
                                "Sent",
                                cur.stagedPaths.size,
                                0L,
                                System.currentTimeMillis(),
                                "In Progress"
                            )
                        ) + it.history
                    )
                }
            }
        }
    }

    fun respondToOffer(accept: Boolean) {
        val offer = _state.value.pendingOffer ?: return
        if (nativeHandle != 0L) {
            XShareNative.nativeRespondOffer(nativeHandle, offer.transferIdHex, accept)
        }
        _state.update { it.copy(pendingOffer = null) }
    }

    fun updateDeviceName(name: String) {
        _state.update { it.copy(deviceName = name) }
    }

    fun setDiscoverable(enabled: Boolean) {
        _state.update { it.copy(discoverable = enabled) }
    }

    fun setAutoAcceptTrusted(enabled: Boolean) {
        _state.update { it.copy(autoAcceptTrusted = enabled) }
    }

    override fun onEngineEvent(eventJson: String) {
        val root = runCatching { JSONObject(eventJson) }.getOrNull() ?: return
        when (root.optString("kind")) {
            "PeerDiscovered" -> {
                val p = root.optJSONObject("peer") ?: return
                val idBytes = p.optJSONArray("device_id") ?: return
                val idHex = (0 until idBytes.length()).joinToString("") { "%02x".format(idBytes.optInt(it)) }
                val osStr = p.optString("os_type", "")
                val osInt = when (osStr) {
                    "Android" -> 1
                    "Windows" -> 2
                    "MacOs" -> 3
                    "Ios" -> 4
                    else -> p.optInt("os_type", 0)
                }
                val uiPeer = PeerUiModel(
                    deviceIdHex = idHex,
                    name = p.optString("device_name", "Unknown"),
                    model = p.optString("device_model", ""),
                    osType = osInt,
                    transportLabel = "Wi-Fi QUIC / TLS",
                    signalQuality = 95,
                    trusted = p.optBoolean("trusted", false)
                )
                _state.update { cur ->
                    val filtered = cur.peers.filterNot { it.deviceIdHex == idHex }
                    cur.copy(peers = listOf(uiPeer) + filtered)
                }
            }
            "IncomingOffer" -> {
                val o = root.optJSONObject("offer") ?: return
                val filesArr = o.optJSONArray("files")
                val names = mutableListOf<String>()
                if (filesArr != null) {
                    for (i in 0 until filesArr.length()) {
                        names.add(filesArr.getJSONObject(i).optString("relative_path"))
                    }
                }
                _state.update {
                    it.copy(
                        pendingOffer = IncomingOfferUiModel(
                            transferIdHex = o.optString("transfer_id_hex"),
                            senderName = o.optString("sender_name"),
                            senderDeviceIdHex = o.optString("sender_device_id_hex"),
                            totalFiles = o.optInt("total_files"),
                            totalBytes = o.optLong("total_bytes"),
                            fileNames = names,
                            trustedPeer = o.optBoolean("trusted_peer")
                        )
                    )
                }
            }
            "TransferProgress" -> {
                val pr = root.optJSONObject("progress") ?: return
                val tid = pr.optString("transfer_id_hex")
                val pid = pr.optString("peer_device_id_hex")
                val key = "$tid:$pid"
                val model = TransferProgressUiModel(
                    transferIdHex = tid,
                    peerIdHex = pid,
                    fileName = pr.optString("file_name"),
                    bytesTransferred = pr.optLong("bytes_transferred"),
                    totalBytes = pr.optLong("total_bytes"),
                    speedBps = pr.optLong("speed_bps"),
                    state = pr.optString("state")
                )
                _state.update { cur -> cur.copy(activeTransfers = cur.activeTransfers + (key to model)) }
            }
            "TransferCompleted" -> {
                val tid = root.optString("transfer_id_hex")
                _state.update { cur ->
                    val updatedHist = cur.history.map {
                        if (it.transferIdHex == tid) it.copy(status = "Verified (SHA-256)") else it
                    }
                    cur.copy(statusBanner = "Transfer $tid verified with SHA-256", history = updatedHist)
                }
            }
            "TransferFailed" -> {
                val err = root.optString("error")
                _state.update { it.copy(statusBanner = "Transfer error: $err") }
            }
        }
    }

    override fun onCleared() {
        runCatching {
            wifiManager.stop()
            bleManager.stop()
        }
        if (nativeHandle != 0L) {
            XShareNative.nativeDestroy(nativeHandle)
            nativeHandle = 0L
        }
        super.onCleared()
    }
}
