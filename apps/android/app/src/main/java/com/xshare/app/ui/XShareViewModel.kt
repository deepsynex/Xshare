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
    val endpointSummary: String,
    val transportLabel: String,
    val signalQuality: Int,
    val trusted: Boolean,
    val isVerified: Boolean = false
)

data class ConnectedPeerUiModel(
    val deviceIdHex: String,
    val name: String,
    val osType: Int,
    val sasCode: String,
    val transportLabel: String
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
    val myDeviceIdHex: String = "",
    val deviceName: String = Build.MODEL ?: "Android Device",
    val localIp: String = "Checking Wi-Fi...",
    val discoveryActive: Boolean = false,
    val discoverable: Boolean = true,
    val autoAcceptTrusted: Boolean = false,
    val wifiDirectAvailable: Boolean = false,
    val wifiAwareAvailable: Boolean = false,
    val bleAvailable: Boolean = false,
    val peers: List<PeerUiModel> = emptyList(),
    val connectedPeer: ConnectedPeerUiModel? = null,
    val isConnecting: Boolean = false,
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
                if (nativeHandle != 0L && ip !in wifiManager.getAllLocalIpStrings()) {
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
            val myPrefix = _state.value.myDeviceIdHex.take(16)
            val beaconIp = beacon.ipv4
            if (nativeHandle != 0L &&
                beaconIp != null &&
                beacon.port > 0 &&
                !beacon.deviceIdPrefixHex.equals(myPrefix, ignoreCase = true) &&
                beaconIp !in wifiManager.getAllLocalIpStrings()
            ) {
                val fullHex = beacon.deviceIdPrefixHex.padEnd(32, '0')
                XShareNative.nativeInjectPeer(
                    nativeHandle,
                    fullHex,
                    "Nearby (${beacon.deviceIdPrefixHex.take(6)})",
                    "$beaconIp:${beacon.port}",
                    true
                )
            }
        }

        val wifiCaps = wifiManager.detectCapabilities()
        val localIpv4 = wifiManager.getLocalIpv4()
        val devIdHex = if (started) XShareNative.nativeGetDeviceIdHex(nativeHandle) else ""
        if (started) {
            XShareNative.nativeSetLocalIps(nativeHandle, JSONArray(wifiManager.getAllLocalIpStrings().toList()).toString())
        }
        val devIdBytes = devIdHex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()

        _state.update {
            it.copy(
                myDeviceIdHex = devIdHex,
                localIp = localIpv4?.hostAddress ?: "No Wi-Fi IPv4",
                discoveryActive = started,
                wifiDirectAvailable = wifiCaps.wifiDirectSupported,
                wifiAwareAvailable = wifiCaps.wifiAwareSupported,
                bleAvailable = bleManager.isSupported(),
                statusBanner = if (started) "Step 1: Choose & connect to a nearby device" else "Native engine failed to start"
            )
        }
        if (started) {
            wifiManager.startNsd(_state.value.deviceName, 48556, devIdHex.take(16))
            runCatching {
                bleManager.startAdvertising(devIdBytes, 48555, localIpv4)
                bleManager.startScanning()
            }
        }
    }

    fun refreshDiscovery() {
        val localIpv4 = wifiManager.getLocalIpv4()
        val devIdHex = if (nativeHandle != 0L) XShareNative.nativeGetDeviceIdHex(nativeHandle) else ""
        if (nativeHandle != 0L) {
            XShareNative.nativeSetLocalIps(nativeHandle, JSONArray(wifiManager.getAllLocalIpStrings().toList()).toString())
        }
        val devIdBytes = devIdHex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()
        wifiManager.stop()
        bleManager.stop()
        wifiManager.startNsd(_state.value.deviceName, 48556, devIdHex.take(16))
        runCatching {
            bleManager.startAdvertising(devIdBytes, 48555, localIpv4)
            bleManager.startScanning()
        }
        _state.update {
            it.copy(
                myDeviceIdHex = devIdHex,
                localIp = localIpv4?.hostAddress ?: "No Wi-Fi IPv4",
                statusBanner = "Scanning Wi-Fi & BLE for nearby devices..."
            )
        }
    }

    fun addManualPeerAndConnect(ipPortRaw: String) {
        val trimmed = ipPortRaw.trim()
        if (trimmed.isEmpty() || nativeHandle == 0L) return
        val hasPort = trimmed.contains(":")
        val endpoint = if (hasPort) trimmed else "$trimmed:48555"
        val hostOnly = endpoint.substringBefore(":")
        if (hostOnly in wifiManager.getAllLocalIpStrings()) {
            _state.update { it.copy(statusBanner = "Cannot connect to your own device's IP ($hostOnly).") }
            return
        }
        val idBytes = java.security.MessageDigest.getInstance("SHA-256")
            .digest(endpoint.toByteArray()).copyOf(16)
        val idHex = idBytes.joinToString("") { "%02x".format(it) }
        XShareNative.nativeInjectPeer(nativeHandle, idHex, "Device ($hostOnly)", endpoint, true)
        connectPeer(idHex)
    }

    fun connectPeer(deviceIdHex: String) {
        if (nativeHandle == 0L) return
        if (deviceIdHex.equals(_state.value.myDeviceIdHex, ignoreCase = true)) {
            _state.update { it.copy(statusBanner = "Cannot connect to your own device.") }
            return
        }
        _state.update { it.copy(isConnecting = true, statusBanner = "Connecting & verifying XSP v1.0...") }
        viewModelScope.launch(Dispatchers.IO) {
            val ok = XShareNative.nativeConnectPeer(nativeHandle, deviceIdHex)
            if (!ok) {
                _state.update {
                    it.copy(
                        isConnecting = false,
                        statusBanner = "Connection failed — verify the target XShare app is open on the same Wi-Fi."
                    )
                }
            }
        }
    }

    fun disconnectPeer() {
        if (nativeHandle == 0L) return
        viewModelScope.launch(Dispatchers.IO) {
            XShareNative.nativeDisconnectPeer(nativeHandle)
        }
        _state.update { it.copy(connectedPeer = null, isConnecting = false, statusBanner = "Disconnected") }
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
        val target = cur.connectedPeer ?: return
        if (nativeHandle == 0L || cur.stagedPaths.isEmpty()) return
        val pathsCopy = cur.stagedPaths.toList()
        _state.update { it.copy(stagedPaths = emptyList()) }
        viewModelScope.launch(Dispatchers.IO) {
            val peersJson = JSONArray(listOf(target.deviceIdHex)).toString()
            val pathsJson = JSONArray(pathsCopy).toString()
            val tid = XShareNative.nativeSendFiles(nativeHandle, peersJson, pathsJson)
            if (tid.isNotEmpty()) {
                _state.update {
                    it.copy(
                        statusBanner = "Sending ${pathsCopy.size} item(s) to ${target.name}...",
                        history = listOf(
                            HistoryItemUiModel(
                                tid,
                                target.name,
                                "Sent",
                                pathsCopy.size,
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

    private fun parsePeerJson(p: JSONObject): PeerUiModel? {
        val idBytes = p.optJSONArray("device_id") ?: return null
        val idHex = (0 until idBytes.length()).joinToString("") { "%02x".format(idBytes.optInt(it)) }
        if (idHex.equals(_state.value.myDeviceIdHex, ignoreCase = true)) return null

        val osStr = p.optString("os_type", "")
        val osInt = when (osStr) {
            "Android" -> 1
            "Windows" -> 2
            "MacOs" -> 3
            "Ios" -> 4
            else -> p.optInt("os_type", 0)
        }
        val eps = p.optJSONArray("endpoints")
        val firstAddr = if (eps != null && eps.length() > 0) eps.getJSONObject(0).optString("addr", "") else ""
        val hostOnly = firstAddr.substringBefore(":")
        if (hostOnly.isNotEmpty() && hostOnly in wifiManager.getAllLocalIpStrings()) {
            // Keep own IP out of discovery unless non-default test port
            val port = firstAddr.substringAfter(":", "0").toIntOrNull() ?: 0
            if (port == 48555 || port == 48556 || port == 0) return null
        }

        val hasPubkey = !p.isNull("ed25519_pubkey")
        return PeerUiModel(
            deviceIdHex = idHex,
            name = p.optString("device_name", "Unknown Device"),
            model = p.optString("device_model", ""),
            osType = osInt,
            endpointSummary = firstAddr,
            transportLabel = if (hasPubkey) "Verified XSP • Wi-Fi" else "Nearby Wi-Fi / BLE",
            signalQuality = 95,
            trusted = p.optBoolean("trusted", false),
            isVerified = hasPubkey
        )
    }

    override fun onEngineEvent(eventJson: String) {
        val root = runCatching { JSONObject(eventJson) }.getOrNull() ?: return
        when (root.optString("kind")) {
            "PeerDiscovered" -> {
                val uiPeer = parsePeerJson(root.optJSONObject("peer") ?: return) ?: return
                _state.update { cur ->
                    val filtered = cur.peers.filterNot { it.deviceIdHex == uiPeer.deviceIdHex }
                    cur.copy(peers = listOf(uiPeer) + filtered)
                }
            }
            "PeerRemoved" -> {
                val removedHex = root.optString("device_id_hex")
                _state.update { cur ->
                    cur.copy(peers = cur.peers.filterNot { it.deviceIdHex == removedHex })
                }
            }
            "PeerConnected" -> {
                val uiPeer = parsePeerJson(root.optJSONObject("peer") ?: return) ?: return
                val sas = root.optString("sas_code", "------")
                val transport = root.optString("transport", "QUIC TLS 1.3")
                _state.update { cur ->
                    val filtered = cur.peers.filterNot { it.deviceIdHex == uiPeer.deviceIdHex }
                    cur.copy(
                        peers = listOf(uiPeer) + filtered,
                        isConnecting = false,
                        connectedPeer = ConnectedPeerUiModel(
                            deviceIdHex = uiPeer.deviceIdHex,
                            name = uiPeer.name,
                            osType = uiPeer.osType,
                            sasCode = sas,
                            transportLabel = transport
                        ),
                        statusBanner = "Connected to ${uiPeer.name} ($transport • Code: $sas)"
                    )
                }
            }
            "PeerDisconnected" -> {
                val pid = root.optString("peer_device_id_hex")
                val reason = root.optString("reason", "Disconnected")
                _state.update { cur ->
                    val nextConn = if (cur.connectedPeer?.deviceIdHex == pid) null else cur.connectedPeer
                    cur.copy(
                        connectedPeer = nextConn,
                        isConnecting = false,
                        statusBanner = if (nextConn == null) "Disconnected ($reason)" else cur.statusBanner
                    )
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
                val rawState = pr.optString("state", "Transferring")
                val model = TransferProgressUiModel(
                    transferIdHex = tid,
                    peerIdHex = pid,
                    fileName = pr.optString("file_name"),
                    bytesTransferred = pr.optLong("bytes_transferred"),
                    totalBytes = pr.optLong("total_bytes"),
                    speedBps = pr.optLong("speed_bps"),
                    state = if (rawState.equals("Completed", true)) "Transferring" else rawState
                )
                _state.update { cur ->
                    val base = if (cur.activeTransfers.isNotEmpty() &&
                        !cur.activeTransfers.containsKey(key) &&
                        cur.activeTransfers.values.all { it.state == "Completed" || it.state.startsWith("Failed") }
                    ) emptyMap() else cur.activeTransfers
                    cur.copy(activeTransfers = base + (key to model))
                }
            }
            "TransferCompleted" -> {
                val tid = root.optString("transfer_id_hex")
                val pid = root.optString("peer_device_id_hex")
                val key = "$tid:$pid"
                _state.update { cur ->
                    val existing = cur.activeTransfers[key]
                    val updatedActive = if (existing != null) {
                        cur.activeTransfers + (key to existing.copy(
                            bytesTransferred = existing.totalBytes,
                            speedBps = 0L,
                            state = "Completed"
                        ))
                    } else cur.activeTransfers
                    val updatedHist = cur.history.map {
                        if (it.transferIdHex == tid) it.copy(status = "Verified (SHA-256)") else it
                    }
                    cur.copy(
                        activeTransfers = updatedActive,
                        statusBanner = "Transfer $tid verified with SHA-256",
                        history = updatedHist
                    )
                }
            }
            "TransferFailed" -> {
                val tid = root.optString("transfer_id_hex")
                val pid = root.optString("peer_device_id_hex")
                val key = "$tid:$pid"
                val err = root.optString("error")
                _state.update { cur ->
                    val existing = cur.activeTransfers[key]
                    val updatedActive = if (existing != null) {
                        cur.activeTransfers + (key to existing.copy(speedBps = 0L, state = "Failed: $err"))
                    } else cur.activeTransfers
                    cur.copy(activeTransfers = updatedActive, statusBanner = "Transfer error: $err")
                }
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
