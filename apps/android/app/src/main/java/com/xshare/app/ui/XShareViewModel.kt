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

data class LocalFileUiModel(
    val name: String,
    val path: String,
    val sizeBytes: Long,
    val modifiedMs: Long
)

data class XShareUiState(
    val myDeviceIdHex: String = "",
    val pairingPin: String = "----",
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
    val recentFiles: List<LocalFileUiModel> = emptyList(),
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
    private var resolvedDownloadDir: File? = null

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
        resolvedDownloadDir = downloadsDir
        refreshRecentFiles()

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
        bleManager = BleDiscoveryManager(
            ctx,
            onPeerBeacon = { beacon ->
                val myPrefix = _state.value.myDeviceIdHex.take(16)
                val beaconIp = beacon.ipv4
                if (nativeHandle != 0L &&
                    !beacon.deviceIdPrefixHex.equals(myPrefix, ignoreCase = true) &&
                    (beaconIp == null || beaconIp !in wifiManager.getAllLocalIpStrings())
                ) {
                    val fullHex = beacon.deviceIdPrefixHex.padEnd(32, '0')
                    val displayName = beacon.localName?.takeIf { it.isNotBlank() }
                        ?: if (beaconIp != null) "Nearby (${beacon.deviceIdPrefixHex.take(6)})" else "Offline BLE (${beacon.deviceIdPrefixHex.take(6)})"
                    val wifiPort = if (beaconIp != null && beacon.port > 0) "$beaconIp:${beacon.port}" else ""
                    val signal = (100 + beacon.rssi).coerceIn(15, 100)
                    XShareNative.nativeInjectBlePeer(
                        nativeHandle,
                        fullHex,
                        displayName,
                        beacon.osType,
                        beacon.address,
                        wifiPort,
                        signal
                    )
                }
            },
            onGattServerConnected = { addr ->
                if (nativeHandle != 0L) {
                    viewModelScope.launch(Dispatchers.IO) {
                        XShareNative.nativeOnBleServerConnected(nativeHandle, addr)
                    }
                }
            },
            onGattDataReceived = { addr, asServer, data ->
                if (nativeHandle != 0L) {
                    viewModelScope.launch(Dispatchers.IO) {
                        XShareNative.nativeOnBleDataReceived(nativeHandle, addr, asServer, data)
                    }
                }
            },
            onGattDisconnected = { addr, asServer ->
                if (nativeHandle != 0L) {
                    viewModelScope.launch(Dispatchers.IO) {
                        XShareNative.nativeOnBleDisconnected(nativeHandle, addr, asServer)
                    }
                }
            }
        )

        val wifiCaps = wifiManager.detectCapabilities()
        val localIpv4 = wifiManager.getLocalIpv4()
        val devIdHex = if (started) XShareNative.nativeGetDeviceIdHex(nativeHandle) else ""
        val pin = if (started) XShareNative.nativeGetPairPin(nativeHandle) else "----"
        if (started) {
            XShareNative.nativeSetLocalIps(nativeHandle, JSONArray(wifiManager.getAllLocalIpStrings().toList()).toString())
        }
        val devIdBytes = devIdHex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()

        _state.update {
            it.copy(
                myDeviceIdHex = devIdHex,
                pairingPin = pin,
                localIp = localIpv4?.hostAddress ?: "Offline (BLE P2P Only)",
                discoveryActive = started,
                wifiDirectAvailable = wifiCaps.wifiDirectSupported,
                wifiAwareAvailable = wifiCaps.wifiAwareSupported,
                bleAvailable = bleManager.isSupported(),
                statusBanner = if (started) "Pair PIN: $pin • Step 1: Connect a nearby device" else "Native engine failed to start"
            )
        }
        if (started) {
            wifiManager.startNsd(_state.value.deviceName, 48556, devIdHex.take(16))
            runCatching { wifiManager.startWifiDirectPeerDiscovery { _ -> } }
            runCatching {
                bleManager.startAdvertising(devIdBytes, 48555, localIpv4, _state.value.deviceName)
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
        runCatching { wifiManager.startWifiDirectPeerDiscovery { _ -> } }
        runCatching {
            bleManager.startAdvertising(devIdBytes, 48555, localIpv4, _state.value.deviceName)
            bleManager.startScanning()
        }
        _state.update {
            it.copy(
                myDeviceIdHex = devIdHex,
                bleAvailable = bleManager.isSupported(),
                localIp = localIpv4?.hostAddress ?: "Offline (BLE P2P Only)",
                statusBanner = "Scanning Wi-Fi & Bluetooth BLE (PIN: ${it.pairingPin})..."
            )
        }
    }

    fun regeneratePairPin() {
        if (nativeHandle == 0L) return
        val nextPin = XShareNative.nativeRegeneratePairPin(nativeHandle)
        _state.update {
            it.copy(
                pairingPin = nextPin,
                statusBanner = "New 4-digit Pair PIN: $nextPin"
            )
        }
    }

    fun addManualPeerAndConnect(ipPortRaw: String, pin4Digit: String) {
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
        connectPeer(idHex, pin4Digit)
    }

    fun connectPeer(deviceIdHex: String, pin4Digit: String) {
        if (nativeHandle == 0L) return
        if (deviceIdHex.equals(_state.value.myDeviceIdHex, ignoreCase = true)) {
            _state.update { it.copy(statusBanner = "Cannot connect to your own device.") }
            return
        }
        if (pin4Digit.length != 4 || !pin4Digit.all { it.isDigit() }) {
            _state.update { it.copy(statusBanner = "Enter the 4-digit Pairing PIN shown on the other device.") }
            return
        }
        _state.update { it.copy(isConnecting = true, statusBanner = "Verifying 4-digit PIN handshake...") }
        viewModelScope.launch(Dispatchers.IO) {
            val ok = XShareNative.nativeConnectPeerWithPin(nativeHandle, deviceIdHex, pin4Digit)
            if (!ok) {
                _state.update {
                    it.copy(
                        isConnecting = false,
                        statusBanner = "PIN mismatch or connection failed — verify the 4-digit PIN on the other device."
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

    fun stageAndQuickShareFile(path: String) {
        val cur = _state.value
        val file = File(path)
        if (!file.exists()) return
        val updatedStaged = (cur.stagedPaths + path).distinct()
        _state.update { it.copy(stagedPaths = updatedStaged) }
        val target = cur.connectedPeer
        if (target != null && nativeHandle != 0L) {
            sendStagedFiles()
        } else {
            _state.update {
                it.copy(statusBanner = "Staged ${file.name}. Tap a Nearby Device and enter its 4-digit PIN to send.")
            }
        }
    }

    fun refreshRecentFiles() {
        val dir = resolvedDownloadDir ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val files = dir.walkTopDown()
                .filter { it.isFile && !it.name.endsWith(".xsharepart") && !it.name.endsWith(".xsharestate") }
                .sortedByDescending { it.lastModified() }
                .take(40)
                .map { LocalFileUiModel(it.name, it.absolutePath, it.length(), it.lastModified()) }
                .toList()
            _state.update { it.copy(recentFiles = files) }
        }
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
        var firstAddr = ""
        var bleAddr = ""
        if (eps != null) {
            for (i in 0 until eps.length()) {
                val ep = eps.getJSONObject(i)
                val a = ep.optString("addr", "")
                if (a.isNotEmpty() && a != "null" && firstAddr.isEmpty()) firstAddr = a
                val b = ep.optString("ble_identifier", "")
                if (b.isNotEmpty() && b != "null" && bleAddr.isEmpty()) bleAddr = b
            }
        }
        val hostOnly = firstAddr.substringBefore(":")
        if (hostOnly.isNotEmpty() && hostOnly in wifiManager.getAllLocalIpStrings()) {
            val port = firstAddr.substringAfter(":", "0").toIntOrNull() ?: 0
            if (port == 48555 || port == 48556 || port == 0) return null
        }

        val hasPubkey = !p.isNull("ed25519_pubkey")
        val endpointDisplay = when {
            firstAddr.isNotEmpty() -> firstAddr
            bleAddr.isNotEmpty() -> "BLE ${bleAddr.take(8)}"
            else -> ""
        }
        val tLabel = when {
            firstAddr.isNotEmpty() && hasPubkey -> "Verified XSP • Wi-Fi"
            firstAddr.isNotEmpty() -> "Wi-Fi + BLE"
            bleAddr.isNotEmpty() -> "Bluetooth BLE (Offline P2P)"
            else -> "Nearby"
        }
        return PeerUiModel(
            deviceIdHex = idHex,
            name = p.optString("device_name", "Unknown Device"),
            model = p.optString("device_model", ""),
            osType = osInt,
            endpointSummary = endpointDisplay,
            transportLabel = tLabel,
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
                refreshRecentFiles()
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
            "PairingPinChanged" -> {
                val nextPin = root.optString("pin", "----")
                _state.update { it.copy(pairingPin = nextPin) }
            }
            "BleConnectClient" -> {
                val bleAddr = root.optString("ble_address")
                if (bleAddr.isNotEmpty()) {
                    bleManager.connectClient(bleAddr)
                }
            }
            "BleSendData" -> {
                val bleAddr = root.optString("ble_address")
                val asServer = root.optBoolean("as_server", false)
                val hex = root.optString("hex_data")
                if (bleAddr.isNotEmpty() && hex.isNotEmpty()) {
                    val bytes = hex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()
                    bleManager.sendGattData(bleAddr, asServer, bytes)
                }
            }
            "BleCloseSession" -> {
                val bleAddr = root.optString("ble_address")
                val asServer = root.optBoolean("as_server", false)
                if (bleAddr.isNotEmpty()) {
                    bleManager.closeSession(bleAddr, asServer)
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
