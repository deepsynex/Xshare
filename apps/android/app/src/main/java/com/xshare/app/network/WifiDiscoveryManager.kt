package com.xshare.app.network

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.aware.WifiAwareManager
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Looper
import androidx.core.content.ContextCompat
import java.net.Inet4Address
import java.net.NetworkInterface

data class WifiCapabilities(
    val wifiDirectSupported: Boolean,
    val wifiAwareSupported: Boolean
)

/**
 * Coordinates Android NSD (mDNS `_xshare._tcp.`), Wi-Fi Direct Group Owner bootstrap,
 * and Wi-Fi Aware hardware capability detection with automatic fallback.
 */
class WifiDiscoveryManager(
    private val context: Context,
    private val onNsdEndpointFound: (serviceName: String, hostIp: String, port: Int) -> Unit,
    private val onWifiDirectGroupReady: (ssid: String, passphrase: String, goIp: String) -> Unit
) {
    companion object {
        const val SERVICE_TYPE = "_xshare._tcp."
    }

    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val p2pManager = context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
    private var p2pChannel: WifiP2pManager.Channel? = null
    private var regListener: NsdManager.RegistrationListener? = null
    private var discListener: NsdManager.DiscoveryListener? = null
    private var p2pReceiver: BroadcastReceiver? = null
    @Volatile private var ownServiceName: String? = null
    @Volatile private var ownDeviceIdPrefix: String = ""

    fun detectCapabilities(): WifiCapabilities {
        val pm = context.packageManager
        val direct = pm.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT)
        val aware = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            pm.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE)
        ) {
            (context.getSystemService(Context.WIFI_AWARE_SERVICE) as? WifiAwareManager)?.isAvailable == true
        } else {
            false
        }
        return WifiCapabilities(direct, aware)
    }

    fun startNsd(deviceName: String, tcpPort: Int, deviceIdPrefix: String = "") {
        val mgr = nsdManager ?: return
        ownDeviceIdPrefix = deviceIdPrefix
        val requestedName = "XShare-$deviceName"
        ownServiceName = requestedName
        val info = NsdServiceInfo().apply {
            serviceName = requestedName
            serviceType = SERVICE_TYPE
            port = tcpPort
            if (deviceIdPrefix.isNotEmpty()) {
                runCatching { setAttribute("devId", deviceIdPrefix) }
            }
        }
        val reg = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) {
                ownServiceName = serviceInfo.serviceName
            }
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {}
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
        }
        regListener = reg
        mgr.registerService(info, NsdManager.PROTOCOL_DNS_SD, reg)

        val disc = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onServiceFound(service: NsdServiceInfo) {
                if (!service.serviceType.contains("_xshare")) return
                if (service.serviceName == ownServiceName || service.serviceName == requestedName) return
                @Suppress("DEPRECATION")
                mgr.resolveService(service, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
                    override fun onServiceResolved(resolved: NsdServiceInfo) {
                        if (resolved.serviceName == ownServiceName || resolved.serviceName == requestedName) return
                        val attrBytes = runCatching { resolved.attributes["devId"] }.getOrNull()
                        val attrId = attrBytes?.toString(Charsets.UTF_8)
                        if (!attrId.isNullOrEmpty() && ownDeviceIdPrefix.isNotEmpty() &&
                            attrId.equals(ownDeviceIdPrefix, ignoreCase = true)) {
                            return
                        }
                        val ip = resolved.host?.hostAddress?.substringBefore("%") ?: return
                        if (ip in getAllLocalIpStrings()) return
                        onNsdEndpointFound(resolved.serviceName, ip, resolved.port)
                    }
                })
            }
            override fun onServiceLost(service: NsdServiceInfo) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        discListener = disc
        mgr.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, disc)
    }

    @SuppressLint("MissingPermission")
    fun createWifiDirectGroup() {
        val mgr = p2pManager ?: return
        val channel = p2pChannel ?: mgr.initialize(context, Looper.getMainLooper(), null).also {
            p2pChannel = it
        }
        mgr.createGroup(channel, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                mgr.requestGroupInfo(channel) { group ->
                    if (group != null && group.isGroupOwner) {
                        onWifiDirectGroupReady(
                            group.networkName ?: "",
                            group.passphrase ?: "",
                            "192.168.49.1"
                        )
                    }
                }
            }
            override fun onFailure(reason: Int) {}
        })
    }

    @SuppressLint("MissingPermission")
    fun startWifiDirectPeerDiscovery(onPeersChanged: (List<WifiP2pDevice>) -> Unit) {
        val mgr = p2pManager ?: return
        val channel = p2pChannel ?: mgr.initialize(context, Looper.getMainLooper(), null).also {
            p2pChannel = it
        }
        if (p2pReceiver == null) {
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(c: Context?, intent: Intent?) {
                    when (intent?.action) {
                        WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                            runCatching {
                                mgr.requestPeers(channel) { list ->
                                    onPeersChanged(list.deviceList.toList())
                                }
                            }
                        }
                        WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
                            runCatching {
                                mgr.requestGroupInfo(channel) { group ->
                                    if (group != null) {
                                        onWifiDirectGroupReady(
                                            group.networkName ?: "",
                                            group.passphrase ?: "",
                                            "192.168.49.1"
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
            p2pReceiver = receiver
            val filter = IntentFilter().apply {
                addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
                addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
            }
            ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        }
        runCatching { mgr.discoverPeers(channel, null) }
    }

    fun stop() {
        val mgr = nsdManager
        regListener?.let { runCatching { mgr?.unregisterService(it) } }
        discListener?.let { runCatching { mgr?.stopServiceDiscovery(it) } }
        regListener = null
        discListener = null
        p2pReceiver?.let { runCatching { context.unregisterReceiver(it) } }
        p2pReceiver = null
    }

    fun getAllLocalIpStrings(): Set<String> {
        val ips = mutableSetOf("127.0.0.1", "::1", "localhost")
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.isUp) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val host = addrs.nextElement().hostAddress?.substringBefore("%")
                    if (!host.isNullOrBlank()) ips += host
                }
            }
        }
        return ips
    }

    fun getLocalIpv4(): Inet4Address? {
        return runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        return@runCatching addr
                    }
                }
            }
            null
        }.getOrNull()
    }
}
