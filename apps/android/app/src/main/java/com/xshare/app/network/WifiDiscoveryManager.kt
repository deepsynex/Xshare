package com.xshare.app.network

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.aware.WifiAwareManager
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Looper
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

    fun startNsd(deviceName: String, tcpPort: Int) {
        val mgr = nsdManager ?: return
        val info = NsdServiceInfo().apply {
            serviceName = "XShare-$deviceName"
            serviceType = SERVICE_TYPE
            port = tcpPort
        }
        val reg = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) {}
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
                @Suppress("DEPRECATION")
                mgr.resolveService(service, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
                    override fun onServiceResolved(resolved: NsdServiceInfo) {
                        val ip = resolved.host?.hostAddress ?: return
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

    fun stop() {
        val mgr = nsdManager
        regListener?.let { runCatching { mgr?.unregisterService(it) } }
        discListener?.let { runCatching { mgr?.stopServiceDiscovery(it) } }
        regListener = null
        discListener = null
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
