package com.xshare.app.network

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.ParcelUuid
import java.net.Inet4Address
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID

data class BleDiscoveredEndpoint(
    val address: String,
    val deviceIdPrefixHex: String,
    val osType: Int,
    val flags: Int,
    val port: Int,
    val ipv4: String?,
    val rssi: Int
)

/**
 * Handles Android Bluetooth Low Energy discovery & 20-byte XSP v1.0 service beacons.
 * Bulk file transfers NEVER run over BLE; BLE only discovers peers & bootstraps Wi-Fi endpoints.
 */
class BleDiscoveryManager(
    private val context: Context,
    private val onPeerBeacon: (BleDiscoveredEndpoint) -> Unit
) {
    companion object {
        val XSHARE_SERVICE_UUID: UUID = UUID.fromString("78535031-5853-4841-5245-303030303031")
        val SERVICE_PARCEL_UUID = ParcelUuid(XSHARE_SERVICE_UUID)
    }

    private val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? get() = bluetoothManager?.adapter
    private var scanner: BluetoothLeScanner? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var scanning = false
    private var advertising = false

    fun isSupported(): Boolean = adapter != null && adapter?.isEnabled == true

    @SuppressLint("MissingPermission")
    fun startAdvertising(deviceIdBytes: ByteArray, port: Int, localIpv4: Inet4Address?) {
        val btAdapter = adapter ?: return
        if (!btAdapter.isEnabled || advertising) return
        advertiser = btAdapter.bluetoothLeAdvertiser ?: return

        val payload = encodeBeaconPayload(deviceIdBytes, port, localIpv4)
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .setConnectable(true)
            .build()

        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(SERVICE_PARCEL_UUID)
            .addServiceData(SERVICE_PARCEL_UUID, payload)
            .build()

        val scanResp = AdvertiseData.Builder()
            .setIncludeDeviceName(true)
            .build()

        advertiser?.startAdvertising(settings, data, scanResp, advertiseCallback)
        advertising = true
    }

    @SuppressLint("MissingPermission")
    fun startScanning() {
        val btAdapter = adapter ?: return
        if (!btAdapter.isEnabled || scanning) return
        scanner = btAdapter.bluetoothLeScanner ?: return

        val filter = ScanFilter.Builder()
            .setServiceUuid(SERVICE_PARCEL_UUID)
            .build()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()

        scanner?.startScan(listOf(filter), settings, scanCallback)
        scanning = true
    }

    @SuppressLint("MissingPermission")
    fun stop() {
        if (scanning) {
            scanner?.stopScan(scanCallback)
            scanning = false
        }
        if (advertising) {
            advertiser?.stopAdvertising(advertiseCallback)
            advertising = false
        }
    }

    fun encodeBeaconPayload(deviceIdBytes: ByteArray, port: Int, localIpv4: Inet4Address?): ByteArray {
        val buf = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN)
        buf.put('X'.code.toByte())
        buf.put('S'.code.toByte())
        buf.put(0x10.toByte()) // XSP BLE v1.0
        buf.put(0x01.toByte()) // Android
        for (i in 0 until 8) {
            buf.put(if (i < deviceIdBytes.size) deviceIdBytes[i] else 0)
        }
        val flags = if (localIpv4 != null) 0x07 else 0x03
        buf.put(flags.toByte())
        buf.putShort(port.toShort())
        val ipBytes = localIpv4?.address ?: byteArrayOf(0, 0, 0, 0)
        buf.put(ipBytes)
        buf.put(0xA5.toByte())
        return buf.array()
    }

    private fun parseBeacon(result: ScanResult): BleDiscoveredEndpoint? {
        val raw = result.scanRecord?.getServiceData(SERVICE_PARCEL_UUID) ?: return null
        if (raw.size != 20 || raw[0] != 'X'.code.toByte() || raw[1] != 'S'.code.toByte()) {
            return null
        }
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        buf.position(2)
        val version = buf.get().toInt() and 0xFF
        if (version != 0x10) return null
        val osType = buf.get().toInt() and 0xFF
        val prefix = ByteArray(8)
        buf.get(prefix)
        val flags = buf.get().toInt() and 0xFF
        val port = buf.short.toInt() and 0xFFFF
        val ip = ByteArray(4)
        buf.get(ip)
        val ipStr = if (ip.any { it.toInt() != 0 }) {
            "${ip[0].toInt() and 0xFF}.${ip[1].toInt() and 0xFF}.${ip[2].toInt() and 0xFF}.${ip[3].toInt() and 0xFF}"
        } else null

        return BleDiscoveredEndpoint(
            address = result.device.address,
            deviceIdPrefixHex = prefix.joinToString("") { "%02x".format(it) },
            osType = osType,
            flags = flags,
            port = port,
            ipv4 = ipStr,
            rssi = result.rssi
        )
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            parseBeacon(result)?.let(onPeerBeacon)
        }
    }

    private val advertiseCallback = object : AdvertiseCallback() {}
}
