package com.xshare.app.network

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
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
import android.os.Build
import android.os.ParcelUuid
import java.net.Inet4Address
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

data class BleDiscoveredEndpoint(
    val address: String,
    val deviceIdPrefixHex: String,
    val osType: Int,
    val flags: Int,
    val port: Int,
    val ipv4: String?,
    val rssi: Int,
    val localName: String? = null
)

/**
 * Coordinates Android Bluetooth LE discovery (works with or without Wi-Fi) AND
 * full bidirectional BLE GATT XSP frame transport for offline peer-to-peer sharing.
 */
class BleDiscoveryManager(
    private val context: Context,
    private val onPeerBeacon: (BleDiscoveredEndpoint) -> Unit,
    private val onGattServerConnected: (bleAddress: String) -> Unit = {},
    private val onGattDataReceived: (bleAddress: String, asServer: Boolean, data: ByteArray) -> Unit = { _, _, _ -> },
    private val onGattDisconnected: (bleAddress: String, asServer: Boolean) -> Unit = { _, _ -> }
) {
    companion object {
        val XSHARE_SERVICE_UUID: UUID = UUID.fromString("78535031-5853-4841-5245-303030303031")
        val RX_CHAR_UUID: UUID = UUID.fromString("78535031-5853-4841-5245-303030303032")
        val TX_CHAR_UUID: UUID = UUID.fromString("78535031-5853-4841-5245-303030303033")
        val INFO_CHAR_UUID: UUID = UUID.fromString("78535031-5853-4841-5245-303030303034")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        val SERVICE_PARCEL_UUID = ParcelUuid(XSHARE_SERVICE_UUID)
    }

    private val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val adapter: BluetoothAdapter? get() = bluetoothManager?.adapter
    private var scanner: BluetoothLeScanner? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var gattServer: BluetoothGattServer? = null
    private var serverTxChar: BluetoothGattCharacteristic? = null
    private var scanning = false
    private var advertising = false
    private var cachedInfoPayload: ByteArray = ByteArray(0)

    private class ClientConn(val gatt: BluetoothGatt) {
        var rxChar: BluetoothGattCharacteristic? = null
        var ready = false
        var writing = false
        var chunkSize = 20
        val queue = ArrayDeque<ByteArray>()
    }

    private class ServerConn(val device: BluetoothDevice) {
        var notifying = false
        var chunkSize = 20
        val queue = ArrayDeque<ByteArray>()
    }

    private val clientConns = ConcurrentHashMap<String, ClientConn>()
    private val serverConns = ConcurrentHashMap<String, ServerConn>()

    fun isSupported(): Boolean = adapter != null && adapter?.isEnabled == true

    @SuppressLint("MissingPermission")
    fun startAdvertising(deviceIdBytes: ByteArray, port: Int, localIpv4: Inet4Address?, deviceName: String = "Android") {
        val btAdapter = adapter ?: return
        if (!btAdapter.isEnabled) return
        cachedInfoPayload = buildInfoPayload(deviceIdBytes, port, localIpv4, deviceName)
        startGattServerIfNeeded()

        if (advertising) return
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
    private fun startGattServerIfNeeded() {
        if (gattServer != null) return
        val mgr = bluetoothManager ?: return
        val server = mgr.openGattServer(context, gattServerCallback) ?: return
        val service = BluetoothGattService(XSHARE_SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)

        val rxChar = BluetoothGattCharacteristic(
            RX_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        val txChar = BluetoothGattCharacteristic(
            TX_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY or BluetoothGattCharacteristic.PROPERTY_INDICATE or BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ
        )
        txChar.addDescriptor(
            BluetoothGattDescriptor(
                CCCD_UUID,
                BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE
            )
        )
        val infoChar = BluetoothGattCharacteristic(
            INFO_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ
        )

        service.addCharacteristic(rxChar)
        service.addCharacteristic(txChar)
        service.addCharacteristic(infoChar)
        server.addService(service)
        serverTxChar = txChar
        gattServer = server
    }

    @SuppressLint("MissingPermission")
    fun connectClient(bleAddress: String) {
        val btAdapter = adapter ?: return
        if (!btAdapter.isEnabled) return
        clientConns.remove(bleAddress)?.let { old ->
            runCatching {
                old.gatt.disconnect()
                old.gatt.close()
            }
        }
        val dev = runCatching { btAdapter.getRemoteDevice(bleAddress) }.getOrNull() ?: return
        val gatt = dev.connectGatt(context, false, gattClientCallback, BluetoothDevice.TRANSPORT_LE) ?: return
        clientConns[bleAddress] = ClientConn(gatt)
    }

    @SuppressLint("MissingPermission")
    fun sendGattData(bleAddress: String, asServer: Boolean, data: ByteArray) {
        if (!asServer) {
            val conn = clientConns[bleAddress] ?: return
            synchronized(conn) {
                var off = 0
                while (off < data.size) {
                    val end = minOf(data.size, off + conn.chunkSize)
                    conn.queue.addLast(data.copyOfRange(off, end))
                    off = end
                }
                drainClientQueueLocked(conn)
            }
        } else {
            val conn = serverConns[bleAddress] ?: return
            synchronized(conn) {
                var off = 0
                while (off < data.size) {
                    val end = minOf(data.size, off + conn.chunkSize)
                    conn.queue.addLast(data.copyOfRange(off, end))
                    off = end
                }
                drainServerQueueLocked(conn)
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun closeSession(bleAddress: String, asServer: Boolean) {
        if (!asServer) {
            clientConns.remove(bleAddress)?.let { conn ->
                runCatching {
                    conn.gatt.disconnect()
                    conn.gatt.close()
                }
            }
        } else {
            serverConns.remove(bleAddress)?.let { conn ->
                runCatching { gattServer?.cancelConnection(conn.device) }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun drainClientQueueLocked(conn: ClientConn) {
        if (!conn.ready || conn.writing) return
        val rx = conn.rxChar ?: return
        val next = conn.queue.removeFirstOrNull() ?: return
        conn.writing = true
        val ok = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            conn.gatt.writeCharacteristic(rx, next, BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT) == BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            run {
                rx.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                rx.value = next
                conn.gatt.writeCharacteristic(rx)
            }
        }
        if (!ok) {
            conn.writing = false
        }
    }

    @SuppressLint("MissingPermission")
    private fun drainServerQueueLocked(conn: ServerConn) {
        if (conn.notifying) return
        val server = gattServer ?: return
        val tx = serverTxChar ?: return
        val next = conn.queue.removeFirstOrNull() ?: return
        conn.notifying = true
        val ok = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            server.notifyCharacteristicChanged(conn.device, tx, false, next) == BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            run {
                tx.value = next
                server.notifyCharacteristicChanged(conn.device, tx, false)
            }
        }
        if (!ok) {
            conn.notifying = false
        }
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
            runCatching { scanner?.stopScan(scanCallback) }
            scanning = false
        }
        if (advertising) {
            runCatching { advertiser?.stopAdvertising(advertiseCallback) }
            advertising = false
        }
        clientConns.keys.toList().forEach { closeSession(it, false) }
        runCatching { gattServer?.close() }
        gattServer = null
        serverConns.clear()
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

    private fun buildInfoPayload(deviceIdBytes: ByteArray, port: Int, localIpv4: Inet4Address?, deviceName: String): ByteArray {
        val nameBytes = deviceName.toByteArray(Charsets.UTF_8)
        val out = ByteBuffer.allocate(28 + nameBytes.size).order(ByteOrder.BIG_ENDIAN)
        out.put('X'.code.toByte())
        out.put('S'.code.toByte())
        out.put(0x10.toByte())
        out.put(0x01.toByte())
        val padded = ByteArray(16)
        deviceIdBytes.copyInto(padded, 0, 0, minOf(16, deviceIdBytes.size))
        out.put(padded)
        out.putShort(port.toShort())
        out.put(localIpv4?.address ?: byteArrayOf(0, 0, 0, 0))
        out.putShort(nameBytes.size.toShort())
        out.put(nameBytes)
        return out.array()
    }

    @SuppressLint("MissingPermission")
    private fun parseBeacon(result: ScanResult): BleDiscoveredEndpoint? {
        val advName = result.scanRecord?.deviceName ?: result.device.name
        val raw = result.scanRecord?.getServiceData(SERVICE_PARCEL_UUID)
        if (raw != null && raw.size == 20 && raw[0] == 'X'.code.toByte() && raw[1] == 'S'.code.toByte()) {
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
                rssi = result.rssi,
                localName = advName
            )
        }

        // iOS peripherals advertise ServiceUUID + LocalName without ServiceData.
        val hasService = result.scanRecord?.serviceUuids?.any { it == SERVICE_PARCEL_UUID } == true
        if (!hasService) return null
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("BLE:${result.device.address}".toByteArray())
        val fallbackPrefix = digest.copyOfRange(0, 8).joinToString("") { "%02x".format(it) }
        return BleDiscoveredEndpoint(
            address = result.device.address,
            deviceIdPrefixHex = fallbackPrefix,
            osType = 4, // Likely iOS peripheral
            flags = 0x03,
            port = 48555,
            ipv4 = null,
            rssi = result.rssi,
            localName = advName
        )
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            parseBeacon(result)?.let(onPeerBeacon)
        }
    }

    private val advertiseCallback = object : AdvertiseCallback() {}

    @SuppressLint("MissingPermission")
    private val gattClientCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            val addr = gatt.device.address
            if (newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS) {
                gatt.requestMtu(247)
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                clientConns.remove(addr)?.let { runCatching { gatt.close() } }
                onGattDisconnected(addr, false)
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            clientConns[gatt.device.address]?.chunkSize = (mtu - 3).coerceIn(20, 180)
            gatt.discoverServices()
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            val addr = gatt.device.address
            if (status != BluetoothGatt.GATT_SUCCESS) return
            val svc = gatt.getService(XSHARE_SERVICE_UUID) ?: return
            val rx = svc.getCharacteristic(RX_CHAR_UUID) ?: return
            val tx = svc.getCharacteristic(TX_CHAR_UUID) ?: return
            val conn = clientConns[addr] ?: return
            conn.rxChar = rx
            gatt.setCharacteristicNotification(tx, true)
            val cccd = tx.getDescriptor(CCCD_UUID)
            if (cccd != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    gatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
                } else {
                    @Suppress("DEPRECATION")
                    run {
                        cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                        gatt.writeDescriptor(cccd)
                    }
                }
            } else {
                synchronized(conn) {
                    conn.ready = true
                    drainClientQueueLocked(conn)
                }
            }
        }

        override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            val conn = clientConns[gatt.device.address] ?: return
            synchronized(conn) {
                conn.ready = true
                drainClientQueueLocked(conn)
            }
        }

        override fun onCharacteristicWrite(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            val conn = clientConns[gatt.device.address] ?: return
            synchronized(conn) {
                conn.writing = false
                drainClientQueueLocked(conn)
            }
        }

        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray) {
            if (characteristic.uuid == TX_CHAR_UUID) {
                onGattDataReceived(gatt.device.address, false, value)
            }
        }

        @Deprecated("Deprecated in API 33")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU && characteristic.uuid == TX_CHAR_UUID) {
                @Suppress("DEPRECATION")
                characteristic.value?.let { onGattDataReceived(gatt.device.address, false, it) }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private val gattServerCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            val addr = device.address
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                serverConns[addr] = ServerConn(device)
                onGattServerConnected(addr)
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                serverConns.remove(addr)
                onGattDisconnected(addr, true)
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            serverConns[device.address]?.chunkSize = (mtu - 3).coerceIn(20, 180)
        }

        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic
        ) {
            if (characteristic.uuid == INFO_CHAR_UUID) {
                val slice = if (offset < cachedInfoPayload.size) {
                    cachedInfoPayload.copyOfRange(offset, cachedInfoPayload.size)
                } else ByteArray(0)
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, slice)
            } else {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, ByteArray(0))
            }
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray
        ) {
            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray
        ) {
            if (characteristic.uuid == RX_CHAR_UUID && value.isNotEmpty()) {
                val addr = device.address
                if (!serverConns.containsKey(addr)) {
                    serverConns[addr] = ServerConn(device)
                    onGattServerConnected(addr)
                }
                onGattDataReceived(addr, true, value)
            }
            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            val conn = serverConns[device.address] ?: return
            synchronized(conn) {
                conn.notifying = false
                drainServerQueueLocked(conn)
            }
        }
    }
}
