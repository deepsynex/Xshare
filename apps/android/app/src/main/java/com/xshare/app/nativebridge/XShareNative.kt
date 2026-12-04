package com.xshare.app.nativebridge

interface XShareEventListener {
    fun onEngineEvent(eventJson: String)
}

object XShareNative {
    init {
        System.loadLibrary("xshare_android_jni")
    }

    @JvmStatic
    external fun nativeCreate(configJson: String): Long

    @JvmStatic
    external fun nativeStart(handle: Long, listener: XShareEventListener): Boolean

    @JvmStatic
    external fun nativeSendFiles(handle: Long, peerIdsJson: String, pathsJson: String): String

    @JvmStatic
    external fun nativeRespondOffer(handle: Long, transferIdHex: String, accept: Boolean): Boolean

    @JvmStatic
    external fun nativeInjectPeer(
        handle: Long,
        deviceIdHex: String,
        deviceName: String,
        ipPort: String,
        isQuic: Boolean
    )

    @JvmStatic
    external fun nativeConnectPeer(handle: Long, peerIdHex: String): Boolean

    @JvmStatic
    external fun nativeConnectPeerWithPin(handle: Long, peerIdHex: String, pin4Digit: String): Boolean

    @JvmStatic
    external fun nativeGetPairPin(handle: Long): String

    @JvmStatic
    external fun nativeRegeneratePairPin(handle: Long): String

    @JvmStatic
    external fun nativeInjectBlePeer(
        handle: Long,
        deviceIdHex: String,
        deviceName: String,
        osType: Int,
        bleAddress: String,
        wifiIpPort: String,
        signalQuality: Int
    )

    @JvmStatic
    external fun nativeOnBleServerConnected(handle: Long, bleAddress: String)

    @JvmStatic
    external fun nativeOnBleDataReceived(handle: Long, bleAddress: String, asServer: Boolean, data: ByteArray)

    @JvmStatic
    external fun nativeOnBleDisconnected(handle: Long, bleAddress: String, asServer: Boolean)

    @JvmStatic
    external fun nativeDisconnectPeer(handle: Long)

    @JvmStatic
    external fun nativeSetLocalIps(handle: Long, ipsJson: String)

    @JvmStatic
    external fun nativeGetDeviceIdHex(handle: Long): String

    @JvmStatic
    external fun nativeDestroy(handle: Long)
}
