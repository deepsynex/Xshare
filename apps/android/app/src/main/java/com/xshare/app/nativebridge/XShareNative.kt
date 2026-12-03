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
    external fun nativeGetDeviceIdHex(handle: Long): String

    @JvmStatic
    external fun nativeDestroy(handle: Long)
}
