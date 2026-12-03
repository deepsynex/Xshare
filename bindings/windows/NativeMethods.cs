using System;
using System.Runtime.InteropServices;

namespace XShare.NativeBindings;

/// <summary>
/// Safe P/Invoke bridge to the compiled Rust `xshare_c_abi.dll` shared engine.
/// Matches `bindings/c-abi/include/xshare_core.h`.
/// </summary>
public static unsafe partial class NativeMethods
{
    private const string LibraryName = "xshare_c_abi";

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    public delegate void XShareEventCallback(IntPtr eventJsonUtf8, IntPtr userData);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    public static extern IntPtr xshare_engine_create(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string configJson);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
    public static extern void xshare_engine_destroy(IntPtr handle);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int xshare_engine_start(
        IntPtr handle,
        XShareEventCallback? callback,
        IntPtr userData,
        out ushort outQuicPort,
        out ushort outTcpPort);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr xshare_engine_get_device_id_hex(IntPtr handle);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr xshare_engine_list_peers_json(IntPtr handle);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int xshare_engine_send_files(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string peerIdsJson,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string filePathsJson,
        out IntPtr outTransferIdHex);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int xshare_engine_respond_offer(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string transferIdHex,
        byte accept);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int xshare_engine_set_paused(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string transferIdHex,
        byte paused);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int xshare_engine_inject_peer(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string deviceIdHex,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string deviceName,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ipPort,
        byte isQuic);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
    public static extern void xshare_string_free(IntPtr ptr);

    public static string? ConsumeNativeString(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero) return null;
        try
        {
            return Marshal.PtrToStringUTF8(ptr);
        }
        finally
        {
            xshare_string_free(ptr);
        }
    }
}

public sealed class XShareNativeHandle : SafeHandle
{
    public XShareNativeHandle() : base(IntPtr.Zero, true) { }
    public XShareNativeHandle(IntPtr ptr) : base(IntPtr.Zero, true) => SetHandle(ptr);

    public override bool IsInvalid => handle == IntPtr.Zero;

    protected override bool ReleaseHandle()
    {
        NativeMethods.xshare_engine_destroy(handle);
        return true;
    }
}
