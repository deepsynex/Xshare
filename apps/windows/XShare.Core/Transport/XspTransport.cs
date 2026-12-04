using System.IO.Pipelines;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Authentication;
using XShare.Core.Protocol;
using XShare.Core.Security;

namespace XShare.Core.Transport;

public interface IXspStream : IAsyncDisposable
{
    Task WriteFrameAsync(XspFrame frame, CancellationToken ct = default);
    Task<XspFrame?> ReadFrameAsync(CancellationToken ct = default);
}

public interface IXspSession : IAsyncDisposable
{
    bool SupportsParallelStreams { get; }
    string TransportLabel { get; }
    IPEndPoint? RemoteEndPoint { get; }
    string? BleAddress => null;
    Task<IXspStream> OpenStreamAsync(CancellationToken ct = default);
    Task<IXspStream> AcceptStreamAsync(CancellationToken ct = default);
}

public interface IBleGattTransportBridge
{
    Task<IXspSession> ConnectClientAsync(string bleAddress, CancellationToken ct = default);
}

/// <summary>
/// Full-duplex stream backed by two async System.IO.Pipelines for WinRT BLE GATT & offline P2P tests.
/// </summary>
public sealed class DuplexPipeStream : Stream
{
    private readonly Stream _readStream;
    private readonly Stream _writeStream;
    private readonly Action? _onDispose;
    private int _disposed;

    private DuplexPipeStream(Stream readStream, Stream writeStream, Action? onDispose = null)
    {
        _readStream = readStream;
        _writeStream = writeStream;
        _onDispose = onDispose;
    }

    public static (DuplexPipeStream Client, DuplexPipeStream Server) CreatePair(Action? onClientClose = null, Action? onServerClose = null)
    {
        var aToB = new Pipe();
        var bToA = new Pipe();
        var client = new DuplexPipeStream(bToA.Reader.AsStream(), aToB.Writer.AsStream(), onClientClose);
        var server = new DuplexPipeStream(aToB.Reader.AsStream(), bToA.Writer.AsStream(), onServerClose);
        return (client, server);
    }

    public static (DuplexPipeStream Stream, Func<ReadOnlyMemory<byte>, Task> PushInboundAsync, Func<byte[], CancellationToken, Task<int>> PullOutboundAsync, Action CompleteInbound) CreateBridgedEndpoint(Action? onDispose = null)
    {
        var inbound = new Pipe();
        var outbound = new Pipe();
        var inReader = inbound.Reader.AsStream();
        var inWriter = inbound.Writer;
        var outWriter = outbound.Writer.AsStream();
        var outReader = outbound.Reader.AsStream();

        var stream = new DuplexPipeStream(inReader, outWriter, () =>
        {
            try { inWriter.Complete(); } catch { }
            try { outbound.Writer.Complete(); } catch { }
            onDispose?.Invoke();
        });

        async Task PushInboundAsync(ReadOnlyMemory<byte> data)
        {
            await inWriter.WriteAsync(data);
            await inWriter.FlushAsync();
        }

        Task<int> PullOutboundAsync(byte[] buf, CancellationToken ct) =>
            outReader.ReadAsync(buf, 0, buf.Length, ct);

        void CompleteInbound()
        {
            try { inWriter.Complete(); } catch { }
            try { outbound.Reader.Complete(); } catch { }
        }

        return (stream, PushInboundAsync, PullOutboundAsync, CompleteInbound);
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => _writeStream.Flush();
    public override Task FlushAsync(CancellationToken ct) => _writeStream.FlushAsync(ct);
    public override int Read(byte[] buffer, int offset, int count) => _readStream.Read(buffer, offset, count);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => _readStream.ReadAsync(buffer, offset, count, ct);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => _readStream.ReadAsync(buffer, ct);
    public override void Write(byte[] buffer, int offset, int count) => _writeStream.Write(buffer, offset, count);
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => _writeStream.WriteAsync(buffer, offset, count, ct);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => _writeStream.WriteAsync(buffer, ct);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && disposing)
        {
            try { _writeStream.Dispose(); } catch { }
            try { _readStream.Dispose(); } catch { }
            _onDispose?.Invoke();
        }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            try { await _writeStream.DisposeAsync(); } catch { }
            try { await _readStream.DisposeAsync(); } catch { }
            _onDispose?.Invoke();
        }
        await base.DisposeAsync();
    }
}

public sealed class BleGattXspSession(Stream duplex, string bleAddress) : IXspSession
{
    private int _claimed;
    public bool SupportsParallelStreams => false;
    public string TransportLabel => "Bluetooth BLE (Offline P2P)";
    public IPEndPoint? RemoteEndPoint => null;
    public string? BleAddress => bleAddress;

    public Task<IXspStream> OpenStreamAsync(CancellationToken ct = default)
    {
        if (Interlocked.Exchange(ref _claimed, 1) != 0)
            throw new InvalidOperationException("Single BLE GATT stream already claimed.");
        return Task.FromResult<IXspStream>(new ManagedStreamWrapper(duplex));
    }

    public Task<IXspStream> AcceptStreamAsync(CancellationToken ct = default) => OpenStreamAsync(ct);

    public ValueTask DisposeAsync() => duplex.DisposeAsync();
}

internal sealed class ManagedStreamWrapper(Stream inner, Func<ValueTask>? extraDispose = null) : IXspStream
{
    public Task WriteFrameAsync(XspFrame frame, CancellationToken ct = default) =>
        XspFrame.WriteFrameAsync(inner, frame, ct);

    public Task<XspFrame?> ReadFrameAsync(CancellationToken ct = default) =>
        XspFrame.ReadFrameAsync(inner, ct);

    public async ValueTask DisposeAsync()
    {
        await inner.DisposeAsync();
        if (extraDispose != null) await extraDispose();
    }
}

[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
internal sealed class QuicXspSession(QuicConnection conn) : IXspSession
{
    public bool SupportsParallelStreams => true;
    public string TransportLabel => "QUIC (TLS 1.3)";
    public IPEndPoint? RemoteEndPoint => conn.RemoteEndPoint;

    public async Task<IXspStream> OpenStreamAsync(CancellationToken ct = default)
    {
        var qs = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, ct);
        return new ManagedStreamWrapper(qs);
    }

    public async Task<IXspStream> AcceptStreamAsync(CancellationToken ct = default)
    {
        var qs = await conn.AcceptInboundStreamAsync(ct);
        return new ManagedStreamWrapper(qs);
    }

    public ValueTask DisposeAsync() => conn.DisposeAsync();
}

internal sealed class TcpTlsXspSession(TcpClient tcp, SslStream ssl) : IXspSession
{
    private int _claimed;
    public bool SupportsParallelStreams => false;
    public string TransportLabel => "TCP + TLS 1.3";
    public IPEndPoint? RemoteEndPoint => tcp.Client.RemoteEndPoint as IPEndPoint;

    public Task<IXspStream> OpenStreamAsync(CancellationToken ct = default)
    {
        if (Interlocked.Exchange(ref _claimed, 1) != 0)
            throw new InvalidOperationException("Single TCP+TLS stream already claimed.");
        return Task.FromResult<IXspStream>(new ManagedStreamWrapper(ssl));
    }

    public Task<IXspStream> AcceptStreamAsync(CancellationToken ct = default) => OpenStreamAsync(ct);

    public async ValueTask DisposeAsync()
    {
        await ssl.DisposeAsync();
        tcp.Dispose();
    }
}

public static class XspTransport
{
    [SupportedOSPlatformGuard("windows")]
    [SupportedOSPlatformGuard("linux")]
    [SupportedOSPlatformGuard("macos")]
    public static bool IsQuicAvailable() =>
        (OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        && QuicListener.IsSupported && QuicConnection.IsSupported;

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public static async Task<(QuicListener? Quic, TcpListener Tcp, ushort QuicPort, ushort TcpPort)> BindListenersAsync(
        DeviceIdentity identity,
        int quicPort,
        int tcpPort,
        CancellationToken ct = default)
    {
        QuicListener? quic = null;
        ushort actualQuicPort = 0;
        if (IsQuicAvailable())
        {
            var serverAuth = new SslServerAuthenticationOptions
            {
                ServerCertificate = identity.TlsCertificate,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol(XspConstants.Alpn)]
            };
            quic = await QuicListener.ListenAsync(new QuicListenerOptions
            {
                ListenEndPoint = new IPEndPoint(IPAddress.Any, quicPort),
                ApplicationProtocols = [new SslApplicationProtocol(XspConstants.Alpn)],
                ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
                {
                    DefaultStreamErrorCode = 0x100,
                    DefaultCloseErrorCode = 0x101,
                    MaxInboundBidirectionalStreams = 64,
                    ServerAuthenticationOptions = serverAuth
                })
            }, ct);
            actualQuicPort = (ushort)quic.LocalEndPoint.Port;
        }

        var tcp = new TcpListener(IPAddress.Any, tcpPort);
        tcp.Start();
        ushort actualTcpPort = (ushort)((IPEndPoint)tcp.LocalEndpoint).Port;
        return (quic, tcp, actualQuicPort, actualTcpPort);
    }

    public static async Task<IXspSession> AcceptTcpTlsAsync(TcpListener listener, DeviceIdentity identity, CancellationToken ct)
    {
        var tcp = await listener.AcceptTcpClientAsync(ct);
        tcp.NoDelay = true;
        var ssl = new SslStream(tcp.GetStream(), false);
        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificate = identity.TlsCertificate,
            ClientCertificateRequired = false,
            EnabledSslProtocols = SslProtocols.Tls13,
            ApplicationProtocols = [new SslApplicationProtocol(XspConstants.Alpn)]
        }, ct);
        return new TcpTlsXspSession(tcp, ssl);
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public static async Task<IXspSession> AcceptQuicAsync(QuicListener listener, CancellationToken ct)
    {
        var conn = await listener.AcceptConnectionAsync(ct);
        return new QuicXspSession(conn);
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public static async Task<IXspSession> ConnectBestAsync(
        IPAddress addr,
        ushort quicPort,
        ushort tcpPort,
        bool preferQuic = true,
        CancellationToken ct = default)
    {
        if (preferQuic && quicPort > 0 && IsQuicAvailable())
        {
            try
            {
                var qConn = await QuicConnection.ConnectAsync(new QuicClientConnectionOptions
                {
                    RemoteEndPoint = new IPEndPoint(addr, quicPort),
                    DefaultStreamErrorCode = 0x100,
                    DefaultCloseErrorCode = 0x101,
                    MaxInboundBidirectionalStreams = 64,
                    ClientAuthenticationOptions = new SslClientAuthenticationOptions
                    {
                        TargetHost = "localhost",
                        EnabledSslProtocols = SslProtocols.Tls13,
                        ApplicationProtocols = [new SslApplicationProtocol(XspConstants.Alpn)],
                        RemoteCertificateValidationCallback = (_, _, _, _) => true // Bound via Ed25519 Hello signature
                    }
                }, ct);
                return new QuicXspSession(qConn);
            }
            catch
            {
                // Automatic fallback to TCP + TLS 1.3 if UDP/QUIC is blocked.
            }
        }

        if (tcpPort == 0)
            throw new IOException("No TCP+TLS fallback port available.");

        var tcp = new TcpClient { NoDelay = true };
        await tcp.ConnectAsync(addr, tcpPort, ct);
        var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            EnabledSslProtocols = SslProtocols.Tls13,
            ApplicationProtocols = [new SslApplicationProtocol(XspConstants.Alpn)]
        }, ct);
        return new TcpTlsXspSession(tcp, ssl);
    }
}
