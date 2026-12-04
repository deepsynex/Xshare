using System.Buffers.Binary;
using System.Text;

namespace XShare.Core.Protocol;

public enum OsType : byte
{
    Unknown = 0,
    Android = 1,
    Windows = 2,
    MacOs = 3,
    Ios = 4,
    Linux = 5
}

public enum MessageType : ushort
{
    DiscoveryAnnounce = 0x0001,
    DiscoveryQuery = 0x0002,
    Hello = 0x0003,
    HelloAck = 0x0004,
    PairRequest = 0x0005,
    PairVerify = 0x0006,
    PairComplete = 0x0007,
    TransferOffer = 0x0010,
    TransferAccept = 0x0011,
    TransferReject = 0x0012,
    FileMetadata = 0x0013,
    DataChunk = 0x0020,
    ChunkAck = 0x0021,
    FileComplete = 0x0022,
    FileVerified = 0x0023,
    TransferPause = 0x0030,
    TransferResume = 0x0031,
    TransferCancel = 0x0032,
    TransferComplete = 0x0033,
    Ping = 0x0040,
    Pong = 0x0041,
    Error = 0x00FF
}

public enum ChunkAckStatus : byte
{
    Accepted = 0,
    DuplicateIgnored = 1,
    HashMismatchRetry = 2,
    WriteError = 3
}

public static class XspConstants
{
    public static readonly byte[] Magic = "XSP1"u8.ToArray();
    public const ushort Version1_0 = 0x0100;
    public const int HeaderSize = 72;
    public const int MaxPayloadSize = 16 * 1024 * 1024;
    public const uint DefaultChunkSize = 512 * 1024;

    public const ushort FlagAckRequested = 0x0001;
    public const ushort FlagFinalItem = 0x0008;

    public const uint TransportQuicLan = 1u << 0;
    public const uint TransportTcpTls = 1u << 1;
    public const uint TransportBle = 1u << 2;
    public const uint TransportWifiDirect = 1u << 3;
    public const string Alpn = "xsp/1";
}

public sealed record XspHeader(
    ushort Version,
    MessageType MsgType,
    ushort Flags,
    ushort Reserved,
    byte[] MessageId,
    byte[] SenderDeviceId,
    byte[] ReceiverDeviceId,
    ulong TimestampMs,
    uint PayloadLen)
{
    public void WriteTo(Span<byte> dest)
    {
        if (dest.Length < XspConstants.HeaderSize)
            throw new ArgumentException("Destination buffer smaller than 72 bytes.");

        XspConstants.Magic.CopyTo(dest[..4]);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(4, 2), Version);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(6, 2), (ushort)MsgType);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(8, 2), Flags);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(10, 2), Reserved);
        MessageId.AsSpan(0, 16).CopyTo(dest.Slice(12, 16));
        SenderDeviceId.AsSpan(0, 16).CopyTo(dest.Slice(28, 16));
        ReceiverDeviceId.AsSpan(0, 16).CopyTo(dest.Slice(44, 16));
        BinaryPrimitives.WriteUInt64BigEndian(dest.Slice(60, 8), TimestampMs);
        BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(68, 4), PayloadLen);
    }

    public static XspHeader Parse(ReadOnlySpan<byte> src)
    {
        if (src.Length < XspConstants.HeaderSize)
            throw new InvalidDataException("XSP header shorter than 72 bytes.");
        if (!src[..4].SequenceEqual(XspConstants.Magic))
            throw new InvalidDataException("Invalid XSP magic bytes.");

        ushort version = BinaryPrimitives.ReadUInt16BigEndian(src.Slice(4, 2));
        if ((version >> 8) != 1)
            throw new InvalidDataException($"Unsupported XSP major version: 0x{version:X4}");

        var msgType = (MessageType)BinaryPrimitives.ReadUInt16BigEndian(src.Slice(6, 2));
        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(src.Slice(8, 2));
        ushort reserved = BinaryPrimitives.ReadUInt16BigEndian(src.Slice(10, 2));
        var msgId = src.Slice(12, 16).ToArray();
        var senderId = src.Slice(28, 16).ToArray();
        var receiverId = src.Slice(44, 16).ToArray();
        ulong tsMs = BinaryPrimitives.ReadUInt64BigEndian(src.Slice(60, 8));
        uint payloadLen = BinaryPrimitives.ReadUInt32BigEndian(src.Slice(68, 4));
        if (payloadLen > XspConstants.MaxPayloadSize)
            throw new InvalidDataException($"Payload exceeds maximum: {payloadLen}");

        return new XspHeader(version, msgType, flags, reserved, msgId, senderId, receiverId, tsMs, payloadLen);
    }
}

public sealed record XspFrame(XspHeader Header, byte[] Payload)
{
    public byte[] Encode()
    {
        var outBytes = new byte[XspConstants.HeaderSize + Payload.Length];
        var hdr = Header with { PayloadLen = (uint)Payload.Length };
        hdr.WriteTo(outBytes.AsSpan(0, XspConstants.HeaderSize));
        Payload.CopyTo(outBytes.AsSpan(XspConstants.HeaderSize));
        return outBytes;
    }

    public static XspFrame Decode(ReadOnlySpan<byte> raw)
    {
        var header = XspHeader.Parse(raw);
        if (raw.Length != XspConstants.HeaderSize + header.PayloadLen)
            throw new InvalidDataException("XSP frame length mismatch.");
        return new XspFrame(header, raw.Slice(XspConstants.HeaderSize, (int)header.PayloadLen).ToArray());
    }

    public static async Task WriteFrameAsync(Stream stream, XspFrame frame, CancellationToken ct = default)
    {
        byte[] wire = frame.Encode();
        await stream.WriteAsync(wire, ct);
        await stream.FlushAsync(ct);
    }

    public static async Task<XspFrame?> ReadFrameAsync(Stream stream, CancellationToken ct = default)
    {
        byte[] hdrBuf = new byte[XspConstants.HeaderSize];
        int read = await ReadExactOrEofAsync(stream, hdrBuf, ct);
        if (read == 0) return null;
        if (read < XspConstants.HeaderSize)
            throw new EndOfStreamException("Truncated XSP header.");

        var header = XspHeader.Parse(hdrBuf);
        byte[] payload = header.PayloadLen == 0 ? Array.Empty<byte>() : new byte[header.PayloadLen];
        if (payload.Length > 0)
        {
            int bodyRead = await ReadExactOrEofAsync(stream, payload, ct);
            if (bodyRead < payload.Length)
                throw new EndOfStreamException("Truncated XSP payload.");
        }
        return new XspFrame(header, payload);
    }

    private static async Task<int> ReadExactOrEofAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
            if (n == 0) return offset == 0 ? 0 : offset;
            offset += n;
        }
        return offset;
    }
}

public sealed record DiscoveryAnnouncePayload(
    OsType OsType,
    uint TransportMask,
    ushort QuicPort,
    ushort TcpPort,
    ushort MaxStreams,
    uint MaxChunkSize,
    byte[] PublicKey32,
    string DeviceName,
    string DeviceModel);

public sealed record HelloPayload(
    ushort MinVersion,
    ushort MaxVersion,
    ushort SelectedVersion,
    uint TransportMask,
    ushort MaxParallelStreams,
    uint PreferredChunkSize,
    byte[] Nonce32,
    byte[] X25519Ephemeral32,
    byte[] Ed25519Pubkey32,
    byte[] Signature64);

public sealed record PairRequestPayload(
    byte[] PairingId,
    byte[] SasCommitmentSha256,
    byte[] InitiatorNonce,
    byte[] Signature);

public sealed record PairVerifyPayload(
    byte[] PairingId,
    byte[] ResponderNonce,
    bool UserConfirmed,
    byte[] Signature);

public sealed record PairCompletePayload(
    byte[] PairingId,
    byte Status,
    bool Trusted);

public sealed record FileOfferEntry(
    uint FileId,
    ulong SizeBytes,
    ulong MtimeMs,
    bool IsDir,
    byte[] Sha256,
    string RelativePath,
    string MimeType);

public sealed record TransferOfferPayload(
    byte[] TransferId,
    ulong ExpiresAtMs,
    uint TotalFiles,
    ulong TotalBytes,
    uint PreferredChunkSize,
    string SenderName,
    IReadOnlyList<FileOfferEntry> Files);

public sealed record ResumeFileEntry(uint FileId, ulong ConfirmedBytes, byte[] Bitmap);

public sealed record TransferAcceptPayload(
    byte[] TransferId,
    uint NegotiatedChunkSize,
    ushort MaxParallelStreams,
    IReadOnlyList<ResumeFileEntry> ResumeEntries);

public sealed record TransferRejectPayload(byte[] TransferId, ushort ReasonCode, string Reason);

public sealed record DataChunkPayload(
    byte[] TransferId,
    uint FileId,
    ulong ChunkIndex,
    ulong Offset,
    byte[] ChunkSha256,
    ReadOnlyMemory<byte> Data);

public sealed record ChunkAckPayload(
    byte[] TransferId,
    uint FileId,
    ulong ChunkIndex,
    ChunkAckStatus Status,
    uint WindowCredits);

public sealed record FileCompletePayload(byte[] TransferId, uint FileId, byte[] ExpectedSha256);

public sealed record FileVerifiedPayload(byte[] TransferId, uint FileId, byte Status, byte[] ActualSha256);

public sealed record ErrorPayload(ushort ErrorCode, bool Fatal, string Message);

public static class XspCodec
{
    public static byte[] EncodeDiscoveryAnnounce(DiscoveryAnnouncePayload p)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)p.OsType);
        WriteU32(ms, p.TransportMask);
        WriteU16(ms, p.QuicPort);
        WriteU16(ms, p.TcpPort);
        WriteU16(ms, p.MaxStreams);
        WriteU32(ms, p.MaxChunkSize);
        ms.Write(p.PublicKey32, 0, 32);
        WriteStr16(ms, p.DeviceName);
        WriteStr16(ms, p.DeviceModel);
        return ms.ToArray();
    }

    public static DiscoveryAnnouncePayload DecodeDiscoveryAnnounce(ReadOnlySpan<byte> buf)
    {
        int pos = 0;
        var os = (OsType)buf[pos++];
        uint mask = ReadU32(buf, ref pos);
        ushort qp = ReadU16(buf, ref pos);
        ushort tp = ReadU16(buf, ref pos);
        ushort streams = ReadU16(buf, ref pos);
        uint maxChunk = ReadU32(buf, ref pos);
        byte[] pk = buf.Slice(pos, 32).ToArray(); pos += 32;
        string name = ReadStr16(buf, ref pos);
        string model = ReadStr16(buf, ref pos);
        return new DiscoveryAnnouncePayload(os, mask, qp, tp, streams, maxChunk, pk, name, model);
    }

    public static byte[] EncodeHello(HelloPayload p)
    {
        using var ms = new MemoryStream(176);
        WriteU16(ms, p.MinVersion);
        WriteU16(ms, p.MaxVersion);
        WriteU16(ms, p.SelectedVersion);
        WriteU32(ms, p.TransportMask);
        WriteU16(ms, p.MaxParallelStreams);
        WriteU32(ms, p.PreferredChunkSize);
        ms.Write(p.Nonce32, 0, 32);
        ms.Write(p.X25519Ephemeral32, 0, 32);
        ms.Write(p.Ed25519Pubkey32, 0, 32);
        ms.Write(p.Signature64, 0, 64);
        return ms.ToArray();
    }

    public static HelloPayload DecodeHello(ReadOnlySpan<byte> buf)
    {
        int pos = 0;
        ushort minV = ReadU16(buf, ref pos);
        ushort maxV = ReadU16(buf, ref pos);
        ushort selV = ReadU16(buf, ref pos);
        uint mask = ReadU32(buf, ref pos);
        ushort streams = ReadU16(buf, ref pos);
        uint chunk = ReadU32(buf, ref pos);
        byte[] nonce = buf.Slice(pos, 32).ToArray(); pos += 32;
        byte[] xpub = buf.Slice(pos, 32).ToArray(); pos += 32;
        byte[] epub = buf.Slice(pos, 32).ToArray(); pos += 32;
        byte[] sig = buf.Slice(pos, 64).ToArray();
        return new HelloPayload(minV, maxV, selV, mask, streams, chunk, nonce, xpub, epub, sig);
    }

    public static byte[] EncodePairRequest(PairRequestPayload p)
    {
        var outBuf = new byte[144];
        p.PairingId.AsSpan(0, 16).CopyTo(outBuf.AsSpan(0, 16));
        p.SasCommitmentSha256.AsSpan(0, 32).CopyTo(outBuf.AsSpan(16, 32));
        p.InitiatorNonce.AsSpan(0, 32).CopyTo(outBuf.AsSpan(48, 32));
        p.Signature.AsSpan(0, 64).CopyTo(outBuf.AsSpan(80, 64));
        return outBuf;
    }

    public static PairRequestPayload DecodePairRequest(ReadOnlySpan<byte> buf)
    {
        if (buf.Length < 144) throw new InvalidDataException("Truncated PairRequest.");
        return new PairRequestPayload(
            buf[..16].ToArray(),
            buf.Slice(16, 32).ToArray(),
            buf.Slice(48, 32).ToArray(),
            buf.Slice(80, 64).ToArray());
    }

    public static byte[] EncodePairVerify(PairVerifyPayload p)
    {
        var outBuf = new byte[113];
        p.PairingId.AsSpan(0, 16).CopyTo(outBuf.AsSpan(0, 16));
        p.ResponderNonce.AsSpan(0, 32).CopyTo(outBuf.AsSpan(16, 32));
        outBuf[48] = p.UserConfirmed ? (byte)1 : (byte)0;
        p.Signature.AsSpan(0, 64).CopyTo(outBuf.AsSpan(49, 64));
        return outBuf;
    }

    public static PairVerifyPayload DecodePairVerify(ReadOnlySpan<byte> buf)
    {
        if (buf.Length < 113) throw new InvalidDataException("Truncated PairVerify.");
        return new PairVerifyPayload(
            buf[..16].ToArray(),
            buf.Slice(16, 32).ToArray(),
            buf[48] != 0,
            buf.Slice(49, 64).ToArray());
    }

    public static byte[] EncodePairComplete(PairCompletePayload p) =>
        [.. p.PairingId.AsSpan(0, 16), p.Status, p.Trusted ? (byte)1 : (byte)0];

    public static PairCompletePayload DecodePairComplete(ReadOnlySpan<byte> buf)
    {
        if (buf.Length < 18) throw new InvalidDataException("Truncated PairComplete.");
        return new PairCompletePayload(buf[..16].ToArray(), buf[16], buf[17] != 0);
    }

    public static byte[] EncodeTransferOffer(TransferOfferPayload o)
    {
        using var ms = new MemoryStream();
        ms.Write(o.TransferId, 0, 16);
        WriteU64(ms, o.ExpiresAtMs);
        WriteU32(ms, o.TotalFiles);
        WriteU64(ms, o.TotalBytes);
        WriteU32(ms, o.PreferredChunkSize);
        WriteStr16(ms, o.SenderName);
        foreach (var f in o.Files)
        {
            WriteU32(ms, f.FileId);
            WriteU64(ms, f.SizeBytes);
            WriteU64(ms, f.MtimeMs);
            ms.WriteByte(f.IsDir ? (byte)1 : (byte)0);
            ms.Write(f.Sha256, 0, 32);
            WriteStr16(ms, f.RelativePath);
            WriteStr16(ms, f.MimeType);
        }
        return ms.ToArray();
    }

    public static TransferOfferPayload DecodeTransferOffer(ReadOnlySpan<byte> buf)
    {
        int pos = 0;
        byte[] tid = buf.Slice(pos, 16).ToArray(); pos += 16;
        ulong exp = ReadU64(buf, ref pos);
        uint count = ReadU32(buf, ref pos);
        ulong total = ReadU64(buf, ref pos);
        uint chunk = ReadU32(buf, ref pos);
        string sender = ReadStr16(buf, ref pos);
        var files = new List<FileOfferEntry>((int)Math.Min(count, 100_000));
        for (uint i = 0; i < count; i++)
        {
            uint fid = ReadU32(buf, ref pos);
            ulong sz = ReadU64(buf, ref pos);
            ulong mtime = ReadU64(buf, ref pos);
            bool isDir = buf[pos++] != 0;
            byte[] sha = buf.Slice(pos, 32).ToArray(); pos += 32;
            string rel = ReadStr16(buf, ref pos);
            string mime = ReadStr16(buf, ref pos);
            files.Add(new FileOfferEntry(fid, sz, mtime, isDir, sha, rel, mime));
        }
        return new TransferOfferPayload(tid, exp, count, total, chunk, sender, files);
    }

    public static byte[] EncodeTransferAccept(TransferAcceptPayload a)
    {
        using var ms = new MemoryStream();
        ms.Write(a.TransferId, 0, 16);
        WriteU32(ms, a.NegotiatedChunkSize);
        WriteU16(ms, a.MaxParallelStreams);
        WriteU32(ms, (uint)a.ResumeEntries.Count);
        foreach (var r in a.ResumeEntries)
        {
            WriteU32(ms, r.FileId);
            WriteU64(ms, r.ConfirmedBytes);
            WriteU32(ms, (uint)r.Bitmap.Length);
            ms.Write(r.Bitmap, 0, r.Bitmap.Length);
        }
        return ms.ToArray();
    }

    public static TransferAcceptPayload DecodeTransferAccept(ReadOnlySpan<byte> buf)
    {
        int pos = 0;
        byte[] tid = buf.Slice(pos, 16).ToArray(); pos += 16;
        uint chunk = ReadU32(buf, ref pos);
        ushort streams = ReadU16(buf, ref pos);
        uint count = ReadU32(buf, ref pos);
        var entries = new List<ResumeFileEntry>((int)Math.Min(count, 100_000));
        for (uint i = 0; i < count; i++)
        {
            uint fid = ReadU32(buf, ref pos);
            ulong conf = ReadU64(buf, ref pos);
            uint bLen = ReadU32(buf, ref pos);
            byte[] bm = buf.Slice(pos, (int)bLen).ToArray(); pos += (int)bLen;
            entries.Add(new ResumeFileEntry(fid, conf, bm));
        }
        return new TransferAcceptPayload(tid, chunk, streams, entries);
    }

    public static byte[] EncodeTransferReject(TransferRejectPayload r)
    {
        using var ms = new MemoryStream();
        ms.Write(r.TransferId, 0, 16);
        WriteU16(ms, r.ReasonCode);
        WriteStr16(ms, r.Reason);
        return ms.ToArray();
    }

    public static TransferRejectPayload DecodeTransferReject(ReadOnlySpan<byte> buf)
    {
        int pos = 0;
        byte[] tid = buf.Slice(pos, 16).ToArray(); pos += 16;
        ushort code = ReadU16(buf, ref pos);
        string reason = ReadStr16(buf, ref pos);
        return new TransferRejectPayload(tid, code, reason);
    }

    public static byte[] EncodeDataChunk(DataChunkPayload c)
    {
        var outBuf = new byte[72 + c.Data.Length];
        c.TransferId.AsSpan(0, 16).CopyTo(outBuf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(outBuf.AsSpan(16, 4), c.FileId);
        BinaryPrimitives.WriteUInt64BigEndian(outBuf.AsSpan(20, 8), c.ChunkIndex);
        BinaryPrimitives.WriteUInt64BigEndian(outBuf.AsSpan(28, 8), c.Offset);
        BinaryPrimitives.WriteUInt32BigEndian(outBuf.AsSpan(36, 4), (uint)c.Data.Length);
        c.ChunkSha256.AsSpan(0, 32).CopyTo(outBuf.AsSpan(40, 32));
        c.Data.Span.CopyTo(outBuf.AsSpan(72));
        return outBuf;
    }

    public static DataChunkPayload DecodeDataChunk(ReadOnlySpan<byte> buf)
    {
        byte[] tid = buf[..16].ToArray();
        uint fid = BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(16, 4));
        ulong idx = BinaryPrimitives.ReadUInt64BigEndian(buf.Slice(20, 8));
        ulong offset = BinaryPrimitives.ReadUInt64BigEndian(buf.Slice(28, 8));
        uint dataLen = BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(36, 4));
        byte[] sha = buf.Slice(40, 32).ToArray();
        byte[] data = buf.Slice(72, (int)dataLen).ToArray();
        return new DataChunkPayload(tid, fid, idx, offset, sha, data);
    }

    public static byte[] EncodeChunkAck(ChunkAckPayload a)
    {
        var buf = new byte[33];
        a.TransferId.AsSpan(0, 16).CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), a.FileId);
        BinaryPrimitives.WriteUInt64BigEndian(buf.AsSpan(20, 8), a.ChunkIndex);
        buf[28] = (byte)a.Status;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(29, 4), a.WindowCredits);
        return buf;
    }

    public static ChunkAckPayload DecodeChunkAck(ReadOnlySpan<byte> buf)
    {
        byte[] tid = buf[..16].ToArray();
        uint fid = BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(16, 4));
        ulong idx = BinaryPrimitives.ReadUInt64BigEndian(buf.Slice(20, 8));
        var status = (ChunkAckStatus)buf[28];
        uint credits = BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(29, 4));
        return new ChunkAckPayload(tid, fid, idx, status, credits);
    }

    public static byte[] EncodeFileComplete(FileCompletePayload c)
    {
        var buf = new byte[52];
        c.TransferId.AsSpan(0, 16).CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), c.FileId);
        c.ExpectedSha256.AsSpan(0, 32).CopyTo(buf.AsSpan(20, 32));
        return buf;
    }

    public static FileCompletePayload DecodeFileComplete(ReadOnlySpan<byte> buf)
    {
        return new FileCompletePayload(
            buf[..16].ToArray(),
            BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(16, 4)),
            buf.Slice(20, 32).ToArray());
    }

    public static byte[] EncodeFileVerified(FileVerifiedPayload v)
    {
        var buf = new byte[53];
        v.TransferId.AsSpan(0, 16).CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), v.FileId);
        buf[20] = v.Status;
        v.ActualSha256.AsSpan(0, 32).CopyTo(buf.AsSpan(21, 32));
        return buf;
    }

    public static FileVerifiedPayload DecodeFileVerified(ReadOnlySpan<byte> buf)
    {
        return new FileVerifiedPayload(
            buf[..16].ToArray(),
            BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(16, 4)),
            buf[20],
            buf.Slice(21, 32).ToArray());
    }

    public static byte[] EncodeError(ErrorPayload e)
    {
        using var ms = new MemoryStream();
        WriteU16(ms, e.ErrorCode);
        ms.WriteByte(e.Fatal ? (byte)1 : (byte)0);
        WriteStr16(ms, e.Message);
        return ms.ToArray();
    }

    public static ErrorPayload DecodeError(ReadOnlySpan<byte> buf)
    {
        int pos = 0;
        ushort code = ReadU16(buf, ref pos);
        bool fatal = buf[pos++] != 0;
        string msg = ReadStr16(buf, ref pos);
        return new ErrorPayload(code, fatal, msg);
    }

    private static void WriteU16(Stream s, ushort v)
    {
        Span<byte> b = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(b, v);
        s.Write(b);
    }

    private static void WriteU32(Stream s, uint v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, v);
        s.Write(b);
    }

    private static void WriteU64(Stream s, ulong v)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(b, v);
        s.Write(b);
    }

    private static void WriteStr16(Stream s, string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        if (bytes.Length > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(text));
        WriteU16(s, (ushort)bytes.Length);
        s.Write(bytes);
    }

    private static ushort ReadU16(ReadOnlySpan<byte> b, ref int pos)
    {
        ushort v = BinaryPrimitives.ReadUInt16BigEndian(b.Slice(pos, 2));
        pos += 2;
        return v;
    }

    private static uint ReadU32(ReadOnlySpan<byte> b, ref int pos)
    {
        uint v = BinaryPrimitives.ReadUInt32BigEndian(b.Slice(pos, 4));
        pos += 4;
        return v;
    }

    private static ulong ReadU64(ReadOnlySpan<byte> b, ref int pos)
    {
        ulong v = BinaryPrimitives.ReadUInt64BigEndian(b.Slice(pos, 8));
        pos += 8;
        return v;
    }

    private static string ReadStr16(ReadOnlySpan<byte> b, ref int pos)
    {
        ushort len = ReadU16(b, ref pos);
        string s = Encoding.UTF8.GetString(b.Slice(pos, len));
        pos += len;
        return s;
    }
}
