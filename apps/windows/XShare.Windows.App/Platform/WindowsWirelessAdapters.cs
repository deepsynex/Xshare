using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using System.Text;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Enumeration;
using Windows.Devices.WiFiDirect;
using XShare.Core.Protocol;
using XShare.Core.Transport;

namespace XShare.Windows.App.Platform;

public sealed record WindowsBleBeacon(
    ulong BluetoothAddress,
    string DeviceIdPrefixHex,
    OsType OsType,
    ushort Port,
    string? Ipv4,
    short Rssi,
    string? LocalName = null);

/// <summary>
/// WinRT Bluetooth LE (Advertisement + GATT Server/Client) and Wi-Fi Direct platform adapters.
/// Works offline even when Wi-Fi is disabled (`0.0.0.0` beacon + full GATT XSP stream transport).
/// </summary>
public sealed class WindowsWirelessAdapters : IBleGattTransportBridge, IDisposable
{
    private static readonly Guid XShareServiceGuid = Guid.Parse("78535031-5853-4841-5245-303030303031");
    private static readonly Guid XShareRxCharGuid = Guid.Parse("78535031-5853-4841-5245-303030303032");
    private static readonly Guid XShareTxCharGuid = Guid.Parse("78535031-5853-4841-5245-303030303033");
    private static readonly Guid XShareInfoCharGuid = Guid.Parse("78535031-5853-4841-5245-303030303034");

    private sealed class ServerClientPipe
    {
        public required Func<ReadOnlyMemory<byte>, Task> PushInboundAsync { get; init; }
        public required Action CompleteInbound { get; init; }
        public required BleGattXspSession Session { get; init; }
    }

    private BluetoothLEAdvertisementWatcher? _bleWatcher;
    private BluetoothLEAdvertisementPublisher? _blePublisher;
    private GattServiceProvider? _gattProvider;
    private GattLocalCharacteristic? _rxChar;
    private GattLocalCharacteristic? _txChar;
    private GattLocalCharacteristic? _infoChar;
    private WiFiDirectAdvertisementPublisher? _wifiDirectPublisher;
    private DeviceWatcher? _wifiDirectWatcher;
    private readonly ConcurrentDictionary<string, ServerClientPipe> _serverClients = new(StringComparer.OrdinalIgnoreCase);
    private byte[] _localDeviceId = [];
    private ushort _localQuicPort;
    private string _localDeviceName = Environment.MachineName;

    public bool BlePeripheralSupported { get; private set; }
    public bool BleGattServerActive { get; private set; }
    public bool WifiDirectLegacyApActive { get; private set; }
    public string? WifiDirectSsid { get; private set; }
    public string? WifiDirectPassphrase { get; private set; }

    public event Action<WindowsBleBeacon>? OnBlePeerDiscovered;
    public event Action<IXspSession>? OnIncomingBleSession;

    public async Task StartAsync(byte[] deviceId, ushort quicPort, string deviceName = "")
    {
        _localDeviceId = deviceId;
        _localQuicPort = quicPort;
        if (!string.IsNullOrWhiteSpace(deviceName))
            _localDeviceName = deviceName;

        try
        {
            var adapter = await BluetoothAdapter.GetDefaultAsync();
            if (adapter != null)
            {
                BlePeripheralSupported = adapter.IsPeripheralRoleSupported;
                StartBleWatcher();
                await StartBleGattServerAsync();
                PublishBleBeacon();
                NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
            }
        }
        catch
        {
            // Continue cleanly with LAN / Wi-Fi Direct if Bluetooth radio is off.
        }

        try
        {
            _wifiDirectWatcher = DeviceInformation.CreateWatcher(
                WiFiDirectDevice.GetDeviceSelector(WiFiDirectDeviceSelectorType.AssociationEndpoint));
            _wifiDirectWatcher.Start();
        }
        catch
        {
            // Wi-Fi Direct P2P watcher unavailable when Wi-Fi radio is off.
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        try { PublishBleBeacon(); } catch { }
    }

    private void StartBleWatcher()
    {
        _bleWatcher = new BluetoothLEAdvertisementWatcher
        {
            ScanningMode = BluetoothLEScanningMode.Active
        };
        _bleWatcher.Received += (_, args) =>
        {
            string? localName = string.IsNullOrWhiteSpace(args.Advertisement.LocalName)
                ? null
                : args.Advertisement.LocalName.Trim();

            bool emittedServiceData = false;
            foreach (var section in args.Advertisement.DataSections)
            {
                if (section.DataType == 0x21) // 128-bit Service Data UUID
                {
                    byte[] raw = section.Data.ToArray();
                    if (raw.Length == 36 && raw[16] == 'X' && raw[17] == 'S' && raw[18] == 0x10)
                    {
                        var payload = raw.AsSpan(16, 20);
                        var os = (OsType)payload[3];
                        string prefix = Convert.ToHexStringLower(payload.Slice(4, 8));
                        ushort port = (ushort)((payload[13] << 8) | payload[14]);
                        string? ip = payload.Slice(15, 4).ToArray().Any(b => b != 0)
                            ? $"{payload[15]}.{payload[16]}.{payload[17]}.{payload[18]}"
                            : null;
                        emittedServiceData = true;
                        OnBlePeerDiscovered?.Invoke(new WindowsBleBeacon(
                            args.BluetoothAddress, prefix, os, port, ip, args.RawSignalStrengthInDBm, localName));
                    }
                }
            }

            if (!emittedServiceData && args.Advertisement.ServiceUuids.Contains(XShareServiceGuid))
            {
                // iOS peripherals strip ServiceData and advertise ServiceUUID + LocalName only.
                byte[] addrHash = SHA256.HashData(Encoding.UTF8.GetBytes($"BLE:{args.BluetoothAddress:X12}"));
                string fallbackPrefix = Convert.ToHexStringLower(addrHash.AsSpan(0, 8));
                OnBlePeerDiscovered?.Invoke(new WindowsBleBeacon(
                    args.BluetoothAddress,
                    fallbackPrefix,
                    OsType.Ios,
                    48555,
                    null,
                    args.RawSignalStrengthInDBm,
                    localName));
            }
        };
        _bleWatcher.Start();
    }

    private void PublishBleBeacon()
    {
        if (!BlePeripheralSupported || _localDeviceId.Length < 8) return;
        try { _blePublisher?.Stop(); } catch { }

        _blePublisher = new BluetoothLEAdvertisementPublisher();
        byte[] localIp = GetPrimaryLanIpv4Bytes();
        var beacon = new byte[36];
        byte[] uuidLe = XShareServiceGuid.ToByteArray(bigEndian: true);
        Array.Reverse(uuidLe);
        uuidLe.CopyTo(beacon, 0);
        beacon[16] = (byte)'X';
        beacon[17] = (byte)'S';
        beacon[18] = 0x10;
        beacon[19] = (byte)OsType.Windows;
        _localDeviceId.AsSpan(0, 8).CopyTo(beacon.AsSpan(20, 8));
        beacon[28] = localIp.Any(b => b != 0) ? (byte)0x07 : (byte)0x03;
        beacon[29] = (byte)(_localQuicPort >> 8);
        beacon[30] = (byte)(_localQuicPort & 0xFF);
        localIp.CopyTo(beacon, 31);
        beacon[35] = 0xA5;
        _blePublisher.Advertisement.DataSections.Add(new BluetoothLEAdvertisementDataSection(0x21, beacon.AsBuffer()));
        _blePublisher.Start();
    }

    private async Task StartBleGattServerAsync()
    {
        if (!BlePeripheralSupported) return;
        var created = await GattServiceProvider.CreateAsync(XShareServiceGuid);
        if (created.Error != BluetoothError.Success) return;
        _gattProvider = created.ServiceProvider;

        var rxRes = await _gattProvider.Service.CreateCharacteristicAsync(
            XShareRxCharGuid,
            new GattLocalCharacteristicParameters
            {
                CharacteristicProperties = GattCharacteristicProperties.Write | GattCharacteristicProperties.WriteWithoutResponse,
                WriteProtectionLevel = GattProtectionLevel.Plain
            });
        if (rxRes.Error == BluetoothError.Success)
        {
            _rxChar = rxRes.Characteristic;
            _rxChar.WriteRequested += async (_, args) =>
            {
                var deferral = args.GetDeferral();
                try
                {
                    var req = await args.GetRequestAsync();
                    if (req == null) return;
                    byte[] bytes = req.Value.ToArray();
                    string key = args.Session.DeviceId.Id;
                    var pipe = GetOrCreateServerPipe(key);
                    await pipe.PushInboundAsync(bytes);
                    if (req.Option == GattWriteOption.WriteWithResponse)
                        req.Respond();
                }
                catch { }
                finally
                {
                    deferral.Complete();
                }
            };
        }

        var txRes = await _gattProvider.Service.CreateCharacteristicAsync(
            XShareTxCharGuid,
            new GattLocalCharacteristicParameters
            {
                CharacteristicProperties = GattCharacteristicProperties.Notify | GattCharacteristicProperties.Indicate | GattCharacteristicProperties.Read,
                ReadProtectionLevel = GattProtectionLevel.Plain
            });
        if (txRes.Error == BluetoothError.Success)
            _txChar = txRes.Characteristic;

        var infoRes = await _gattProvider.Service.CreateCharacteristicAsync(
            XShareInfoCharGuid,
            new GattLocalCharacteristicParameters
            {
                CharacteristicProperties = GattCharacteristicProperties.Read,
                ReadProtectionLevel = GattProtectionLevel.Plain
            });
        if (infoRes.Error == BluetoothError.Success)
        {
            _infoChar = infoRes.Characteristic;
            _infoChar.ReadRequested += async (_, args) =>
            {
                var deferral = args.GetDeferral();
                try
                {
                    var req = await args.GetRequestAsync();
                    req?.RespondWithValue(BuildDeviceInfoPayload().AsBuffer());
                }
                catch { }
                finally
                {
                    deferral.Complete();
                }
            };
        }

        _gattProvider.StartAdvertising(new GattServiceProviderAdvertisingParameters
        {
            IsDiscoverable = false,
            IsConnectable = true
        });
        BleGattServerActive = true;
    }

    private ServerClientPipe GetOrCreateServerPipe(string clientKey)
    {
        if (_serverClients.TryGetValue(clientKey, out var existing))
            return existing;

        var (stream, pushIn, pullOut, completeIn) = DuplexPipeStream.CreateBridgedEndpoint(() =>
        {
            _serverClients.TryRemove(clientKey, out _);
        });
        var session = new BleGattXspSession(stream, clientKey);
        var pipe = new ServerClientPipe
        {
            PushInboundAsync = pushIn,
            CompleteInbound = completeIn,
            Session = session
        };
        if (_serverClients.TryAdd(clientKey, pipe))
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    var buf = new byte[4096];
                    while (true)
                    {
                        int n = await pullOut(buf, CancellationToken.None);
                        if (n <= 0) break;
                        var tx = _txChar;
                        if (tx == null) break;
                        int offset = 0;
                        while (offset < n)
                        {
                            int len = Math.Min(180, n - offset);
                            byte[] slice = buf.AsSpan(offset, len).ToArray();
                            await tx.NotifyValueAsync(slice.AsBuffer());
                            offset += len;
                        }
                    }
                }
                catch { }
                finally
                {
                    completeIn();
                    _serverClients.TryRemove(clientKey, out _);
                }
            });
            OnIncomingBleSession?.Invoke(session);
        }
        return _serverClients[clientKey];
    }

    public async Task<IXspSession> ConnectClientAsync(string bleAddress, CancellationToken ct = default)
    {
        ulong btAddr = Convert.ToUInt64(bleAddress.Replace(":", "").Replace("-", ""), 16);
        var dev = await BluetoothLEDevice.FromBluetoothAddressAsync(btAddr)
            ?? throw new IOException($"Could not connect to BLE device {bleAddress}.");
        var servicesRes = await dev.GetGattServicesForUuidAsync(XShareServiceGuid, BluetoothCacheMode.Uncached);
        var service = servicesRes.Services.FirstOrDefault()
            ?? throw new IOException($"XShare BLE GATT service not found on {bleAddress}.");

        var rxRes = await service.GetCharacteristicsForUuidAsync(XShareRxCharGuid, BluetoothCacheMode.Uncached);
        var txRes = await service.GetCharacteristicsForUuidAsync(XShareTxCharGuid, BluetoothCacheMode.Uncached);
        var rxChar = rxRes.Characteristics.FirstOrDefault()
            ?? throw new IOException("XShare BLE RX characteristic missing.");
        var txChar = txRes.Characteristics.FirstOrDefault()
            ?? throw new IOException("XShare BLE TX characteristic missing.");

        var (stream, pushIn, pullOut, completeIn) = DuplexPipeStream.CreateBridgedEndpoint(() =>
        {
            try { service.Dispose(); } catch { }
            try { dev.Dispose(); } catch { }
        });

        txChar.ValueChanged += async (_, args) =>
        {
            try
            {
                byte[] data = args.CharacteristicValue.ToArray();
                await pushIn(data);
            }
            catch { }
        };

        var cccd = await txChar.WriteClientCharacteristicConfigurationDescriptorAsync(
            GattClientCharacteristicConfigurationDescriptorValue.Notify);
        if (cccd != GattCommunicationStatus.Success)
            throw new IOException($"Failed to subscribe BLE GATT notifications ({cccd}).");

        _ = Task.Run(async () =>
        {
            try
            {
                var buf = new byte[4096];
                while (!ct.IsCancellationRequested)
                {
                    int n = await pullOut(buf, ct);
                    if (n <= 0) break;
                    int offset = 0;
                    while (offset < n)
                    {
                        int len = Math.Min(180, n - offset);
                        byte[] slice = buf.AsSpan(offset, len).ToArray();
                        var st = await rxChar.WriteValueAsync(slice.AsBuffer(), GattWriteOption.WriteWithResponse);
                        if (st != GattCommunicationStatus.Success)
                            throw new IOException($"BLE GATT write failed: {st}");
                        offset += len;
                    }
                }
            }
            catch { }
            finally
            {
                completeIn();
            }
        }, ct);

        return new BleGattXspSession(stream, bleAddress);
    }

    private byte[] BuildDeviceInfoPayload()
    {
        byte[] nameBytes = Encoding.UTF8.GetBytes(_localDeviceName);
        byte[] ipBytes = GetPrimaryLanIpv4Bytes();
        byte[] outBuf = new byte[28 + nameBytes.Length];
        outBuf[0] = (byte)'X';
        outBuf[1] = (byte)'S';
        outBuf[2] = 0x10;
        outBuf[3] = (byte)OsType.Windows;
        _localDeviceId.AsSpan(0, Math.Min(16, _localDeviceId.Length)).CopyTo(outBuf.AsSpan(4));
        outBuf[20] = (byte)(_localQuicPort >> 8);
        outBuf[21] = (byte)(_localQuicPort & 0xFF);
        ipBytes.CopyTo(outBuf.AsSpan(22, 4));
        outBuf[26] = (byte)(nameBytes.Length >> 8);
        outBuf[27] = (byte)(nameBytes.Length & 0xFF);
        nameBytes.CopyTo(outBuf.AsSpan(28));
        return outBuf;
    }

    private static byte[] GetPrimaryLanIpv4Bytes()
    {
        foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
            if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                    !System.Net.IPAddress.IsLoopback(ua.Address))
                {
                    return ua.Address.GetAddressBytes();
                }
            }
        }
        return [0, 0, 0, 0];
    }

    public void StartWifiDirectLegacyAp()
    {
        try
        {
            _wifiDirectPublisher = new WiFiDirectAdvertisementPublisher();
            _wifiDirectPublisher.Advertisement.ListenStateDiscoverability = WiFiDirectAdvertisementListenStateDiscoverability.Normal;
            _wifiDirectPublisher.Advertisement.IsAutonomousGroupOwnerEnabled = true;
            _wifiDirectPublisher.Advertisement.LegacySettings.IsEnabled = true;
            _wifiDirectPublisher.Advertisement.LegacySettings.Ssid = $"DIRECT-XS-{Environment.MachineName.Take(8).Aggregate("", (a, c) => a + c)}";
            _wifiDirectPublisher.Start();
            WifiDirectLegacyApActive = true;
            WifiDirectSsid = _wifiDirectPublisher.Advertisement.LegacySettings.Ssid;
            WifiDirectPassphrase = _wifiDirectPublisher.Advertisement.LegacySettings.Passphrase?.Password;
        }
        catch
        {
            WifiDirectLegacyApActive = false;
        }
    }

    public void Dispose()
    {
        try { NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged; } catch { }
        try { _bleWatcher?.Stop(); } catch { }
        try { _blePublisher?.Stop(); } catch { }
        try { _gattProvider?.StopAdvertising(); } catch { }
        try { _wifiDirectPublisher?.Stop(); } catch { }
        try { _wifiDirectWatcher?.Stop(); } catch { }
        foreach (var c in _serverClients.Values)
            c.CompleteInbound();
        _serverClients.Clear();
    }
}
