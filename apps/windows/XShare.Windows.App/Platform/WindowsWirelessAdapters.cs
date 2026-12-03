using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.WiFiDirect;
using XShare.Core.Protocol;

namespace XShare.Windows.App.Platform;

public sealed record WindowsBleBeacon(
    ulong BluetoothAddress,
    string DeviceIdPrefixHex,
    OsType OsType,
    ushort Port,
    string? Ipv4,
    short Rssi);

/// <summary>
/// WinRT Bluetooth LE and Wi-Fi Direct platform adapters respecting Windows 10/11 hardware constraints.
/// </summary>
public sealed class WindowsWirelessAdapters : IDisposable
{
    private static readonly Guid XShareServiceGuid = Guid.Parse("78535031-5853-4841-5245-303030303031");
    private BluetoothLEAdvertisementWatcher? _bleWatcher;
    private BluetoothLEAdvertisementPublisher? _blePublisher;
    private WiFiDirectAdvertisementPublisher? _wifiDirectPublisher;

    public bool BlePeripheralSupported { get; private set; }
    public bool WifiDirectLegacyApActive { get; private set; }
    public string? WifiDirectSsid { get; private set; }
    public string? WifiDirectPassphrase { get; private set; }

    public event Action<WindowsBleBeacon>? OnBlePeerDiscovered;

    public async Task StartAsync(byte[] deviceId, ushort quicPort)
    {
        try
        {
            var adapter = await BluetoothAdapter.GetDefaultAsync();
            if (adapter == null) return;
            BlePeripheralSupported = adapter.IsPeripheralRoleSupported;

            _bleWatcher = new BluetoothLEAdvertisementWatcher
            {
                ScanningMode = BluetoothLEScanningMode.Active
            };
            _bleWatcher.Received += (_, args) =>
            {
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
                            OnBlePeerDiscovered?.Invoke(new WindowsBleBeacon(
                                args.BluetoothAddress, prefix, os, port, ip, args.RawSignalStrengthInDBm));
                        }
                    }
                }
            };
            _bleWatcher.Start();

            if (BlePeripheralSupported)
            {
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
                deviceId.AsSpan(0, 8).CopyTo(beacon.AsSpan(20, 8));
                beacon[28] = localIp.Any(b => b != 0) ? (byte)0x07 : (byte)0x03;
                beacon[29] = (byte)(quicPort >> 8);
                beacon[30] = (byte)(quicPort & 0xFF);
                localIp.CopyTo(beacon, 31);
                beacon[35] = 0xA5;
                _blePublisher.Advertisement.DataSections.Add(new BluetoothLEAdvertisementDataSection(0x21, beacon.AsBuffer()));
                _blePublisher.Start();
            }
        }
        catch
        {
            // Fallback cleanly to Wi-Fi LAN discovery if Bluetooth radio is disabled or unavailable.
        }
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
        _bleWatcher?.Stop();
        _blePublisher?.Stop();
        _wifiDirectPublisher?.Stop();
    }
}
