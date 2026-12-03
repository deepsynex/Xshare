using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using WinRT.Interop;
using XShare.Core.Discovery;
using XShare.Core.Security;
using XShare.Core.Transfer;
using XShare.Windows.App.Platform;

namespace XShare.Windows.App;

public sealed partial class MainWindow : Window
{
    private readonly XspTransferEngine _engine;
    private readonly WindowsWirelessAdapters _wireless = new();
    private readonly List<string> _stagedPaths = [];
    private bool _engineStarted;

    public MainWindow()
    {
        string dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XShare");
        string downloadDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "XShare");
        var identity = DeviceIdentity.LoadOrCreate(dataDir);
        _engine = new XspTransferEngine(identity, Environment.MachineName, downloadDir);

        InitializeComponent();

        _engine.OnIncomingOfferApproval = PromptUserConsentAsync;
        _engine.OnProgress += p => DispatcherQueue.TryEnqueue(() =>
        {
            double pct = p.TotalBytes == 0 ? 100 : (p.BytesTransferred * 100.0 / p.TotalBytes);
            TransferProgressBar.Value = pct;
            TransferStatusText.Text = $"{p.FileName} — {pct:F1}% ({p.SpeedBytesPerSec / (1024 * 1024):F2} MB/s) [{p.State}]";
        });
        _engine.OnTransferCompleted += (tid, peer, verified) => DispatcherQueue.TryEnqueue(() =>
        {
            TransferProgressBar.Value = 100;
            string line = $"{DateTime.Now:HH:mm:ss} • Transfer {tid[..8]} • Verified SHA-256={verified}";
            HistoryListView.Items.Insert(0, line);
            TransferStatusText.Text = line;
        });

        _ = InitializeServicesAsync();
    }

    private async Task InitializeServicesAsync()
    {
        try
        {
            await _engine.StartAsync();
            _engineStarted = true;
            _engine.Discovery.Discoverable = DiscoverableToggle?.IsOn ?? true;
            _engine.AutoAcceptTrusted = AutoAcceptToggle?.IsOn ?? false;
            _engine.Discovery.PeerUpdated += peer => DispatcherQueue.TryEnqueue(RefreshPeersUi);
            _wireless.OnBlePeerDiscovered += b =>
            {
                if (b.Ipv4 != null && b.Port > 0 && System.Net.IPAddress.TryParse(b.Ipv4, out var ip))
                {
                    var idBytes = Convert.FromHexString(b.DeviceIdPrefixHex.PadRight(32, '0'));
                    _engine.Discovery.InjectDirectPeer(new DiscoveredPeer(
                        idBytes, b.DeviceIdPrefixHex, $"BLE Peer ({b.DeviceIdPrefixHex[..6]})", b.OsType.ToString(),
                        b.OsType, ip, b.Port, 48556, 8, 512 * 1024, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), false));
                }
            };
            await _wireless.StartAsync(_engine.Identity.DeviceId, _engine.QuicPort);

            DispatcherQueue.TryEnqueue(() =>
            {
                string ips = string.Join(", ", GetLocalLanIps());
                DeviceStatusText.Text = $"IP: {ips} • QUIC :{_engine.QuicPort}";
                BannerText.Text = $"My IP(s): {ips} • QUIC :{_engine.QuicPort} • TCP :{_engine.TcpPort} • BLE Peripheral={_wireless.BlePeripheralSupported}";
            });
        }
        catch (Exception ex)
        {
            DispatcherQueue.TryEnqueue(() =>
            {
                DeviceStatusText.Text = "Port conflict";
                BannerText.Text = $"Service start notice: {ex.Message}";
            });
        }
    }

    private async Task<bool> PromptUserConsentAsync(IncomingTransferPrompt offer)
    {
        var tcs = new TaskCompletionSource<bool>();
        DispatcherQueue.TryEnqueue(async () =>
        {
            var dlg = new ContentDialog
            {
                Title = $"Incoming transfer from {offer.SenderName}",
                Content = $"{offer.TotalFiles} file(s), {offer.TotalBytes:N0} bytes\nFirst: {offer.Files.FirstOrDefault()?.RelativePath}",
                PrimaryButtonText = "Accept",
                CloseButtonText = "Reject",
                XamlRoot = Content.XamlRoot
            };
            var res = await dlg.ShowAsync();
            tcs.TrySetResult(res == ContentDialogResult.Primary);
        });
        return await tcs.Task;
    }

    private void RefreshPeersUi()
    {
        PeersListView.Items.Clear();
        foreach (var peer in _engine.Discovery.SnapshotPeers())
        {
            PeersListView.Items.Add($"{peer.DeviceName} ({peer.OsType}) • {peer.Address}:{peer.QuicPort} [{peer.DeviceIdHex[..8]}]");
        }
    }

    private async void PickFiles_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        var files = await picker.PickMultipleFilesAsync();
        if (files != null)
        {
            _stagedPaths.AddRange(files.Select(f => f.Path));
            StagedSummary.Text = $"{_stagedPaths.Count} item(s) staged to send.";
        }
    }

    private async void PickFolder_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FolderPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        var folder = await picker.PickSingleFolderAsync();
        if (folder != null)
        {
            _stagedPaths.Add(folder.Path);
            StagedSummary.Text = $"{_stagedPaths.Count} item(s) staged (incl. {folder.Name}).";
        }
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await _engine.Discovery.AnnounceOnceAsync();

    private void AddPeerByIp_Click(object sender, RoutedEventArgs e)
    {
        string raw = PeerIpTextBox.Text.Trim();
        if (string.IsNullOrEmpty(raw)) return;
        string[] parts = raw.Split(':');
        if (!System.Net.IPAddress.TryParse(parts[0], out var ip))
        {
            TransferStatusText.Text = $"Invalid IP address: {raw}";
            return;
        }
        ushort quicPort = parts.Length > 1 && ushort.TryParse(parts[1], out ushort p) ? p : (ushort)48555;
        byte[] idBytes = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(raw))[..16];
        _engine.Discovery.InjectDirectPeer(new DiscoveredPeer(
            idBytes, Convert.ToHexStringLower(idBytes), $"Android ({ip})", "Direct IP",
            XShare.Core.Protocol.OsType.Android, ip, quicPort, 48556, 8, 512 * 1024,
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), false));
        PeerIpTextBox.Text = "";
        TransferStatusText.Text = $"Added direct peer {ip}:{quicPort}";
    }

    private static IEnumerable<string> GetLocalLanIps()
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
                    yield return ua.Address.ToString();
                }
            }
        }
    }

    private async void SendSelected_Click(object sender, RoutedEventArgs e)
    {
        var allPeers = _engine.Discovery.SnapshotPeers();
        var chosen = PeersListView.SelectedRanges
            .SelectMany(r => Enumerable.Range(r.FirstIndex, (int)r.Length))
            .Where(i => i >= 0 && i < allPeers.Count)
            .Select(i => allPeers[i])
            .ToList();
        if (chosen.Count == 0 || _stagedPaths.Count == 0) return;

        var outcomes = await _engine.SendToPeersAsync(chosen, _stagedPaths);
        TransferStatusText.Text = string.Join(" | ", outcomes.Select(o => $"{o.PeerDeviceIdHex[..8]}: {(o.Success ? "Verified" : o.ErrorMessage)}"));
    }

    private void Root_DragOver(object sender, DragEventArgs e) => e.AcceptedOperation = DataPackageOperation.Copy;

    private async void Root_Drop(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            var items = await e.DataView.GetStorageItemsAsync();
            _stagedPaths.AddRange(items.Select(i => i.Path));
            StagedSummary.Text = $"{_stagedPaths.Count} item(s) staged via drag & drop.";
        }
    }

    private void Discoverable_Toggled(object sender, RoutedEventArgs e)
    {
        if (_engineStarted)
            _engine.Discovery.Discoverable = DiscoverableToggle.IsOn;
    }

    private void AutoAccept_Toggled(object sender, RoutedEventArgs e)
    {
        if (_engine != null)
            _engine.AutoAcceptTrusted = AutoAcceptToggle.IsOn;
    }
    private void NavHome_Click(object sender, RoutedEventArgs e) => SectionTitle.Text = "Home Dashboard";
    private void NavDiscover_Click(object sender, RoutedEventArgs e) => SectionTitle.Text = "Device Discovery";
    private void NavSend_Click(object sender, RoutedEventArgs e) => SectionTitle.Text = "Send Files";
    private void NavTransfers_Click(object sender, RoutedEventArgs e) => SectionTitle.Text = "Transfer Dashboard";
    private void NavHistory_Click(object sender, RoutedEventArgs e) => SectionTitle.Text = "Transfer History";
    private void NavSettings_Click(object sender, RoutedEventArgs e) => SectionTitle.Text = "Settings";
}
