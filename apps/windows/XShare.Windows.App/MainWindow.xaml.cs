using System.Diagnostics;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using WinRT.Interop;
using XShare.Core.Discovery;
using XShare.Core.Protocol;
using XShare.Core.Security;
using XShare.Core.Transfer;
using XShare.Windows.App.Platform;

namespace XShare.Windows.App;

public sealed partial class MainWindow : Window
{
    private readonly XspTransferEngine _engine;
    private readonly WindowsWirelessAdapters _wireless = new();
    private readonly List<string> _stagedPaths = [];
    private readonly Dictionary<string, string> _activeTransferRows = [];
    private readonly bool _uiReady;
    private bool _engineStarted;
    private bool _preferQuic = true;
    private string? _activeTransferIdHex;
    private TaskCompletionSource<bool>? _pendingOfferTcs;
    private bool _dialogOpen;

    public MainWindow()
    {
        string dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XShare");
        string downloadDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "XShare");
        var identity = DeviceIdentity.LoadOrCreate(dataDir);
        _engine = new XspTransferEngine(identity, Environment.MachineName, downloadDir);

        InitializeComponent();

        DeviceNameTextBox.Text = _engine.DeviceName;
        HomeDeviceNameText.Text = _engine.DeviceName;
        DownloadFolderText.Text = downloadDir;
        ReceiveFolderSummary.Text = $"Saving accepted files to: {downloadDir}";
        _uiReady = true;

        _engine.OnIncomingOfferApproval = PromptUserConsentAsync;
        _engine.OnProgress += HandleProgress;
        _engine.OnTransferCompleted += HandleCompleted;

        ShowSection(HomeView, BtnNavHome, "Home Dashboard");
        _ = InitializeServicesAsync();
    }

    private async Task InitializeServicesAsync()
    {
        try
        {
            await _engine.StartAsync();
            _engineStarted = true;
            _engine.Discovery.Discoverable = DiscoverableToggle.IsOn;
            _engine.AutoAcceptTrusted = AutoAcceptToggle.IsOn;
            _engine.Discovery.PeerUpdated += _ => DispatcherQueue.TryEnqueue(RefreshPeersUi);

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
                if (string.IsNullOrEmpty(ips)) ips = "127.0.0.1";
                DeviceStatusText.Text = $"IP: {ips}\nQUIC :{_engine.QuicPort} • TCP :{_engine.TcpPort}";
                BannerText.Text = $"Ready • My IP: {ips} • QUIC :{_engine.QuicPort} • TCP :{_engine.TcpPort} • BLE Peripheral={_wireless.BlePeripheralSupported}";
                HomeEndpointSummary.Text = $"My IP: {ips} • QUIC UDP :{_engine.QuicPort} • TCP+TLS :{_engine.TcpPort}";
                HomeWirelessCapsText.Text = $"BLE Peripheral: {(_wireless.BlePeripheralSupported ? "Active" : "Central Scan")} • Auto-accept: {(_engine.AutoAcceptTrusted ? "Trusted only" : "Always ask")}";
                ReceiveStatusSummary.Text = $"Listening on {ips} (QUIC :{_engine.QuicPort}, TCP+TLS :{_engine.TcpPort})";
            });
        }
        catch (Exception ex)
        {
            DispatcherQueue.TryEnqueue(() =>
            {
                DeviceStatusText.Text = "Port conflict";
                BannerText.Text = $"Service start notice: {ex.Message}";
                ReceiveStatusSummary.Text = $"Unable to bind default ports: {ex.Message}";
            });
        }
    }

    private void HandleProgress(TransferProgressSnapshot p) => DispatcherQueue.TryEnqueue(() =>
    {
        _activeTransferIdHex = p.TransferIdHex;
        PauseTransferBtn.IsEnabled = true;
        ResumeTransferBtn.IsEnabled = true;
        CancelTransferBtn.IsEnabled = true;

        double pct = p.TotalBytes == 0 ? 100 : (p.BytesTransferred * 100.0 / p.TotalBytes);
        TransferProgressBar.Value = pct;
        TransferStatusText.Text = $"{p.FileName} — {pct:F1}% ({FormatBytes((long)p.BytesTransferred)} / {FormatBytes((long)p.TotalBytes)}) [{p.State}]";

        string etaStr = "--";
        if (p.SpeedBytesPerSec > 1 && p.TotalBytes > p.BytesTransferred)
        {
            double secs = (p.TotalBytes - p.BytesTransferred) / p.SpeedBytesPerSec;
            etaStr = TimeSpan.FromSeconds(Math.Ceiling(secs)).ToString(@"mm\:ss");
        }
        TransferSpeedEtaText.Text = $"Speed: {FormatBytes((long)p.SpeedBytesPerSec)}/s • ETA: {etaStr}";

        string key = $"{p.TransferIdHex}:{p.PeerDeviceIdHex}";
        _activeTransferRows[key] = $"{p.PeerName}: {p.FileName} • {pct:F1}% ({FormatBytes((long)p.SpeedBytesPerSec)}/s)";
        ActiveTransfersList.ItemsSource = _activeTransferRows.Values.ToList();
        HomeLastActivityText.Text = TransferStatusText.Text;
    });

    private void HandleCompleted(string tid, string peer, bool verified) => DispatcherQueue.TryEnqueue(() =>
    {
        TransferProgressBar.Value = 100;
        PauseTransferBtn.IsEnabled = false;
        ResumeTransferBtn.IsEnabled = false;
        CancelTransferBtn.IsEnabled = false;
        TransferSpeedEtaText.Text = "Completed";

        string line = $"{DateTime.Now:HH:mm:ss} • Transfer {tid[..Math.Min(8, tid.Length)]} • Peer {peer[..Math.Min(8, peer.Length)]} • SHA-256 Verified={verified}";
        HistoryListView.Items.Insert(0, line);
        TransferStatusText.Text = line;
        HomeLastActivityText.Text = line;
    });

    private async Task<bool> PromptUserConsentAsync(IncomingTransferPrompt offer)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        DispatcherQueue.TryEnqueue(async () =>
        {
            _pendingOfferTcs = tcs;
            PendingOfferCard.Visibility = Visibility.Visible;
            NoPendingOfferCard.Visibility = Visibility.Collapsed;
            PendingOfferSenderText.Text = $"From: {offer.SenderName} ({offer.SenderDeviceIdHex[..Math.Min(12, offer.SenderDeviceIdHex.Length)]}...)";
            string firstFiles = string.Join(", ", offer.Files.Take(4).Select(f => f.RelativePath));
            PendingOfferDetailsText.Text = $"{offer.TotalFiles} file(s) • {FormatBytes((long)offer.TotalBytes)}\nFiles: {firstFiles}";
            BtnNavReceive.Content = "Receive Files (1!)";

            if (!_dialogOpen && Content.XamlRoot != null)
            {
                _dialogOpen = true;
                try
                {
                    var dlg = new ContentDialog
                    {
                        Title = $"Incoming transfer from {offer.SenderName}",
                        Content = $"{offer.TotalFiles} file(s), {FormatBytes((long)offer.TotalBytes)}\n{firstFiles}",
                        PrimaryButtonText = "Accept",
                        CloseButtonText = "Reject",
                        XamlRoot = Content.XamlRoot
                    };
                    var res = await dlg.ShowAsync();
                    tcs.TrySetResult(res == ContentDialogResult.Primary);
                }
                catch
                {
                    // Fallback: user can still click Accept/Reject on the Receive Files screen.
                }
                finally
                {
                    _dialogOpen = false;
                }
            }
        });

        bool accepted = await tcs.Task;
        DispatcherQueue.TryEnqueue(() =>
        {
            _pendingOfferTcs = null;
            PendingOfferCard.Visibility = Visibility.Collapsed;
            NoPendingOfferCard.Visibility = Visibility.Visible;
            BtnNavReceive.Content = "Receive Files";
        });
        return accepted;
    }

    private void AcceptPendingOffer_Click(object sender, RoutedEventArgs e) => _pendingOfferTcs?.TrySetResult(true);
    private void RejectPendingOffer_Click(object sender, RoutedEventArgs e) => _pendingOfferTcs?.TrySetResult(false);

    private void RefreshPeersUi()
    {
        var peers = _engine.Discovery.SnapshotPeers();
        HomePeersList.Items.Clear();
        DiscoveryPeersList.Items.Clear();
        PeersListView.Items.Clear();

        foreach (var peer in peers)
        {
            string trustLabel = _engine.TrustedDeviceIdsHex.Contains(peer.DeviceIdHex) ? " [Trusted]" : "";
            string row = $"{peer.DeviceName} ({peer.OsType}){trustLabel} • {peer.Address}:{peer.QuicPort} [{peer.DeviceIdHex[..Math.Min(8, peer.DeviceIdHex.Length)]}]";
            HomePeersList.Items.Add(row);
            DiscoveryPeersList.Items.Add(row);
            PeersListView.Items.Add(row);
        }
        HomePeersEmptyText.Visibility = peers.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        UpdateSendConfirmationText();
    }

    private async void PickFiles_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        var files = await picker.PickMultipleFilesAsync();
        if (files != null && files.Count > 0)
        {
            _stagedPaths.AddRange(files.Select(f => f.Path));
            RefreshStagedFilesUi();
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
            RefreshStagedFilesUi();
        }
    }

    private void ClearStaged_Click(object sender, RoutedEventArgs e)
    {
        _stagedPaths.Clear();
        RefreshStagedFilesUi();
    }

    private void RefreshStagedFilesUi()
    {
        StagedFilesList.Items.Clear();
        long totalBytes = 0;
        foreach (string p in _stagedPaths)
        {
            if (File.Exists(p))
            {
                long len = new FileInfo(p).Length;
                totalBytes += len;
                StagedFilesList.Items.Add($"{Path.GetFileName(p)} ({FormatBytes(len)})");
            }
            else if (Directory.Exists(p))
            {
                StagedFilesList.Items.Add($"[Folder] {Path.GetFileName(p)}");
            }
        }
        StagedSummary.Text = _stagedPaths.Count == 0
            ? "No files staged yet."
            : $"{_stagedPaths.Count} item(s) staged ({FormatBytes(totalBytes)} files).";
        UpdateSendConfirmationText();
    }

    private void UpdateSendConfirmationText()
    {
        int recips = PeersListView.SelectedRanges.Sum(r => (int)r.Length);
        SendConfirmationText.Text = (_stagedPaths.Count > 0 && recips > 0)
            ? $"Ready to send {_stagedPaths.Count} item(s) to {recips} device(s) via {(_preferQuic ? "QUIC TLS 1.3" : "TCP TLS 1.3")}."
            : "Select staged files and at least 1 recipient to send.";
    }

    private void PeersListView_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateSendConfirmationText();
    private void HomePeersList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (HomePeersList.SelectedIndex >= 0) ShowSection(SendView, BtnNavSend, "Send Files");
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e)
    {
        if (_engineStarted) await _engine.Discovery.AnnounceOnceAsync();
        RefreshPeersUi();
        DiscoveryActionFeedback.Text = "Discovery refreshed over UDP & BLE.";
    }

    private void StartWifiDirect_Click(object sender, RoutedEventArgs e)
    {
        _wireless.StartWifiDirectLegacyAp();
        if (_wireless.WifiDirectLegacyApActive)
        {
            WifiDirectCredsText.Visibility = Visibility.Visible;
            WifiDirectCredsText.Text = $"Wi-Fi Direct Hotspot Ready • SSID: {_wireless.WifiDirectSsid} • Passphrase: {_wireless.WifiDirectPassphrase}";
        }
        else
        {
            WifiDirectCredsText.Visibility = Visibility.Visible;
            WifiDirectCredsText.Text = "Wi-Fi Direct Legacy AP unavailable on this Wi-Fi adapter (using LAN/Hotspot fallback).";
        }
    }

    private void AddPeerByIp_Click(object sender, RoutedEventArgs e)
    {
        string raw = PeerIpTextBox.Text.Trim();
        if (string.IsNullOrEmpty(raw)) return;
        string[] parts = raw.Split(':');
        if (!System.Net.IPAddress.TryParse(parts[0], out var ip))
        {
            DiscoveryActionFeedback.Text = $"Invalid IP address: {raw}";
            return;
        }
        ushort quicPort = parts.Length > 1 && ushort.TryParse(parts[1], out ushort p) ? p : (ushort)48555;
        byte[] idBytes = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(raw))[..16];
        _engine.Discovery.InjectDirectPeer(new DiscoveredPeer(
            idBytes, Convert.ToHexStringLower(idBytes), $"Android ({ip})", "Direct IP",
            OsType.Android, ip, quicPort, 48556, 8, 512 * 1024,
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), false));
        PeerIpTextBox.Text = "";
        DiscoveryActionFeedback.Text = $"Added direct peer {ip}:{quicPort}";
    }

    private void TrustSelectedPeer_Click(object sender, RoutedEventArgs e)
    {
        int idx = DiscoveryPeersList.SelectedIndex;
        var peers = _engine.Discovery.SnapshotPeers();
        if (idx < 0 || idx >= peers.Count) return;
        var peer = peers[idx];
        _engine.TrustedDeviceIdsHex.Add(peer.DeviceIdHex);
        RefreshTrustedUi();
        RefreshPeersUi();
        DiscoveryActionFeedback.Text = $"Trusted {peer.DeviceName}";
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

        ShowSection(TransfersView, BtnNavTransfers, "Transfer Dashboard");
        TransferStatusText.Text = $"Connecting to {chosen.Count} device(s)...";
        var outcomes = await _engine.SendToPeersAsync(chosen, _stagedPaths, preferQuic: _preferQuic);
        string summary = string.Join(" | ", outcomes.Select(o => $"{o.PeerDeviceIdHex[..Math.Min(8, o.PeerDeviceIdHex.Length)]}: {(o.Success ? "Verified" : o.ErrorMessage)}"));
        TransferStatusText.Text = summary;
        foreach (var o in outcomes)
        {
            HistoryListView.Items.Insert(0, $"{DateTime.Now:HH:mm:ss} • Sent to {o.PeerDeviceIdHex[..Math.Min(8, o.PeerDeviceIdHex.Length)]} • {(o.Success ? "Verified (SHA-256)" : o.ErrorMessage)}");
        }
    }

    private void PauseTransfer_Click(object sender, RoutedEventArgs e)
    {
        if (_activeTransferIdHex != null) _engine.SetPaused(_activeTransferIdHex, true);
        TransferSpeedEtaText.Text = "Paused";
    }

    private void ResumeTransfer_Click(object sender, RoutedEventArgs e)
    {
        if (_activeTransferIdHex != null) _engine.SetPaused(_activeTransferIdHex, false);
    }

    private void CancelTransfer_Click(object sender, RoutedEventArgs e)
    {
        if (_activeTransferIdHex != null) _engine.CancelTransfer(_activeTransferIdHex);
        TransferSpeedEtaText.Text = "Cancelled";
    }

    private void OpenDownloads_Click(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(_engine.DownloadDirectory);
        Process.Start(new ProcessStartInfo("explorer.exe", _engine.DownloadDirectory) { UseShellExecute = true });
    }

    private void SaveDeviceName_Click(object sender, RoutedEventArgs e)
    {
        string name = DeviceNameTextBox.Text.Trim();
        if (string.IsNullOrEmpty(name)) return;
        _engine.DeviceName = name;
        HomeDeviceNameText.Text = name;
        BannerText.Text = $"Device name updated to {name}";
    }

    private async void ChangeDownloadFolder_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FolderPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        var folder = await picker.PickSingleFolderAsync();
        if (folder != null)
        {
            _engine.DownloadDirectory = folder.Path;
            DownloadFolderText.Text = folder.Path;
            ReceiveFolderSummary.Text = $"Saving accepted files to: {folder.Path}";
        }
    }

    private void RemoveTrusted_Click(object sender, RoutedEventArgs e)
    {
        if (TrustedDevicesList.SelectedItem is string idHex)
        {
            _engine.TrustedDeviceIdsHex.Remove(idHex);
            RefreshTrustedUi();
            RefreshPeersUi();
        }
    }

    private void RefreshTrustedUi()
    {
        TrustedDevicesList.Items.Clear();
        foreach (string id in _engine.TrustedDeviceIdsHex) TrustedDevicesList.Items.Add(id);
    }

    private void Root_DragOver(object sender, DragEventArgs e) => e.AcceptedOperation = DataPackageOperation.Copy;

    private async void Root_Drop(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            var items = await e.DataView.GetStorageItemsAsync();
            _stagedPaths.AddRange(items.Select(i => i.Path));
            RefreshStagedFilesUi();
            ShowSection(SendView, BtnNavSend, "Send Files");
        }
    }

    private void Discoverable_Toggled(object sender, RoutedEventArgs e)
    {
        if (_uiReady && _engineStarted)
            _engine.Discovery.Discoverable = DiscoverableToggle.IsOn;
    }

    private void AutoAccept_Toggled(object sender, RoutedEventArgs e)
    {
        if (_uiReady)
            _engine.AutoAcceptTrusted = AutoAcceptToggle.IsOn;
    }

    private void PreferQuic_Toggled(object sender, RoutedEventArgs e)
    {
        if (_uiReady)
            _preferQuic = PreferQuicToggle.IsOn;
    }

    private void NavHome_Click(object sender, RoutedEventArgs e) => ShowSection(HomeView, BtnNavHome, "Home Dashboard");
    private void NavDiscover_Click(object sender, RoutedEventArgs e) => ShowSection(DiscoveryView, BtnNavDiscover, "Device Discovery");
    private void NavSend_Click(object sender, RoutedEventArgs e) => ShowSection(SendView, BtnNavSend, "Send Files");
    private void NavReceive_Click(object sender, RoutedEventArgs e) => ShowSection(ReceiveView, BtnNavReceive, "Receive Files");
    private void NavTransfers_Click(object sender, RoutedEventArgs e) => ShowSection(TransfersView, BtnNavTransfers, "Transfer Dashboard");
    private void NavHistory_Click(object sender, RoutedEventArgs e) => ShowSection(HistoryView, BtnNavHistory, "Transfer History");
    private void NavSettings_Click(object sender, RoutedEventArgs e) => ShowSection(SettingsView, BtnNavSettings, "Settings");

    private void ShowSection(StackPanel target, Button activeBtn, string title)
    {
        StackPanel[] allViews = [HomeView, DiscoveryView, SendView, ReceiveView, TransfersView, HistoryView, SettingsView];
        foreach (var v in allViews)
            v.Visibility = ReferenceEquals(v, target) ? Visibility.Visible : Visibility.Collapsed;

        Button[] allBtns = [BtnNavHome, BtnNavDiscover, BtnNavSend, BtnNavReceive, BtnNavTransfers, BtnNavHistory, BtnNavSettings];
        var activeBrush = (Brush)Application.Current.Resources["XShareAccentGradient"];
        var defaultBrush = new SolidColorBrush(ColorHelper.FromArgb(255, 28, 35, 56));
        foreach (var b in allBtns)
            b.Background = ReferenceEquals(b, activeBtn) ? activeBrush : defaultBrush;

        SectionTitle.Text = title;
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

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return $"{kb:F1} KB";
        double mb = kb / 1024.0;
        if (mb < 1024) return $"{mb:F1} MB";
        return $"{mb / 1024.0:F2} GB";
    }
}
