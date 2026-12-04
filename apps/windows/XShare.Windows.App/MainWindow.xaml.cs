using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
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

public sealed class PeerListItem
{
    public string DeviceIdHex { get; init; } = "";
    public string Title { get; init; } = "";
    public string Subtitle { get; init; } = "";
    public string ActionLabel { get; init; } = "Connect";
    public Brush ActionBrush { get; init; } = new SolidColorBrush(ColorHelper.FromArgb(255, 59, 130, 246));
}

public sealed partial class MainWindow : Window
{
    private sealed class WaveTransferState
    {
        public string Key { get; init; } = "";
        public string Label { get; set; } = "";
        public ulong Bytes { get; set; }
        public ulong Total { get; set; }
        public double Speed { get; set; }
        public bool IsCompleted { get; set; }
        public bool IsFailed { get; set; }
    }

    private readonly XspTransferEngine _engine;
    private readonly WindowsWirelessAdapters _wireless = new();
    private readonly List<string> _stagedPaths = [];
    private readonly Dictionary<string, WaveTransferState> _masterWave = [];
    private readonly bool _uiReady;
    private bool _engineStarted;
    private bool _preferQuic = true;
    private bool _isConnecting;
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
        YourDeviceSummaryText.Text = $"Your Device: {_engine.DeviceName}";
        YourPairPinText.Text = $"Pair PIN: {_engine.PairingPin}";
        DownloadFolderText.Text = downloadDir;
        ReceiveFolderSummary.Text = $"Saves to: {downloadDir}";
        _uiReady = true;

        _engine.BleBridge = _wireless;
        _wireless.OnIncomingBleSession += session => _ = _engine.AcceptIncomingExternalSessionAsync(session);
        _engine.OnPairingPinChanged += pin => DispatcherQueue.TryEnqueue(() =>
        {
            YourPairPinText.Text = $"Pair PIN: {pin}";
        });
        _engine.OnIncomingOfferApproval = PromptUserConsentAsync;
        _engine.OnProgress += HandleProgress;
        _engine.OnTransferCompleted += HandleCompleted;
        _engine.OnPeerConnected += (peer, sas, transport) => DispatcherQueue.TryEnqueue(() =>
        {
            DiscoveryActionFeedback.Text = $"Connected to {peer.DeviceName} via {transport} (Code: {sas}).";
            RefreshConnectionUi();
            RefreshPeersUi();
        });
        _engine.OnPeerDisconnected += (_, reason) => DispatcherQueue.TryEnqueue(() =>
        {
            DiscoveryActionFeedback.Text = $"Disconnected ({reason}).";
            RefreshConnectionUi();
            RefreshPeersUi();
        });

        ShowSection(ConnectView, BtnNavConnect, "1. Connect to a Nearby Device");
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
            _engine.Discovery.PeerUpdated += _ => DispatcherQueue.TryEnqueue(() =>
            {
                RefreshPeersUi();
                RefreshConnectionUi();
            });
            _engine.Discovery.PeerRemoved += _ => DispatcherQueue.TryEnqueue(() =>
            {
                RefreshPeersUi();
                RefreshConnectionUi();
            });

            string myPrefix = _engine.Identity.DeviceIdHex[..16];
            _wireless.OnBlePeerDiscovered += b =>
            {
                if (b.DeviceIdPrefixHex.Equals(myPrefix, StringComparison.OrdinalIgnoreCase)) return;
                IPAddress ip = IPAddress.None;
                bool hasIp = b.Ipv4 != null && b.Port > 0 && IPAddress.TryParse(b.Ipv4, out ip!);
                if (!hasIp) ip = IPAddress.None;
                if (hasIp && _engine.Discovery.IsSelfPeer([], b.DeviceIdPrefixHex, ip, b.Port, 48556)) return;

                string paddedHex = b.DeviceIdPrefixHex.PadRight(32, '0');
                var idBytes = Convert.FromHexString(paddedHex);
                string bleHex = b.BluetoothAddress.ToString("X12");
                string displayName = !string.IsNullOrWhiteSpace(b.LocalName)
                    ? b.LocalName!
                    : (hasIp ? $"BLE Device ({b.DeviceIdPrefixHex[..6]})" : $"Offline BLE ({b.DeviceIdPrefixHex[..6]})");
                string model = hasIp ? b.OsType.ToString() : "Bluetooth BLE (Offline P2P)";

                _engine.Discovery.InjectDirectPeer(new DiscoveredPeer(
                    idBytes, paddedHex, displayName, model,
                    b.OsType, ip, b.Port, 48556, 8, XspConstants.DefaultChunkSize,
                    DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), false, IsVerified: false, BleAddress: bleHex));
            };
            await _wireless.StartAsync(_engine.Identity.DeviceId, _engine.QuicPort, _engine.DeviceName);

            DispatcherQueue.TryEnqueue(() =>
            {
                string ips = string.Join(", ", GetLocalLanIps());
                if (string.IsNullOrEmpty(ips)) ips = "Offline (BLE P2P Only)";
                DeviceStatusText.Text = $"{_engine.DeviceName}\nIP: {ips}\nPIN: {_engine.PairingPin}";
                YourPairPinText.Text = $"Pair PIN: {_engine.PairingPin}";
                YourDeviceSummaryText.Text = $"Your Device: {_engine.DeviceName} (Hidden from discovery)";
                YourEndpointSummaryText.Text = $"IP: {ips} • QUIC :{_engine.QuicPort} • BLE GATT={(_wireless.BleGattServerActive ? "Ready" : "Scan")}";
                BannerText.Text = $"Ready ({ips}) • Wi-Fi + Offline BLE P2P • Pair PIN: {_engine.PairingPin}";
                RefreshConnectionUi();
                RefreshPeersUi();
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

    private void RefreshConnectionUi()
    {
        var conn = _engine.ConnectedPeer;
        if (conn == null)
        {
            ConnectionBannerCard.Background = new SolidColorBrush(ColorHelper.FromArgb(255, 22, 32, 51));
            ConnectionBannerCard.BorderBrush = new SolidColorBrush(ColorHelper.FromArgb(255, 51, 65, 85));
            ConnectionStateTitle.Text = "Step 1: Not Connected — Pick a device below and click Connect";
            ConnectionStateSub.Text = "Establishes a static single connection. Your own PC is never shown in Nearby Devices.";
            BannerGoShareBtn.Visibility = Visibility.Collapsed;
            BannerDisconnectBtn.Visibility = Visibility.Collapsed;
            ActiveConnectionCard.Visibility = Visibility.Collapsed;

            ShareNotConnectedCard.Visibility = Visibility.Visible;
            ShareSendCard.Visibility = Visibility.Collapsed;
        }
        else
        {
            var peer = conn.Peer;
            ConnectionBannerCard.Background = new SolidColorBrush(ColorHelper.FromArgb(255, 14, 46, 38));
            ConnectionBannerCard.BorderBrush = new SolidColorBrush(ColorHelper.FromArgb(255, 16, 185, 129));
            ConnectionStateTitle.Text = $"● Connected to {peer.DeviceName} ({peer.OsType})";
            ConnectionStateSub.Text = $"{peer.Address} • {conn.TransportLabel} • Security Code: {conn.SasCode}";
            BannerGoShareBtn.Visibility = Visibility.Visible;
            BannerDisconnectBtn.Visibility = Visibility.Visible;

            ActiveConnectionCard.Visibility = Visibility.Visible;
            ActiveConnPeerName.Text = $"● Static Single Connection: {peer.DeviceName}";
            ActiveConnDetails.Text = $"{peer.OsType} • {peer.Address}:{peer.QuicPort} • {conn.TransportLabel}";
            ActiveConnSasText.Text = $"Security Verification Code (SAS): {conn.SasCode}";

            ShareNotConnectedCard.Visibility = Visibility.Collapsed;
            ShareSendCard.Visibility = Visibility.Visible;
            SendTargetTitle.Text = $"Send Files to {peer.DeviceName}";
            SendToConnectedBtn.Content = _stagedPaths.Count == 0
                ? $"Pick files above to send to {peer.DeviceName}"
                : $"Send {_stagedPaths.Count} Item(s) to {peer.DeviceName}";
            SendToConnectedBtn.IsEnabled = _stagedPaths.Count > 0;
        }
    }

    private void RefreshPeersUi()
    {
        var peers = _engine.Discovery.SnapshotPeers();
        string? connectedId = _engine.ConnectedPeer?.Peer.DeviceIdHex;
        var greenBrush = new SolidColorBrush(ColorHelper.FromArgb(255, 16, 185, 129));
        var blueBrush = new SolidColorBrush(ColorHelper.FromArgb(255, 59, 130, 246));

        var rows = new List<PeerListItem>(peers.Count);
        foreach (var peer in peers)
        {
            bool isConnected = connectedId != null &&
                               peer.DeviceIdHex.Equals(connectedId, StringComparison.OrdinalIgnoreCase);
            string trustLabel = _engine.TrustedDeviceIdsHex.Contains(peer.DeviceIdHex) ? " • Trusted" : "";
            string verifiedLabel = peer.IsVerified ? " • Verified XSP" : "";
            string endpointLabel = peer.Address.Equals(IPAddress.None) || peer.Address.Equals(IPAddress.Any)
                ? $"Bluetooth BLE {(peer.BleAddress ?? "")}"
                : $"{peer.Address}:{peer.QuicPort}";
            rows.Add(new PeerListItem
            {
                DeviceIdHex = peer.DeviceIdHex,
                Title = $"{peer.DeviceName} ({peer.OsType})",
                Subtitle = $"{endpointLabel}{verifiedLabel}{trustLabel}",
                ActionLabel = isConnected ? "Disconnect" : "Connect",
                ActionBrush = isConnected ? greenBrush : blueBrush
            });
        }

        NearbyPeersList.ItemsSource = rows;
        NearbyHeaderText.Text = $"Nearby Devices ({rows.Count})";
        NearbyEmptyHint.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void PeerRowAction_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string idHex) return;
        if (_engine.ConnectedPeer?.Peer.DeviceIdHex.Equals(idHex, StringComparison.OrdinalIgnoreCase) == true)
        {
            await _engine.DisconnectPeerAsync();
            return;
        }
        if (_engine.Discovery.TryGetPeer(idHex, out var peer) && peer != null)
        {
            await ConnectAndOpenShareAsync(peer);
        }
    }

    private void RegeneratePin_Click(object sender, RoutedEventArgs e)
    {
        string pin = _engine.RegeneratePairingPin();
        YourPairPinText.Text = $"Pair PIN: {pin}";
        DiscoveryActionFeedback.Text = $"Generated new 4-digit P2P pairing PIN: {pin}";
    }

    private async Task<string?> PromptFor4DigitPinAsync(DiscoveredPeer peer)
    {
        var pinBox = new TextBox
        {
            PlaceholderText = "Enter 4-digit PIN (e.g. 4829)",
            MaxLength = 4,
            Width = 220,
            FontSize = 20
        };
        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(new TextBlock
        {
            Text = $"Enter the 4-digit Pairing PIN shown on {peer.DeviceName}:",
            TextWrapping = TextWrapping.Wrap
        });
        panel.Children.Add(pinBox);

        var dlg = new ContentDialog
        {
            Title = "4-Digit PIN Handshake",
            Content = panel,
            PrimaryButtonText = "Verify & Connect",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = Content.XamlRoot
        };
        var res = await dlg.ShowAsync();
        if (res != ContentDialogResult.Primary) return null;
        string entered = pinBox.Text.Trim();
        if (!PinPairing.IsValidPin4Digit(entered))
        {
            DiscoveryActionFeedback.Text = "Please enter a valid 4-digit numeric PIN (0000-9999).";
            return null;
        }
        return entered;
    }

    private async Task ConnectAndOpenShareAsync(DiscoveredPeer peer)
    {
        if (_isConnecting) return;
        string? pin = await PromptFor4DigitPinAsync(peer);
        if (pin == null) return;

        _isConnecting = true;
        string ep = peer.Address.Equals(IPAddress.None) ? $"BLE {peer.BleAddress}" : peer.Address.ToString();
        DiscoveryActionFeedback.Text = $"Verifying 4-digit PIN with {peer.DeviceName} ({ep})...";
        try
        {
            var conn = await _engine.ConnectToPeerAsync(peer, pin, preferQuic: _preferQuic);
            DiscoveryActionFeedback.Text = $"Connected to {conn.Peer.DeviceName} • Code {conn.SasCode}";
            RefreshConnectionUi();
            RefreshPeersUi();
            ShowSection(ShareView, BtnNavShare, $"2. Share with {conn.Peer.DeviceName}");
        }
        catch (Exception ex)
        {
            DiscoveryActionFeedback.Text = $"Connection failed: {ex.Message}";
        }
        finally
        {
            _isConnecting = false;
        }
    }

    private async void ConnectByIp_Click(object sender, RoutedEventArgs e)
    {
        string raw = PeerIpTextBox.Text.Trim();
        if (string.IsNullOrEmpty(raw)) return;
        string[] parts = raw.Split(':');
        if (!IPAddress.TryParse(parts[0], out var ip))
        {
            DiscoveryActionFeedback.Text = $"Invalid IP address: {raw}";
            return;
        }
        ushort quicPort = parts.Length > 1 && ushort.TryParse(parts[1], out ushort p) ? p : (ushort)48555;
        if (_engineStarted && (IPAddress.IsLoopback(ip) || UdpDiscoveryHost.GetOwnLocalAddresses().Contains(ip)) &&
            (quicPort == _engine.QuicPort || quicPort == 48556))
        {
            DiscoveryActionFeedback.Text = "Cannot connect to your own PC's IP address.";
            return;
        }
        if (IPAddress.IsLoopback(ip) || UdpDiscoveryHost.GetOwnLocalAddresses().Contains(ip))
        {
            DiscoveryActionFeedback.Text = "That IP belongs to this PC — enter the IP of your other device.";
            return;
        }

        byte[] idBytes = SHA256.HashData(Encoding.UTF8.GetBytes(raw))[..16];
        var peer = new DiscoveredPeer(
            idBytes, Convert.ToHexStringLower(idBytes), $"Device ({ip})", "Direct IP",
            OsType.Unknown, ip, quicPort, 48556, 8, XspConstants.DefaultChunkSize,
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), false, IsVerified: false);
        _engine.Discovery.InjectDirectPeer(peer);
        PeerIpTextBox.Text = "";
        RefreshPeersUi();
        await ConnectAndOpenShareAsync(peer);
    }

    private async void Disconnect_Click(object sender, RoutedEventArgs e)
    {
        await _engine.DisconnectPeerAsync();
        RefreshConnectionUi();
        RefreshPeersUi();
        ShowSection(ConnectView, BtnNavConnect, "1. Connect to a Nearby Device");
    }

    private void TrustConnectedPeer_Click(object sender, RoutedEventArgs e)
    {
        var peer = _engine.ConnectedPeer?.Peer;
        if (peer == null) return;
        _engine.TrustedDeviceIdsHex.Add(peer.DeviceIdHex);
        RefreshTrustedUi();
        RefreshPeersUi();
        DiscoveryActionFeedback.Text = $"Trusted {peer.DeviceName}";
    }

    private void HandleProgress(TransferProgressSnapshot p) => DispatcherQueue.TryEnqueue(() =>
    {
        _activeTransferIdHex = p.TransferIdHex;
        string key = $"{p.TransferIdHex}:{p.PeerDeviceIdHex}";
        if (_masterWave.Count > 0 && !_masterWave.ContainsKey(key) && _masterWave.Values.All(x => x.IsCompleted || x.IsFailed))
        {
            _masterWave.Clear();
        }
        ulong clamped = p.TotalBytes > 0 ? Math.Min(p.BytesTransferred, p.TotalBytes) : p.BytesTransferred;
        _masterWave[key] = new WaveTransferState
        {
            Key = key,
            Label = $"{p.PeerName}: {p.FileName}",
            Bytes = clamped,
            Total = p.TotalBytes,
            Speed = p.SpeedBytesPerSec,
            IsCompleted = false,
            IsFailed = false
        };
        UpdateMasterProgressUi();
    });

    private void HandleCompleted(string tid, string peer, bool verified) => DispatcherQueue.TryEnqueue(() =>
    {
        string key = $"{tid}:{peer}";
        if (_masterWave.TryGetValue(key, out var item))
        {
            item.Bytes = item.Total;
            item.Speed = 0;
            item.IsCompleted = verified;
            item.IsFailed = !verified;
        }
        else
        {
            _masterWave[key] = new WaveTransferState
            {
                Key = key,
                Label = $"Transfer {tid[..Math.Min(8, tid.Length)]}",
                Bytes = 1,
                Total = 1,
                Speed = 0,
                IsCompleted = verified,
                IsFailed = !verified
            };
        }

        string line = $"{DateTime.Now:HH:mm:ss} • Transfer {tid[..Math.Min(8, tid.Length)]} • Peer {peer[..Math.Min(8, peer.Length)]} • SHA-256 Verified={verified}";
        HistoryListView.Items.Insert(0, line);
        UpdateMasterProgressUi();
    });

    private void UpdateMasterProgressUi()
    {
        if (_masterWave.Count == 0)
        {
            MasterProgressHeader.Text = "Master Transfer Progress";
            TransferProgressBar.Value = 0;
            TransferStatusText.Text = "Ready for transfer";
            TransferSpeedEtaText.Text = "Speed: -- • ETA: --";
            MasterItemsList.ItemsSource = null;
            PauseTransferBtn.IsEnabled = false;
            ResumeTransferBtn.IsEnabled = false;
            CancelTransferBtn.IsEnabled = false;
            return;
        }

        ulong totalBytes = 0;
        ulong doneBytes = 0;
        double activeSpeed = 0;
        int activeCount = 0;
        var rows = new List<string>(_masterWave.Count);

        foreach (var item in _masterWave.Values)
        {
            totalBytes += item.Total;
            doneBytes += Math.Min(item.Bytes, item.Total);
            double itemPct = item.IsCompleted
                ? 100.0
                : Math.Min(99.0, item.Total == 0 ? 0.0 : item.Bytes * 100.0 / item.Total);

            if (item.IsCompleted)
            {
                rows.Add($"[Completed] {item.Label} • 100% ({FormatBytes((long)item.Total)})");
            }
            else if (item.IsFailed)
            {
                rows.Add($"[Failed] {item.Label}");
            }
            else
            {
                activeCount++;
                activeSpeed += item.Speed;
                string stage = itemPct >= 99.0 && item.Bytes >= item.Total && item.Total > 0 ? "Verifying SHA-256" : $"{itemPct:F1}%";
                rows.Add($"[Transferring] {item.Label} • {stage} ({FormatBytes((long)item.Speed)}/s)");
            }
        }

        MasterItemsList.ItemsSource = rows;
        bool allDone = activeCount == 0 && _masterWave.Values.All(x => x.IsCompleted);
        bool anyFailed = activeCount == 0 && _masterWave.Values.Any(x => x.IsFailed);

        MasterProgressHeader.Text = _masterWave.Count > 1
            ? $"Master Progress ({_masterWave.Count} active batch/transfers)"
            : "Master Transfer Progress";

        if (allDone)
        {
            TransferProgressBar.Value = 100;
            TransferStatusText.Text = _masterWave.Count > 1
                ? $"Completed all {_masterWave.Count} transfers ({FormatBytes((long)totalBytes)} • SHA-256 Verified)"
                : $"Completed ({FormatBytes((long)totalBytes)} • SHA-256 Verified)";
            TransferSpeedEtaText.Text = "All transfers SHA-256 verified";
            PauseTransferBtn.IsEnabled = false;
            ResumeTransferBtn.IsEnabled = false;
            CancelTransferBtn.IsEnabled = false;
        }
        else if (anyFailed)
        {
            TransferStatusText.Text = "One or more transfers failed";
            TransferSpeedEtaText.Text = "Speed: --";
            PauseTransferBtn.IsEnabled = false;
            ResumeTransferBtn.IsEnabled = false;
            CancelTransferBtn.IsEnabled = false;
        }
        else
        {
            double rawPct = totalBytes == 0 ? 0.0 : (doneBytes * 100.0 / totalBytes);
            double cappedPct = Math.Min(99.0, rawPct);
            TransferProgressBar.Value = cappedPct;
            string verifyingHint = rawPct >= 99.9 && doneBytes >= totalBytes && totalBytes > 0 ? " (Verifying SHA-256...)" : "";
            TransferStatusText.Text = $"Master: {cappedPct:F1}% ({FormatBytes((long)doneBytes)} / {FormatBytes((long)totalBytes)}){verifyingHint}";
            string etaStr = "--";
            if (activeSpeed > 1 && totalBytes > doneBytes)
            {
                double secs = (totalBytes - doneBytes) / activeSpeed;
                etaStr = TimeSpan.FromSeconds(Math.Ceiling(secs)).ToString(@"mm\:ss");
            }
            TransferSpeedEtaText.Text = $"Combined Speed: {FormatBytes((long)activeSpeed)}/s • ETA: {etaStr}";
            PauseTransferBtn.IsEnabled = true;
            ResumeTransferBtn.IsEnabled = true;
            CancelTransferBtn.IsEnabled = true;
        }
    }

    private async Task<bool> PromptUserConsentAsync(IncomingTransferPrompt offer)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        DispatcherQueue.TryEnqueue(async () =>
        {
            _pendingOfferTcs = tcs;
            PendingOfferCard.Visibility = Visibility.Visible;
            PendingOfferSenderText.Text = $"From: {offer.SenderName} ({offer.SenderDeviceIdHex[..Math.Min(12, offer.SenderDeviceIdHex.Length)]}...)";
            string firstFiles = string.Join(", ", offer.Files.Take(4).Select(f => f.RelativePath));
            PendingOfferDetailsText.Text = $"{offer.TotalFiles} file(s) • {FormatBytes((long)offer.TotalBytes)}\nFiles: {firstFiles}";
            BtnNavShare.Content = "2. Share Files (1!)";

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
                catch { }
                finally { _dialogOpen = false; }
            }
        });

        bool accepted = await tcs.Task;
        DispatcherQueue.TryEnqueue(() =>
        {
            _pendingOfferTcs = null;
            PendingOfferCard.Visibility = Visibility.Collapsed;
            BtnNavShare.Content = "2. Share Files";
        });
        return accepted;
    }

    private void AcceptPendingOffer_Click(object sender, RoutedEventArgs e) => _pendingOfferTcs?.TrySetResult(true);
    private void RejectPendingOffer_Click(object sender, RoutedEventArgs e) => _pendingOfferTcs?.TrySetResult(false);

    private async void Refresh_Click(object sender, RoutedEventArgs e)
    {
        if (_engineStarted) await _engine.Discovery.AnnounceOnceAsync();
        RefreshPeersUi();
        DiscoveryActionFeedback.Text = "Refreshed nearby devices over Wi-Fi & BLE.";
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
            ? "Pick files/folders or drag and drop anywhere on this window."
            : $"{_stagedPaths.Count} item(s) staged ({FormatBytes(totalBytes)} files).";
        RefreshConnectionUi();
    }

    private async void SendToConnected_Click(object sender, RoutedEventArgs e)
    {
        var conn = _engine.ConnectedPeer;
        if (conn == null || _stagedPaths.Count == 0) return;

        var pathsCopy = _stagedPaths.ToList();
        _stagedPaths.Clear();
        RefreshStagedFilesUi();
        TransferStatusText.Text = $"Starting transfer of {pathsCopy.Count} item(s) to {conn.Peer.DeviceName}...";

        var outcomes = await _engine.SendToPeersAsync([conn.Peer], pathsCopy, preferQuic: _preferQuic);
        var o = outcomes[0];
        if (!o.Success)
        {
            TransferStatusText.Text = $"Failed: {o.ErrorMessage}";
        }
        HistoryListView.Items.Insert(0, $"{DateTime.Now:HH:mm:ss} • Sent to {conn.Peer.DeviceName} • {(o.Success ? "Verified (SHA-256)" : o.ErrorMessage)}");
        RefreshConnectionUi();
    }

    private void StartWifiDirect_Click(object sender, RoutedEventArgs e)
    {
        _wireless.StartWifiDirectLegacyAp();
        WifiDirectCredsText.Visibility = Visibility.Visible;
        WifiDirectCredsText.Text = _wireless.WifiDirectLegacyApActive
            ? $"Wi-Fi Direct Hotspot Ready • SSID: {_wireless.WifiDirectSsid} • Passphrase: {_wireless.WifiDirectPassphrase}"
            : "Wi-Fi Direct Legacy AP unavailable on this adapter (using LAN/Hotspot fallback).";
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
        YourDeviceSummaryText.Text = $"Your Device: {name} (Hidden from discovery)";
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
            ReceiveFolderSummary.Text = $"Saves to: {folder.Path}";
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
            ShowSection(ShareView, BtnNavShare, _engine.ConnectedPeer != null ? $"2. Share with {_engine.ConnectedPeer.Peer.DeviceName}" : "2. Share Files");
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

    private void NavConnect_Click(object sender, RoutedEventArgs e) => ShowSection(ConnectView, BtnNavConnect, "1. Connect to a Nearby Device");
    private void NavShare_Click(object sender, RoutedEventArgs e) => ShowSection(ShareView, BtnNavShare, _engine.ConnectedPeer != null ? $"2. Share with {_engine.ConnectedPeer.Peer.DeviceName}" : "2. Share Files");
    private void NavHistory_Click(object sender, RoutedEventArgs e) => ShowSection(HistoryView, BtnNavHistory, "Transfer History");
    private void NavSettings_Click(object sender, RoutedEventArgs e) => ShowSection(SettingsView, BtnNavSettings, "Settings");

    private void ShowSection(StackPanel target, Button activeBtn, string title)
    {
        StackPanel[] allViews = [ConnectView, ShareView, HistoryView, SettingsView];
        foreach (var v in allViews)
            v.Visibility = ReferenceEquals(v, target) ? Visibility.Visible : Visibility.Collapsed;

        Button[] allBtns = [BtnNavConnect, BtnNavShare, BtnNavHistory, BtnNavSettings];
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
                    !IPAddress.IsLoopback(ua.Address))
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
