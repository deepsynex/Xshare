using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Microsoft.UI.Xaml.Shapes;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;
using XShare.Core.Discovery;
using XShare.Core.Protocol;
using XShare.Core.Security;
using XShare.Core.Transfer;
using XShare.Windows.App.Platform;
using IOPath = System.IO.Path;

namespace XShare.Windows.App;

public sealed record PeerListItem
{
    public required string DeviceIdHex { get; init; }
    public required string Title { get; init; }
    public required string Subtitle { get; init; }
    public required string ActionLabel { get; init; }
    public required string DeviceIconGlyph { get; init; }
    public required Brush CardBorderBrush { get; init; }
}

public sealed record TransferRecordUi
{
    public required string FileName { get; init; }
    public required string PeerName { get; init; }
    public required string SizeText { get; init; }
    public required string StatusText { get; init; }
    public required string TimeText { get; init; }
    public required string BadgeLabel { get; init; }
    public required Brush BadgeColor { get; init; }
    public required Brush StatusDotColor { get; init; }
    public required string ActivitySubText { get; init; }
    public required string HistoryLine { get; init; }
}

public sealed record LocalFileItemUi
{
    public required string FullPath { get; init; }
    public required string FileName { get; init; }
    public required string SubLabel { get; init; }
    public required string BadgeLabel { get; init; }
    public required Brush BadgeColor { get; init; }
}

public sealed partial class MainWindow : Window
{
    private XspTransferEngine _engine = null!;
    private WindowsWirelessAdapters _wireless = null!;
    private bool _uiReady;
    private bool _preferQuic = true;
    private bool _isPaused;
    private string? _activeTransferIdHex;
    private string _activeTransferLabel = "Transferring...";
    private string _activeTransferPeerName = "Peer";
    private ulong _activeTransferTotalBytes;

    private readonly List<string> _stagedPaths = [];
    private readonly ObservableCollection<string> _stagedUi = [];
    private readonly ObservableCollection<TransferRecordUi> _recentTransfers = [];
    private readonly ObservableCollection<TransferRecordUi> _homeActivityCompleted = [];
    private readonly ObservableCollection<string> _historyLines = [];
    private readonly ObservableCollection<PeerListItem> _fullPeersUi = [];
    private readonly ObservableCollection<LocalFileItemUi> _localFilesUi = [];
    private readonly List<string> _notifications = [];

    private sealed class AppSettingsState
    {
        public string? DeviceName { get; set; }
        public string? DownloadDirectory { get; set; }
        public bool AutoAcceptTrusted { get; set; }
        public bool PreferQuic { get; set; } = true;
        public List<string> TrustedDeviceIds { get; set; } = [];
    }

    public MainWindow()
    {
        InitializeComponent();
        ConfigureWindowChrome();

        StagedList.ItemsSource = _stagedUi;
        HistoryList.ItemsSource = _historyLines;
        HomeRecentTransfersList.ItemsSource = _recentTransfers;
        HomeActivityCompletedList.ItemsSource = _homeActivityCompleted;
        DevicesFullList.ItemsSource = _fullPeersUi;
        LocalFilesList.ItemsSource = _localFilesUi;

        ShowSection(HomeView, BtnNavHome);
        _ = InitializeEngineAsync();
    }

    private void ConfigureWindowChrome()
    {
        Title = "xShare";
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(CustomTitleBar);

        try
        {
            var hwnd = WindowNative.GetWindowHandle(this);
            var windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
            var appWindow = AppWindow.GetFromWindowId(windowId);
            appWindow.Resize(new SizeInt32(1240, 800));

            string icoPath = IOPath.Combine(AppContext.BaseDirectory, "Assets", "xshare.ico");
            if (File.Exists(icoPath))
                appWindow.SetIcon(icoPath);

            if (AppWindowTitleBar.IsCustomizationSupported())
            {
                var tb = appWindow.TitleBar;
                tb.BackgroundColor = ColorHelper.FromArgb(255, 6, 13, 33);
                tb.InactiveBackgroundColor = ColorHelper.FromArgb(255, 6, 13, 33);
                tb.ButtonBackgroundColor = Colors.Transparent;
                tb.ButtonInactiveBackgroundColor = Colors.Transparent;
                tb.ButtonForegroundColor = ColorHelper.FromArgb(255, 226, 236, 255);
                tb.ButtonInactiveForegroundColor = ColorHelper.FromArgb(255, 148, 163, 184);
                tb.ButtonHoverBackgroundColor = ColorHelper.FromArgb(255, 23, 41, 88);
                tb.ButtonHoverForegroundColor = Colors.White;
                tb.ButtonPressedBackgroundColor = ColorHelper.FromArgb(255, 30, 58, 138);
                tb.ButtonPressedForegroundColor = Colors.White;
            }
        }
        catch { }

        try
        {
            string pngPath = IOPath.Combine(AppContext.BaseDirectory, "Assets", "AppLogo.png");
            if (File.Exists(pngPath))
            {
                var bmp = new BitmapImage(new Uri(pngPath));
                TitleBarLogoImg.Source = bmp;
                SidebarLogoImg.Source = bmp;
            }
        }
        catch { }
    }

    private static string GetSettingsPath() =>
        IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XShare", "settings.json");

    private AppSettingsState LoadSettings()
    {
        try
        {
            string path = GetSettingsPath();
            if (File.Exists(path))
            {
                var loaded = JsonSerializer.Deserialize<AppSettingsState>(File.ReadAllText(path));
                if (loaded != null) return loaded;
            }
        }
        catch { }
        return new AppSettingsState();
    }

    private void SaveSettings()
    {
        try
        {
            string path = GetSettingsPath();
            Directory.CreateDirectory(IOPath.GetDirectoryName(path)!);
            var st = new AppSettingsState
            {
                DeviceName = _engine.DeviceName,
                DownloadDirectory = _engine.DownloadDirectory,
                AutoAcceptTrusted = _engine.AutoAcceptTrusted,
                PreferQuic = _preferQuic,
                TrustedDeviceIds = _engine.TrustedDeviceIdsHex.ToList()
            };
            File.WriteAllText(path, JsonSerializer.Serialize(st));
        }
        catch { }
    }

    private async Task InitializeEngineAsync()
    {
        var saved = LoadSettings();
        string keyDir = IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XShare", "identity");
        string defaultDownloads = IOPath.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "XShare");
        string dlDir = !string.IsNullOrWhiteSpace(saved.DownloadDirectory) ? saved.DownloadDirectory! : defaultDownloads;
        string devName = !string.IsNullOrWhiteSpace(saved.DeviceName) ? saved.DeviceName! : Environment.MachineName;

        var identity = DeviceIdentity.LoadOrCreate(keyDir);
        _engine = new XspTransferEngine(identity, devName, dlDir);
        _engine.AutoAcceptTrusted = saved.AutoAcceptTrusted;
        _preferQuic = saved.PreferQuic;
        foreach (string id in saved.TrustedDeviceIds)
            _engine.TrustedDeviceIdsHex.Add(id);

        _wireless = new WindowsWirelessAdapters();
        _engine.BleBridge = _wireless;

        // Reflect BLE discoveries as offline-capable peer cards (self-filtered)
        _wireless.OnBlePeerDiscovered += beacon =>
        {
            string prefixLower = beacon.DeviceIdPrefixHex.ToLowerInvariant();
            if (identity.DeviceIdHex.StartsWith(prefixLower, StringComparison.OrdinalIgnoreCase))
                return;

            string syntheticId = prefixLower.PadRight(32, '0');
            byte[] idBytes = Convert.FromHexString(syntheticId);
            var ip = !string.IsNullOrEmpty(beacon.Ipv4) && IPAddress.TryParse(beacon.Ipv4, out var parsedIp)
                ? parsedIp
                : IPAddress.None;
            string bleHex = beacon.BluetoothAddress.ToString("X12");
            string name = !string.IsNullOrWhiteSpace(beacon.LocalName)
                ? beacon.LocalName!
                : $"{beacon.OsType} ({prefixLower[..8]})";

            var blePeer = new DiscoveredPeer(
                idBytes,
                syntheticId,
                name,
                "Bluetooth LE",
                beacon.OsType,
                ip,
                beacon.Port,
                beacon.Port,
                4,
                XspConstants.DefaultChunkSize,
                DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                false,
                IsVerified: false,
                BleAddress: bleHex);
            _engine.Discovery.InjectDirectPeer(blePeer);
        };

        _wireless.OnIncomingBleSession += session =>
        {
            _ = _engine.AcceptIncomingExternalSessionAsync(session);
        };

        _engine.OnPairingPinChanged += pin =>
        {
            DispatcherQueue.TryEnqueue(() => RefreshPinUi(pin));
        };

        _engine.OnIncomingOfferApproval = prompt =>
        {
            var tcs = new TaskCompletionSource<bool>();
            DispatcherQueue.TryEnqueue(async () =>
            {
                try
                {
                    AddNotification($"Incoming {prompt.TotalFiles} file(s) ({FormatBytes((long)prompt.TotalBytes)}) from {prompt.SenderName}");
                    bool decision = await ShowIncomingConsentDialogAsync(prompt);
                    tcs.TrySetResult(decision);
                }
                catch
                {
                    tcs.TrySetResult(false);
                }
            });
            return tcs.Task;
        };

        _engine.OnProgress += snap =>
        {
            DispatcherQueue.TryEnqueue(() =>
            {
                _activeTransferIdHex = snap.TransferIdHex;
                _activeTransferLabel = snap.FileName;
                _activeTransferPeerName = string.IsNullOrWhiteSpace(snap.PeerName) ? "Peer" : snap.PeerName;
                _activeTransferTotalBytes = snap.TotalBytes;

                // Keep percentage at most 99% until SHA-256 checksum verification confirms completion
                int rawPct = snap.TotalBytes == 0
                    ? 99
                    : (int)Math.Min(99, (snap.BytesTransferred * 100) / snap.TotalBytes);

                bool isVerifying = snap.TotalBytes > 0 && snap.BytesTransferred >= snap.TotalBytes;
                string speedStr = $"{FormatBytes((long)snap.SpeedBytesPerSec)}/s";
                string stateDesc = isVerifying
                    ? "Verifying SHA-256 checksum..."
                    : $"{snap.State} • {speedStr} • {FormatBytes((long)snap.BytesTransferred)} / {FormatBytes((long)snap.TotalBytes)}";

                MasterTitleText.Text = $"{snap.FileName} ({snap.PeerName})";
                MasterProgressBar.Value = rawPct;
                MasterPctText.Text = $"{rawPct}%";
                MasterDetailText.Text = stateDesc;
                BtnPauseResume.IsEnabled = true;
                BtnCancelTransfer.IsEnabled = true;

                HomeMasterFileText.Text = snap.FileName;
                HomeMasterStateText.Text = isVerifying
                    ? $"Verifying SHA-256 ({_activeTransferPeerName})..."
                    : $"{snap.State} • {_activeTransferPeerName}";
                HomeMasterProgressBar.Value = rawPct;
                HomeMasterPctText.Text = $"{rawPct}%";
                HomeStopTransferBtn.IsEnabled = true;
            });
        };

        _engine.OnTransferCompleted += (tidHex, peerHex, ok) =>
        {
            DispatcherQueue.TryEnqueue(() =>
            {
                string peerDisplay = _activeTransferPeerName;
                if (_engine.Discovery.TryGetPeer(peerHex, out var p) && p != null)
                    peerDisplay = p.DeviceName;
                else if (_engine.ConnectedPeer != null &&
                         _engine.ConnectedPeer.Peer.DeviceIdHex.Equals(peerHex, StringComparison.OrdinalIgnoreCase))
                    peerDisplay = _engine.ConnectedPeer.Peer.DeviceName;

                string fileName = string.IsNullOrWhiteSpace(_activeTransferLabel) ? $"Transfer {tidHex[..6]}" : _activeTransferLabel;
                ulong totalBytes = _activeTransferTotalBytes;

                if (_activeTransferIdHex == tidHex)
                    _activeTransferIdHex = null;

                _isPaused = false;
                BtnPauseResume.Content = "Pause";
                BtnPauseResume.IsEnabled = false;
                BtnCancelTransfer.IsEnabled = false;
                HomeStopTransferBtn.IsEnabled = false;

                if (ok)
                {
                    MasterProgressBar.Value = 100;
                    MasterPctText.Text = "100%";
                    MasterTitleText.Text = $"Verified & Completed: {fileName}";
                    MasterDetailText.Text = "100% SHA-256 Verified and saved";

                    HomeMasterFileText.Text = fileName;
                    HomeMasterStateText.Text = $"Completed (SHA-256 Verified) • {peerDisplay}";
                    HomeMasterProgressBar.Value = 100;
                    HomeMasterPctText.Text = "100%";
                }
                else
                {
                    MasterDetailText.Text = "Transfer failed or cancelled";
                    HomeMasterStateText.Text = "Transfer failed or cancelled";
                }

                AddTransferRecord(fileName, peerDisplay, totalBytes, ok);
                AddNotification(ok ? $"Completed transfer: {fileName}" : $"Transfer issue: {fileName}");
                RefreshLocalFilesUi();
            });
        };

        _engine.OnPeerConnected += (peer, _, _) =>
        {
            DispatcherQueue.TryEnqueue(() =>
            {
                AddNotification($"Connected to {peer.DeviceName}");
                RefreshConnectionUi();
                RefreshPeersUi();
            });
        };

        _engine.OnPeerDisconnected += (_, reason) =>
        {
            DispatcherQueue.TryEnqueue(() =>
            {
                AddNotification($"Peer disconnected ({reason})");
                RefreshConnectionUi();
                RefreshPeersUi();
            });
        };

        DeviceNameBox.Text = _engine.DeviceName;
        DownloadDirText.Text = $"Downloads saved to: {_engine.DownloadDirectory}";
        FilesFolderPathText.Text = $"Folder: {_engine.DownloadDirectory}";
        DiscoverableToggle.IsOn = true;
        ReceiveDiscoverableToggle.IsOn = true;
        AutoAcceptToggle.IsOn = _engine.AutoAcceptTrusted;
        PreferQuicToggle.IsOn = _preferQuic;
        _uiReady = true;

        RefreshPinUi(_engine.PairingPin);
        RefreshGreetingUi();
        RefreshLocalFilesUi();

        try
        {
            await _engine.StartAsync();
            await _wireless.StartAsync(identity.DeviceId, _engine.QuicPort, _engine.DeviceName);

            _engine.Discovery.PeerUpdated += _ => DispatcherQueue.TryEnqueue(RefreshPeersUi);
            _engine.Discovery.PeerRemoved += _ => DispatcherQueue.TryEnqueue(RefreshPeersUi);

            DispatcherQueue.TryEnqueue(() =>
            {
                RefreshGreetingUi();
                RefreshConnectionUi();
                RefreshNetworkStatusUi();
                RefreshPeersUi();
            });
        }
        catch (Exception ex)
        {
            DispatcherQueue.TryEnqueue(() =>
            {
                HeaderStatusDot.Fill = new SolidColorBrush(ColorHelper.FromArgb(255, 245, 158, 11));
                HeaderStatusText.Text = $"Notice: {ex.Message}";
            });
        }
    }

    private void RefreshGreetingUi()
    {
        int hour = DateTime.Now.Hour;
        string part = hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";
        string rawName = string.IsNullOrWhiteSpace(_engine.DeviceName) ? Environment.UserName : _engine.DeviceName;
        string shortName = rawName.Split(['-', '_', ' '], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? rawName;
        GreetingText.Text = $"{part}, {shortName}";

        var parts = rawName.Split(['-', '_', ' '], StringSplitOptions.RemoveEmptyEntries);
        string initials = parts.Length >= 2
            ? $"{char.ToUpperInvariant(parts[0][0])}{char.ToUpperInvariant(parts[1][0])}"
            : rawName.Length >= 2
                ? rawName[..2].ToUpperInvariant()
                : rawName.ToUpperInvariant();
        AvatarInitialsText.Text = initials;
    }

    private void RefreshPinUi(string pin)
    {
        HeaderPinText.Text = $"Pair PIN: {pin}";
        HeroPinText.Text = pin;
        ReceiveLargePinText.Text = pin;
        SettingsPinValueText.Text = $"Current 4-Digit PIN: {pin}";
    }

    private void RefreshNetworkStatusUi()
    {
        string ips = string.Join(", ", GetLocalLanIps());
        if (string.IsNullOrEmpty(ips)) ips = "Offline (BLE P2P Active)";
        ReceiveNetworkInfoText.Text = $"LAN IP(s): {ips}  •  QUIC :{_engine.QuicPort}  •  TCP+TLS :{_engine.TcpPort}";

        string bleDesc = _wireless.BleGattServerActive
            ? "BLE GATT Server Active (Offline discovery & file transfer ready)"
            : (_wireless.BlePeripheralSupported ? "BLE Central + Advertising Ready" : "BLE Central Scan Ready");
        ReceiveBleStatusText.Text = bleDesc;
        DevicesRadioStatusText.Text = $"{bleDesc}\nWi-Fi Direct AP: {(_wireless.WifiDirectLegacyApActive ? $"Active ({_wireless.WifiDirectSsid})" : "Standby")}";
    }

    private void RefreshConnectionUi()
    {
        var conn = _engine.ConnectedPeer;
        if (conn == null)
        {
            HeaderStatusDot.Fill = new SolidColorBrush(ColorHelper.FromArgb(255, 56, 189, 248));
            HeaderStatusText.Text = "Ready to share";

            SendPeerBannerTitle.Text = "Not connected to a device yet";
            SendPeerBannerSub.Text = "Connect to a nearby device first (Home or Devices) using its 4-digit Pair PIN.";
            SendGoDevicesBtn.Visibility = Visibility.Visible;
            SendNowBtn.Content = "Send to Connected Device";
            SendNowBtn.IsEnabled = false;

            DevicesConnTitle.Text = "Not Connected";
            DevicesConnSub.Text = "Select a nearby peer below and enter its 4-digit Pair PIN to create a single static connection.";
            DevicesSasText.Visibility = Visibility.Collapsed;
            DevicesSendShortcutBtn.Visibility = Visibility.Collapsed;
            DevicesTrustBtn.Visibility = Visibility.Collapsed;
            DevicesDisconnectBtn.Visibility = Visibility.Collapsed;
            DevicesActiveConnCard.BorderBrush = (Brush)Application.Current.Resources["XShareCardBorderBrush"];
        }
        else
        {
            var peer = conn.Peer;
            HeaderStatusDot.Fill = new SolidColorBrush(ColorHelper.FromArgb(255, 34, 197, 94));
            HeaderStatusText.Text = $"Connected to {peer.DeviceName}";

            SendPeerBannerTitle.Text = $"Connected to {peer.DeviceName} ({peer.OsType})";
            SendPeerBannerSub.Text = $"{conn.TransportLabel} • SAS Code: {conn.SasCode}";
            SendGoDevicesBtn.Visibility = Visibility.Collapsed;
            SendNowBtn.Content = _stagedPaths.Count == 0
                ? $"Pick files above to send to {peer.DeviceName}"
                : $"Send {_stagedPaths.Count} Item(s) to {peer.DeviceName}";
            SendNowBtn.IsEnabled = _stagedPaths.Count > 0;

            DevicesConnTitle.Text = $"● Connected: {peer.DeviceName} ({peer.OsType})";
            DevicesConnSub.Text = $"{peer.Address} • {conn.TransportLabel}";
            DevicesSasText.Text = $"Security Verification Code (SAS): {conn.SasCode}";
            DevicesSasText.Visibility = Visibility.Visible;
            DevicesSendShortcutBtn.Visibility = Visibility.Visible;
            DevicesTrustBtn.Visibility = Visibility.Visible;
            DevicesDisconnectBtn.Visibility = Visibility.Visible;
            DevicesActiveConnCard.BorderBrush = new SolidColorBrush(ColorHelper.FromArgb(255, 34, 197, 94));
        }
    }

    private void RefreshPeersUi()
    {
        var peers = _engine.Discovery.SnapshotPeers();
        string? connectedId = _engine.ConnectedPeer?.Peer.DeviceIdHex;
        var greenBrush = new SolidColorBrush(ColorHelper.FromArgb(255, 34, 197, 94));
        var normalBorder = (Brush)Application.Current.Resources["XShareCardBorderBrush"];

        HomeDevicesCountText.Text = peers.Count == 1 ? "1 device found" : $"{peers.Count} devices found";
        HomePeersEmptyCard.Visibility = peers.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        DevicesEmptyText.Visibility = peers.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        // Populate Home 2-column grid cleanly
        HomePeersGrid.Children.Clear();
        HomePeersGrid.ColumnDefinitions.Clear();
        HomePeersGrid.RowDefinitions.Clear();

        if (peers.Count > 0)
        {
            HomePeersGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            HomePeersGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            int rows = (peers.Count + 1) / 2;
            for (int r = 0; r < rows; r++)
                HomePeersGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            for (int i = 0; i < peers.Count; i++)
            {
                var p = peers[i];
                bool isConn = connectedId != null && p.DeviceIdHex.Equals(connectedId, StringComparison.OrdinalIgnoreCase);
                var card = BuildHomePeerCard(p, isConn, normalBorder, greenBrush);
                Grid.SetRow(card, i / 2);
                Grid.SetColumn(card, i % 2);
                HomePeersGrid.Children.Add(card);
            }
        }

        // Populate Devices full list
        _fullPeersUi.Clear();
        foreach (var p in peers)
        {
            bool isConn = connectedId != null && p.DeviceIdHex.Equals(connectedId, StringComparison.OrdinalIgnoreCase);
            bool hasIp = !p.Address.Equals(IPAddress.None) && !p.Address.Equals(IPAddress.Any);
            string endpoint = hasIp ? $"{p.Address}:{p.QuicPort}" : $"BLE Offline ({p.BleAddress ?? "Nearby"})";
            string verifiedTag = p.IsVerified ? " • Verified XSP" : "";
            string trustTag = _engine.TrustedDeviceIdsHex.Contains(p.DeviceIdHex) ? " • Trusted" : "";

            _fullPeersUi.Add(new PeerListItem
            {
                DeviceIdHex = p.DeviceIdHex,
                Title = $"{p.DeviceName} ({p.OsType})",
                Subtitle = $"{endpoint}{verifiedTag}{trustTag}",
                ActionLabel = isConn ? "Disconnect" : "Connect",
                DeviceIconGlyph = GetOsGlyph(p.OsType),
                CardBorderBrush = isConn ? greenBrush : normalBorder
            });
        }
    }

    private Border BuildHomePeerCard(DiscoveredPeer peer, bool isConnected, Brush normalBorder, Brush greenBrush)
    {
        bool hasIp = !peer.Address.Equals(IPAddress.None) && !peer.Address.Equals(IPAddress.Any);
        string statusStr = isConnected ? "Connected" : (hasIp ? "Online" : "BLE Offline");

        var root = new Grid { ColumnSpacing = 12 };
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var iconWrap = new Border
        {
            Width = 42,
            Height = 42,
            CornerRadius = new CornerRadius(11),
            Background = new SolidColorBrush(ColorHelper.FromArgb(255, 19, 43, 98)),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new FontIcon
            {
                FontFamily = new FontFamily("Segoe MDL2 Assets"),
                Glyph = GetOsGlyph(peer.OsType),
                FontSize = 18,
                Foreground = new SolidColorBrush(ColorHelper.FromArgb(255, 56, 189, 248))
            }
        };
        Grid.SetColumn(iconWrap, 0);
        root.Children.Add(iconWrap);

        var infoStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Spacing = 3 };
        infoStack.Children.Add(new TextBlock
        {
            Text = peer.DeviceName,
            FontSize = 14.5,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Colors.White),
            TextTrimming = TextTrimming.CharacterEllipsis
        });
        var dotRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        dotRow.Children.Add(new Ellipse
        {
            Width = 7,
            Height = 7,
            Fill = greenBrush,
            VerticalAlignment = VerticalAlignment.Center
        });
        dotRow.Children.Add(new TextBlock
        {
            Text = statusStr,
            FontSize = 12,
            Foreground = new SolidColorBrush(ColorHelper.FromArgb(255, 165, 185, 224)),
            VerticalAlignment = VerticalAlignment.Center
        });
        infoStack.Children.Add(dotRow);
        Grid.SetColumn(infoStack, 1);
        root.Children.Add(infoStack);

        var actionBtn = new Button
        {
            Content = isConnected ? "Disconnect" : "Connect",
            Tag = peer.DeviceIdHex,
            Style = (Style)Application.Current.Resources["DarkPillButtonStyle"],
            VerticalAlignment = VerticalAlignment.Center,
            Padding = new Thickness(16, 6, 16, 6)
        };
        if (isConnected)
            actionBtn.Background = new SolidColorBrush(ColorHelper.FromArgb(255, 22, 101, 52));
        actionBtn.Click += PeerActionBtn_Click;
        Grid.SetColumn(actionBtn, 2);
        root.Children.Add(actionBtn);

        return new Border
        {
            Background = (Brush)Application.Current.Resources["XShareCardBrush"],
            BorderBrush = isConnected ? greenBrush : normalBorder,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(14),
            Padding = new Thickness(14, 12, 14, 12),
            Child = root
        };
    }

    private static string GetOsGlyph(OsType os) => os switch
    {
        OsType.Android or OsType.Ios => "\uE8EA",
        _ => "\uE7F4"
    };

    private async void PeerActionBtn_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string deviceIdHex }) return;

        string? connectedId = _engine.ConnectedPeer?.Peer.DeviceIdHex;
        if (connectedId != null && connectedId.Equals(deviceIdHex, StringComparison.OrdinalIgnoreCase))
        {
            await _engine.DisconnectPeerAsync();
            RefreshConnectionUi();
            RefreshPeersUi();
            return;
        }

        if (!_engine.Discovery.TryGetPeer(deviceIdHex, out var peer) || peer == null)
        {
            RefreshPeersUi();
            return;
        }

        await PromptAndConnectPeerAsync(peer);
    }

    private async Task PromptAndConnectPeerAsync(DiscoveredPeer peer)
    {
        string? pin = await ShowPinEntryDialogAsync(peer);
        if (pin == null) return;

        try
        {
            HeaderStatusDot.Fill = new SolidColorBrush(ColorHelper.FromArgb(255, 56, 189, 248));
            HeaderStatusText.Text = $"Pairing with {peer.DeviceName}...";

            var session = await _engine.ConnectToPeerAsync(peer, pin, _preferQuic);
            AddNotification($"Paired with {session.Peer.DeviceName} ({session.TransportLabel})");
            RefreshConnectionUi();
            RefreshPeersUi();
        }
        catch (Exception ex)
        {
            RefreshConnectionUi();
            var err = new ContentDialog
            {
                Title = "Connection Failed",
                Content = ex.Message,
                CloseButtonText = "OK",
                XamlRoot = Content.XamlRoot
            };
            await err.ShowAsync();
        }
    }

    private async Task<string?> ShowPinEntryDialogAsync(DiscoveredPeer peer)
    {
        bool hasIp = !peer.Address.Equals(IPAddress.None) && !peer.Address.Equals(IPAddress.Any);
        string linkKind = hasIp ? $"Wi-Fi LAN ({peer.Address})" : "Offline Bluetooth BLE GATT";

        var box = new TextBox
        {
            Header = $"Enter 4-digit PIN displayed on {peer.DeviceName}",
            PlaceholderText = "e.g. 4829",
            MaxLength = 4,
            FontFamily = new FontFamily("Consolas"),
            FontSize = 22
        };

        var panel = new StackPanel { Spacing = 8 };
        panel.Children.Add(new TextBlock
        {
            Text = $"Transport: {linkKind}",
            Foreground = new SolidColorBrush(ColorHelper.FromArgb(255, 148, 163, 184)),
            FontSize = 12.5
        });
        panel.Children.Add(box);

        var dlg = new ContentDialog
        {
            Title = $"Pair with {peer.DeviceName}",
            Content = panel,
            PrimaryButtonText = "Verify & Connect",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = Content.XamlRoot
        };

        var result = await dlg.ShowAsync();
        if (result != ContentDialogResult.Primary) return null;

        string entered = box.Text.Trim();
        if (!PinPairing.IsValidPin4Digit(entered))
        {
            var invalid = new ContentDialog
            {
                Title = "Invalid PIN",
                Content = "Please enter the exact 4-digit numeric PIN shown on the other device.",
                CloseButtonText = "OK",
                XamlRoot = Content.XamlRoot
            };
            await invalid.ShowAsync();
            return null;
        }
        return entered;
    }

    private async Task<bool> ShowIncomingConsentDialogAsync(IncomingTransferPrompt prompt)
    {
        var listText = string.Join("\n", prompt.Files.Take(6).Select(f => $"• {f.RelativePath} ({FormatBytes((long)f.SizeBytes)})"));
        if (prompt.Files.Count > 6)
            listText += $"\n... and {prompt.Files.Count - 6} more";

        var trustBox = new CheckBox
        {
            Content = $"Always trust {prompt.SenderName}",
            IsChecked = prompt.TrustedPeer,
            Margin = new Thickness(0, 8, 0, 0)
        };

        var stack = new StackPanel { Spacing = 8 };
        stack.Children.Add(new TextBlock
        {
            Text = $"{prompt.SenderName} wants to send {prompt.TotalFiles} item(s) ({FormatBytes((long)prompt.TotalBytes)}):",
            TextWrapping = TextWrapping.Wrap,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold
        });
        stack.Children.Add(new TextBlock
        {
            Text = listText,
            FontFamily = new FontFamily("Consolas"),
            FontSize = 12.5,
            TextWrapping = TextWrapping.Wrap
        });
        stack.Children.Add(trustBox);

        var dlg = new ContentDialog
        {
            Title = "Incoming XShare Transfer",
            Content = stack,
            PrimaryButtonText = "Accept & Save",
            CloseButtonText = "Decline",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = Content.XamlRoot
        };

        bool accepted = await dlg.ShowAsync() == ContentDialogResult.Primary;
        if (accepted && trustBox.IsChecked == true)
        {
            _engine.TrustedDeviceIdsHex.Add(prompt.SenderDeviceIdHex);
            SaveSettings();
        }
        return accepted;
    }

    private void AddTransferRecord(string fileName, string peerName, ulong bytes, bool ok)
    {
        var (badge, badgeColor) = ResolveFileBadge(fileName);
        string sizeStr = bytes > 0 ? FormatBytes((long)bytes) : "Verified";
        string timeStr = DateTime.Now.ToString("'Today,' h:mm tt");
        string statusStr = ok ? "Completed" : "Failed";
        var dotBrush = new SolidColorBrush(ok
            ? ColorHelper.FromArgb(255, 34, 197, 94)
            : ColorHelper.FromArgb(255, 239, 68, 68));

        var item = new TransferRecordUi
        {
            FileName = fileName,
            PeerName = peerName,
            SizeText = sizeStr,
            StatusText = statusStr,
            TimeText = timeStr,
            BadgeLabel = badge,
            BadgeColor = badgeColor,
            StatusDotColor = dotBrush,
            ActivitySubText = $"{statusStr} • {sizeStr}",
            HistoryLine = $"[{DateTime.Now:HH:mm:ss}] {(ok ? "✓" : "✗")} {fileName} ({sizeStr}) ↔ {peerName}"
        };

        _recentTransfers.Insert(0, item);
        if (_recentTransfers.Count > 12)
            _recentTransfers.RemoveAt(_recentTransfers.Count - 1);

        _homeActivityCompleted.Insert(0, item);
        if (_homeActivityCompleted.Count > 6)
            _homeActivityCompleted.RemoveAt(_homeActivityCompleted.Count - 1);

        _historyLines.Insert(0, item.HistoryLine);

        HomeRecentEmptyText.Visibility = _recentTransfers.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        HomeActivityEmptyText.Visibility = _homeActivityCompleted.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        FullHistoryEmptyText.Visibility = _historyLines.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RefreshLocalFilesUi()
    {
        _localFilesUi.Clear();
        try
        {
            if (Directory.Exists(_engine.DownloadDirectory))
            {
                var files = new DirectoryInfo(_engine.DownloadDirectory)
                    .EnumerateFiles("*", SearchOption.AllDirectories)
                    .Where(f => !f.Name.EndsWith(".xsharepart", StringComparison.OrdinalIgnoreCase) &&
                                !f.Name.EndsWith(".xsharestate.json", StringComparison.OrdinalIgnoreCase))
                    .OrderByDescending(f => f.LastWriteTimeUtc)
                    .Take(35);

                foreach (var fi in files)
                {
                    var (badge, color) = ResolveFileBadge(fi.Name);
                    _localFilesUi.Add(new LocalFileItemUi
                    {
                        FullPath = fi.FullName,
                        FileName = fi.Name,
                        SubLabel = $"{FormatBytes(fi.Length)} • {fi.LastWriteTime:MMM d, yyyy h:mm tt}",
                        BadgeLabel = badge,
                        BadgeColor = color
                    });
                }
            }
        }
        catch { }

        LocalFilesEmptyText.Visibility = _localFilesUi.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static (string Label, Brush Color) ResolveFileBadge(string fileName)
    {
        string ext = IOPath.GetExtension(fileName).ToLowerInvariant();
        return ext switch
        {
            ".jpg" or ".jpeg" or ".png" or ".webp" or ".gif" or ".bmp" =>
                ("IMG", new SolidColorBrush(ColorHelper.FromArgb(255, 59, 130, 246))),
            ".pdf" =>
                ("PDF", new SolidColorBrush(ColorHelper.FromArgb(255, 239, 68, 68))),
            ".mp4" or ".mov" or ".mkv" or ".avi" or ".webm" =>
                ("VID", new SolidColorBrush(ColorHelper.FromArgb(255, 139, 92, 246))),
            ".xls" or ".xlsx" or ".csv" =>
                ("XLS", new SolidColorBrush(ColorHelper.FromArgb(255, 16, 185, 129))),
            ".zip" or ".rar" or ".7z" or ".tar" or ".gz" =>
                ("ZIP", new SolidColorBrush(ColorHelper.FromArgb(255, 245, 158, 11))),
            ".mp3" or ".wav" or ".m4a" or ".flac" =>
                ("AUD", new SolidColorBrush(ColorHelper.FromArgb(255, 249, 115, 22))),
            _ =>
                ("DOC", new SolidColorBrush(ColorHelper.FromArgb(255, 14, 165, 233)))
        };
    }

    private void AddNotification(string message)
    {
        _notifications.Insert(0, $"[{DateTime.Now:HH:mm}] {message}");
        if (_notifications.Count > 20)
            _notifications.RemoveAt(_notifications.Count - 1);
        BellUnreadDot.Visibility = Visibility.Visible;
    }

    private async void BellBtn_Click(object sender, RoutedEventArgs e)
    {
        BellUnreadDot.Visibility = Visibility.Collapsed;

        string content = _notifications.Count == 0
            ? "No alerts yet. Pair events and incoming transfer activity appear here."
            : string.Join("\n", _notifications.Take(8));

        var dlg = new ContentDialog
        {
            Title = "Notifications & Activity",
            Content = content,
            CloseButtonText = "Close",
            XamlRoot = Content.XamlRoot
        };
        await dlg.ShowAsync();
    }

    private void AvatarBtn_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement anchor) return;
        var flyout = new MenuFlyout();

        var itemPin = new MenuFlyoutItem { Text = $"Copy Pair PIN ({_engine.PairingPin})" };
        itemPin.Click += (_, _) =>
        {
            var dp = new DataPackage();
            dp.SetText(_engine.PairingPin);
            Clipboard.SetContent(dp);
        };
        flyout.Items.Add(itemPin);

        var itemNewPin = new MenuFlyoutItem { Text = "Generate New 4-Digit PIN" };
        itemNewPin.Click += (_, _) => _engine.RegeneratePairingPin();
        flyout.Items.Add(itemNewPin);

        var itemFiles = new MenuFlyoutItem { Text = "Open XShare Downloads" };
        itemFiles.Click += OpenDownloads_Click;
        flyout.Items.Add(itemFiles);

        flyout.Items.Add(new MenuFlyoutSeparator());

        var itemSettings = new MenuFlyoutItem { Text = "Settings" };
        itemSettings.Click += NavSettings_Click;
        flyout.Items.Add(itemSettings);

        flyout.ShowAt(anchor);
    }

    private void HeaderPinPill_Click(object sender, RoutedEventArgs e)
    {
        var dp = new DataPackage();
        dp.SetText(_engine.PairingPin);
        Clipboard.SetContent(dp);
        AddNotification($"Copied Pair PIN {_engine.PairingPin} to clipboard");
    }

    private void RegeneratePin_Click(object sender, RoutedEventArgs e) => _engine.RegeneratePairingPin();

    private void RefreshPeers_Click(object sender, RoutedEventArgs e)
    {
        _ = _engine.Discovery.AnnounceOnceAsync();
        RefreshPeersUi();
    }

    private async void DisconnectPeer_Click(object sender, RoutedEventArgs e)
    {
        await _engine.DisconnectPeerAsync();
        RefreshConnectionUi();
        RefreshPeersUi();
    }

    private void TrustConnectedPeer_Click(object sender, RoutedEventArgs e)
    {
        if (_engine.ConnectedPeer == null) return;
        _engine.TrustedDeviceIdsHex.Add(_engine.ConnectedPeer.Peer.DeviceIdHex);
        SaveSettings();
        RefreshPeersUi();
    }

    private async void ManualConnect_Click(object sender, RoutedEventArgs e)
    {
        if (!IPAddress.TryParse(ManualIpBox.Text.Trim(), out var ip))
        {
            var dlg = new ContentDialog
            {
                Title = "Invalid IP Address",
                Content = "Enter a valid IPv4 address (e.g. 192.168.1.42).",
                CloseButtonText = "OK",
                XamlRoot = Content.XamlRoot
            };
            await dlg.ShowAsync();
            return;
        }
        ushort port = ushort.TryParse(ManualPortBox.Text.Trim(), out var p) ? p : (ushort)48555;
        byte[] syntheticId = RandomNumberGenerator.GetBytes(16);
        var peer = new DiscoveredPeer(
            syntheticId,
            Convert.ToHexStringLower(syntheticId),
            $"Direct {ip}",
            "Manual IP",
            OsType.Unknown,
            ip,
            port,
            48556,
            4,
            XspConstants.DefaultChunkSize,
            DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            false,
            IsVerified: false);

        await PromptAndConnectPeerAsync(peer);
    }

    private void DropZone_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
            e.AcceptedOperation = DataPackageOperation.Copy;
    }

    private async void DropZone_Drop(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems)) return;
        var items = await e.DataView.GetStorageItemsAsync();
        foreach (var it in items)
            AddStagedPath(it.Path);
    }

    private async void PickFiles_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        var files = await picker.PickMultipleFilesAsync();
        if (files == null) return;
        foreach (var f in files)
            AddStagedPath(f.Path);
    }

    private async void PickFolder_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FolderPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        var folder = await picker.PickSingleFolderAsync();
        if (folder != null)
            AddStagedPath(folder.Path);
    }

    private void AddStagedPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || _stagedPaths.Contains(path, StringComparer.OrdinalIgnoreCase))
            return;
        _stagedPaths.Add(path);
        _stagedUi.Add($"{IOPath.GetFileName(path)}  —  {path}");
        StagedCountText.Text = $"Staged Queue ({_stagedPaths.Count} items)";
        RefreshConnectionUi();
    }

    private void ClearStaged_Click(object sender, RoutedEventArgs e)
    {
        _stagedPaths.Clear();
        _stagedUi.Clear();
        StagedCountText.Text = "Staged Queue (0 items)";
        RefreshConnectionUi();
    }

    private async void SendSelected_Click(object sender, RoutedEventArgs e)
    {
        var conn = _engine.ConnectedPeer;
        if (conn == null)
        {
            ShowSection(DevicesView, BtnNavDevices);
            return;
        }
        if (_stagedPaths.Count == 0) return;

        var itemsToSend = _stagedPaths.ToList();
        _activeTransferTotalBytes = ComputeTotalSize(itemsToSend);
        _activeTransferLabel = itemsToSend.Count == 1
            ? IOPath.GetFileName(itemsToSend[0])
            : $"{itemsToSend.Count} files";
        _activeTransferPeerName = conn.Peer.DeviceName;

        SendNowBtn.IsEnabled = false;
        MasterTitleText.Text = $"Sending {_activeTransferLabel} to {conn.Peer.DeviceName}...";
        MasterProgressBar.Value = 0;
        MasterPctText.Text = "0%";
        HomeMasterFileText.Text = _activeTransferLabel;
        HomeMasterStateText.Text = $"Starting transfer to {conn.Peer.DeviceName}...";
        HomeMasterProgressBar.Value = 0;
        HomeMasterPctText.Text = "0%";
        HomeStopTransferBtn.IsEnabled = true;

        var outcomes = await _engine.SendToPeersAsync([conn.Peer], itemsToSend, preferQuic: _preferQuic);
        bool allOk = outcomes.All(o => o.Success);
        if (allOk)
        {
            _stagedPaths.Clear();
            _stagedUi.Clear();
            StagedCountText.Text = "Staged Queue (0 items)";
        }
        RefreshConnectionUi();

        if (!allOk)
        {
            string msg = string.Join("; ", outcomes.Where(o => !o.Success).Select(o => o.ErrorMessage ?? "Failed"));
            var errDlg = new ContentDialog
            {
                Title = "Send Issue",
                Content = msg,
                CloseButtonText = "OK",
                XamlRoot = Content.XamlRoot
            };
            await errDlg.ShowAsync();
        }
    }

    private static ulong ComputeTotalSize(IEnumerable<string> paths)
    {
        ulong sum = 0;
        foreach (string p in paths)
        {
            try
            {
                if (File.Exists(p))
                    sum += (ulong)new FileInfo(p).Length;
                else if (Directory.Exists(p))
                    sum += (ulong)Directory.EnumerateFiles(p, "*", SearchOption.AllDirectories)
                        .Sum(f => new FileInfo(f).Length);
            }
            catch { }
        }
        return sum;
    }

    private void QuickShareLocalFile_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string path }) return;
        AddStagedPath(path);
        ShowSection(SendFilesView, BtnNavSend);
    }

    private void PauseResume_Click(object sender, RoutedEventArgs e)
    {
        if (_activeTransferIdHex == null) return;
        _isPaused = !_isPaused;
        _engine.SetPaused(_activeTransferIdHex, _isPaused);
        BtnPauseResume.Content = _isPaused ? "Resume" : "Pause";
    }

    private void CancelTransfer_Click(object sender, RoutedEventArgs e)
    {
        if (_activeTransferIdHex != null)
            _engine.CancelTransfer(_activeTransferIdHex);
    }

    private void ClearHistory_Click(object sender, RoutedEventArgs e)
    {
        _historyLines.Clear();
        _recentTransfers.Clear();
        _homeActivityCompleted.Clear();
        HomeRecentEmptyText.Visibility = Visibility.Visible;
        HomeActivityEmptyText.Visibility = Visibility.Visible;
        FullHistoryEmptyText.Visibility = Visibility.Visible;
    }

    private void StartHotspot_Click(object sender, RoutedEventArgs e)
    {
        _wireless.StartWifiDirectLegacyAp();
        RefreshNetworkStatusUi();
    }

    private void RefreshLocalFiles_Click(object sender, RoutedEventArgs e) => RefreshLocalFilesUi();

    private void OpenDownloads_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(_engine.DownloadDirectory);
            Process.Start(new ProcessStartInfo("explorer.exe", _engine.DownloadDirectory) { UseShellExecute = true });
        }
        catch { }
    }

    private async void PickDownloadFolder_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FolderPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        var folder = await picker.PickSingleFolderAsync();
        if (folder != null)
        {
            _engine.DownloadDirectory = folder.Path;
            Directory.CreateDirectory(folder.Path);
            DownloadDirText.Text = $"Downloads saved to: {folder.Path}";
            FilesFolderPathText.Text = $"Folder: {folder.Path}";
            SaveSettings();
            RefreshLocalFilesUi();
        }
    }

    private void SaveDeviceName_Click(object sender, RoutedEventArgs e)
    {
        string clean = DeviceNameBox.Text.Trim();
        if (string.IsNullOrEmpty(clean)) return;
        _engine.DeviceName = clean;
        SaveSettings();
        RefreshGreetingUi();
    }

    private void ClearTrusted_Click(object sender, RoutedEventArgs e)
    {
        _engine.TrustedDeviceIdsHex.Clear();
        SaveSettings();
        RefreshPeersUi();
    }

    private void Discoverable_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_uiReady) return;
        if (sender is ToggleSwitch ts)
        {
            _engine.Discovery.Discoverable = ts.IsOn;
            if (DiscoverableToggle.IsOn != ts.IsOn) DiscoverableToggle.IsOn = ts.IsOn;
            if (ReceiveDiscoverableToggle.IsOn != ts.IsOn) ReceiveDiscoverableToggle.IsOn = ts.IsOn;
        }
    }

    private void AutoAccept_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_uiReady) return;
        _engine.AutoAcceptTrusted = AutoAcceptToggle.IsOn;
        SaveSettings();
    }

    private void PreferQuic_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_uiReady) return;
        _preferQuic = PreferQuicToggle.IsOn;
        SaveSettings();
    }

    private void NavHome_Click(object sender, RoutedEventArgs e) => ShowSection(HomeView, BtnNavHome);
    private void NavSend_Click(object sender, RoutedEventArgs e) => ShowSection(SendFilesView, BtnNavSend);
    private void NavReceive_Click(object sender, RoutedEventArgs e) => ShowSection(ReceiveFilesView, BtnNavReceive);
    private void NavTransfers_Click(object sender, RoutedEventArgs e) => ShowSection(TransfersView, BtnNavTransfers);
    private void NavDevices_Click(object sender, RoutedEventArgs e) => ShowSection(DevicesView, BtnNavDevices);
    private void NavFiles_Click(object sender, RoutedEventArgs e)
    {
        RefreshLocalFilesUi();
        ShowSection(FilesView, BtnNavFiles);
    }
    private void NavSettings_Click(object sender, RoutedEventArgs e) => ShowSection(SettingsView, BtnNavSettings);

    private void HomeSendCard_Click(object sender, RoutedEventArgs e) => ShowSection(SendFilesView, BtnNavSend);
    private void HomeReceiveCard_Click(object sender, RoutedEventArgs e) => ShowSection(ReceiveFilesView, BtnNavReceive);

    private void ShowSection(StackPanel target, Button activeBtn)
    {
        StackPanel[] allViews = [HomeView, SendFilesView, ReceiveFilesView, TransfersView, DevicesView, FilesView, SettingsView];
        foreach (var v in allViews)
            v.Visibility = ReferenceEquals(v, target) ? Visibility.Visible : Visibility.Collapsed;

        Button[] allBtns = [BtnNavHome, BtnNavSend, BtnNavReceive, BtnNavTransfers, BtnNavDevices, BtnNavFiles, BtnNavSettings];
        var activeBrush = (Brush)Application.Current.Resources["XShareNavActiveGradient"];
        var defaultBrush = new SolidColorBrush(Colors.Transparent);
        var activeFg = new SolidColorBrush(Colors.White);
        var mutedFg = new SolidColorBrush(ColorHelper.FromArgb(255, 203, 216, 246));

        foreach (var b in allBtns)
        {
            bool isActive = ReferenceEquals(b, activeBtn);
            b.Background = isActive ? activeBrush : defaultBrush;
            b.Foreground = isActive ? activeFg : mutedFg;
        }
    }

    private static IEnumerable<string> GetLocalLanIps() => GetLanIpv4Addresses();

    private static IEnumerable<string> GetLanIpv4Addresses()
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
