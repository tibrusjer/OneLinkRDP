using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SecureRdpManager
{
    public class MainWindow : Window
    {
        private readonly ProfileStore _store;
        private readonly AppSettingsStore _settingsStore;
        private readonly AppSettings _settings;
        private readonly PeerDiscoveryService _discovery;
        private readonly bool _smokeTestMode;

        private RelayHostBridge _relayHostBridge;
        private string _sessionRoomToken;
        private CancellationTokenSource _relayAutoRetryCts;
        private readonly List<RelayClientBridge> _activeClientBridges = new List<RelayClientBridge>();

        private List<ConnectionProfile> _profiles;
        private List<DiscoveredPeer> _tailscalePeers = new List<DiscoveredPeer>();
        private List<DiscoveredPeer> _combinedPeers = new List<DiscoveredPeer>();
        private ConnectionProfile _current;
        private bool _isLoadingForm;
        private bool _isUpdatingShareFields;
        private int _cachedRdpPort = 3389;
        private string _cachedMachineName = Environment.MachineName;

        // Top nav & views
        private Button _navHomeBtn;
        private Button _navSavedBtn;
        private Button _navSettingsBtn;
        private UIElement _homeView;
        private UIElement _savedView;
        private UIElement _settingsView;

        // Top status & update banner
        private Border _topNetPill;
        private TextBlock _topNetText;
        private Border _updateBanner;
        private TextBlock _updateBannerText;
        private Button _updateNowBtn;
        private UpdateCheckResult _pendingUpdate;

        // Home — Share This PC card
        private Border _shareStatusPill;
        private TextBlock _shareStatusPillText;
        private TextBox _shareNameBox;
        private TextBox _shareLinkBox;
        private TextBlock _shareScopeHint;
        private Button _copyLinkBtn;
        private Button _internetToggleBtn;
        private Button _customizeToggleBtn;
        private StackPanel _customizePanel;
        private TextBox _shareUserBox;
        private TextBox _shareHostOverrideBox;
        private Button _lanBroadcastBtn;

        // Home — Connect card
        private TextBox _quickInputBox;
        private TextBlock _quickMatchPreview;
        private CheckBox _quickAdminCheck;

        // Home — Nearby & Saved PCs list
        private StackPanel _peerRowsPanel;
        private TextBlock _peerEmptyText;

        // Saved PCs view
        private ListBox _profileList;
        private TextBox _nameBox;
        private TextBox _hostBox;
        private TextBox _portBox;
        private TextBox _usernameBox;
        private CheckBox _adminCheck;
        private CheckBox _nlaCheck;
        private ComboBox _certCombo;
        private ComboBox _displayCombo;
        private CheckBox _clipboardCheck;
        private CheckBox _drivesCheck;
        private CheckBox _gatewayCheck;
        private TextBox _gatewayHostBox;
        private TextBox _notesBox;
        private Border _riskBanner;
        private TextBlock _riskTitle;
        private TextBlock _riskDetail;
        private TextBlock _vaultStatusText;
        private PasswordBox _passwordBox;
        private Button _testBtn;
        private Button _connectBtn;

        // Settings view
        private TextBox _settingsRelayUrlBox;
        private TextBox _settingsRelaySecretBox;
        private CheckBox _autoStartShareCheck;
        private TextBlock _relaySettingsStatusText;
        private TextBox _updateFeedBox;
        private CheckBox _autoUpdateCheck;
        private TextBlock _updateStatusText;
        private Border _rdpPill;
        private TextBlock _rdpPillText;
        private Border _nlaPill;
        private TextBlock _nlaPillText;
        private Border _portPill;
        private TextBlock _portPillText;

        // Footer
        private TextBlock _statusBarText;

        private const string WorkPcCheckScript =
@"# Run in PowerShell on your Work PC to verify RDP + NLA + Admin setup (read-only)
$rdpDisabled = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
$nlaRequired = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
$rdpPort     = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
Write-Host ""RDP Enabled : $($rdpDisabled -eq 0)""
Write-Host ""NLA Enforced: $($nlaRequired -eq 1)""
Write-Host ""RDP Port    : $rdpPort""
Write-Host ""Current User: $env:USERDOMAIN\$env:USERNAME""
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object InterfaceAlias, IPAddress | Format-Table -AutoSize";

        public MainWindow() : this(false)
        {
        }

        public MainWindow(bool smokeTestMode)
        {
            _smokeTestMode = smokeTestMode;
            _store = new ProfileStore();
            _settingsStore = new AppSettingsStore();
            _settings = _settingsStore.Load();
            _discovery = new PeerDiscoveryService();
            _profiles = _store.Load();
            if (_profiles.Count == 0)
            {
                _profiles.Add(new ConnectionProfile());
            }

            Title = AppVersion.ProductName + "  v" + AppVersion.Current;
            Width = 1040;
            Height = 720;
            MinWidth = 880;
            MinHeight = 620;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = UiTheme.BgCanvas;
            Foreground = UiTheme.TextPrimary;
            FontFamily = new FontFamily("Segoe UI");
            FontSize = 13;

            RdpConfigBuilder.CleanupStaleTempFiles();
            BuildLayout();
            SwitchView(0);
            RefreshLocalShareInfo();
            BindProfileList(0);
            RebuildCombinedPeers();
            UpdateConnectivityPills();

            Closed += (s, e) =>
            {
                if (_passwordBox != null) _passwordBox.Clear();
                StopRelayAutoRetry();
                if (_relayHostBridge != null) { _relayHostBridge.Dispose(); _relayHostBridge = null; }
                foreach (var cb in _activeClientBridges)
                {
                    try { cb.Dispose(); } catch { }
                }
                _activeClientBridges.Clear();
                _discovery.Dispose();
                RdpConfigBuilder.CleanupStaleTempFiles();
            };

            if (!_smokeTestMode)
            {
                Loaded += (s, e) =>
                {
                    _discovery.PeersUpdated += () => Dispatcher.BeginInvoke(new Action(RebuildCombinedPeers));
                    _discovery.StartListening();
                    RefreshTailscalePeersAsync();

                    if (_settings.AutoCheckUpdates && !string.IsNullOrWhiteSpace(GetEffectiveUpdateFeedUrl()))
                    {
                        CheckForUpdatesAsync(false);
                    }

                    bool autoShare = !_settings.AutoStartInternetShare.HasValue || _settings.AutoStartInternetShare.Value;
                    if (autoShare && !string.IsNullOrWhiteSpace(GetEffectiveRelayUrl()))
                    {
                        StartInternetRelayAutoLoop();
                    }
                };
            }
        }

        private void BuildLayout()
        {
            var root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Header
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Update Banner
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // Active View
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Footer

            // ---- TOP BAR ----
            var header = new Border
            {
                Background = UiTheme.BgHeader,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 12, 20, 12)
            };
            var headerGrid = new Grid();
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            // Brand mark + Title
            var brand = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            var logoBadge = new Border
            {
                Width = 30,
                Height = 30,
                CornerRadius = new CornerRadius(8),
                Background = UiTheme.AccentBlue,
                Margin = new Thickness(0, 0, 10, 0),
                Child = new TextBlock
                {
                    Text = "1L",
                    FontSize = 13,
                    FontWeight = FontWeights.Bold,
                    Foreground = Brushes.White,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                }
            };
            brand.Children.Add(logoBadge);
            brand.Children.Add(new TextBlock
            {
                Text = AppVersion.ProductName,
                FontSize = 16,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            });
            brand.Children.Add(new Border
            {
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(8, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = "v" + AppVersion.Current,
                    FontSize = 11,
                    Foreground = UiTheme.TextMuted
                }
            });
            Grid.SetColumn(brand, 0);
            headerGrid.Children.Add(brand);

            // Center Segmented Nav Pills
            var navContainer = new Border
            {
                Background = UiTheme.BgInput,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(4),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            var navRow = new StackPanel { Orientation = Orientation.Horizontal };
            _navHomeBtn = UiTheme.CreateNavPill("Home");
            _navHomeBtn.Click += (s, e) => SwitchView(0);
            _navSavedBtn = UiTheme.CreateNavPill("Saved PCs");
            _navSavedBtn.Margin = new Thickness(4, 0, 4, 0);
            _navSavedBtn.Click += (s, e) => SwitchView(1);
            _navSettingsBtn = UiTheme.CreateNavPill("Settings");
            _navSettingsBtn.Click += (s, e) => SwitchView(2);
            navRow.Children.Add(_navHomeBtn);
            navRow.Children.Add(_navSavedBtn);
            navRow.Children.Add(_navSettingsBtn);
            navContainer.Child = navRow;
            Grid.SetColumn(navContainer, 1);
            headerGrid.Children.Add(navContainer);

            // Right Status Pill + Refresh
            var rightTools = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _topNetPill = UiTheme.CreateStatusPill(out _topNetText);
            _topNetPill.Margin = new Thickness(0, 0, 8, 0);
            rightTools.Children.Add(_topNetPill);

            var refreshBtn = UiTheme.CreateGhostButton("Refresh");
            refreshBtn.Click += (s, e) =>
            {
                RefreshLocalShareInfo();
                RefreshTailscalePeersAsync();
                UpdateConnectivityPills();
                SetStatus("Refreshed network status and available PCs.");
            };
            rightTools.Children.Add(refreshBtn);

            var updBtn = UiTheme.CreateGhostButton("Updates");
            updBtn.Margin = new Thickness(2, 0, 0, 0);
            updBtn.Click += (s, e) => CheckForUpdatesAsync(true);
            rightTools.Children.Add(updBtn);

            Grid.SetColumn(rightTools, 2);
            headerGrid.Children.Add(rightTools);
            header.Child = headerGrid;
            Grid.SetRow(header, 0);
            root.Children.Add(header);

            // ---- COLLAPSIBLE UPDATE BANNER ----
            _updateBanner = new Border
            {
                Background = UiTheme.Brush("#1E3A8A"),
                BorderBrush = UiTheme.AccentBlueHover,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 9, 20, 9),
                Visibility = Visibility.Collapsed
            };
            var ubDock = new DockPanel();
            _updateNowBtn = UiTheme.CreatePrimaryButton("Update Now");
            _updateNowBtn.Padding = new Thickness(14, 6, 14, 6);
            _updateNowBtn.Click += (s, e) => TriggerPendingUpdateAsync();
            DockPanel.SetDock(_updateNowBtn, Dock.Right);
            ubDock.Children.Add(_updateNowBtn);

            _updateBannerText = new TextBlock
            {
                Foreground = Brushes.White,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.Wrap
            };
            ubDock.Children.Add(_updateBannerText);
            _updateBanner.Child = ubDock;
            Grid.SetRow(_updateBanner, 1);
            root.Children.Add(_updateBanner);

            // ---- MAIN VIEWS CONTAINER ----
            var viewHost = new Grid { Margin = new Thickness(20, 16, 20, 12) };
            _homeView = BuildHomeView();
            _savedView = BuildSavedPcsView();
            _settingsView = BuildSettingsView();
            viewHost.Children.Add(_homeView);
            viewHost.Children.Add(_savedView);
            viewHost.Children.Add(_settingsView);
            Grid.SetRow(viewHost, 2);
            root.Children.Add(viewHost);

            // ---- FOOTER ----
            var footer = new Border
            {
                Background = UiTheme.BgHeader,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(20, 8, 20, 8)
            };
            var footDock = new DockPanel();
            var secTag = new TextBlock
            {
                Text = "Encrypted RDP + NLA  •  Zero plaintext passwords",
                FontSize = 11.5,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(secTag, Dock.Right);
            footDock.Children.Add(secTag);

            _statusBarText = new TextBlock
            {
                Text = "Ready — copy your share link or paste one to connect.",
                FontSize = 12,
                Foreground = UiTheme.TextSecondary,
                VerticalAlignment = VerticalAlignment.Center
            };
            footDock.Children.Add(_statusBarText);
            footer.Child = footDock;
            Grid.SetRow(footer, 3);
            root.Children.Add(footer);

            Content = root;
        }

        private void SwitchView(int index)
        {
            _homeView.Visibility = index == 0 ? Visibility.Visible : Visibility.Collapsed;
            _savedView.Visibility = index == 1 ? Visibility.Visible : Visibility.Collapsed;
            _settingsView.Visibility = index == 2 ? Visibility.Visible : Visibility.Collapsed;

            UiTheme.SetNavPillActive(_navHomeBtn, index == 0);
            UiTheme.SetNavPillActive(_navSavedBtn, index == 1);
            UiTheme.SetNavPillActive(_navSettingsBtn, index == 2);
        }

        // =========================================================================
        // VIEW 1: SIMPLE, ZERO-CLUTTER HOME SCREEN
        // =========================================================================
        private UIElement BuildHomeView()
        {
            var scroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            var rootStack = new StackPanel();

            // Two balanced side-by-side cards: Share This PC | Connect to a PC
            var twoCol = new Grid { Margin = new Thickness(0, 0, 0, 14) };
            twoCol.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            twoCol.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            twoCol.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // --- LEFT CARD: SHARE THIS PC ---
            var shareCard = UiTheme.CreateCard(null, null, true);
            shareCard.Margin = new Thickness(0);
            var shareStack = (StackPanel)shareCard.Child;

            var shareHeader = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
            _shareStatusPill = UiTheme.CreateStatusPill(out _shareStatusPillText);
            DockPanel.SetDock(_shareStatusPill, Dock.Right);
            shareHeader.Children.Add(_shareStatusPill);
            shareHeader.Children.Add(new TextBlock
            {
                Text = "Share This PC",
                FontSize = 17,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            });
            shareStack.Children.Add(shareHeader);

            shareStack.Children.Add(new TextBlock
            {
                Text = "Send your 1-step link to connect to this PC. No passwords are ever included.",
                FontSize = 12.5,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 14)
            });

            _shareNameBox = UiTheme.CreateTextBox(14);
            _shareNameBox.TextChanged += (s, e) => OnShareInputsChanged();
            shareStack.Children.Add(UiTheme.WrapField("Your PC Name", _shareNameBox));

            // Big 1-Click Copy Link button
            _copyLinkBtn = UiTheme.CreatePrimaryButton("Copy Share Link");
            _copyLinkBtn.FontSize = 14.5;
            _copyLinkBtn.Padding = new Thickness(18, 12, 18, 12);
            _copyLinkBtn.Margin = new Thickness(0, 14, 0, 10);
            _copyLinkBtn.Click += CopyShareLink_Click;
            shareStack.Children.Add(_copyLinkBtn);

            // Compact link preview box
            _shareLinkBox = UiTheme.CreateTextBox(11.5);
            _shareLinkBox.IsReadOnly = true;
            _shareLinkBox.FontFamily = new FontFamily("Consolas");
            _shareLinkBox.Foreground = UiTheme.Brush("#93C5FD");
            _shareLinkBox.Padding = new Thickness(9, 7, 9, 7);
            shareStack.Children.Add(_shareLinkBox);

            _shareScopeHint = new TextBlock
            {
                FontSize = 11.5,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(2, 7, 0, 10)
            };
            shareStack.Children.Add(_shareScopeHint);

            // Compact wrapping controls row: Internet Toggle + LAN Broadcast + New Link + Customize
            var shareToolsRow = new WrapPanel { Orientation = Orientation.Horizontal };
            _internetToggleBtn = UiTheme.CreateSecondaryButton("Internet Link");
            _internetToggleBtn.Padding = new Thickness(10, 6, 10, 6);
            _internetToggleBtn.Margin = new Thickness(0, 0, 6, 4);
            _internetToggleBtn.FontSize = 12;
            _internetToggleBtn.Click += ToggleInternetRelayShare_Click;
            shareToolsRow.Children.Add(_internetToggleBtn);

            _lanBroadcastBtn = UiTheme.CreateGhostButton("LAN Broadcast");
            _lanBroadcastBtn.Padding = new Thickness(8, 6, 8, 6);
            _lanBroadcastBtn.Margin = new Thickness(0, 0, 4, 4);
            _lanBroadcastBtn.FontSize = 12;
            _lanBroadcastBtn.Click += ToggleShareName_Click;
            shareToolsRow.Children.Add(_lanBroadcastBtn);

            var rotateBtn = UiTheme.CreateGhostButton("New Link");
            rotateBtn.Padding = new Thickness(8, 6, 8, 6);
            rotateBtn.Margin = new Thickness(0, 0, 4, 4);
            rotateBtn.FontSize = 12;
            rotateBtn.ToolTip = "Generate a brand-new private room token (invalidates previously shared links)";
            rotateBtn.Click += RotateShareLink_Click;
            shareToolsRow.Children.Add(rotateBtn);

            _customizeToggleBtn = UiTheme.CreateGhostButton("Customize ▾");
            _customizeToggleBtn.Padding = new Thickness(8, 6, 8, 6);
            _customizeToggleBtn.Margin = new Thickness(0, 0, 0, 4);
            _customizeToggleBtn.FontSize = 12;
            _customizeToggleBtn.Click += (s, e) =>
            {
                bool open = _customizePanel.Visibility == Visibility.Visible;
                _customizePanel.Visibility = open ? Visibility.Collapsed : Visibility.Visible;
                _customizeToggleBtn.Content = open ? "Customize ▾" : "Customize ▴";
            };
            shareToolsRow.Children.Add(_customizeToggleBtn);
            shareStack.Children.Add(shareToolsRow);

            // Collapsible optional details (hidden by default for maximum simplicity!)
            _customizePanel = new StackPanel
            {
                Visibility = Visibility.Collapsed,
                Margin = new Thickness(0, 12, 0, 0)
            };
            var custSep = new Border { Height = 1, Background = UiTheme.BorderSubtle, Margin = new Thickness(0, 0, 0, 10) };
            _customizePanel.Children.Add(custSep);

            var custGrid = new Grid();
            custGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            custGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            custGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _shareUserBox = UiTheme.CreateTextBox(12.5);
            _shareUserBox.TextChanged += (s, e) => OnShareInputsChanged();
            _shareHostOverrideBox = UiTheme.CreateTextBox(12.5);
            _shareHostOverrideBox.TextChanged += (s, e) => OnShareInputsChanged();

            var uWrap = UiTheme.WrapField("Windows Account", _shareUserBox);
            Grid.SetColumn(uWrap, 0);
            custGrid.Children.Add(uWrap);

            var hWrap = UiTheme.WrapField("Local / VPN IP", _shareHostOverrideBox);
            Grid.SetColumn(hWrap, 2);
            custGrid.Children.Add(hWrap);
            _customizePanel.Children.Add(custGrid);
            shareStack.Children.Add(_customizePanel);

            Grid.SetColumn(shareCard, 0);
            twoCol.Children.Add(shareCard);

            // --- RIGHT CARD: CONNECT TO A PC ---
            var connectCard = UiTheme.CreateCard(null, null, false);
            connectCard.Margin = new Thickness(0);
            var connStack = (StackPanel)connectCard.Child;

            connStack.Children.Add(new TextBlock
            {
                Text = "Connect to a PC",
                FontSize = 17,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                Margin = new Thickness(0, 0, 0, 6)
            });
            connStack.Children.Add(new TextBlock
            {
                Text = "Paste a share link or type a PC's name. Connects directly on LAN, or securely over the internet.",
                FontSize = 12.5,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 14)
            });

            _quickInputBox = UiTheme.CreateTextBox(14);
            _quickInputBox.Padding = new Thickness(11, 10, 11, 10);
            _quickInputBox.TextChanged += (s, e) => UpdateQuickMatchPreview();
            _quickInputBox.KeyDown += (s, e) =>
            {
                if (e.Key == Key.Enter) ConnectFromQuickInput_Click(s, e);
            };
            var inputWithHint = UiTheme.CreateInputWithPlaceholder(_quickInputBox, "Paste srdp:// link or type PC name...");
            connStack.Children.Add(UiTheme.WrapField("Link or PC Name", inputWithHint));

            _quickMatchPreview = new TextBlock
            {
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(2, 7, 0, 12),
                Text = "Ready — paste a link or type a name."
            };
            connStack.Children.Add(_quickMatchPreview);

            // Two crisp action buttons side-by-side
            var btnGrid = new Grid();
            btnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
            btnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            btnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });

            var connectNowBtn = UiTheme.CreateSuccessButton("Connect Now");
            connectNowBtn.FontSize = 14.5;
            connectNowBtn.Padding = new Thickness(16, 12, 16, 12);
            connectNowBtn.Click += ConnectFromQuickInput_Click;
            Grid.SetColumn(connectNowBtn, 0);
            btnGrid.Children.Add(connectNowBtn);

            var pasteBtn = UiTheme.CreateSecondaryButton("Paste & Go");
            pasteBtn.FontSize = 13.5;
            pasteBtn.Padding = new Thickness(12, 12, 12, 12);
            pasteBtn.Click += PasteAndConnect_Click;
            Grid.SetColumn(pasteBtn, 2);
            btnGrid.Children.Add(pasteBtn);
            connStack.Children.Add(btnGrid);

            _quickAdminCheck = UiTheme.CreateCheckBox("Connect with Admin access (/admin) + NLA");
            _quickAdminCheck.IsChecked = true;
            _quickAdminCheck.Margin = new Thickness(0, 14, 0, 6);
            connStack.Children.Add(_quickAdminCheck);

            connStack.Children.Add(new TextBlock
            {
                Text = "Tip: Check 'Remember me' once on Windows sign-in so future connects log in automatically.",
                FontSize = 11.5,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap
            });

            Grid.SetColumn(connectCard, 2);
            twoCol.Children.Add(connectCard);
            rootStack.Children.Add(twoCol);

            // --- BOTTOM CARD: NEARBY & SAVED PCS ---
            var peersCard = UiTheme.CreateCard(null, null, false);
            var peersStack = (StackPanel)peersCard.Child;

            var peerHeader = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
            var qaBtn = UiTheme.CreateGhostButton("Open Windows Quick Assist");
            qaBtn.FontSize = 12;
            qaBtn.Click += (s, e) => LaunchQuickAssist();
            DockPanel.SetDock(qaBtn, Dock.Right);
            peerHeader.Children.Add(qaBtn);

            peerHeader.Children.Add(new TextBlock
            {
                Text = "Nearby & Saved PCs",
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            });
            peersStack.Children.Add(peerHeader);

            _peerEmptyText = new TextBlock
            {
                Text = "No nearby or saved PCs yet — paste a share link above or broadcast a name on your LAN.",
                FontSize = 12.5,
                Foreground = UiTheme.TextMuted,
                Margin = new Thickness(2, 4, 2, 4)
            };
            peersStack.Children.Add(_peerEmptyText);

            _peerRowsPanel = new StackPanel();
            peersStack.Children.Add(_peerRowsPanel);
            rootStack.Children.Add(peersCard);

            scroll.Content = rootStack;
            return scroll;
        }

        // =========================================================================
        // VIEW 2: SAVED PCS & CREDENTIAL VAULT
        // =========================================================================
        private UIElement BuildSavedPcsView()
        {
            var body = new Grid();
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(250) });
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // Left list
            var sidebar = new Border
            {
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(12)
            };
            var sideGrid = new Grid();
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var sideHeader = new TextBlock
            {
                Text = "SAVED PCS",
                FontSize = 11,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextMuted,
                Margin = new Thickness(4, 2, 0, 10)
            };
            Grid.SetRow(sideHeader, 0);
            sideGrid.Children.Add(sideHeader);

            _profileList = new ListBox
            {
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Foreground = UiTheme.TextPrimary,
                ItemContainerStyle = UiTheme.CreateDarkListBoxItemStyle()
            };
            _profileList.SelectionChanged += ProfileList_SelectionChanged;
            Grid.SetRow(_profileList, 1);
            sideGrid.Children.Add(_profileList);

            var sideBtns = new Grid { Margin = new Thickness(0, 10, 0, 0) };
            sideBtns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sideBtns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            sideBtns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var addBtn = UiTheme.CreateSecondaryButton("+ New");
            addBtn.Click += AddProfile_Click;
            Grid.SetColumn(addBtn, 0);
            sideBtns.Children.Add(addBtn);
            var delBtn = UiTheme.CreateGhostButton("Delete");
            delBtn.Click += DeleteProfile_Click;
            Grid.SetColumn(delBtn, 2);
            sideBtns.Children.Add(delBtn);
            Grid.SetRow(sideBtns, 2);
            sideGrid.Children.Add(sideBtns);

            sidebar.Child = sideGrid;
            Grid.SetColumn(sidebar, 0);
            body.Children.Add(sidebar);

            // Right details
            var outer = new Grid();
            outer.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            outer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 4) };
            var stack = new StackPanel();

            _riskBanner = new Border
            {
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(14, 10, 14, 10),
                Margin = new Thickness(0, 0, 0, 14)
            };
            var riskStack = new StackPanel();
            _riskTitle = new TextBlock { FontWeight = FontWeights.SemiBold, FontSize = 13 };
            _riskDetail = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(0, 3, 0, 0) };
            riskStack.Children.Add(_riskTitle);
            riskStack.Children.Add(_riskDetail);
            _riskBanner.Child = riskStack;
            stack.Children.Add(_riskBanner);

            var targetCard = UiTheme.CreateCard("Connection Target");
            var targetGrid = new Grid();
            targetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            targetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            targetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            targetGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            targetGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _nameBox = UiTheme.CreateTextBox();
            _hostBox = UiTheme.CreateTextBox();
            _hostBox.TextChanged += (s, e) => OnTargetFieldsChanged();
            _portBox = UiTheme.CreateTextBox();
            _usernameBox = UiTheme.CreateTextBox();

            var f1 = UiTheme.WrapField("Friendly Name", _nameBox);
            Grid.SetRow(f1, 0); Grid.SetColumn(f1, 0); targetGrid.Children.Add(f1);
            var f2 = UiTheme.WrapField("RDP Port", _portBox);
            Grid.SetRow(f2, 0); Grid.SetColumn(f2, 2); targetGrid.Children.Add(f2);
            var f3 = UiTheme.WrapField("Hostname or IP Address", _hostBox);
            f3.Margin = new Thickness(0, 10, 0, 0);
            Grid.SetRow(f3, 1); Grid.SetColumn(f3, 0); targetGrid.Children.Add(f3);
            var f4 = UiTheme.WrapField("Admin Username", _usernameBox);
            f4.Margin = new Thickness(0, 10, 0, 0);
            Grid.SetRow(f4, 1); Grid.SetColumn(f4, 2); targetGrid.Children.Add(f4);
            ((StackPanel)targetCard.Child).Children.Add(targetGrid);
            stack.Children.Add(targetCard);

            var vaultCard = UiTheme.CreateCard("Saved Windows Password (DPAPI Encrypted)", "Stored strictly in Windows Credential Manager — never in app files.");
            var vaultStack = (StackPanel)vaultCard.Child;
            _vaultStatusText = new TextBlock { FontSize = 12, Foreground = UiTheme.TextMuted, Margin = new Thickness(0, 0, 0, 10), TextWrapping = TextWrapping.Wrap };
            vaultStack.Children.Add(_vaultStatusText);

            var pwGrid = new Grid();
            pwGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pwGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            pwGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            _passwordBox = UiTheme.CreatePasswordBox();
            Grid.SetColumn(_passwordBox, 0); pwGrid.Children.Add(_passwordBox);

            var saveVaultBtn = UiTheme.CreateSecondaryButton("Save to Vault");
            saveVaultBtn.Margin = new Thickness(8, 0, 0, 0);
            saveVaultBtn.Click += SaveToVault_Click;
            Grid.SetColumn(saveVaultBtn, 1); pwGrid.Children.Add(saveVaultBtn);

            var clearVaultBtn = UiTheme.CreateGhostButton("Remove");
            clearVaultBtn.Margin = new Thickness(4, 0, 0, 0);
            clearVaultBtn.Click += ClearFromVault_Click;
            Grid.SetColumn(clearVaultBtn, 2); pwGrid.Children.Add(clearVaultBtn);
            vaultStack.Children.Add(pwGrid);
            stack.Children.Add(vaultCard);

            var secCard = UiTheme.CreateCard("Security & Display Options");
            var secStack = (StackPanel)secCard.Child;
            _adminCheck = UiTheme.CreateCheckBox("Administrative / Console session (/admin)");
            _nlaCheck = UiTheme.CreateCheckBox("Require Network Level Authentication (NLA)");
            _clipboardCheck = UiTheme.CreateCheckBox("Allow clipboard sharing");
            _drivesCheck = UiTheme.CreateCheckBox("Allow local drive redirection");
            secStack.Children.Add(_adminCheck);
            secStack.Children.Add(_nlaCheck);
            secStack.Children.Add(_clipboardCheck);
            secStack.Children.Add(_drivesCheck);

            var dropGrid = new Grid { Margin = new Thickness(0, 8, 0, 0) };
            dropGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dropGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            dropGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _certCombo = UiTheme.CreateComboBox(new[]
            {
                "Strict — Refuse untrusted certificates",
                "Warn — Prompt before connecting"
            });
            _displayCombo = UiTheme.CreateComboBox(new[]
            {
                "Fullscreen (Single Monitor)",
                "Fullscreen (All Monitors)",
                "Windowed 1920 x 1080",
                "Windowed 1440 x 900"
            });
            var cw = UiTheme.WrapField("Certificate Verification", _certCombo);
            Grid.SetColumn(cw, 0); dropGrid.Children.Add(cw);
            var dw = UiTheme.WrapField("Display Mode", _displayCombo);
            Grid.SetColumn(dw, 2); dropGrid.Children.Add(dw);
            secStack.Children.Add(dropGrid);

            _gatewayCheck = UiTheme.CreateCheckBox("Use Corporate Remote Desktop Gateway (HTTPS / 443)");
            _gatewayCheck.Margin = new Thickness(0, 12, 0, 6);
            _gatewayCheck.Checked += (s, e) => { _gatewayHostBox.IsEnabled = true; OnTargetFieldsChanged(); };
            _gatewayCheck.Unchecked += (s, e) => { _gatewayHostBox.IsEnabled = false; OnTargetFieldsChanged(); };
            secStack.Children.Add(_gatewayCheck);

            _gatewayHostBox = UiTheme.CreateTextBox();
            _gatewayHostBox.IsEnabled = false;
            _gatewayHostBox.TextChanged += (s, e) => OnTargetFieldsChanged();
            secStack.Children.Add(UiTheme.WrapField("RD Gateway Hostname (optional)", _gatewayHostBox));

            _notesBox = UiTheme.CreateTextBox();
            _notesBox.AcceptsReturn = true;
            _notesBox.Height = 46;
            _notesBox.TextWrapping = TextWrapping.Wrap;
            var nw = UiTheme.WrapField("Notes (optional)", _notesBox);
            nw.Margin = new Thickness(0, 10, 0, 0);
            secStack.Children.Add(nw);
            stack.Children.Add(secCard);

            scroll.Content = stack;
            Grid.SetRow(scroll, 0);
            outer.Children.Add(scroll);

            // Action Footer
            var actions = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
            var leftBtns = new StackPanel { Orientation = Orientation.Horizontal };
            var saveBtn = UiTheme.CreateSecondaryButton("Save Profile");
            saveBtn.Click += SaveProfile_Click;
            leftBtns.Children.Add(saveBtn);

            _testBtn = UiTheme.CreateSecondaryButton("Test Reachability");
            _testBtn.Margin = new Thickness(8, 0, 0, 0);
            _testBtn.Click += TestConnection_Click;
            leftBtns.Children.Add(_testBtn);
            DockPanel.SetDock(leftBtns, Dock.Left);
            actions.Children.Add(leftBtns);

            _connectBtn = UiTheme.CreateSuccessButton("Connect Now");
            _connectBtn.Padding = new Thickness(22, 10, 22, 10);
            _connectBtn.Click += Connect_Click;
            DockPanel.SetDock(_connectBtn, Dock.Right);
            actions.Children.Add(_connectBtn);

            Grid.SetRow(actions, 1);
            outer.Children.Add(actions);

            Grid.SetColumn(outer, 2);
            body.Children.Add(outer);
            return body;
        }

        // =========================================================================
        // VIEW 3: SETTINGS & DIAGNOSTICS
        // =========================================================================
        private UIElement BuildSettingsView()
        {
            var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            var stack = new StackPanel { MaxWidth = 820, HorizontalAlignment = HorizontalAlignment.Left };

            // Card 1: Internet Relay
            var relayCard = UiTheme.CreateCard("Internet Relay Server", "Enables 1-step share links to work over the internet with zero extra VPN software.");
            var rStack = (StackPanel)relayCard.Child;

            var rGrid = new Grid();
            rGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
            rGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            rGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });

            _settingsRelayUrlBox = UiTheme.CreateTextBox();
            _settingsRelayUrlBox.Text = GetEffectiveRelayUrl();
            var ruWrap = UiTheme.WrapField("Relay URL (wss://...)", _settingsRelayUrlBox);
            Grid.SetColumn(ruWrap, 0); rGrid.Children.Add(ruWrap);

            _settingsRelaySecretBox = UiTheme.CreateTextBox();
            _settingsRelaySecretBox.Text = GetEffectiveRelaySecret();
            var rsWrap = UiTheme.WrapField("Optional Relay Secret", _settingsRelaySecretBox);
            Grid.SetColumn(rsWrap, 2); rGrid.Children.Add(rsWrap);
            rStack.Children.Add(rGrid);

            _autoStartShareCheck = UiTheme.CreateCheckBox("Automatically connect to the internet relay when the app starts");
            _autoStartShareCheck.IsChecked = !_settings.AutoStartInternetShare.HasValue || _settings.AutoStartInternetShare.Value;
            _autoStartShareCheck.Margin = new Thickness(0, 12, 0, 10);
            rStack.Children.Add(_autoStartShareCheck);

            var rActions = new StackPanel { Orientation = Orientation.Horizontal };
            var saveRelayBtn = UiTheme.CreatePrimaryButton("Save & Reconnect");
            saveRelayBtn.Click += SaveRelaySettings_Click;
            rActions.Children.Add(saveRelayBtn);

            _relaySettingsStatusText = new TextBlock
            {
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(12, 0, 0, 0)
            };
            rActions.Children.Add(_relaySettingsStatusText);
            rStack.Children.Add(rActions);
            stack.Children.Add(relayCard);

            // Card 2: Automatic App Updates
            var updCard = UiTheme.CreateCard("App Updates (Current: v" + AppVersion.Current + ")", "Checks GitHub Releases over HTTPS + TLS 1.2 and verifies SHA-256 before updating.");
            var uStack = (StackPanel)updCard.Child;

            var uRow = new Grid();
            uRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            uRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _updateFeedBox = UiTheme.CreateTextBox();
            _updateFeedBox.Text = GetEffectiveUpdateFeedUrl();
            Grid.SetColumn(_updateFeedBox, 0); uRow.Children.Add(_updateFeedBox);

            var saveCheckBtn = UiTheme.CreateSecondaryButton("Save & Check Now");
            saveCheckBtn.Margin = new Thickness(10, 0, 0, 0);
            saveCheckBtn.Click += SaveAndCheckUpdates_Click;
            Grid.SetColumn(saveCheckBtn, 1); uRow.Children.Add(saveCheckBtn);
            uStack.Children.Add(UiTheme.WrapField("HTTPS Update Feed URL", uRow));

            _autoUpdateCheck = UiTheme.CreateCheckBox("Check for updates automatically on startup");
            _autoUpdateCheck.IsChecked = _settings.AutoCheckUpdates;
            _autoUpdateCheck.Margin = new Thickness(0, 10, 0, 6);
            _autoUpdateCheck.Checked += (s, e) => { _settings.AutoCheckUpdates = true; _settingsStore.Save(_settings); };
            _autoUpdateCheck.Unchecked += (s, e) => { _settings.AutoCheckUpdates = false; _settingsStore.Save(_settings); };
            uStack.Children.Add(_autoUpdateCheck);

            _updateStatusText = new TextBlock
            {
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Text = "Feed: " + GetEffectiveUpdateFeedUrl()
            };
            uStack.Children.Add(_updateStatusText);
            stack.Children.Add(updCard);

            // Card 3: This PC's Remote Desktop Status
            var rdpCard = UiTheme.CreateCard("This PC's Remote Desktop Readiness", "Verify that Windows Remote Desktop and NLA are enabled on the PC you want to access.");
            var dStack = (StackPanel)rdpCard.Child;

            var pillsRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
            _rdpPill = UiTheme.CreateStatusPill(out _rdpPillText);
            _rdpPill.Margin = new Thickness(0, 0, 8, 0);
            _nlaPill = UiTheme.CreateStatusPill(out _nlaPillText);
            _nlaPill.Margin = new Thickness(0, 0, 8, 0);
            _portPill = UiTheme.CreateStatusPill(out _portPillText);
            pillsRow.Children.Add(_rdpPill);
            pillsRow.Children.Add(_nlaPill);
            pillsRow.Children.Add(_portPill);
            dStack.Children.Add(pillsRow);

            var rdpBtns = new StackPanel { Orientation = Orientation.Horizontal };
            var openWinRdpBtn = UiTheme.CreateSecondaryButton("Open Windows Remote Desktop Settings");
            openWinRdpBtn.Click += (s, e) =>
            {
                try { Process.Start(new ProcessStartInfo("ms-settings:remotedesktop") { UseShellExecute = true }); }
                catch (Exception ex) { SetStatus("Could not open Windows Settings: " + ex.Message); }
            };
            rdpBtns.Children.Add(openWinRdpBtn);

            var copyDiagBtn = UiTheme.CreateGhostButton("Copy Diagnostic PowerShell Script");
            copyDiagBtn.Margin = new Thickness(8, 0, 0, 0);
            copyDiagBtn.Click += (s, e) =>
            {
                if (SafeClipboard.TrySetText(WorkPcCheckScript, this))
                    SetStatus("Copied read-only diagnostic script to clipboard.");
                else
                    SetStatus("Clipboard busy — please try again.");
            };
            rdpBtns.Children.Add(copyDiagBtn);
            dStack.Children.Add(rdpBtns);
            stack.Children.Add(rdpCard);

            scroll.Content = stack;
            return scroll;
        }

        // =========================================================================
        // SHARE, RELAY & DISCOVERY LOGIC
        // =========================================================================
        private void RefreshLocalShareInfo()
        {
            _isUpdatingShareFields = true;
            LocalHostReadiness info = HostDiscoveryHelper.InspectLocalHost();
            _cachedRdpPort = info.RdpPort;
            _cachedMachineName = info.MachineName;

            if (string.IsNullOrWhiteSpace(_shareNameBox.Text))
            {
                _shareNameBox.Text = !string.IsNullOrWhiteSpace(_settings.RememberedShareName)
                    ? _settings.RememberedShareName
                    : info.MachineName;
            }
            if (string.IsNullOrWhiteSpace(_shareUserBox.Text))
                _shareUserBox.Text = info.CurrentUser;
            if (string.IsNullOrWhiteSpace(_shareHostOverrideBox.Text))
                _shareHostOverrideBox.Text = info.BestAddress;

            // Update Settings readiness pills
            SetPill(_rdpPill, _rdpPillText, info.RdpEnabled ? "● RDP Enabled" : "● RDP Off", info.RdpEnabled);
            SetPill(_nlaPill, _nlaPillText, info.NlaRequired ? "● NLA Enforced" : "● NLA Off", info.NlaRequired);
            _portPill.Background = UiTheme.BgInput;
            _portPill.BorderBrush = UiTheme.BorderSubtle;
            _portPillText.Foreground = UiTheme.TextSecondary;
            _portPillText.Text = "Port " + info.RdpPort;

            _isUpdatingShareFields = false;
            UpdateLiveShareLink();
        }

        private static void SetPill(Border pill, TextBlock tb, string text, bool green)
        {
            pill.Background = green ? UiTheme.BgGreenTint : UiTheme.BgAmberTint;
            pill.BorderBrush = green ? UiTheme.AccentGreen : UiTheme.AccentAmber;
            tb.Foreground = green ? UiTheme.AccentGreenText : UiTheme.AccentAmberText;
            tb.Text = text;
        }

        private void OnShareInputsChanged()
        {
            if (_isUpdatingShareFields) return;
            UpdateLiveShareLink();
        }

        private void UpdateLiveShareLink()
        {
            if (_shareLinkBox == null) return;
            string name = (_shareNameBox.Text ?? "").Trim();
            string host = (_shareHostOverrideBox.Text ?? "").Trim();
            string user = (_shareUserBox.Text ?? "").Trim();

            if (string.IsNullOrWhiteSpace(host))
            {
                _shareLinkBox.Text = "(No network address detected yet)";
                _shareScopeHint.Text = "Connect to Wi-Fi, Ethernet, or VPN to generate a link.";
                _shareScopeHint.Foreground = UiTheme.TextMuted;
                UpdateConnectivityPills();
                return;
            }

            try
            {
                bool relayActive = (_relayHostBridge != null && _relayHostBridge.IsRunning);
                string link = InviteCodec.EncodeLink(new InvitePayload
                {
                    Name = string.IsNullOrWhiteSpace(name) ? _cachedMachineName : name,
                    // Omit 192.168/private LAN IP when internet relay is active so links connect purely over the internet
                    Host = relayActive ? null : host,
                    Port = _cachedRdpPort,
                    Username = user,
                    AdminSession = true,
                    RelayUrl = relayActive ? _relayHostBridge.RelayWsUrl : null,
                    RoomToken = relayActive ? _relayHostBridge.RoomToken : null
                });
                _shareLinkBox.Text = link;

                if (relayActive)
                {
                    string relayDomain = "";
                    try { relayDomain = new Uri(_relayHostBridge.RelayWsUrl).Host; } catch { relayDomain = _relayHostBridge.RelayWsUrl; }
                    _shareScopeHint.Text = "Internet link ready via " + relayDomain + " (no local IP included).";
                    _shareScopeHint.Foreground = UiTheme.AccentGreenText;
                }
                else
                {
                    var assessment = SecurityGuard.AssessTarget(host, false, "");
                    if (assessment.Level == AddressRiskLevel.TailscaleCgnat)
                    {
                        _shareScopeHint.Text = "Works over the internet via Tailscale (" + host + ").";
                        _shareScopeHint.Foreground = UiTheme.AccentGreenText;
                    }
                    else if (!string.IsNullOrWhiteSpace(GetEffectiveRelayUrl()))
                    {
                        _shareScopeHint.Text = "Ready on LAN (" + host + ") • Waiting for internet relay " + GetEffectiveRelayUrl() + "...";
                        _shareScopeHint.Foreground = UiTheme.AccentAmberText;
                    }
                    else
                    {
                        _shareScopeHint.Text = "Ready on LAN (" + host + "). Set a Relay URL in Settings for internet access.";
                        _shareScopeHint.Foreground = UiTheme.AccentAmberText;
                    }
                }
            }
            catch (Exception ex)
            {
                _shareLinkBox.Text = "(Fix PC Name/Address: " + ex.Message + ")";
            }

            UpdateConnectivityPills();
        }

        private void UpdateConnectivityPills()
        {
            bool relayActive = (_relayHostBridge != null && _relayHostBridge.IsRunning);
            List<string> tunnels = SecurityGuard.DetectActiveTunnels();

            if (relayActive)
            {
                SetPill(_topNetPill, _topNetText, "● Internet + LAN Ready", true);
                SetPill(_shareStatusPill, _shareStatusPillText, "● Internet + LAN", true);
            }
            else if (tunnels.Count > 0)
            {
                SetPill(_topNetPill, _topNetText, "● VPN Active", true);
                SetPill(_shareStatusPill, _shareStatusPillText, "● VPN / LAN", true);
            }
            else
            {
                SetPill(_topNetPill, _topNetText, "● LAN Ready", false);
                SetPill(_shareStatusPill, _shareStatusPillText, "● LAN Only", false);
            }
        }

        private async void CopyShareLink_Click(object sender, RoutedEventArgs e)
        {
            string link = (_shareLinkBox.Text ?? "").Trim();
            if (!InviteCodec.IsShareLink(link))
            {
                MessageBox.Show(
                    string.IsNullOrWhiteSpace(link) ? "Share link is not ready yet." : link,
                    "Cannot Copy Link",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            string name = (_shareNameBox.Text ?? "").Trim();
            if (!string.IsNullOrWhiteSpace(name) && !string.Equals(_settings.RememberedShareName, name, StringComparison.Ordinal))
            {
                _settings.RememberedShareName = name;
                _settingsStore.Save(_settings);
            }

            if (SafeClipboard.TrySetText(link, this))
            {
                SetStatus("Share link copied to clipboard!");
                _copyLinkBtn.Content = "✓  Link Copied!";
                _copyLinkBtn.Style = UiTheme.CreateRoundedButtonStyle(UiTheme.AccentGreenDark, UiTheme.AccentGreen, UiTheme.AccentGreen, Brushes.White, 8);
                await Task.Delay(1800);
                _copyLinkBtn.Content = "Copy Share Link";
                _copyLinkBtn.Style = UiTheme.CreateRoundedButtonStyle(UiTheme.AccentBlue, UiTheme.AccentBlueHover, UiTheme.AccentBlueHover, Brushes.White, 8);
            }
            else
            {
                _shareLinkBox.Focus();
                _shareLinkBox.SelectAll();
                SetStatus("Clipboard busy — link selected below, press Ctrl+C.");
            }
        }

        private async void RefreshTailscalePeersAsync()
        {
            try
            {
                TailscaleStatusSummary ts = await HostDiscoveryHelper.QueryTailscalePeersAsync();
                await Dispatcher.InvokeAsync(() =>
                {
                    _tailscalePeers = ts.Peers ?? new List<DiscoveredPeer>();
                    if (ts.Installed && ts.Connected && !string.IsNullOrWhiteSpace(ts.SelfIp))
                    {
                        _isUpdatingShareFields = true;
                        _shareHostOverrideBox.Text = ts.SelfIp;
                        _isUpdatingShareFields = false;
                        UpdateLiveShareLink();
                    }
                    RebuildCombinedPeers();
                });
            }
            catch { }
        }

        private void RebuildCombinedPeers()
        {
            var merged = new List<DiscoveredPeer>();
            var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var p in _discovery.GetActivePeers())
            {
                string key = p.DisplayName + "|" + p.Host;
                if (seenKeys.Add(key)) merged.Add(p);
            }
            foreach (var p in _tailscalePeers)
            {
                string key = p.DisplayName + "|" + p.Host;
                if (seenKeys.Add(key)) merged.Add(p);
            }
            foreach (var prof in _profiles)
            {
                if (string.IsNullOrWhiteSpace(prof.Host)) continue;
                string key = prof.Name + "|" + prof.Host;
                if (seenKeys.Add(key))
                {
                    merged.Add(new DiscoveredPeer
                    {
                        DisplayName = prof.Name,
                        Host = prof.Host,
                        Port = prof.Port,
                        UsernameHint = prof.Username,
                        Source = PeerSource.SavedProfile,
                        Online = true,
                        RdpReady = true,
                        NlaReady = prof.RequireNla,
                        LastSeenUtc = DateTime.UtcNow
                    });
                }
            }

            _combinedPeers = merged;
            _peerRowsPanel.Children.Clear();
            _peerEmptyText.Visibility = _combinedPeers.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

            foreach (var peer in _combinedPeers)
            {
                var captured = peer;
                var rowCard = new Border
                {
                    Background = UiTheme.BgInput,
                    BorderBrush = UiTheme.BorderSubtle,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(12, 9, 12, 9),
                    Margin = new Thickness(0, 0, 0, 8)
                };
                var dock = new DockPanel();

                var goBtn = UiTheme.CreatePrimaryButton("Connect");
                goBtn.Padding = new Thickness(14, 6, 14, 6);
                goBtn.FontSize = 12.5;
                goBtn.Click += (s, e) => ConnectToPeer(captured);
                DockPanel.SetDock(goBtn, Dock.Right);
                dock.Children.Add(goBtn);

                var infoStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
                var topLine = new StackPanel { Orientation = Orientation.Horizontal };
                topLine.Children.Add(new TextBlock
                {
                    Text = captured.DisplayName,
                    FontSize = 13.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = UiTheme.TextPrimary,
                    VerticalAlignment = VerticalAlignment.Center
                });
                topLine.Children.Add(new Border
                {
                    Background = captured.Online ? UiTheme.BgGreenTint : UiTheme.BgCard,
                    BorderBrush = captured.Online ? UiTheme.AccentGreen : UiTheme.BorderSubtle,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(6, 1, 6, 1),
                    Margin = new Thickness(8, 0, 0, 0),
                    Child = new TextBlock
                    {
                        Text = captured.SourceLabel,
                        FontSize = 10.5,
                        Foreground = captured.Online ? UiTheme.AccentGreenText : UiTheme.TextMuted
                    }
                });
                infoStack.Children.Add(topLine);

                string sub = captured.Host + ":" + captured.Port +
                             (string.IsNullOrWhiteSpace(captured.UsernameHint) ? "" : ("  •  " + captured.UsernameHint));
                infoStack.Children.Add(new TextBlock
                {
                    Text = sub,
                    FontSize = 11.5,
                    Foreground = UiTheme.TextMuted,
                    Margin = new Thickness(0, 2, 0, 0)
                });

                dock.Children.Add(infoStack);
                rowCard.Child = dock;
                _peerRowsPanel.Children.Add(rowCard);
            }

            UpdateQuickMatchPreview();
        }

        private void ConnectToPeer(DiscoveredPeer p)
        {
            var prof = new ConnectionProfile
            {
                Name = p.DisplayName,
                Host = p.Host,
                Port = p.Port > 0 ? p.Port : 3389,
                Username = p.UsernameHint ?? "",
                AdminSession = _quickAdminCheck.IsChecked == true,
                RequireNla = true,
                CertVerification = CertVerificationMode.Strict
            };
            LaunchWithSecurityChecks(prof);
        }

        private DiscoveredPeer FindPeerByName(string query)
        {
            if (string.IsNullOrWhiteSpace(query)) return null;
            string q = query.Trim();

            foreach (var p in _combinedPeers)
            {
                if (string.Equals(p.DisplayName, q, StringComparison.OrdinalIgnoreCase))
                    return p;
            }
            DiscoveredPeer prefixMatch = null;
            int prefixCount = 0;
            foreach (var p in _combinedPeers)
            {
                if (p.DisplayName.StartsWith(q, StringComparison.OrdinalIgnoreCase))
                {
                    prefixMatch = p;
                    prefixCount++;
                }
            }
            return prefixCount == 1 ? prefixMatch : null;
        }

        private void UpdateQuickMatchPreview()
        {
            if (_quickMatchPreview == null) return;
            string q = (_quickInputBox.Text ?? "").Trim();
            if (string.IsNullOrWhiteSpace(q))
            {
                _quickMatchPreview.Text = "Ready — paste a link or type a name.";
                _quickMatchPreview.Foreground = UiTheme.TextMuted;
                return;
            }

            if (InviteCodec.IsShareLink(q))
            {
                string err;
                InvitePayload payload = InviteCodec.Decode(q, out err);
                if (payload != null)
                {
                    bool hasRelay = !string.IsNullOrWhiteSpace(payload.RelayUrl) && !string.IsNullOrWhiteSpace(payload.RoomToken);
                    if (hasRelay)
                    {
                        string rHost = "";
                        try { rHost = new Uri(payload.RelayUrl).Host; } catch { rHost = payload.RelayUrl; }
                        _quickMatchPreview.Text = string.Format("✓ Internet Share Link: '{0}' via {1}", payload.Name, rHost);
                    }
                    else
                    {
                        string savedUser;
                        bool remembered = CredentialVault.HasSavedCredential(payload.Host, out savedUser);
                        _quickMatchPreview.Text = string.Format(
                            "✓ Ready: '{0}' ({1}){2}",
                            payload.Name,
                            payload.Host,
                            remembered ? " • Auto sign-in ready" : "");
                    }
                    _quickMatchPreview.Foreground = UiTheme.AccentGreenText;
                }
                else
                {
                    _quickMatchPreview.Text = err;
                    _quickMatchPreview.Foreground = UiTheme.AccentRedText;
                }
                return;
            }

            DiscoveredPeer matched = FindPeerByName(q);
            if (matched != null)
            {
                _quickMatchPreview.Text = string.Format("✓ Found '{0}' ({1}:{2})", matched.DisplayName, matched.Host, matched.Port);
                _quickMatchPreview.Foreground = UiTheme.AccentGreenText;
            }
            else if (SecurityGuard.ValidateHost(q, "Host") == null)
            {
                _quickMatchPreview.Text = "Will connect directly to '" + q + "'.";
                _quickMatchPreview.Foreground = UiTheme.Brush("#93C5FD");
            }
            else
            {
                _quickMatchPreview.Text = "No PC matches '" + q + "' yet.";
                _quickMatchPreview.Foreground = UiTheme.AccentRedText;
            }
        }

        private void PasteAndConnect_Click(object sender, RoutedEventArgs e)
        {
            string clip;
            if (SafeClipboard.TryGetText(out clip) && !string.IsNullOrWhiteSpace(clip))
            {
                _quickInputBox.Text = clip.Trim();
            }
            ConnectFromQuickInput_Click(sender, e);
        }

        private async void ConnectFromQuickInput_Click(object sender, RoutedEventArgs e)
        {
            string query = (_quickInputBox.Text ?? "").Trim();
            if (string.IsNullOrWhiteSpace(query))
            {
                MessageBox.Show("Paste a share link or type a PC name first.", "Link or Name Required", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            if (InviteCodec.IsShareLink(query))
            {
                string err;
                InvitePayload payload = InviteCodec.Decode(query, out err);
                if (payload == null)
                {
                    MessageBox.Show(err, "Invalid Share Link", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                ConnectionProfile imported = InviteCodec.ToProfile(payload);
                imported.AdminSession = _quickAdminCheck.IsChecked == true;
                bool hasRelay = !string.IsNullOrWhiteSpace(payload.RelayUrl) && !string.IsNullOrWhiteSpace(payload.RoomToken);

                if (hasRelay)
                {
                    // Pure internet relay connection — never attempts a 192.168 local LAN connection
                    await ConnectViaRelayAsync(imported, payload.RelayUrl, payload.RoomToken);
                    return;
                }

                SaveOrUpdateProfile(imported);
                LaunchWithSecurityChecks(imported);
                return;
            }

            DiscoveredPeer matched = FindPeerByName(query);
            if (matched != null)
            {
                ConnectToPeer(matched);
                return;
            }

            string hostErr = SecurityGuard.ValidateHost(query, "PC Name / Host");
            if (hostErr != null)
            {
                MessageBox.Show("No PC matched '" + query + "', and it is not a valid srdp:// link or hostname.", "Not Found", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            LaunchWithSecurityChecks(new ConnectionProfile
            {
                Name = query,
                Host = query,
                Port = 3389,
                AdminSession = _quickAdminCheck.IsChecked == true,
                RequireNla = true,
                CertVerification = CertVerificationMode.Strict
            });
        }

        private void SaveOrUpdateProfile(ConnectionProfile imported)
        {
            int existingIdx = _profiles.FindIndex(p => string.Equals(p.Name, imported.Name, StringComparison.OrdinalIgnoreCase));
            if (existingIdx >= 0)
            {
                imported.Id = _profiles[existingIdx].Id;
                _profiles[existingIdx] = imported;
            }
            else
            {
                _profiles.Add(imported);
            }
            _store.Save(_profiles);
            BindProfileList(existingIdx >= 0 ? existingIdx : _profiles.Count - 1);
            RebuildCombinedPeers();
        }

        // =========================================================================
        // INTERNET RELAY AUTO-LOOP & CONTROLS
        // =========================================================================
        private string GetEffectiveRelayUrl()
        {
            if (_settings != null && !string.IsNullOrWhiteSpace(_settings.RelayServerUrl))
                return _settings.RelayServerUrl.Trim();
            return (AppVersion.DefaultRelayUrl ?? "").Trim();
        }

        private string GetEffectiveRelaySecret()
        {
            if (_settings != null && !string.IsNullOrWhiteSpace(_settings.RelaySecret))
                return _settings.RelaySecret.Trim();
            return (AppVersion.DefaultRelaySecret ?? "").Trim();
        }

        private void StopRelayAutoRetry()
        {
            if (_relayAutoRetryCts != null)
            {
                try { _relayAutoRetryCts.Cancel(); } catch { }
                _relayAutoRetryCts.Dispose();
                _relayAutoRetryCts = null;
            }
        }

        private async void StartInternetRelayAutoLoop()
        {
            StopRelayAutoRetry();
            _relayAutoRetryCts = new CancellationTokenSource();
            var token = _relayAutoRetryCts.Token;

            try
            {
                while (!token.IsCancellationRequested)
                {
                    if (_relayHostBridge == null || !_relayHostBridge.IsRunning)
                    {
                        bool connected = await TryStartInternetRelayAsync(false);
                        if (connected)
                        {
                            while (!token.IsCancellationRequested && _relayHostBridge != null && _relayHostBridge.IsRunning)
                            {
                                await Task.Delay(3000, token);
                            }
                        }
                    }

                    if (!token.IsCancellationRequested)
                    {
                        await Task.Delay(15000, token);
                    }
                }
            }
            catch (TaskCanceledException) { }
            catch { }
        }

        private async void RotateShareLink_Click(object sender, RoutedEventArgs e)
        {
            _sessionRoomToken = RelayHelper.GenerateRoomToken();
            if (_relayHostBridge != null && _relayHostBridge.IsRunning)
            {
                StopRelayAutoRetry();
                _relayHostBridge.Dispose();
                _relayHostBridge = null;
                bool ok = await TryStartInternetRelayAsync(true);
                if (ok) StartInternetRelayAutoLoop();
                SetStatus("Generated a fresh share link (previous internet link revoked).");
            }
            else
            {
                UpdateLiveShareLink();
                SetStatus("Generated a fresh room token for your next internet session.");
            }
        }

        private async void ToggleInternetRelayShare_Click(object sender, RoutedEventArgs e)
        {
            if (_relayHostBridge != null && _relayHostBridge.IsRunning)
            {
                StopRelayAutoRetry();
                _relayHostBridge.Dispose();
                _relayHostBridge = null;
                _internetToggleBtn.Content = "Start Internet Link";
                UpdateLiveShareLink();
                SetStatus("Stopped internet relay sharing.");
                return;
            }

            StopRelayAutoRetry();
            bool ok = await TryStartInternetRelayAsync(true);
            if (ok) StartInternetRelayAutoLoop();
        }

        private async void SaveRelaySettings_Click(object sender, RoutedEventArgs e)
        {
            string rUrl = (_settingsRelayUrlBox.Text ?? "").Trim();
            if (!string.IsNullOrEmpty(rUrl))
            {
                string err;
                string norm = RelayHelper.NormalizeAndValidateRelayUrl(rUrl, out err);
                if (err != null) { MessageBox.Show(err, "Invalid Relay URL", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
                _settingsRelayUrlBox.Text = norm;
                _settings.RelayServerUrl = norm;
            }
            else
            {
                _settings.RelayServerUrl = "";
            }
            _settings.RelaySecret = (_settingsRelaySecretBox.Text ?? "").Trim();
            _settings.AutoStartInternetShare = _autoStartShareCheck.IsChecked == true;
            _settingsStore.Save(_settings);

            StopRelayAutoRetry();
            if (_relayHostBridge != null) { _relayHostBridge.Dispose(); _relayHostBridge = null; }

            if (!string.IsNullOrWhiteSpace(_settings.RelayServerUrl))
            {
                bool ok = await TryStartInternetRelayAsync(true);
                _relaySettingsStatusText.Text = ok ? "Connected to " + _settings.RelayServerUrl : "Saved (waiting for relay to come online)";
                _relaySettingsStatusText.Foreground = ok ? UiTheme.AccentGreenText : UiTheme.AccentAmberText;
                if (ok && _settings.AutoStartInternetShare == true) StartInternetRelayAutoLoop();
            }
            else
            {
                _relaySettingsStatusText.Text = "Relay URL cleared.";
                _relaySettingsStatusText.Foreground = UiTheme.TextMuted;
                UpdateLiveShareLink();
            }
        }

        private async Task<bool> TryStartInternetRelayAsync(bool userInitiated)
        {
            string rawUrl = GetEffectiveRelayUrl();
            string err;
            string normUrl = RelayHelper.NormalizeAndValidateRelayUrl(rawUrl, out err);
            if (err != null)
            {
                if (userInitiated)
                {
                    MessageBox.Show(err + "\n\nOpen Settings to configure your wss:// relay URL.", "Relay URL Needed", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                return false;
            }

            _internetToggleBtn.IsEnabled = false;
            _internetToggleBtn.Content = "Connecting...";

            try
            {
                // Keep a stable room token across automatic reconnects so an already-shared link keeps working
                if (string.IsNullOrWhiteSpace(_sessionRoomToken))
                    _sessionRoomToken = RelayHelper.GenerateRoomToken();

                RelayHostBridge bridge = null;
                Exception primaryEx = null;
                try
                {
                    bridge = new RelayHostBridge(normUrl, _sessionRoomToken, _cachedRdpPort, GetEffectiveRelaySecret());
                    await bridge.StartAsync();
                }
                catch (Exception ex)
                {
                    primaryEx = ex;
                    if (bridge != null) { try { bridge.Dispose(); } catch { } bridge = null; }
                }

                // If using default custom domain and local DNS hasn't propagated yet, fall back to Render host
                if (primaryEx != null)
                {
                    string defErr;
                    string defNorm = RelayHelper.NormalizeAndValidateRelayUrl(AppVersion.DefaultRelayUrl, out defErr);
                    string fbErr;
                    string fbNorm = RelayHelper.NormalizeAndValidateRelayUrl(AppVersion.FallbackRelayUrl, out fbErr);
                    if (defErr == null && fbErr == null &&
                        string.Equals(normUrl, defNorm, StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(normUrl, fbNorm, StringComparison.OrdinalIgnoreCase))
                    {
                        try
                        {
                            bridge = new RelayHostBridge(fbNorm, _sessionRoomToken, _cachedRdpPort, GetEffectiveRelaySecret());
                            await bridge.StartAsync();
                            primaryEx = null;
                        }
                        catch
                        {
                            if (bridge != null) { try { bridge.Dispose(); } catch { } bridge = null; }
                        }
                    }
                }

                if (primaryEx != null || bridge == null)
                    throw (primaryEx ?? new Exception("Could not connect to relay server."));

                var activeBridge = bridge;
                activeBridge.StatusChanged += msg =>
                {
                    var op = Dispatcher.BeginInvoke(new Action(() =>
                    {
                        SetStatus(msg);
                        if (!activeBridge.IsRunning)
                        {
                            _internetToggleBtn.Content = "Reconnecting...";
                            UpdateLiveShareLink();
                        }
                    }));
                    if (op == null) return;
                };

                _relayHostBridge = activeBridge;

                // Also broadcast on LAN simultaneously
                string name = (_shareNameBox.Text ?? _cachedMachineName).Trim();
                string user = (_shareUserBox.Text ?? "").Trim();
                if (!_discovery.IsAdvertising && PeerDiscoveryService.ValidateFriendlyName(name) == null)
                {
                    LocalHostReadiness info = HostDiscoveryHelper.InspectLocalHost();
                    _discovery.StartAdvertising(name, info.RdpPort, user, info.RdpEnabled, info.NlaRequired);
                    _lanBroadcastBtn.Content = "Stop LAN Broadcast";
                }

                _internetToggleBtn.Content = "Stop Internet Link";
                UpdateLiveShareLink();
                SetStatus("Internet + LAN share link is live!");
                return true;
            }
            catch (Exception ex)
            {
                _internetToggleBtn.Content = "Start Internet Link";
                if (userInitiated)
                {
                    MessageBox.Show("Could not reach relay server at " + normUrl + ":\n\n" + ex.Message, "Relay Offline", MessageBoxButton.OK, MessageBoxImage.Warning);
                    SetStatus("Relay offline: " + ex.Message);
                }
                else
                {
                    UpdateLiveShareLink();
                    SetStatus("LAN link ready — waiting for " + normUrl + " in the background.");
                }
                return false;
            }
            finally
            {
                _internetToggleBtn.IsEnabled = true;
            }
        }

        private async Task ConnectViaRelayAsync(ConnectionProfile baseProfile, string relayUrl, string roomToken)
        {
            SetStatus("Connecting via encrypted internet relay...");
            RelayClientBridge bridge = null;
            try
            {
                bridge = new RelayClientBridge(relayUrl, roomToken, GetEffectiveRelaySecret());
                int localPort = await bridge.StartAsync();
                _activeClientBridges.Add(bridge);

                var tunnelProfile = baseProfile.Clone();
                tunnelProfile.Host = RelayClientBridge.TunnelBindAddress.ToString();
                tunnelProfile.Port = localPort;
                tunnelProfile.UseRdGateway = false;
                tunnelProfile.GatewayHost = "";
                tunnelProfile.CertVerification = CertVerificationMode.Warn;

                Process proc = RdpConfigBuilder.LaunchMstsc(tunnelProfile, false);
                string relayHost = "";
                try { relayHost = new Uri(bridge.RelayWsUrl).Host; } catch { relayHost = relayUrl; }
                SetStatus(string.Format("Internet tunnel active -> '{0}' via {1} (0 KB)", baseProfile.Name, relayHost));

                var activeBridge = bridge;
                string targetName = baseProfile.Name;
                var unused = Task.Run(async () =>
                {
                    try
                    {
                        while (proc != null && !proc.HasExited)
                        {
                            await Task.Delay(1500).ConfigureAwait(false);
                            long upKb = activeBridge.BytesSent / 1024;
                            long downKb = activeBridge.BytesReceived / 1024;
                            var op = Dispatcher.BeginInvoke(new Action(() =>
                                SetStatus(string.Format("Internet tunnel active -> '{0}' via {1} (↑ {2} KB  ↓ {3} KB)",
                                    targetName, relayHost, upKb, downKb))));
                            if (op == null) break;
                        }
                    }
                    catch { }
                    finally
                    {
                        try { activeBridge.Dispose(); } catch { }
                        var op2 = Dispatcher.BeginInvoke(new Action(() =>
                        {
                            _activeClientBridges.Remove(activeBridge);
                            SetStatus("Internet session ended ('" + targetName + "').");
                        }));
                        if (op2 == null) { }
                    }
                });
            }
            catch (Exception ex)
            {
                if (bridge != null) { try { bridge.Dispose(); } catch { } }
                SetStatus("Internet relay connection failed.");
                MessageBox.Show("Could not connect via internet relay:\n\n" + ex.Message, "Internet Relay Failed", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void ToggleShareName_Click(object sender, RoutedEventArgs e)
        {
            if (_discovery.IsAdvertising)
            {
                _discovery.StopAdvertising();
                _lanBroadcastBtn.Content = "Broadcast on LAN";
                SetStatus("Stopped LAN name broadcast.");
                return;
            }

            string name = (_shareNameBox.Text ?? "").Trim();
            string nameErr = PeerDiscoveryService.ValidateFriendlyName(name);
            if (nameErr != null) { MessageBox.Show(nameErr, "Invalid Name", MessageBoxButton.OK, MessageBoxImage.Warning); return; }

            string user = (_shareUserBox.Text ?? "").Trim();
            string userErr = SecurityGuard.ValidateUsername(user);
            if (userErr != null) { MessageBox.Show(userErr, "Invalid Username", MessageBoxButton.OK, MessageBoxImage.Warning); return; }

            _settings.RememberedShareName = name;
            _settingsStore.Save(_settings);

            LocalHostReadiness info = HostDiscoveryHelper.InspectLocalHost();
            _discovery.StartAdvertising(name, info.RdpPort, user, info.RdpEnabled, info.NlaRequired);
            _lanBroadcastBtn.Content = "Stop LAN Broadcast";
            SetStatus("Broadcasting '" + name + "' on your local network.");
        }

        private void LaunchQuickAssist()
        {
            try
            {
                Process.Start(new ProcessStartInfo("ms-quick-assist:") { UseShellExecute = true });
                SetStatus("Opened built-in Windows Quick Assist.");
            }
            catch (Exception ex)
            {
                MessageBox.Show("Could not open Windows Quick Assist (" + ex.Message + "). Press Ctrl + Win + Q anytime.", "Windows Quick Assist", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }

        // =========================================================================
        // SAVED PCS & CREDENTIAL VAULT HANDLERS
        // =========================================================================
        private void BindProfileList(int selectIndex)
        {
            _profileList.Items.Clear();
            foreach (ConnectionProfile p in _profiles)
            {
                _profileList.Items.Add(new ListBoxItem { Content = p.ToString() });
            }

            if (_profiles.Count > 0)
            {
                int idx = Math.Max(0, Math.Min(selectIndex, _profiles.Count - 1));
                _profileList.SelectedIndex = idx;
                LoadProfileIntoForm(_profiles[idx]);
            }
        }

        private void ProfileList_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            int idx = _profileList.SelectedIndex;
            if (idx >= 0 && idx < _profiles.Count)
                LoadProfileIntoForm(_profiles[idx]);
        }

        private void LoadProfileIntoForm(ConnectionProfile p)
        {
            _isLoadingForm = true;
            _current = p;

            _nameBox.Text = p.Name ?? "";
            _hostBox.Text = p.Host ?? "";
            _portBox.Text = p.Port.ToString();
            _usernameBox.Text = p.Username ?? "";
            _adminCheck.IsChecked = p.AdminSession;
            _nlaCheck.IsChecked = p.RequireNla;
            _certCombo.SelectedIndex = (p.CertVerification == CertVerificationMode.Warn) ? 1 : 0;
            _displayCombo.SelectedIndex = (int)p.Display;
            _clipboardCheck.IsChecked = p.AllowClipboard;
            _drivesCheck.IsChecked = p.AllowLocalDrives;
            _gatewayCheck.IsChecked = p.UseRdGateway;
            _gatewayHostBox.Text = p.GatewayHost ?? "";
            _gatewayHostBox.IsEnabled = p.UseRdGateway;
            _notesBox.Text = p.Notes ?? "";
            _passwordBox.Clear();

            _isLoadingForm = false;
            OnTargetFieldsChanged();
            RefreshVaultStatus();
        }

        private bool ApplyFormToCurrentProfile(out string error)
        {
            error = null;
            if (_current == null) { error = "No profile selected."; return false; }

            int port;
            if (!int.TryParse(_portBox.Text.Trim(), out port))
            {
                error = "Port must be a valid number between 1 and 65535.";
                return false;
            }

            _current.Name = _nameBox.Text.Trim();
            _current.Host = _hostBox.Text.Trim();
            _current.Port = port;
            _current.Username = _usernameBox.Text.Trim();
            _current.AdminSession = _adminCheck.IsChecked == true;
            _current.RequireNla = _nlaCheck.IsChecked == true;
            _current.CertVerification = (_certCombo.SelectedIndex == 1) ? CertVerificationMode.Warn : CertVerificationMode.Strict;
            _current.Display = (DisplayMode)Math.Max(0, _displayCombo.SelectedIndex);
            _current.AllowClipboard = _clipboardCheck.IsChecked == true;
            _current.AllowLocalDrives = _drivesCheck.IsChecked == true;
            _current.UseRdGateway = _gatewayCheck.IsChecked == true;
            _current.GatewayHost = _gatewayHostBox.Text.Trim();
            _current.Notes = _notesBox.Text ?? "";

            error = SecurityGuard.ValidateProfile(_current);
            return error == null;
        }

        private void OnTargetFieldsChanged()
        {
            if (_isLoadingForm) return;
            var assessment = SecurityGuard.AssessTarget(_hostBox.Text, _gatewayCheck.IsChecked == true, _gatewayHostBox.Text);
            _riskTitle.Text = assessment.Title;
            _riskDetail.Text = assessment.Detail;

            switch (assessment.Level)
            {
                case AddressRiskLevel.TailscaleCgnat:
                case AddressRiskLevel.PrivateOrVpn:
                case AddressRiskLevel.PublicIpWithGateway:
                    _riskBanner.Background = UiTheme.BgGreenTint;
                    _riskBanner.BorderBrush = UiTheme.AccentGreen;
                    _riskTitle.Foreground = UiTheme.AccentGreenText;
                    _riskDetail.Foreground = UiTheme.TextPrimary;
                    break;
                case AddressRiskLevel.PublicIpDirect:
                case AddressRiskLevel.Invalid:
                    _riskBanner.Background = UiTheme.BgRedTint;
                    _riskBanner.BorderBrush = UiTheme.AccentRed;
                    _riskTitle.Foreground = UiTheme.AccentRedText;
                    _riskDetail.Foreground = UiTheme.TextPrimary;
                    break;
                case AddressRiskLevel.Hostname:
                    _riskBanner.Background = UiTheme.BgAmberTint;
                    _riskBanner.BorderBrush = UiTheme.AccentAmber;
                    _riskTitle.Foreground = UiTheme.AccentAmberText;
                    _riskDetail.Foreground = UiTheme.TextPrimary;
                    break;
                default:
                    _riskBanner.Background = UiTheme.BgCard;
                    _riskBanner.BorderBrush = UiTheme.BorderSubtle;
                    _riskTitle.Foreground = UiTheme.TextPrimary;
                    _riskDetail.Foreground = UiTheme.TextMuted;
                    break;
            }
            RefreshVaultStatus();
        }

        private void RefreshVaultStatus()
        {
            string host = _hostBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(host))
            {
                _vaultStatusText.Text = "Enter a host above to check Windows Credential Manager status.";
                _vaultStatusText.Foreground = UiTheme.TextMuted;
                return;
            }

            string savedUser;
            if (CredentialVault.HasSavedCredential(host, out savedUser))
            {
                _vaultStatusText.Text = string.Format("✓ Remembered in Windows Vault (TERMSRV/{0}) for '{1}' — auto sign-in ready.", host, savedUser);
                _vaultStatusText.Foreground = UiTheme.AccentGreenText;
            }
            else
            {
                _vaultStatusText.Text = string.Format("Not saved yet for TERMSRV/{0} — save below or check 'Remember me' on sign-in.", host);
                _vaultStatusText.Foreground = UiTheme.TextMuted;
            }
        }

        private void AddProfile_Click(object sender, RoutedEventArgs e)
        {
            _profiles.Add(new ConnectionProfile { Name = "Work PC " + (_profiles.Count + 1) });
            _store.Save(_profiles);
            BindProfileList(_profiles.Count - 1);
            RebuildCombinedPeers();
            SetStatus("Created new saved PC.");
        }

        private void DeleteProfile_Click(object sender, RoutedEventArgs e)
        {
            if (_current == null || _profiles.Count <= 1) return;
            var res = MessageBox.Show("Delete '" + _current.Name + "'?", "Delete Saved PC", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (res == MessageBoxResult.Yes)
            {
                int idx = _profileList.SelectedIndex;
                _profiles.Remove(_current);
                _store.Save(_profiles);
                BindProfileList(Math.Max(0, idx - 1));
                RebuildCombinedPeers();
                SetStatus("Deleted saved PC.");
            }
        }

        private void SaveProfile_Click(object sender, RoutedEventArgs e)
        {
            string err;
            if (!ApplyFormToCurrentProfile(out err)) { MessageBox.Show(err, "Validation Error", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
            int idx = _profileList.SelectedIndex;
            _store.Save(_profiles);
            BindProfileList(idx);
            RebuildCombinedPeers();
            SetStatus("Saved '" + _current.Name + "'.");
        }

        private void SaveToVault_Click(object sender, RoutedEventArgs e)
        {
            string host = _hostBox.Text.Trim();
            string user = _usernameBox.Text.Trim();
            string pw = _passwordBox.Password;

            string hostErr = SecurityGuard.ValidateHost(host, "Host");
            if (hostErr != null) { MessageBox.Show(hostErr, "Host Required", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
            if (string.IsNullOrWhiteSpace(user)) { MessageBox.Show("Enter your Username first.", "Username Required", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
            if (string.IsNullOrEmpty(pw)) { MessageBox.Show("Enter a password to store.", "Password Required", MessageBoxButton.OK, MessageBoxImage.Warning); return; }

            try
            {
                CredentialVault.SaveCredential(host, user, pw);
                _passwordBox.Clear();
                RefreshVaultStatus();
                UpdateQuickMatchPreview();
                SetStatus("Password encrypted in Windows Credential Manager.");
            }
            catch (Exception ex)
            {
                MessageBox.Show("Could not save credential: " + ex.Message, "Vault Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void ClearFromVault_Click(object sender, RoutedEventArgs e)
        {
            string host = _hostBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(host)) return;
            bool removed = CredentialVault.DeleteCredential(host);
            RefreshVaultStatus();
            UpdateQuickMatchPreview();
            SetStatus(removed ? "Removed saved credential from Windows Vault." : "No saved credential found.");
        }

        private async void TestConnection_Click(object sender, RoutedEventArgs e)
        {
            string err;
            if (!ApplyFormToCurrentProfile(out err)) { MessageBox.Show(err, "Validation Error", MessageBoxButton.OK, MessageBoxImage.Warning); return; }

            _testBtn.IsEnabled = false;
            SetStatus("Testing connection...");
            try
            {
                ReachabilityResult res = await SecurityGuard.TestReachabilityAsync(_current, 4000);
                if (res.Reachable)
                {
                    SetStatus(string.Format("Reachable: {0} ({1} ms).", res.TargetDescription, res.ElapsedMs));
                    MessageBox.Show(string.Format("Reachable! {0} responded in {1} ms.", res.TargetDescription, res.ElapsedMs), "Connection Test Passed", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    SetStatus("Unreachable: " + res.TargetDescription);
                    MessageBox.Show(string.Format("Could not reach {0}.\n\n{1}", res.TargetDescription, res.ErrorMessage), "Connection Test Failed", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
            finally
            {
                _testBtn.IsEnabled = true;
            }
        }

        private void Connect_Click(object sender, RoutedEventArgs e)
        {
            string err;
            if (!ApplyFormToCurrentProfile(out err)) { MessageBox.Show(err, "Cannot Connect", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
            _current.LastConnectedUtc = DateTime.UtcNow.ToString("o");
            _store.Save(_profiles);
            LaunchWithSecurityChecks(_current);
        }

        private void LaunchWithSecurityChecks(ConnectionProfile profile)
        {
            var risk = SecurityGuard.AssessTarget(profile.Host, profile.UseRdGateway, profile.GatewayHost);
            if (risk.Level == AddressRiskLevel.PublicIpDirect)
            {
                var confirm = MessageBox.Show(
                    "SECURITY WARNING\n\nYou are connecting directly to a PUBLIC IP without a relay or VPN. Exposing port 3389 directly to the internet is unsafe. Continue anyway?",
                    "Public RDP Warning",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes) return;
            }

            if (!profile.RequireNla)
            {
                var confirmNla = MessageBox.Show("NLA is turned OFF for this profile. Continue anyway?", "NLA Warning", MessageBoxButton.YesNo, MessageBoxImage.Warning);
                if (confirmNla != MessageBoxResult.Yes) return;
            }

            try
            {
                RdpConfigBuilder.LaunchMstsc(profile, false);
                SetStatus(string.Format("Launched Remote Desktop ({0}) for '{1}'.", profile.AdminSession ? "/admin" : "standard", profile.Name));
            }
            catch (Exception ex)
            {
                MessageBox.Show("Failed to launch Remote Desktop: " + ex.Message, "Launch Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        // =========================================================================
        // UPDATE CHECK & INSTALL
        // =========================================================================
        private string GetEffectiveUpdateFeedUrl()
        {
            if (_settings != null && !string.IsNullOrWhiteSpace(_settings.UpdateFeedUrl))
                return _settings.UpdateFeedUrl.Trim();
            return (AppVersion.DefaultUpdateFeedUrl ?? "").Trim();
        }

        private void SaveAndCheckUpdates_Click(object sender, RoutedEventArgs e)
        {
            string url = (_updateFeedBox.Text ?? "").Trim();
            if (!string.IsNullOrEmpty(url) && !UpdateChecker.IsValidHttpsUrl(url))
            {
                MessageBox.Show("Update Feed URL must be a valid https:// URL.", "Invalid URL", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            _settings.UpdateFeedUrl = url;
            _settings.AutoCheckUpdates = _autoUpdateCheck.IsChecked == true;
            _settingsStore.Save(_settings);

            if (string.IsNullOrEmpty(url))
            {
                _updateStatusText.Text = "Update feed URL cleared.";
                _updateStatusText.Foreground = UiTheme.TextMuted;
                return;
            }

            CheckForUpdatesAsync(true);
        }

        private async void CheckForUpdatesAsync(bool userInitiated)
        {
            try
            {
                string feedUrl = GetEffectiveUpdateFeedUrl();
                if (string.IsNullOrWhiteSpace(feedUrl))
                {
                    if (userInitiated)
                        MessageBox.Show("No update feed URL is configured. Open Settings to add one.", "Update Feed Not Set", MessageBoxButton.OK, MessageBoxImage.Information);
                    return;
                }

                if (userInitiated)
                {
                    SetStatus("Checking for updates...");
                    _updateStatusText.Text = "Checking " + feedUrl + "...";
                    _updateStatusText.Foreground = UiTheme.TextMuted;
                }

                UpdateCheckResult res = await UpdateChecker.CheckForUpdateAsync(feedUrl, AppVersion.Current);
                await Dispatcher.InvokeAsync(() => HandleUpdateCheckResult(res, userInitiated));
            }
            catch (Exception ex)
            {
                if (userInitiated)
                {
                    var op = Dispatcher.BeginInvoke(new Action(() =>
                    {
                        SetStatus("Update check failed.");
                        MessageBox.Show("Could not check for updates:\n\n" + ex.Message, "Update Check Failed", MessageBoxButton.OK, MessageBoxImage.Warning);
                    }));
                    if (op == null) return;
                }
            }
        }

        private void HandleUpdateCheckResult(UpdateCheckResult res, bool userInitiated)
        {
            if (res == null || !res.Success)
            {
                string errMsg = res != null ? res.ErrorMessage : "Unknown error.";
                _updateStatusText.Text = "Update check failed: " + errMsg;
                _updateStatusText.Foreground = UiTheme.AccentRedText;
                if (userInitiated)
                {
                    SetStatus("Update check failed.");
                    MessageBox.Show("Could not check for updates:\n\n" + errMsg, "Update Check Failed", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                return;
            }

            if (!res.UpdateAvailable)
            {
                _updateStatusText.Text = string.Format("✓ Up to date (v{0}).", AppVersion.Current);
                _updateStatusText.Foreground = UiTheme.AccentGreenText;
                if (userInitiated)
                {
                    SetStatus("You're on the latest version (v" + AppVersion.Current + ").");
                    MessageBox.Show("You are already on the latest version (v" + AppVersion.Current + ").", "Up to Date", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                return;
            }

            _pendingUpdate = res;
            _updateBannerText.Text = string.Format("New version v{0} is available (you have v{1}).", res.LatestVersion, AppVersion.Current);
            _updateBanner.Visibility = Visibility.Visible;
            _updateStatusText.Text = string.Format("Update available: v{0} (current: v{1}).", res.LatestVersion, AppVersion.Current);
            _updateStatusText.Foreground = UiTheme.Brush("#93C5FD");
            SetStatus("Update available: v" + res.LatestVersion);

            string notesPreview = string.IsNullOrWhiteSpace(res.ReleaseNotes)
                ? ""
                : ("\n\nWhat's new:\n" + (res.ReleaseNotes.Length > 400 ? res.ReleaseNotes.Substring(0, 400) + "..." : res.ReleaseNotes));

            var answer = MessageBox.Show(
                string.Format("A new version of OneLink RDP is available!\n\nCurrent: v{0}\nLatest : v{1}{2}\n\nUpdate now?",
                    AppVersion.Current, res.LatestVersion, notesPreview),
                "Update Available",
                MessageBoxButton.YesNo,
                MessageBoxImage.Information);

            if (answer == MessageBoxResult.Yes)
                TriggerPendingUpdateAsync();
        }

        private async void TriggerPendingUpdateAsync()
        {
            if (_pendingUpdate == null) return;

            if (!string.IsNullOrWhiteSpace(_pendingUpdate.DownloadUrl))
            {
                _updateNowBtn.IsEnabled = false;
                _updateNowBtn.Content = "Downloading...";
                SetStatus("Downloading v" + _pendingUpdate.LatestVersion + "...");
                try
                {
                    string downloadedPath = await UpdateChecker.DownloadAndVerifyAsync(_pendingUpdate);
                    SetStatus("Verified! Restarting into v" + _pendingUpdate.LatestVersion + "...");
                    UpdateChecker.ApplyUpdateAndRestart(downloadedPath);
                    Application.Current.Shutdown();
                    return;
                }
                catch (Exception ex)
                {
                    _updateNowBtn.IsEnabled = true;
                    _updateNowBtn.Content = "Update Now";
                    SetStatus("Update failed: " + ex.Message);

                    if (!string.IsNullOrWhiteSpace(_pendingUpdate.ReleaseUrl))
                    {
                        var fb = MessageBox.Show("Automatic update failed:\n" + ex.Message + "\n\nOpen release page in browser?", "Update Error", MessageBoxButton.YesNo, MessageBoxImage.Warning);
                        if (fb == MessageBoxResult.Yes)
                        {
                            try { Process.Start(new ProcessStartInfo(_pendingUpdate.ReleaseUrl) { UseShellExecute = true }); } catch { }
                        }
                    }
                    else
                    {
                        MessageBox.Show("Update failed:\n\n" + ex.Message, "Update Error", MessageBoxButton.OK, MessageBoxImage.Error);
                    }
                }
            }
            else if (!string.IsNullOrWhiteSpace(_pendingUpdate.ReleaseUrl))
            {
                try { Process.Start(new ProcessStartInfo(_pendingUpdate.ReleaseUrl) { UseShellExecute = true }); } catch { }
            }
        }

        private void SetStatus(string text)
        {
            _statusBarText.Text = text;
        }
    }
}
