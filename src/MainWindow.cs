using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SecureRdpManager
{
    public class MainWindow : Window
    {
        // Palette
        private static readonly Brush BgWindow = CreateBrush("#0F172A");
        private static readonly Brush BgPanel = CreateBrush("#1E293B");
        private static readonly Brush BgInput = CreateBrush("#0B1220");
        private static readonly Brush BorderSubtle = CreateBrush("#334155");
        private static readonly Brush TextPrimary = CreateBrush("#F8FAFC");
        private static readonly Brush TextMuted = CreateBrush("#94A3B8");
        private static readonly Brush AccentBlue = CreateBrush("#2563EB");
        private static readonly Brush AccentBlueHover = CreateBrush("#1D4ED8");
        private static readonly Brush AccentGreen = CreateBrush("#10B981");
        private static readonly Brush BgGreenTint = CreateBrush("#064E3B");
        private static readonly Brush AccentAmber = CreateBrush("#F59E0B");
        private static readonly Brush BgAmberTint = CreateBrush("#451A03");
        private static readonly Brush AccentRed = CreateBrush("#EF4444");
        private static readonly Brush BgRedTint = CreateBrush("#450A0A");
        private static readonly Brush BgNeutralTint = CreateBrush("#1E293B");

        private readonly ProfileStore _store;
        private readonly AppSettingsStore _settingsStore;
        private readonly AppSettings _settings;
        private readonly PeerDiscoveryService _discovery;
        private readonly bool _smokeTestMode;

        private RelayHostBridge _relayHostBridge;
        private System.Threading.CancellationTokenSource _relayAutoRetryCts;
        private readonly List<RelayClientBridge> _activeClientBridges = new List<RelayClientBridge>();

        private List<ConnectionProfile> _profiles;
        private List<DiscoveredPeer> _tailscalePeers = new List<DiscoveredPeer>();
        private List<DiscoveredPeer> _combinedPeers = new List<DiscoveredPeer>();
        private ConnectionProfile _current;
        private bool _isLoadingForm;
        private bool _isUpdatingShareFields;
        private int _cachedRdpPort = 3389;
        private string _cachedMachineName = Environment.MachineName;

        // Top bar & Update banner
        private Border _vpnPill;
        private TextBlock _vpnStatusText;
        private Border _updateBanner;
        private TextBlock _updateBannerText;
        private Button _updateNowBtn;
        private UpdateCheckResult _pendingUpdate;

        // Update settings controls
        private TextBox _updateFeedBox;
        private CheckBox _autoUpdateCheck;
        private TextBlock _updateStatusText;

        // Tab 1: 1-Step Share & Connect (Landing Screen)
        private TextBox _shareLinkBox;
        private TextBlock _shareScopeHint;
        private TextBox _shareNameBox;
        private TextBox _shareUserBox;
        private TextBox _shareHostOverrideBox;
        private TextBox _shareRelayUrlBox;
        private TextBox _relaySecretBox;
        private TextBlock _shareReadinessText;
        private TextBlock _shareTailscaleHint;
        private Border _shareLiveBanner;
        private TextBlock _shareLiveBannerText;
        private Button _shareToggleBtn;
        private Button _internetShareBtn;

        private TextBox _quickInputBox;
        private TextBlock _quickMatchPreview;
        private CheckBox _quickAdminCheck;
        private ListBox _peerListBox;
        private TextBlock _peerSummaryText;

        // Tab 2: Advanced Profiles & Vault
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
Write-Host ""In Admins   : $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))""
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

            Title = "OneLink RDP v" + AppVersion.Current + " — 1-Step Share & Connect";
            Width = 1060;
            Height = 790;
            MinWidth = 920;
            MinHeight = 680;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = BgWindow;
            Foreground = TextPrimary;
            FontFamily = new FontFamily("Segoe UI");
            FontSize = 13;

            RdpConfigBuilder.CleanupStaleTempFiles();
            BuildLayout();
            RefreshVpnStatus();
            BindProfileList(0);
            RefreshLocalShareInfo();
            RebuildCombinedPeers();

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
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // Tabs
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Footer

            // Header bar
            var header = new Border
            {
                Background = BgPanel,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(18, 12, 18, 12)
            };
            var headerGrid = new Grid();
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var titleStack = new StackPanel();
            titleStack.Children.Add(new TextBlock
            {
                Text = "OneLink RDP  v" + AppVersion.Current,
                FontSize = 18,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary
            });
            titleStack.Children.Add(new TextBlock
            {
                Text = "1-Step Share Link • Connect by Name • Hardened Windows RDP (/admin) • Remember-Me Credential Reuse",
                FontSize = 12,
                Foreground = TextMuted,
                Margin = new Thickness(0, 2, 0, 0)
            });
            Grid.SetColumn(titleStack, 0);
            headerGrid.Children.Add(titleStack);

            var vpnRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _vpnPill = new Border
            {
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(12, 5, 12, 5),
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 8, 0)
            };
            _vpnStatusText = new TextBlock { FontSize = 12, FontWeight = FontWeights.Medium };
            _vpnPill.Child = _vpnStatusText;
            vpnRow.Children.Add(_vpnPill);

            var refreshNetBtn = CreateButton("Refresh", false);
            refreshNetBtn.Padding = new Thickness(10, 5, 10, 5);
            refreshNetBtn.Click += (s, e) =>
            {
                RefreshVpnStatus();
                RefreshTailscalePeersAsync();
                RefreshLocalShareInfo();
                SetStatus("Refreshed network adapters, Tailscale peers, and share link.");
            };
            vpnRow.Children.Add(refreshNetBtn);

            var checkUpdateBtn = CreateButton("Check Updates", false);
            checkUpdateBtn.Padding = new Thickness(10, 5, 10, 5);
            checkUpdateBtn.Margin = new Thickness(6, 0, 0, 0);
            checkUpdateBtn.Click += (s, e) => CheckForUpdatesAsync(true);
            vpnRow.Children.Add(checkUpdateBtn);

            Grid.SetColumn(vpnRow, 1);
            headerGrid.Children.Add(vpnRow);
            header.Child = headerGrid;
            Grid.SetRow(header, 0);
            root.Children.Add(header);

            // Collapsible Update Available Banner
            _updateBanner = new Border
            {
                Background = CreateBrush("#1E3A8A"),
                BorderBrush = AccentBlue,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(18, 8, 18, 8),
                Visibility = Visibility.Collapsed
            };
            var ubDock = new DockPanel();
            _updateNowBtn = CreateButton("Update Now", true);
            _updateNowBtn.Padding = new Thickness(14, 5, 14, 5);
            _updateNowBtn.FontWeight = FontWeights.SemiBold;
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

            // Main Tabs — 1-Step Share & Connect is the very first thing you see!
            var tabs = new TabControl
            {
                Background = BgWindow,
                BorderThickness = new Thickness(0),
                Margin = new Thickness(14, 10, 14, 10)
            };

            tabs.Items.Add(CreateTab("  1-Step Share & Connect  ", BuildHomeShareAndConnectTab()));
            tabs.Items.Add(CreateTab("  Advanced Profiles & Vault  ", BuildAdvancedProfilesTab()));
            tabs.Items.Add(CreateTab("  Updates & Setup Guide  ", BuildGuideTab()));

            Grid.SetRow(tabs, 2);
            root.Children.Add(tabs);

            // Footer
            var footer = new Border
            {
                Background = BgPanel,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(16, 8, 16, 8)
            };
            _statusBarText = new TextBlock
            {
                Text = "Ready. Copy your 1-step share link above, or paste a link / type a PC name below to connect.",
                FontSize = 12,
                Foreground = TextMuted
            };
            footer.Child = _statusBarText;
            Grid.SetRow(footer, 3);
            root.Children.Add(footer);

            Content = root;
        }

        private static TabItem CreateTab(string header, UIElement content)
        {
            return new TabItem
            {
                Header = header,
                Foreground = Brushes.Black,
                FontWeight = FontWeights.SemiBold,
                Padding = new Thickness(8, 5, 8, 5),
                Content = content
            };
        }

        // =========================================================================
        // TAB 1 (LANDING VIEW): 1-STEP SHARE WITH A LINK + QUICK CONNECT
        // =========================================================================
        private UIElement BuildHomeShareAndConnectTab()
        {
            var scroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Padding = new Thickness(6, 10, 10, 10)
            };
            var stack = new StackPanel();

            // Live advertising banner (visible when broadcasting on LAN/VPN)
            _shareLiveBanner = new Border
            {
                Background = BgGreenTint,
                BorderBrush = AccentGreen,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 0, 0, 10),
                Visibility = Visibility.Collapsed
            };
            _shareLiveBannerText = new TextBlock
            {
                Foreground = CreateBrush("#6EE7B7"),
                FontWeight = FontWeights.SemiBold,
                TextWrapping = TextWrapping.Wrap
            };
            _shareLiveBanner.Child = _shareLiveBannerText;
            stack.Children.Add(_shareLiveBanner);

            // HERO CARD 1: 1-STEP SHARE THIS PC WITH A LINK (First thing you see!)
            var shareCard = new Border
            {
                Background = CreateBrush("#16233B"),
                BorderBrush = AccentBlue,
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(16),
                Margin = new Thickness(0, 0, 0, 14)
            };
            var shareStack = new StackPanel();

            shareStack.Children.Add(new TextBlock
            {
                Text = "1-Step Share This PC with a Link",
                FontSize = 16,
                FontWeight = FontWeights.Bold,
                Foreground = TextPrimary
            });
            shareStack.Children.Add(new TextBlock
            {
                Text = "Your ready-to-share link is generated automatically below. Copy it and send it — no passwords are ever included in the link.",
                FontSize = 12,
                Foreground = TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 3, 0, 12)
            });

            // 1-Click Share Link Row
            var linkRow = new Grid();
            linkRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            linkRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _shareLinkBox = CreateTextBox();
            _shareLinkBox.IsReadOnly = true;
            _shareLinkBox.FontFamily = new FontFamily("Consolas");
            _shareLinkBox.FontSize = 13;
            _shareLinkBox.Padding = new Thickness(10, 9, 10, 9);
            _shareLinkBox.Foreground = CreateBrush("#93C5FD");
            Grid.SetColumn(_shareLinkBox, 0);
            linkRow.Children.Add(_shareLinkBox);

            var copyLinkBtn = CreateButton("Copy Share Link", true);
            copyLinkBtn.FontSize = 14;
            copyLinkBtn.FontWeight = FontWeights.SemiBold;
            copyLinkBtn.Padding = new Thickness(20, 9, 20, 9);
            copyLinkBtn.Margin = new Thickness(10, 0, 0, 0);
            copyLinkBtn.Click += CopyShareLink_Click;
            Grid.SetColumn(copyLinkBtn, 1);
            linkRow.Children.Add(copyLinkBtn);
            shareStack.Children.Add(linkRow);

            _shareScopeHint = new TextBlock
            {
                FontSize = 11.5,
                Margin = new Thickness(2, 6, 0, 0),
                TextWrapping = TextWrapping.Wrap
            };
            shareStack.Children.Add(_shareScopeHint);

            // Compact inline customization row (Name, Username, Address)
            var miniGrid = new Grid { Margin = new Thickness(0, 10, 0, 0) };
            miniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            miniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            miniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            miniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            miniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _shareNameBox = CreateTextBox();
            _shareNameBox.TextChanged += (s, e) => OnShareInputsChanged();
            _shareUserBox = CreateTextBox();
            _shareUserBox.TextChanged += (s, e) => OnShareInputsChanged();
            _shareHostOverrideBox = CreateTextBox();
            _shareHostOverrideBox.TextChanged += (s, e) => OnShareInputsChanged();

            var nWrap = WrapField("Your PC Name", _shareNameBox);
            Grid.SetColumn(nWrap, 0);
            miniGrid.Children.Add(nWrap);

            var uWrap = WrapField("Admin Account", _shareUserBox);
            Grid.SetColumn(uWrap, 2);
            miniGrid.Children.Add(uWrap);

            var hWrap = WrapField("Detected LAN / VPN Address", _shareHostOverrideBox);
            Grid.SetColumn(hWrap, 4);
            miniGrid.Children.Add(hWrap);
            shareStack.Children.Add(miniGrid);

            // Internet Relay row (enables 1-link LAN + Internet with zero extra software on either PC!)
            var relayRow = new Grid { Margin = new Thickness(0, 10, 0, 0) };
            relayRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            relayRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _shareRelayUrlBox = CreateTextBox();
            _shareRelayUrlBox.Text = GetEffectiveRelayUrl();
            Grid.SetColumn(_shareRelayUrlBox, 0);
            relayRow.Children.Add(_shareRelayUrlBox);

            _internetShareBtn = CreateButton("Start Internet + LAN Sharing", true);
            _internetShareBtn.Background = CreateBrush("#059669");
            _internetShareBtn.BorderBrush = AccentGreen;
            _internetShareBtn.FontWeight = FontWeights.SemiBold;
            _internetShareBtn.Padding = new Thickness(14, 7, 14, 7);
            _internetShareBtn.Margin = new Thickness(8, 0, 0, 0);
            _internetShareBtn.Click += ToggleInternetRelayShare_Click;
            Grid.SetColumn(_internetShareBtn, 1);
            relayRow.Children.Add(_internetShareBtn);

            var relayWrap = WrapField("Self-Hosted Internet Relay URL (e.g. wss://your-relay.fly.dev — deploy relay-server/ once)", relayRow);
            relayWrap.Margin = new Thickness(0, 8, 0, 0);
            shareStack.Children.Add(relayWrap);

            // Readiness + Broadcast Toggle row
            var shareFooter = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
            var shareActions = new StackPanel { Orientation = Orientation.Horizontal };
            _shareToggleBtn = CreateButton("LAN Name Broadcast", false);
            _shareToggleBtn.Click += ToggleShareName_Click;
            shareActions.Children.Add(_shareToggleBtn);

            var rdpSettingsBtn = CreateButton("Windows RDP Settings", false);
            rdpSettingsBtn.Margin = new Thickness(8, 0, 0, 0);
            rdpSettingsBtn.Click += (s, e) =>
            {
                try { Process.Start(new ProcessStartInfo("ms-settings:remotedesktop") { UseShellExecute = true }); }
                catch (Exception ex) { SetStatus("Could not open Windows Settings: " + ex.Message); }
            };
            shareActions.Children.Add(rdpSettingsBtn);

            DockPanel.SetDock(shareActions, Dock.Right);
            shareFooter.Children.Add(shareActions);

            var statusMeta = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            _shareReadinessText = new TextBlock { FontSize = 12, Foreground = TextPrimary, TextWrapping = TextWrapping.Wrap };
            _shareTailscaleHint = new TextBlock { FontSize = 11.5, Foreground = CreateBrush("#93C5FD"), Margin = new Thickness(0, 2, 0, 0), TextWrapping = TextWrapping.Wrap };
            statusMeta.Children.Add(_shareReadinessText);
            statusMeta.Children.Add(_shareTailscaleHint);
            shareFooter.Children.Add(statusMeta);
            shareStack.Children.Add(shareFooter);

            shareCard.Child = shareStack;
            stack.Children.Add(shareCard);

            // HERO CARD 2: CONNECT USING A SHARE LINK OR PC NAME
            var connectCard = CreateCard("Connect Using a Share Link or PC Name");
            var connStack = (StackPanel)connectCard.Child;
            connStack.Children.Add(new TextBlock
            {
                Text = "Paste an srdp:// share link or type a PC name below and click Connect. Check 'Remember me' once in Windows Security to sign in automatically on future connects without re-entering your password.",
                Foreground = TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 10)
            });

            var connRow = new Grid();
            connRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            connRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            connRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _quickInputBox = CreateTextBox();
            _quickInputBox.FontSize = 14;
            _quickInputBox.Padding = new Thickness(10, 8, 10, 8);
            _quickInputBox.TextChanged += (s, e) => UpdateQuickMatchPreview();
            _quickInputBox.KeyDown += (s, e) =>
            {
                if (e.Key == Key.Enter) ConnectFromQuickInput_Click(s, e);
            };
            Grid.SetColumn(_quickInputBox, 0);
            connRow.Children.Add(_quickInputBox);

            var pasteAndGoBtn = CreateButton("Paste Link & Connect", false);
            pasteAndGoBtn.Margin = new Thickness(8, 0, 0, 0);
            pasteAndGoBtn.Padding = new Thickness(14, 8, 14, 8);
            pasteAndGoBtn.Click += PasteAndConnect_Click;
            Grid.SetColumn(pasteAndGoBtn, 1);
            connRow.Children.Add(pasteAndGoBtn);

            var quickGoBtn = CreateButton("Connect (Admin RDP)", true);
            quickGoBtn.FontWeight = FontWeights.SemiBold;
            quickGoBtn.Padding = new Thickness(18, 8, 18, 8);
            quickGoBtn.Margin = new Thickness(8, 0, 0, 0);
            quickGoBtn.Click += ConnectFromQuickInput_Click;
            Grid.SetColumn(quickGoBtn, 2);
            connRow.Children.Add(quickGoBtn);
            connStack.Children.Add(connRow);

            _quickMatchPreview = new TextBlock
            {
                FontSize = 12,
                Foreground = TextMuted,
                Margin = new Thickness(2, 7, 0, 0),
                Text = "Paste an srdp:// link or type a PC name above."
            };
            connStack.Children.Add(_quickMatchPreview);

            _quickAdminCheck = CreateCheckBox("Administrative / Console Session (/admin) + NLA + Strict Certificate Check");
            _quickAdminCheck.IsChecked = true;
            _quickAdminCheck.Margin = new Thickness(0, 8, 0, 0);
            connStack.Children.Add(_quickAdminCheck);
            stack.Children.Add(connectCard);

            // CARD 3: AVAILABLE PCS LIST (Tailscale + LAN/VPN + Saved)
            var peersCard = CreateCard("Available PCs (Tailscale, LAN/VPN & Saved Links)");
            var peersStack = (StackPanel)peersCard.Child;

            var peerTopRow = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
            _peerSummaryText = new TextBlock
            {
                Text = "Scanning Tailscale, local network/VPN, and saved names...",
                Foreground = TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.Wrap
            };
            DockPanel.SetDock(_peerSummaryText, Dock.Left);

            var peerBtns = new StackPanel { Orientation = Orientation.Horizontal };
            var qaBtn = CreateButton("Windows Quick Assist", false);
            qaBtn.Click += (s, e) => LaunchQuickAssist();
            peerBtns.Children.Add(qaBtn);

            var connectSelectedBtn = CreateButton("Connect Selected", true);
            connectSelectedBtn.Margin = new Thickness(8, 0, 0, 0);
            connectSelectedBtn.Click += ConnectSelectedPeer_Click;
            peerBtns.Children.Add(connectSelectedBtn);

            DockPanel.SetDock(peerBtns, Dock.Right);
            peerTopRow.Children.Add(peerBtns);
            peerTopRow.Children.Add(_peerSummaryText);
            peersStack.Children.Add(peerTopRow);

            _peerListBox = new ListBox
            {
                Background = BgInput,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Foreground = TextPrimary,
                Height = 175,
                Padding = new Thickness(4),
                ItemContainerStyle = CreateDarkListBoxItemStyle()
            };
            _peerListBox.SelectionChanged += (s, e) =>
            {
                int idx = _peerListBox.SelectedIndex;
                if (idx >= 0 && idx < _combinedPeers.Count)
                    _quickInputBox.Text = _combinedPeers[idx].DisplayName;
            };
            _peerListBox.MouseDoubleClick += (s, e) => ConnectSelectedPeer_Click(s, e);
            peersStack.Children.Add(_peerListBox);
            stack.Children.Add(peersCard);

            scroll.Content = stack;
            return scroll;
        }

        // =========================================================================
        // TAB 2: ADVANCED PROFILES & CREDENTIAL VAULT
        // =========================================================================
        private UIElement BuildAdvancedProfilesTab()
        {
            var body = new Grid { Margin = new Thickness(0, 6, 0, 0) };
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(240) });
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // Sidebar
            var sidebar = new Border
            {
                Background = CreateBrush("#111827"),
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10),
                Margin = new Thickness(0, 0, 12, 0)
            };
            var sideGrid = new Grid();
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var sideHeader = new TextBlock
            {
                Text = "SAVED PROFILES",
                FontSize = 11,
                FontWeight = FontWeights.Bold,
                Foreground = TextMuted,
                Margin = new Thickness(4, 2, 0, 8)
            };
            Grid.SetRow(sideHeader, 0);
            sideGrid.Children.Add(sideHeader);

            _profileList = new ListBox
            {
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Foreground = TextPrimary,
                ItemContainerStyle = CreateDarkListBoxItemStyle()
            };
            _profileList.SelectionChanged += ProfileList_SelectionChanged;
            Grid.SetRow(_profileList, 1);
            sideGrid.Children.Add(_profileList);

            var sideButtons = new UniformGridCompat();
            var addBtn = CreateButton("+ New", false);
            addBtn.Margin = new Thickness(0, 0, 4, 0);
            addBtn.Click += AddProfile_Click;
            var delBtn = CreateButton("Delete", false);
            delBtn.Margin = new Thickness(4, 0, 0, 0);
            delBtn.Click += DeleteProfile_Click;
            sideButtons.AddTwo(addBtn, delBtn);
            sideButtons.Margin = new Thickness(0, 8, 0, 0);
            Grid.SetRow(sideButtons, 2);
            sideGrid.Children.Add(sideButtons);

            sidebar.Child = sideGrid;
            Grid.SetColumn(sidebar, 0);
            body.Children.Add(sidebar);

            // Right details
            var outer = new Grid();
            outer.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            outer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var scroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Padding = new Thickness(2, 0, 8, 6)
            };
            var stack = new StackPanel();

            _riskBanner = new Border
            {
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 12)
            };
            var riskStack = new StackPanel();
            _riskTitle = new TextBlock { FontWeight = FontWeights.SemiBold, FontSize = 13 };
            _riskDetail = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(0, 3, 0, 0) };
            riskStack.Children.Add(_riskTitle);
            riskStack.Children.Add(_riskDetail);
            _riskBanner.Child = riskStack;
            stack.Children.Add(_riskBanner);

            var targetCard = CreateCard("Work PC Target");
            var targetGrid = new Grid();
            targetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            targetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            targetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            targetGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            targetGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _nameBox = CreateTextBox();
            _hostBox = CreateTextBox();
            _hostBox.TextChanged += (s, e) => OnTargetFieldsChanged();
            _portBox = CreateTextBox();
            _usernameBox = CreateTextBox();

            var nameField = WrapField("Friendly Profile Name", _nameBox);
            Grid.SetRow(nameField, 0); Grid.SetColumn(nameField, 0);
            targetGrid.Children.Add(nameField);

            var portField = WrapField("RDP Port (default 3389)", _portBox);
            Grid.SetRow(portField, 0); Grid.SetColumn(portField, 2);
            targetGrid.Children.Add(portField);

            var hostField = WrapField("Work PC Hostname or VPN/Tailscale IP", _hostBox);
            hostField.Margin = new Thickness(0, 8, 0, 0);
            Grid.SetRow(hostField, 1); Grid.SetColumn(hostField, 0);
            targetGrid.Children.Add(hostField);

            var userField = WrapField("Admin Username (CORP\\user or .\\Admin)", _usernameBox);
            userField.Margin = new Thickness(0, 8, 0, 0);
            Grid.SetRow(userField, 1); Grid.SetColumn(userField, 2);
            targetGrid.Children.Add(userField);

            ((StackPanel)targetCard.Child).Children.Add(targetGrid);
            stack.Children.Add(targetCard);

            var secCard = CreateCard("Admin & Security Policy");
            var secStack = (StackPanel)secCard.Child;
            _adminCheck = CreateCheckBox("Connect to Administrative / Console Session (/admin)");
            _nlaCheck = CreateCheckBox("Require Network Level Authentication (NLA / CredSSP)");
            _clipboardCheck = CreateCheckBox("Allow Clipboard Sharing (off by default)");
            _drivesCheck = CreateCheckBox("Allow Local Drive Access (off by default — least privilege)");
            secStack.Children.Add(_adminCheck);
            secStack.Children.Add(_nlaCheck);
            secStack.Children.Add(_clipboardCheck);
            secStack.Children.Add(_drivesCheck);

            var dropGrid = new Grid { Margin = new Thickness(0, 8, 0, 0) };
            dropGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dropGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            dropGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _certCombo = CreateDarkComboBox(new[]
            {
                "Strict — Refuse untrusted certificates (Recommended)",
                "Warn — Prompt before connecting to self-signed cert"
            });
            _displayCombo = CreateDarkComboBox(new[]
            {
                "Fullscreen (Single Monitor)",
                "Fullscreen (All Monitors)",
                "Windowed 1920 x 1080",
                "Windowed 1440 x 900"
            });

            var certWrap = WrapField("Server Certificate Verification", _certCombo);
            Grid.SetColumn(certWrap, 0);
            dropGrid.Children.Add(certWrap);
            var dispWrap = WrapField("Display Mode", _displayCombo);
            Grid.SetColumn(dispWrap, 2);
            dropGrid.Children.Add(dispWrap);
            secStack.Children.Add(dropGrid);
            stack.Children.Add(secCard);

            var gwCard = CreateCard("Remote Desktop Gateway (Optional — Corporate HTTPS Tunnel)");
            var gwStack = (StackPanel)gwCard.Child;
            _gatewayCheck = CreateCheckBox("Tunnel RDP over HTTPS (Port 443) via company RD Gateway");
            _gatewayCheck.Checked += (s, e) => { _gatewayHostBox.IsEnabled = true; OnTargetFieldsChanged(); };
            _gatewayCheck.Unchecked += (s, e) => { _gatewayHostBox.IsEnabled = false; OnTargetFieldsChanged(); };
            gwStack.Children.Add(_gatewayCheck);
            _gatewayHostBox = CreateTextBox();
            _gatewayHostBox.IsEnabled = false;
            _gatewayHostBox.TextChanged += (s, e) => OnTargetFieldsChanged();
            var gwField = WrapField("RD Gateway Hostname (e.g. rdg.company.com)", _gatewayHostBox);
            gwField.Margin = new Thickness(0, 6, 0, 0);
            gwStack.Children.Add(gwField);
            stack.Children.Add(gwCard);

            var vaultCard = CreateCard("Windows Credential Manager (DPAPI Encrypted Vault — Auto Sign-In)");
            var vaultStack = (StackPanel)vaultCard.Child;
            _vaultStatusText = new TextBlock { FontSize = 12, Foreground = TextMuted, Margin = new Thickness(0, 0, 0, 8), TextWrapping = TextWrapping.Wrap };
            vaultStack.Children.Add(_vaultStatusText);

            var pwGrid = new Grid();
            pwGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pwGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            pwGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _passwordBox = new PasswordBox
            {
                Background = BgInput,
                Foreground = TextPrimary,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 6, 8, 6),
                CaretBrush = TextPrimary
            };
            Grid.SetColumn(_passwordBox, 0);
            pwGrid.Children.Add(_passwordBox);

            var saveVaultBtn = CreateButton("Save to Vault", false);
            saveVaultBtn.Margin = new Thickness(8, 0, 0, 0);
            saveVaultBtn.Click += SaveToVault_Click;
            Grid.SetColumn(saveVaultBtn, 1);
            pwGrid.Children.Add(saveVaultBtn);

            var clearVaultBtn = CreateButton("Remove", false);
            clearVaultBtn.Margin = new Thickness(6, 0, 0, 0);
            clearVaultBtn.Click += ClearFromVault_Click;
            Grid.SetColumn(clearVaultBtn, 2);
            pwGrid.Children.Add(clearVaultBtn);
            vaultStack.Children.Add(pwGrid);
            stack.Children.Add(vaultCard);

            var notesCard = CreateCard("Notes (Optional)");
            _notesBox = CreateTextBox();
            _notesBox.AcceptsReturn = true;
            _notesBox.Height = 46;
            _notesBox.TextWrapping = TextWrapping.Wrap;
            ((StackPanel)notesCard.Child).Children.Add(_notesBox);
            stack.Children.Add(notesCard);

            scroll.Content = stack;
            Grid.SetRow(scroll, 0);
            outer.Children.Add(scroll);

            var actions = new Border
            {
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(2, 10, 2, 2)
            };
            var actionPanel = new DockPanel();
            var leftBtns = new StackPanel { Orientation = Orientation.Horizontal };
            var saveBtn = CreateButton("Save Profile", false);
            saveBtn.Click += SaveProfile_Click;
            leftBtns.Children.Add(saveBtn);

            _testBtn = CreateButton("Test Reachability", false);
            _testBtn.Margin = new Thickness(8, 0, 0, 0);
            _testBtn.Click += TestConnection_Click;
            leftBtns.Children.Add(_testBtn);
            DockPanel.SetDock(leftBtns, Dock.Left);
            actionPanel.Children.Add(leftBtns);

            _connectBtn = CreateButton("Connect (Secure Admin RDP)", true);
            _connectBtn.Padding = new Thickness(18, 9, 18, 9);
            _connectBtn.FontWeight = FontWeights.SemiBold;
            _connectBtn.Click += Connect_Click;
            DockPanel.SetDock(_connectBtn, Dock.Right);
            actionPanel.Children.Add(_connectBtn);

            actions.Child = actionPanel;
            Grid.SetRow(actions, 1);
            outer.Children.Add(actions);

            Grid.SetColumn(outer, 1);
            body.Children.Add(outer);
            return body;
        }

        // =========================================================================
        // TAB 3: UPDATES & SAFE INTERNET SETUP GUIDE
        // =========================================================================
        private UIElement BuildGuideTab()
        {
            var scroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Padding = new Thickness(6, 12, 10, 10)
            };
            var stack = new StackPanel();

            // App Updates Card
            var updCard = CreateCard("Automatic App Updates (Current Version: v" + AppVersion.Current + ")");
            var updStack = (StackPanel)updCard.Child;
            updStack.Children.Add(new TextBlock
            {
                Text = "Point to an HTTPS latest.json manifest (generated by make-release.ps1) or a GitHub Releases API URL (https://api.github.com/repos/OWNER/REPO/releases/latest). When a newer version is published, the app prompts users to update automatically (HTTPS + optional SHA-256 verification).",
                Foreground = TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 10)
            });

            var updRow = new Grid();
            updRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            updRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _updateFeedBox = CreateTextBox();
            _updateFeedBox.Text = GetEffectiveUpdateFeedUrl();
            Grid.SetColumn(_updateFeedBox, 0);
            updRow.Children.Add(_updateFeedBox);

            var saveCheckBtn = CreateButton("Save & Check Now", true);
            saveCheckBtn.Margin = new Thickness(8, 0, 0, 0);
            saveCheckBtn.Click += SaveAndCheckUpdates_Click;
            Grid.SetColumn(saveCheckBtn, 1);
            updRow.Children.Add(saveCheckBtn);

            updStack.Children.Add(WrapField("HTTPS Update Feed URL (latest.json or GitHub Releases API)", updRow));

            _autoUpdateCheck = CreateCheckBox("Automatically check for updates when the app starts");
            _autoUpdateCheck.IsChecked = _settings.AutoCheckUpdates;
            _autoUpdateCheck.Margin = new Thickness(0, 8, 0, 4);
            _autoUpdateCheck.Checked += (s, e) => { _settings.AutoCheckUpdates = true; _settingsStore.Save(_settings); };
            _autoUpdateCheck.Unchecked += (s, e) => { _settings.AutoCheckUpdates = false; _settingsStore.Save(_settings); };
            updStack.Children.Add(_autoUpdateCheck);

            _updateStatusText = new TextBlock
            {
                FontSize = 12,
                Foreground = TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Text = string.IsNullOrWhiteSpace(GetEffectiveUpdateFeedUrl())
                    ? "No update URL configured yet. Set an HTTPS feed URL above (or bake DefaultUpdateFeedUrl into src/AppVersion.cs before building)."
                    : "Configured update feed: " + GetEffectiveUpdateFeedUrl()
            };
            updStack.Children.Add(_updateStatusText);
            stack.Children.Add(updCard);

            // Self-Hosted Internet Relay Settings Card
            var relayCard = CreateCard("Self-Hosted Internet Relay (Zero Extra Software on PCs)");
            var relStack = (StackPanel)relayCard.Child;
            relStack.Children.Add(new TextBlock
            {
                Text = "Deploy the included zero-dependency relay-server/ folder once to Fly.io, Render, Railway, or a VPS. Then enter your wss:// URL (and optional RELAY_SECRET) so your 1-step srdp:// link works automatically on both LAN and the internet.",
                Foreground = TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            });

            var secRow = new Grid();
            secRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            secRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _relaySecretBox = CreateTextBox();
            _relaySecretBox.Text = GetEffectiveRelaySecret();
            Grid.SetColumn(_relaySecretBox, 0);
            secRow.Children.Add(_relaySecretBox);

            var saveRelBtn = CreateButton("Save Relay Settings", false);
            saveRelBtn.Margin = new Thickness(8, 0, 0, 0);
            saveRelBtn.Click += (s, e) =>
            {
                string rUrl = (_shareRelayUrlBox.Text ?? "").Trim();
                if (!string.IsNullOrEmpty(rUrl))
                {
                    string err;
                    string norm = RelayHelper.NormalizeAndValidateRelayUrl(rUrl, out err);
                    if (err != null) { MessageBox.Show(err, "Invalid Relay URL", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
                    _shareRelayUrlBox.Text = norm;
                    _settings.RelayServerUrl = norm;
                }
                else
                {
                    _settings.RelayServerUrl = "";
                }
                _settings.RelaySecret = (_relaySecretBox.Text ?? "").Trim();
                _settingsStore.Save(_settings);
                SetStatus("Saved internet relay settings.");
            };
            Grid.SetColumn(saveRelBtn, 1);
            secRow.Children.Add(saveRelBtn);

            relStack.Children.Add(WrapField("Optional Relay Secret (matches RELAY_SECRET env var on your relay server)", secRow));
            stack.Children.Add(relayCard);

            var howCard = CreateCard("Password-Free Reconnects & Safe Internet Access");
            ((StackPanel)howCard.Child).Children.Add(new TextBlock
            {
                Text = "• Why share links don't contain passwords: If a link held your admin password, anyone who saw the chat message or clipboard could take over your PC. Instead, check 'Remember me' ONCE on the Windows sign-in dialog (or save it in Advanced > Windows Credential Manager). Windows encrypts it locally with DPAPI for your account only, and every future connect via link or name signs in automatically with no password prompt.\n\n" +
                       "• Over the Internet (Recommended): Install Tailscale on both PCs (if IT permits) with MFA enabled. Your PCs appear automatically by name with zero open firewall ports.\n\n" +
                       "• Same Office LAN or Corporate VPN: Copy the 1-step share link or click 'Broadcast Name on LAN / VPN' on the first tab.\n\n" +
                       "• Zero-Setup Internet Help: Click 'Windows Quick Assist' (or press Ctrl + Win + Q) for Microsoft's built-in 6-digit-code remote help.",
                TextWrapping = TextWrapping.Wrap,
                Foreground = TextPrimary,
                LineHeight = 20
            });
            stack.Children.Add(howCard);

            var warnCard = new Border
            {
                Background = BgRedTint,
                BorderBrush = AccentRed,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14),
                Margin = new Thickness(0, 0, 0, 12)
            };
            var wStack = new StackPanel();
            wStack.Children.Add(new TextBlock
            {
                Text = "CRITICAL: Never Port-Forward Port 3389 Directly to the Internet",
                FontWeight = FontWeights.Bold,
                Foreground = CreateBrush("#FCA5A5"),
                FontSize = 14
            });
            wStack.Children.Add(new TextBlock
            {
                Text = "Direct internet-exposed RDP is scanned continuously by ransomware bots. Always use Tailscale, your Corporate VPN, an RD Gateway, or Windows Quick Assist.",
                TextWrapping = TextWrapping.Wrap,
                Foreground = TextPrimary,
                Margin = new Thickness(0, 6, 0, 0)
            });
            warnCard.Child = wStack;
            stack.Children.Add(warnCard);

            var checkCard = CreateCard("Work PC Admin Checklist (One-Time Setup)");
            var cStack = (StackPanel)checkCard.Child;
            var scriptBox = CreateTextBox();
            scriptBox.Text = WorkPcCheckScript;
            scriptBox.IsReadOnly = true;
            scriptBox.AcceptsReturn = true;
            scriptBox.FontFamily = new FontFamily("Consolas");
            scriptBox.FontSize = 11.5;
            scriptBox.Height = 140;
            scriptBox.Margin = new Thickness(0, 4, 0, 8);
            scriptBox.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            cStack.Children.Add(scriptBox);

            var copyBtn = CreateButton("Copy Read-Only Work PC Diagnostic Script", false);
            copyBtn.HorizontalAlignment = HorizontalAlignment.Left;
            copyBtn.Click += (s, e) =>
            {
                if (SafeClipboard.TrySetText(WorkPcCheckScript, this))
                    SetStatus("Copied read-only Work PC diagnostic script to clipboard.");
                else
                    SetStatus("Clipboard is busy — select the script box above and press Ctrl+C.");
            };
            cStack.Children.Add(copyBtn);
            stack.Children.Add(checkCard);

            scroll.Content = stack;
            return scroll;
        }

        // =========================================================================
        // 1-STEP SHARE & CONNECT HANDLERS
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

            _shareReadinessText.Text = string.Format(
                "RDP: {0} (Port {1})  •  NLA: {2}  •  {3}",
                info.RdpEnabled ? "ON" : "OFF (enable in Settings)",
                info.RdpPort,
                info.NlaRequired ? "ON" : "OFF",
                info.AddressType);

            _isUpdatingShareFields = false;
            UpdateLiveShareLink();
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
                _shareLinkBox.Text = "(Connect to LAN, VPN, or Tailscale to generate a share link)";
                if (_shareScopeHint != null)
                {
                    _shareScopeHint.Text = "No network IP detected yet.";
                    _shareScopeHint.Foreground = TextMuted;
                }
                return;
            }

            try
            {
                bool relayActive = (_relayHostBridge != null && _relayHostBridge.IsRunning);
                string link = InviteCodec.EncodeLink(new InvitePayload
                {
                    Name = string.IsNullOrWhiteSpace(name) ? _cachedMachineName : name,
                    Host = host,
                    Port = _cachedRdpPort,
                    Username = user,
                    AdminSession = true,
                    RelayUrl = relayActive ? _relayHostBridge.RelayWsUrl : null,
                    RoomToken = relayActive ? _relayHostBridge.RoomToken : null
                });
                _shareLinkBox.Text = link;

                if (_shareScopeHint != null)
                {
                    if (relayActive)
                    {
                        _shareScopeHint.Text = "LAN + INTERNET READY! Tries direct LAN (" + host + ") first, and automatically tunnels over your encrypted WSS relay when connecting over the internet.";
                        _shareScopeHint.Foreground = CreateBrush("#6EE7B7");
                    }
                    else
                    {
                        var assessment = SecurityGuard.AssessTarget(host, false, "");
                        if (assessment.Level == AddressRiskLevel.TailscaleCgnat)
                        {
                            _shareScopeHint.Text = "Internet-ready via Tailscale (" + host + ") — works from anywhere over the internet.";
                            _shareScopeHint.Foreground = CreateBrush("#6EE7B7");
                        }
                        else if (assessment.Level == AddressRiskLevel.PrivateOrVpn)
                        {
                            _shareScopeHint.Text = "Currently LAN-only (" + host + "). Enter your self-hosted wss:// Relay URL below and click 'Start Internet + LAN Sharing' to make this link work over the internet too.";
                            _shareScopeHint.Foreground = CreateBrush("#FCD34D");
                        }
                        else
                        {
                            _shareScopeHint.Text = assessment.Detail;
                            _shareScopeHint.Foreground = CreateBrush("#93C5FD");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _shareLinkBox.Text = "(Fix input to generate link: " + ex.Message + ")";
            }
        }

        private void CopyShareLink_Click(object sender, RoutedEventArgs e)
        {
            string link = (_shareLinkBox.Text ?? "").Trim();
            if (!InviteCodec.IsShareLink(link))
            {
                MessageBox.Show("Enter a valid PC Name and Detected Address first.", "Cannot Copy Link", MessageBoxButton.OK, MessageBoxImage.Warning);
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
                SetStatus("Copied 1-step share link to clipboard!");
            }
            else
            {
                _shareLinkBox.Focus();
                _shareLinkBox.SelectAll();
                SetStatus("Clipboard busy (common during RDP sessions) — link is selected above, press Ctrl+C.");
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
                    if (ts.Installed && ts.Connected && !string.IsNullOrEmpty(ts.SelfName))
                    {
                        _shareTailscaleHint.Text = string.Format(
                            "Tailscale active: internet name '{0}' ({1})",
                            ts.SelfName, ts.SelfIp);
                        if (!string.IsNullOrWhiteSpace(ts.SelfIp))
                        {
                            _isUpdatingShareFields = true;
                            _shareHostOverrideBox.Text = ts.SelfIp;
                            _isUpdatingShareFields = false;
                            UpdateLiveShareLink();
                        }
                    }
                    else if (ts.Installed)
                    {
                        _shareTailscaleHint.Text = "Tailscale installed (sign in for over-the-internet links).";
                    }
                    else
                    {
                        _shareTailscaleHint.Text = "LAN/VPN ready. Install Tailscale on both PCs for internet-wide links.";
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
            _peerListBox.Items.Clear();

            if (_combinedPeers.Count == 0)
            {
                _peerSummaryText.Text = "No PCs discovered yet — paste an srdp:// link above or click Broadcast Name on the other PC.";
            }
            else
            {
                _peerSummaryText.Text = string.Format("{0} PC(s) available — double-click any to connect:", _combinedPeers.Count);
                foreach (var p in _combinedPeers)
                {
                    _peerListBox.Items.Add(new ListBoxItem { Content = p.ToString() });
                }
            }

            UpdateQuickMatchPreview();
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
                _quickMatchPreview.Text = "Paste an srdp:// link or type a PC name above.";
                _quickMatchPreview.Foreground = TextMuted;
                return;
            }

            if (InviteCodec.IsShareLink(q))
            {
                string err;
                InvitePayload payload = InviteCodec.Decode(q, out err);
                if (payload != null)
                {
                    string savedUser;
                    bool remembered = CredentialVault.HasSavedCredential(payload.Host, out savedUser);
                    bool hasRelay = !string.IsNullOrWhiteSpace(payload.RelayUrl) && !string.IsNullOrWhiteSpace(payload.RoomToken);
                    _quickMatchPreview.Text = string.Format(
                        "Valid {0} Share Link: '{1}' -> {2}:{3}{4}",
                        hasRelay ? "LAN + Internet" : "LAN/VPN",
                        payload.Name, payload.Host, payload.Port,
                        remembered ? "  •  Remembered credentials ready" : "");
                    _quickMatchPreview.Foreground = CreateBrush("#6EE7B7");
                }
                else
                {
                    _quickMatchPreview.Text = err;
                    _quickMatchPreview.Foreground = CreateBrush("#FCA5A5");
                }
                return;
            }

            DiscoveredPeer matched = FindPeerByName(q);
            if (matched != null)
            {
                string savedUser;
                bool remembered = CredentialVault.HasSavedCredential(matched.Host, out savedUser);
                _quickMatchPreview.Text = string.Format(
                    "Resolved: '{0}' -> {1}:{2} ({3}){4}",
                    matched.DisplayName, matched.Host, matched.Port, matched.SourceLabel,
                    remembered ? "  •  Auto sign-in ready" : "");
                _quickMatchPreview.Foreground = matched.Online ? CreateBrush("#6EE7B7") : CreateBrush("#FCD34D");
            }
            else if (SecurityGuard.ValidateHost(q, "Host") == null)
            {
                _quickMatchPreview.Text = "Will connect directly to hostname / Tailscale MagicDNS '" + q + "'.";
                _quickMatchPreview.Foreground = CreateBrush("#93C5FD");
            }
            else
            {
                _quickMatchPreview.Text = "No discovered PC matches '" + q + "' yet.";
                _quickMatchPreview.Foreground = CreateBrush("#FCA5A5");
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
                MessageBox.Show("Paste an srdp:// share link or type a PC name first.", "Link or Name Required", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            // 1. Direct Share Link (srdp:// or SRDP1:) — supports Smart LAN-First + Internet-Fallback!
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
                SaveOrUpdateProfile(imported);

                bool hasRelay = !string.IsNullOrWhiteSpace(payload.RelayUrl) && !string.IsNullOrWhiteSpace(payload.RoomToken);
                if (hasRelay)
                {
                    // Smart routing: try fast direct LAN connection first (1.2s), fall back to WSS Internet relay!
                    SetStatus("Checking direct LAN reachability (" + imported.Host + ":" + imported.Port + ")...");
                    ReachabilityResult lanProbe = await SecurityGuard.TestReachabilityAsync(imported, 1200);
                    if (lanProbe.Reachable)
                    {
                        SetStatus("Direct LAN reachable (" + lanProbe.ElapsedMs + " ms) — connecting directly!");
                        LaunchWithSecurityChecks(imported);
                        return;
                    }

                    // Fall back to encrypted WSS Internet Relay
                    await ConnectViaRelayAsync(imported, payload.RelayUrl, payload.RoomToken);
                    return;
                }

                LaunchWithSecurityChecks(imported);
                return;
            }

            // 2. Match discovered / Tailscale / saved peer by name
            DiscoveredPeer matched = FindPeerByName(query);
            ConnectionProfile targetProfile;
            if (matched != null)
            {
                targetProfile = new ConnectionProfile
                {
                    Name = matched.DisplayName,
                    Host = matched.Host,
                    Port = matched.Port > 0 ? matched.Port : 3389,
                    Username = matched.UsernameHint ?? "",
                    AdminSession = _quickAdminCheck.IsChecked == true,
                    RequireNla = true,
                    CertVerification = CertVerificationMode.Strict
                };
            }
            else
            {
                string hostErr = SecurityGuard.ValidateHost(query, "PC Name / Host");
                if (hostErr != null)
                {
                    MessageBox.Show("No PC matched '" + query + "', and it is not a valid srdp:// link or hostname.", "Not Found", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                targetProfile = new ConnectionProfile
                {
                    Name = query,
                    Host = query,
                    Port = 3389,
                    AdminSession = _quickAdminCheck.IsChecked == true,
                    RequireNla = true,
                    CertVerification = CertVerificationMode.Strict
                };
            }

            LaunchWithSecurityChecks(targetProfile);
        }

        private void ConnectSelectedPeer_Click(object sender, RoutedEventArgs e)
        {
            int idx = _peerListBox.SelectedIndex;
            if (idx < 0 || idx >= _combinedPeers.Count)
            {
                MessageBox.Show("Select a PC from the Available PCs list first.", "No Selection", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var p = _combinedPeers[idx];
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
            _relayAutoRetryCts = new System.Threading.CancellationTokenSource();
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
                            // Poll lightly while running; if relay later drops, loop automatically reconnects!
                            while (!token.IsCancellationRequested && _relayHostBridge != null && _relayHostBridge.IsRunning)
                            {
                                await System.Threading.Tasks.Task.Delay(3000, token);
                            }
                        }
                    }

                    if (!token.IsCancellationRequested)
                    {
                        await System.Threading.Tasks.Task.Delay(15000, token);
                    }
                }
            }
            catch (System.Threading.Tasks.TaskCanceledException) { }
            catch { }
        }

        private async void ToggleInternetRelayShare_Click(object sender, RoutedEventArgs e)
        {
            if (_relayHostBridge != null && _relayHostBridge.IsRunning)
            {
                StopRelayAutoRetry();
                _relayHostBridge.Dispose();
                _relayHostBridge = null;
                _internetShareBtn.Content = "Start Internet + LAN Sharing";
                _internetShareBtn.Background = CreateBrush("#059669");
                if (!_discovery.IsAdvertising)
                    _shareLiveBanner.Visibility = Visibility.Collapsed;
                UpdateLiveShareLink();
                SetStatus("Stopped internet relay sharing.");
                return;
            }

            StopRelayAutoRetry();
            bool ok = await TryStartInternetRelayAsync(true);
            if (ok)
            {
                StartInternetRelayAutoLoop();
            }
        }

        private async System.Threading.Tasks.Task<bool> TryStartInternetRelayAsync(bool userInitiated)
        {
            string rawUrl = (_shareRelayUrlBox.Text ?? GetEffectiveRelayUrl()).Trim();
            string err;
            string normUrl = RelayHelper.NormalizeAndValidateRelayUrl(rawUrl, out err);
            if (err != null)
            {
                if (userInitiated)
                {
                    MessageBox.Show(
                        err + "\n\nDeploy relay-server/ to your server (e.g. relay.limadd.com) and enter your wss:// URL here.",
                        "Internet Relay URL Needed",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                }
                return false;
            }

            if (userInitiated)
            {
                _shareRelayUrlBox.Text = normUrl;
                _settings.RelayServerUrl = normUrl;
                _settingsStore.Save(_settings);
            }

            _internetShareBtn.IsEnabled = false;
            _internetShareBtn.Content = "Connecting to Relay...";
            SetStatus("Connecting to internet relay " + normUrl + "...");

            try
            {
                string roomToken = RelayHelper.GenerateRoomToken();
                var bridge = new RelayHostBridge(normUrl, roomToken, _cachedRdpPort, GetEffectiveRelaySecret());
                bridge.StatusChanged += msg =>
                {
                    var op = Dispatcher.BeginInvoke(new Action(() =>
                    {
                        _shareLiveBannerText.Text = "LIVE (LAN + INTERNET): " + msg;
                        SetStatus(msg);
                        if (!bridge.IsRunning)
                        {
                            _internetShareBtn.Content = "Reconnecting...";
                            _internetShareBtn.Background = CreateBrush("#D97706");
                            UpdateLiveShareLink();
                        }
                    }));
                    if (op == null) return;
                };

                await bridge.StartAsync();
                _relayHostBridge = bridge;

                // Also advertise on LAN so both LAN discovery and the dual link work simultaneously
                string name = (_shareNameBox.Text ?? _cachedMachineName).Trim();
                string user = (_shareUserBox.Text ?? "").Trim();
                if (!_discovery.IsAdvertising && PeerDiscoveryService.ValidateFriendlyName(name) == null)
                {
                    LocalHostReadiness info = HostDiscoveryHelper.InspectLocalHost();
                    _discovery.StartAdvertising(name, info.RdpPort, user, info.RdpEnabled, info.NlaRequired);
                    _shareToggleBtn.Content = "Stop LAN Broadcast";
                }

                _internetShareBtn.Content = "Stop Internet Sharing";
                _internetShareBtn.Background = CreateBrush("#B91C1C");
                _shareLiveBanner.Visibility = Visibility.Visible;
                _shareLiveBannerText.Text = "LIVE (LAN + INTERNET): Link works on both LAN and over the internet! Click 'Copy Share Link'.";
                UpdateLiveShareLink();
                SetStatus("Internet + LAN link ready! Click 'Copy Share Link'.");
                return true;
            }
            catch (Exception ex)
            {
                _internetShareBtn.Content = "Start Internet + LAN Sharing";
                _internetShareBtn.Background = CreateBrush("#059669");

                if (userInitiated)
                {
                    MessageBox.Show(
                        "Could not connect to relay server:\n\n" + ex.Message + "\n\nMake sure relay-server/ is running at " + normUrl + ".",
                        "Relay Connection Failed",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                    SetStatus("Relay connection failed: " + ex.Message);
                }
                else
                {
                    if (_shareScopeHint != null)
                    {
                        _shareScopeHint.Text = "LAN link ready now. Waiting for internet relay (" + normUrl + ") — retrying automatically in the background...";
                        _shareScopeHint.Foreground = CreateBrush("#FCD34D");
                    }
                    SetStatus("LAN link ready; waiting for internet relay " + normUrl + " (auto-retrying).");
                }
                return false;
            }
            finally
            {
                _internetShareBtn.IsEnabled = true;
            }
        }

        private async System.Threading.Tasks.Task ConnectViaRelayAsync(ConnectionProfile baseProfile, string relayUrl, string roomToken)
        {
            SetStatus("Not on LAN — connecting via encrypted internet relay...");
            RelayClientBridge bridge = null;
            try
            {
                bridge = new RelayClientBridge(relayUrl, roomToken, GetEffectiveRelaySecret());
                int localPort = await bridge.StartAsync();
                _activeClientBridges.Add(bridge);

                // Tunneled loopback session: keep NLA + CredSSP strictly enabled, use Warn cert level
                // so Windows shows the remote PC's actual certificate (since target host is 127.0.0.1).
                var tunnelProfile = baseProfile.Clone();
                tunnelProfile.Host = "127.0.0.1";
                tunnelProfile.Port = localPort;
                tunnelProfile.UseRdGateway = false;
                tunnelProfile.GatewayHost = "";
                tunnelProfile.CertVerification = CertVerificationMode.Warn;

                Process proc = RdpConfigBuilder.LaunchMstsc(tunnelProfile, false);
                SetStatus(string.Format("Connected via internet relay to '{0}' (local encrypted tunnel 127.0.0.1:{1}).", baseProfile.Name, localPort));

                // Clean up loopback bridge once mstsc.exe exits
                var activeBridge = bridge;
                var unused = System.Threading.Tasks.Task.Run(() =>
                {
                    try { if (proc != null) proc.WaitForExit(); }
                    catch { }
                    finally
                    {
                        try { activeBridge.Dispose(); } catch { }
                        Dispatcher.BeginInvoke(new Action(() => _activeClientBridges.Remove(activeBridge)));
                    }
                });
            }
            catch (Exception ex)
            {
                if (bridge != null) { try { bridge.Dispose(); } catch { } }
                SetStatus("Internet relay connection failed.");
                MessageBox.Show(
                    "Could not connect via internet relay:\n\n" + ex.Message + "\n\nMake sure the host PC clicked 'Start Internet + LAN Sharing' and the relay URL/secret match.",
                    "Internet Relay Failed",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
        }

        private void ToggleShareName_Click(object sender, RoutedEventArgs e)
        {
            if (_discovery.IsAdvertising)
            {
                _discovery.StopAdvertising();
                _shareToggleBtn.Content = "Broadcast Name on LAN / VPN";
                _shareLiveBanner.Visibility = Visibility.Collapsed;
                SetStatus("Stopped broadcasting this PC's name on the network.");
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
            _shareToggleBtn.Content = "Stop Broadcasting";
            _shareLiveBannerText.Text = string.Format(
                "LIVE: This PC is discoverable on your LAN / VPN as '{0}' (RDP Port {1}). Close window or click Stop anytime.",
                name, info.RdpPort);
            _shareLiveBanner.Visibility = Visibility.Visible;
            SetStatus("Broadcasting this PC's name as '" + name + "' on your LAN / VPN.");
        }

        private void LaunchQuickAssist()
        {
            try
            {
                Process.Start(new ProcessStartInfo("ms-quick-assist:") { UseShellExecute = true });
                SetStatus("Launched built-in Windows Quick Assist.");
            }
            catch (Exception ex)
            {
                MessageBox.Show("Could not open Windows Quick Assist directly (" + ex.Message + "). Press Ctrl + Win + Q anytime.", "Windows Quick Assist", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }

        // =========================================================================
        // ADVANCED PROFILE & LAUNCH HANDLERS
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
                    _riskBanner.Background = BgGreenTint;
                    _riskBanner.BorderBrush = AccentGreen;
                    _riskTitle.Foreground = CreateBrush("#6EE7B7");
                    _riskDetail.Foreground = TextPrimary;
                    break;
                case AddressRiskLevel.PublicIpDirect:
                case AddressRiskLevel.Invalid:
                    _riskBanner.Background = BgRedTint;
                    _riskBanner.BorderBrush = AccentRed;
                    _riskTitle.Foreground = CreateBrush("#FCA5A5");
                    _riskDetail.Foreground = TextPrimary;
                    break;
                case AddressRiskLevel.Hostname:
                    _riskBanner.Background = BgAmberTint;
                    _riskBanner.BorderBrush = AccentAmber;
                    _riskTitle.Foreground = CreateBrush("#FCD34D");
                    _riskDetail.Foreground = TextPrimary;
                    break;
                default:
                    _riskBanner.Background = BgNeutralTint;
                    _riskBanner.BorderBrush = BorderSubtle;
                    _riskTitle.Foreground = TextPrimary;
                    _riskDetail.Foreground = TextMuted;
                    break;
            }
            RefreshVaultStatus();
        }

        private void RefreshVpnStatus()
        {
            List<string> tunnels = SecurityGuard.DetectActiveTunnels();
            if (tunnels.Count > 0)
            {
                _vpnPill.Background = BgGreenTint;
                _vpnPill.BorderBrush = AccentGreen;
                _vpnStatusText.Foreground = CreateBrush("#6EE7B7");
                _vpnStatusText.Text = "Tunnel Active: " + string.Join(", ", tunnels.ToArray());
            }
            else
            {
                _vpnPill.Background = BgAmberTint;
                _vpnPill.BorderBrush = AccentAmber;
                _vpnStatusText.Foreground = CreateBrush("#FCD34D");
                _vpnStatusText.Text = "LAN Only (No VPN / Tailscale Detected)";
            }
        }

        private void RefreshVaultStatus()
        {
            string host = _hostBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(host))
            {
                _vaultStatusText.Text = "Enter a Host/IP above to check Windows Credential Manager status.";
                _vaultStatusText.Foreground = TextMuted;
                return;
            }

            string savedUser;
            if (CredentialVault.HasSavedCredential(host, out savedUser))
            {
                _vaultStatusText.Text = string.Format("Auto sign-in ready! Credential stored in Windows Vault (TERMSRV/{0}) for '{1}'.", host, savedUser);
                _vaultStatusText.Foreground = CreateBrush("#6EE7B7");
            }
            else
            {
                _vaultStatusText.Text = string.Format("No saved password yet for TERMSRV/{0} — save below or check 'Remember me' once on Windows sign-in.", host);
                _vaultStatusText.Foreground = TextMuted;
            }
        }

        private void AddProfile_Click(object sender, RoutedEventArgs e)
        {
            _profiles.Add(new ConnectionProfile { Name = "Work PC " + (_profiles.Count + 1) });
            _store.Save(_profiles);
            BindProfileList(_profiles.Count - 1);
            RebuildCombinedPeers();
            SetStatus("Created new profile.");
        }

        private void DeleteProfile_Click(object sender, RoutedEventArgs e)
        {
            if (_current == null || _profiles.Count <= 1) return;
            var res = MessageBox.Show("Delete profile '" + _current.Name + "'?", "Delete Profile", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (res == MessageBoxResult.Yes)
            {
                int idx = _profileList.SelectedIndex;
                _profiles.Remove(_current);
                _store.Save(_profiles);
                BindProfileList(Math.Max(0, idx - 1));
                RebuildCombinedPeers();
                SetStatus("Profile deleted.");
            }
        }

        private void SaveProfile_Click(object sender, RoutedEventArgs e)
        {
            string err;
            if (!ApplyFormToCurrentProfile(out err))
            {
                MessageBox.Show(err, "Validation Error", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            int idx = _profileList.SelectedIndex;
            _store.Save(_profiles);
            BindProfileList(idx);
            RebuildCombinedPeers();
            SetStatus("Saved profile '" + _current.Name + "'.");
        }

        private void SaveToVault_Click(object sender, RoutedEventArgs e)
        {
            string host = _hostBox.Text.Trim();
            string user = _usernameBox.Text.Trim();
            string pw = _passwordBox.Password;

            string hostErr = SecurityGuard.ValidateHost(host, "Work PC Host / IP");
            if (hostErr != null) { MessageBox.Show(hostErr, "Host Required", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
            if (string.IsNullOrWhiteSpace(user)) { MessageBox.Show("Enter your Username first.", "Username Required", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
            if (string.IsNullOrEmpty(pw)) { MessageBox.Show("Enter a password to store.", "Password Required", MessageBoxButton.OK, MessageBoxImage.Warning); return; }

            try
            {
                CredentialVault.SaveCredential(host, user, pw);
                _passwordBox.Clear();
                RefreshVaultStatus();
                UpdateQuickMatchPreview();
                SetStatus("Credential encrypted in Windows Credential Manager (TERMSRV/" + host + "). Future connects will auto sign-in!");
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
            SetStatus(removed ? "Removed saved credential from Windows Credential Manager." : "No saved credential found.");
        }

        private async void TestConnection_Click(object sender, RoutedEventArgs e)
        {
            string err;
            if (!ApplyFormToCurrentProfile(out err))
            {
                MessageBox.Show(err, "Validation Error", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            _testBtn.IsEnabled = false;
            SetStatus("Testing TCP reachability...");
            try
            {
                ReachabilityResult res = await SecurityGuard.TestReachabilityAsync(_current, 4000);
                if (res.Reachable)
                {
                    SetStatus(string.Format("Reachable: {0} responded in {1} ms.", res.TargetDescription, res.ElapsedMs));
                    MessageBox.Show(string.Format("Success! {0} is reachable ({1} ms).", res.TargetDescription, res.ElapsedMs), "Connection Test Passed", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    SetStatus("Unreachable: " + res.TargetDescription);
                    MessageBox.Show(string.Format("Could not reach {0}.\n\nDetails: {1}", res.TargetDescription, res.ErrorMessage), "Connection Test Failed", MessageBoxButton.OK, MessageBoxImage.Warning);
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
            if (!ApplyFormToCurrentProfile(out err))
            {
                MessageBox.Show(err, "Cannot Connect", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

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
                    "SECURITY WARNING\n\nYou are connecting directly to a PUBLIC IP without an RD Gateway or private VPN/Tailscale address.\n\nExposing port 3389 directly to the internet is unsafe. Continue anyway?",
                    "Public RDP Security Warning",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes) return;
            }

            if (!profile.RequireNla)
            {
                var confirmNla = MessageBox.Show(
                    "Network Level Authentication (NLA) is turned OFF. Continue anyway?",
                    "NLA Disabled Warning",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirmNla != MessageBoxResult.Yes) return;
            }

            try
            {
                // forceCredentialPrompt = false => Windows automatically uses saved "Remember me" / Credential Manager credentials!
                RdpConfigBuilder.LaunchMstsc(profile, false);
                SetStatus(string.Format("Launched secure Remote Desktop ({0}) for '{1}' ({2}:{3}).",
                    profile.AdminSession ? "/admin" : "standard",
                    profile.Name, profile.Host, profile.Port));
            }
            catch (Exception ex)
            {
                MessageBox.Show("Failed to launch Remote Desktop: " + ex.Message, "Launch Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void SetStatus(string text)
        {
            _statusBarText.Text = text;
        }

        // =========================================================================
        // UPDATE CHECK & INSTALL HANDLERS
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
                MessageBox.Show("Update Feed URL must be a valid https:// URL.", "Invalid Update URL", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            _settings.UpdateFeedUrl = url;
            _settings.AutoCheckUpdates = _autoUpdateCheck.IsChecked == true;
            _settingsStore.Save(_settings);

            if (string.IsNullOrEmpty(url))
            {
                _updateStatusText.Text = "Update feed URL cleared.";
                _updateStatusText.Foreground = TextMuted;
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
                    {
                        MessageBox.Show(
                            "No update feed URL is configured yet.\n\nOpen the 'Updates & Setup Guide' tab to set your HTTPS latest.json or GitHub Releases API URL (or bake AppVersion.DefaultUpdateFeedUrl into src/AppVersion.cs).",
                            "Update Feed Not Configured",
                            MessageBoxButton.OK,
                            MessageBoxImage.Information);
                    }
                    return;
                }

                if (userInitiated)
                {
                    SetStatus("Checking for updates...");
                    if (_updateStatusText != null)
                    {
                        _updateStatusText.Text = "Checking " + feedUrl + "...";
                        _updateStatusText.Foreground = TextMuted;
                    }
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
                if (_updateStatusText != null)
                {
                    _updateStatusText.Text = "Update check failed: " + errMsg;
                    _updateStatusText.Foreground = CreateBrush("#FCA5A5");
                }
                if (userInitiated)
                {
                    SetStatus("Update check failed.");
                    MessageBox.Show("Could not check for updates:\n\n" + errMsg, "Update Check Failed", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                return;
            }

            if (!res.UpdateAvailable)
            {
                if (_updateStatusText != null)
                {
                    _updateStatusText.Text = string.Format("Up to date! Running v{0} (latest: v{1}).", AppVersion.Current, res.LatestVersion);
                    _updateStatusText.Foreground = CreateBrush("#6EE7B7");
                }
                if (userInitiated)
                {
                    SetStatus("You are running the latest version (v" + AppVersion.Current + ").");
                    MessageBox.Show(
                        string.Format("You are already on the latest version (v{0}).", AppVersion.Current),
                        "Up to Date",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                }
                return;
            }

            // Newer version found! Show banner and prompt the user.
            _pendingUpdate = res;
            _updateBannerText.Text = string.Format(
                "New version available: v{0} (you have v{1}).{2}",
                res.LatestVersion,
                AppVersion.Current,
                string.IsNullOrWhiteSpace(res.ExpectedSha256) ? "" : "  SHA-256 verified.");
            _updateBanner.Visibility = Visibility.Visible;

            if (_updateStatusText != null)
            {
                _updateStatusText.Text = string.Format("Update available: v{0} (current: v{1}).", res.LatestVersion, AppVersion.Current);
                _updateStatusText.Foreground = CreateBrush("#93C5FD");
            }
            SetStatus("Update available: v" + res.LatestVersion);

            string notesPreview = string.IsNullOrWhiteSpace(res.ReleaseNotes)
                ? ""
                : ("\n\nWhat's new:\n" + (res.ReleaseNotes.Length > 400 ? res.ReleaseNotes.Substring(0, 400) + "..." : res.ReleaseNotes));

            var answer = MessageBox.Show(
                string.Format("A new version of OneLink RDP is available!\n\nCurrent version: v{0}\nLatest version : v{1}{2}\n\nWould you like to update now?",
                    AppVersion.Current, res.LatestVersion, notesPreview),
                "Update Available",
                MessageBoxButton.YesNo,
                MessageBoxImage.Information);

            if (answer == MessageBoxResult.Yes)
            {
                TriggerPendingUpdateAsync();
            }
        }

        private async void TriggerPendingUpdateAsync()
        {
            if (_pendingUpdate == null) return;

            if (!string.IsNullOrWhiteSpace(_pendingUpdate.DownloadUrl))
            {
                _updateNowBtn.IsEnabled = false;
                _updateNowBtn.Content = "Downloading...";
                SetStatus("Downloading v" + _pendingUpdate.LatestVersion + " over HTTPS...");
                try
                {
                    string downloadedPath = await UpdateChecker.DownloadAndVerifyAsync(_pendingUpdate);
                    SetStatus("Download verified. Installing v" + _pendingUpdate.LatestVersion + " and restarting...");
                    UpdateChecker.ApplyUpdateAndRestart(downloadedPath);
                    Application.Current.Shutdown();
                    return;
                }
                catch (Exception ex)
                {
                    _updateNowBtn.IsEnabled = true;
                    _updateNowBtn.Content = "Update Now";
                    SetStatus("Automatic update failed: " + ex.Message);

                    if (!string.IsNullOrWhiteSpace(_pendingUpdate.ReleaseUrl))
                    {
                        var fallback = MessageBox.Show(
                            "Automatic in-place update could not complete:\n" + ex.Message + "\n\nOpen the release page in your browser instead?",
                            "Update Fallback",
                            MessageBoxButton.YesNo,
                            MessageBoxImage.Warning);
                        if (fallback == MessageBoxResult.Yes)
                        {
                            try { Process.Start(new ProcessStartInfo(_pendingUpdate.ReleaseUrl) { UseShellExecute = true }); }
                            catch { }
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
                try
                {
                    Process.Start(new ProcessStartInfo(_pendingUpdate.ReleaseUrl) { UseShellExecute = true });
                    SetStatus("Opened release page for v" + _pendingUpdate.LatestVersion + ".");
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Could not open release page: " + ex.Message, "Update Error", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
        }

        // UI Helpers
        private static Border CreateCard(string title)
        {
            var stack = new StackPanel();
            stack.Children.Add(new TextBlock
            {
                Text = title,
                FontSize = 13.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = TextPrimary,
                Margin = new Thickness(0, 0, 0, 10)
            });

            return new Border
            {
                Background = BgPanel,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(14),
                Margin = new Thickness(0, 0, 0, 12),
                Child = stack
            };
        }

        private static StackPanel WrapField(string label, UIElement input)
        {
            var sp = new StackPanel();
            sp.Children.Add(new TextBlock { Text = label, FontSize = 11.5, Foreground = TextMuted, Margin = new Thickness(0, 0, 0, 4) });
            sp.Children.Add(input);
            return sp;
        }

        private static TextBox CreateTextBox()
        {
            return new TextBox
            {
                Background = BgInput,
                Foreground = TextPrimary,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 6, 8, 6),
                CaretBrush = TextPrimary
            };
        }

        private static CheckBox CreateCheckBox(string text)
        {
            return new CheckBox { Content = text, Foreground = TextPrimary, Margin = new Thickness(0, 0, 0, 6) };
        }

        private static ComboBox CreateDarkComboBox(string[] items)
        {
            var cb = new ComboBox { Padding = new Thickness(8, 5, 8, 5), Foreground = Brushes.Black, Background = CreateBrush("#E2E8F0") };
            foreach (string s in items) cb.Items.Add(s);
            cb.SelectedIndex = 0;
            return cb;
        }

        private static Button CreateButton(string text, bool primary)
        {
            return new Button
            {
                Content = text,
                Padding = new Thickness(12, 7, 12, 7),
                Foreground = TextPrimary,
                Background = primary ? AccentBlue : CreateBrush("#334155"),
                BorderBrush = primary ? AccentBlueHover : CreateBrush("#475569"),
                BorderThickness = new Thickness(1),
                Cursor = Cursors.Hand
            };
        }

        private static Style CreateDarkListBoxItemStyle()
        {
            var style = new Style(typeof(ListBoxItem));
            style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(10, 8, 10, 8)));
            style.Setters.Add(new Setter(FrameworkElement.MarginProperty, new Thickness(0, 0, 0, 4)));
            style.Setters.Add(new Setter(Control.BackgroundProperty, BgPanel));
            style.Setters.Add(new Setter(Control.ForegroundProperty, TextPrimary));
            style.Setters.Add(new Setter(Control.BorderBrushProperty, BorderSubtle));
            style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(1)));

            var selectedTrigger = new Trigger { Property = ListBoxItem.IsSelectedProperty, Value = true };
            selectedTrigger.Setters.Add(new Setter(Control.BackgroundProperty, CreateBrush("#1E3A8A")));
            selectedTrigger.Setters.Add(new Setter(Control.BorderBrushProperty, AccentBlue));
            selectedTrigger.Setters.Add(new Setter(Control.ForegroundProperty, Brushes.White));
            style.Triggers.Add(selectedTrigger);

            return style;
        }

        private static SolidColorBrush CreateBrush(string hex)
        {
            var brush = (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
            brush.Freeze();
            return brush;
        }

        private class UniformGridCompat : Grid
        {
            public void AddTwo(UIElement left, UIElement right)
            {
                ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                SetColumn(left, 0);
                SetColumn(right, 1);
                Children.Add(left);
                Children.Add(right);
            }
        }
    }
}
