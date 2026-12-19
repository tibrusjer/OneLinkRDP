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
    public partial class MainWindow : Window
    {
        private readonly ProfileStore _store;
        private readonly AppSettingsStore _settingsStore;
        private readonly AppSettings _settings;
        private readonly PeerDiscoveryService _discovery;
        private readonly bool _smokeTestMode;

        // TeamViewer-style Host Engine & Session Bar
        private IRemoteHost _screenHost;
        private TextBlock _elevatedStatusText;
        private Button _elevatedToggleBtn;
        private Button _unattendedSetupBtn;
        private Button _unattendedOffBtn;
        private TextBlock _unattendedStatusText;
        private string _elevatedNote;
        private HostSessionBar _sessionBar;
        private ClipboardWatcher _hostClipboard;
        private CancellationTokenSource _hostAutoRetryCts;
        private string _myPartnerId;
        private string _mySessionPin;

        // Saved RDP Profiles
        private List<ConnectionProfile> _profiles;
        private ConnectionProfile _current;
        private bool _isLoadingForm;

        // Top nav & views
        private Button _navHomeBtn;
        private Button _navRdpBtn;
        private Button _navSettingsBtn;
        private UIElement _homeView;
        private UIElement _rdpView;
        private UIElement _settingsView;

        // Top status & update banner
        private Border _topNetPill;
        private TextBlock _topNetText;
        private Border _updateBanner;
        private TextBlock _updateBannerText;
        private Button _updateNowBtn;
        private UpdateCheckResult _pendingUpdate;

        // Home — Left Card (Allow Remote Control)
        private Border _hostStatusPill;
        private TextBlock _hostStatusPillText;
        private TextBox _myIdBox;
        private TextBox _myPinBox;
        private Button _copyIdPinBtn;
        private Button _hostToggleBtn;
        private CheckBox _consentCheck;
        private TextBlock _hostStatusHint;

        // Home — Right Card (Control Remote Computer)
        private TextBox _partnerIdInput;
        private TextBox _partnerPinInput;
        private TextBlock _connectHintText;
        private HostChatWindow _hostChat;
        private PrivacyMode _privacy;
        private AnnotationOverlay _annotation;
        private DateTime _hostSessionStartUtc;
        private bool _hostSessionLogged;
        private string _hostViewerName;
        private readonly AddressBookStore _addressBookStore = new AddressBookStore();
        private List<AddressBookEntry> _addressBook;
        private StackPanel _addressBookPanel;
        private TextBlock _addressBookEmptyText;
        private CheckBox _rememberPasswordCheck;

        // Home — Bottom Quick Info
        private TextBlock _homeFooterHint;

        // RDP Profiles view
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
        private TextBlock _relayModeText;
        private EmbeddedRelayServer _hostedRelay;
        private string _hostedRelayPin;
        private string _hostedRelayPublicUrl;
        private int _hostedRelayExternalPort;
        private TextBox _hostRelayPortBox, _hostRelayAddressBox;
        private Button _hostRelayBtn, _hostRelayCopyBtn;
        private TextBlock _hostRelayStatusText;
        private bool _hostRelayBusy;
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
@"# Run in PowerShell on your Work PC to verify RDP + NLA setup (read-only)
$rdpDisabled = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
$nlaRequired = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
$rdpPort     = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
Write-Host ""RDP Enabled : $($rdpDisabled -eq 0)""
Write-Host ""NLA Enforced: $($nlaRequired -eq 1)""
Write-Host ""RDP Port    : $rdpPort""
Write-Host ""Current User: $env:USERDOMAIN\$env:USERNAME""";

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
            if (_profiles.Count == 0) _profiles.Add(new ConnectionProfile());

            // Ensure persistent 9-digit Partner ID + fresh 6-digit Session PIN on every launch
            if (!RemoteProtocol.IsValidPartnerId(_settings.PartnerId))
            {
                _settings.PartnerId = RemoteProtocol.GeneratePartnerId();
                // A brand-new Partner ID means OneLink has never run for this user: welcome them.
                if (_settings.WelcomeCompleted != true)
                    _settings.WelcomeCompleted = false;
                _settingsStore.Save(_settings);
            }
            _myPartnerId = RemoteProtocol.FormatPartnerId(_settings.PartnerId);
            _mySessionPin = RemoteProtocol.GenerateSessionPin();

            Title = AppVersion.ProductName + "  v" + AppVersion.Current;
            Width = 1000;
            Height = 680;
            MinWidth = 860;
            MinHeight = 580;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = UiTheme.BgCanvas;
            Foreground = UiTheme.TextPrimary;
            FontFamily = new FontFamily("Segoe UI");
            FontSize = 13;

            RdpConfigBuilder.CleanupStaleTempFiles();
            BuildLayout();
            SwitchView(0);
            if (_smokeTestMode) ShowWelcome(); // lay out the welcome screen in the smoke test too
            RefreshRdpReadiness();
            BindProfileList(0);
            UpdateHostPills(false, "Connecting...");

            // Shared clipboard (host side): text copied on this PC goes to the connected viewer.
            _hostClipboard = new ClipboardWatcher(this);
            _hostClipboard.TextCopied += text =>
            {
                var host = _screenHost;
                if (host != null && host.IsViewerConnected)
                    host.SendClipboardText(text);
            };

            Closed += (s, e) =>
            {
                if (_hostClipboard != null) _hostClipboard.Dispose();
                if (_passwordBox != null) _passwordBox.Clear();
                StopHostAutoLoop();
                CloseSessionBar();
                if (_screenHost != null) { _screenHost.Dispose(); _screenHost = null; }
                if (_hostedRelay != null) { _hostedRelay.Dispose(); _hostedRelay = null; }
                _discovery.Dispose();
                RdpConfigBuilder.CleanupStaleTempFiles();
            };

            if (!_smokeTestMode)
            {
                Loaded += (s, e) =>
                {
                    InstallInfo.SyncInstalledVersion(AppVersion.Current);
                    if (_settings.WelcomeCompleted == false)
                        ShowWelcome();

                    if (_settings.AutoCheckUpdates && !string.IsNullOrWhiteSpace(GetEffectiveUpdateFeedUrl()))
                        CheckForUpdatesAsync(false);

                    if (_settings.SelfHostRelay == true)
                    {
                        var unused = StartupWithHostedRelayAsync();
                        return;
                    }
                    bool autoShare = !_settings.AutoStartInternetShare.HasValue || _settings.AutoStartInternetShare.Value;
                    if (autoShare && !string.IsNullOrWhiteSpace(GetEffectiveRelayUrl()))
                        StartHostAutoLoop();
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

            // ---- HEADER ----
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

            var brand = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            brand.Children.Add(new Border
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
            });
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
                Child = new TextBlock { Text = "v" + AppVersion.Current, FontSize = 11, Foreground = UiTheme.TextMuted }
            });
            Grid.SetColumn(brand, 0);
            headerGrid.Children.Add(brand);

            // Segmented Nav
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
            _navHomeBtn = UiTheme.CreateNavPill("Remote Control");
            _navHomeBtn.Click += (s, e) => SwitchView(0);
            _navRdpBtn = UiTheme.CreateNavPill("Windows RDP");
            _navRdpBtn.Margin = new Thickness(4, 0, 4, 0);
            _navRdpBtn.Click += (s, e) => SwitchView(1);
            _navSettingsBtn = UiTheme.CreateNavPill("Settings");
            _navSettingsBtn.Click += (s, e) => SwitchView(2);
            navRow.Children.Add(_navHomeBtn);
            navRow.Children.Add(_navRdpBtn);
            navRow.Children.Add(_navSettingsBtn);
            navContainer.Child = navRow;
            Grid.SetColumn(navContainer, 1);
            headerGrid.Children.Add(navContainer);

            var rightTools = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _topNetPill = UiTheme.CreateStatusPill(out _topNetText);
            _topNetPill.Margin = new Thickness(0, 0, 8, 0);
            rightTools.Children.Add(_topNetPill);

            var helpBtn = UiTheme.CreateGhostButton("Help");
            helpBtn.ToolTip = "Show the welcome guide again";
            helpBtn.Click += (s, e) => ShowWelcome();
            rightTools.Children.Add(helpBtn);

            var updBtn = UiTheme.CreateGhostButton("Updates");
            updBtn.Click += (s, e) => CheckForUpdatesAsync(true);
            rightTools.Children.Add(updBtn);
            Grid.SetColumn(rightTools, 2);
            headerGrid.Children.Add(rightTools);

            header.Child = headerGrid;
            Grid.SetRow(header, 0);
            root.Children.Add(header);

            // ---- UPDATE BANNER ----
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

            // ---- VIEWS ----
            var viewHost = new Grid { Margin = new Thickness(22, 18, 22, 14) };
            _homeView = BuildTeamViewerHomeView();
            _rdpView = BuildSavedRdpView();
            _settingsView = BuildSettingsView();
            viewHost.Children.Add(_homeView);
            viewHost.Children.Add(_rdpView);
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
                Text = "End-to-End Encrypted (AES-256 + HMAC-SHA256)  •  100% Internet Ready",
                FontSize = 11.5,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(secTag, Dock.Right);
            footDock.Children.Add(secTag);

            _statusBarText = new TextBlock
            {
                Text = "Ready — share Your ID & Password or enter a Partner ID to connect.",
                FontSize = 12,
                Foreground = UiTheme.TextSecondary,
                VerticalAlignment = VerticalAlignment.Center
            };
            footDock.Children.Add(_statusBarText);
            footer.Child = footDock;
            Grid.SetRow(footer, 3);
            root.Children.Add(footer);

            // ---- FIRST-RUN WELCOME (covers everything while shown) ----
            _welcomeOverlay = BuildWelcomeOverlay();
            Grid.SetRow(_welcomeOverlay, 0);
            Grid.SetRowSpan(_welcomeOverlay, 4);
            root.Children.Add(_welcomeOverlay);

            Content = root;
        }

        private void SwitchView(int index)
        {
            _homeView.Visibility = index == 0 ? Visibility.Visible : Visibility.Collapsed;
            _rdpView.Visibility = index == 1 ? Visibility.Visible : Visibility.Collapsed;
            _settingsView.Visibility = index == 2 ? Visibility.Visible : Visibility.Collapsed;

            UiTheme.SetNavPillActive(_navHomeBtn, index == 0);
            UiTheme.SetNavPillActive(_navRdpBtn, index == 1);
            UiTheme.SetNavPillActive(_navSettingsBtn, index == 2);
        }

        // =========================================================================
        // VIEW 1: TEAMVIEWER-STYLE REMOTE CONTROL HOME
        // =========================================================================
        private UIElement BuildTeamViewerHomeView()
        {
            var scroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            var rootStack = new StackPanel();

            var twoCol = new Grid { Margin = new Thickness(0, 0, 0, 16) };
            twoCol.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            twoCol.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(18) });
            twoCol.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // --- LEFT CARD: ALLOW REMOTE CONTROL ---
            var hostCard = UiTheme.CreateCard(null, null, true);
            hostCard.Margin = new Thickness(0);
            var hStack = (StackPanel)hostCard.Child;

            var hTop = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
            _hostStatusPill = UiTheme.CreateStatusPill(out _hostStatusPillText);
            DockPanel.SetDock(_hostStatusPill, Dock.Right);
            hTop.Children.Add(_hostStatusPill);
            hTop.Children.Add(new TextBlock
            {
                Text = "Allow Remote Control",
                FontSize = 18,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            });
            hStack.Children.Add(hTop);

            hStack.Children.Add(new TextBlock
            {
                Text = "Give these two numbers to someone you trust so they can see and control this PC. The PIN changes every time OneLink starts.",
                FontSize = 12.5,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 16)
            });

            // Your ID (Big, crisp, monospace)
            _myIdBox = UiTheme.CreateTextBox(22);
            _myIdBox.IsReadOnly = true;
            _myIdBox.FontFamily = new FontFamily("Consolas");
            _myIdBox.FontWeight = FontWeights.Bold;
            _myIdBox.Foreground = UiTheme.Brush("#93C5FD");
            _myIdBox.Padding = new Thickness(14, 10, 14, 10);
            _myIdBox.Text = _myPartnerId;
            hStack.Children.Add(UiTheme.WrapField("Your ID", _myIdBox));

            // Temporary Password (PIN) + Refresh PIN button
            var pinRow = new Grid();
            pinRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pinRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _myPinBox = UiTheme.CreateTextBox(20);
            _myPinBox.IsReadOnly = true;
            _myPinBox.FontFamily = new FontFamily("Consolas");
            _myPinBox.FontWeight = FontWeights.Bold;
            _myPinBox.Foreground = UiTheme.AccentGreenText;
            _myPinBox.Padding = new Thickness(14, 10, 14, 10);
            _myPinBox.Text = _mySessionPin;
            Grid.SetColumn(_myPinBox, 0);
            pinRow.Children.Add(_myPinBox);

            var newPinBtn = UiTheme.CreateSecondaryButton("↻ New PIN");
            newPinBtn.Margin = new Thickness(8, 0, 0, 0);
            newPinBtn.Padding = new Thickness(12, 10, 12, 10);
            newPinBtn.ToolTip = "Generate a fresh 6-digit PIN (disconnects existing sessions)";
            newPinBtn.Click += RegeneratePin_Click;
            Grid.SetColumn(newPinBtn, 1);
            pinRow.Children.Add(newPinBtn);

            var pinWrap = UiTheme.WrapField("Session Password (PIN)", pinRow);
            pinWrap.Margin = new Thickness(0, 12, 0, 0);
            hStack.Children.Add(pinWrap);

            _hostGuide = BuildHostGuide();
            _hostGuide.Margin = new Thickness(0, 14, 0, 0);
            hStack.Children.Add(_hostGuide);

            // Big Copy ID & PIN button
            _copyIdPinBtn = UiTheme.CreatePrimaryButton("Copy ID & Password");
            _copyIdPinBtn.FontSize = 14.5;
            _copyIdPinBtn.Padding = new Thickness(18, 12, 18, 12);
            _copyIdPinBtn.Margin = new Thickness(0, 16, 0, 12);
            _copyIdPinBtn.Click += CopyIdAndPin_Click;
            hStack.Children.Add(_copyIdPinBtn);

            _consentCheck = UiTheme.CreateCheckBox("Ask my permission before allowing remote control");
            _consentCheck.IsChecked = _settings.AsksConsent;
            _consentCheck.Checked += (s, e) => { _settings.RequireConsentPrompt = true; _settings.ConsentPromptSetByUser = true; _settingsStore.Save(_settings); };
            _consentCheck.Unchecked += (s, e) => { _settings.RequireConsentPrompt = false; _settings.ConsentPromptSetByUser = true; _settingsStore.Save(_settings); };
            hStack.Children.Add(_consentCheck);

            // Opt-in helper service: lets the partner see and use admin (UAC) prompts and the lock screen.
            var elevRow = new DockPanel { Margin = new Thickness(0, 8, 0, 0) };
            _elevatedToggleBtn = UiTheme.CreateSecondaryButton("Turn on");
            _elevatedToggleBtn.Padding = new Thickness(10, 4, 10, 4);
            _elevatedToggleBtn.FontSize = 12;
            _elevatedToggleBtn.Click += ToggleElevatedHelper_Click;
            DockPanel.SetDock(_elevatedToggleBtn, Dock.Right);
            elevRow.Children.Add(_elevatedToggleBtn);
            _elevatedStatusText = new TextBlock
            {
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0)
            };
            elevRow.Children.Add(_elevatedStatusText);
            hStack.Children.Add(elevRow);

            // Unattended access: a permanent password that works with nobody at the PC, even after a restart.
            var unRow = new DockPanel { Margin = new Thickness(0, 8, 0, 0) };
            var unButtons = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _unattendedOffBtn = UiTheme.CreateSecondaryButton("Turn off");
            _unattendedOffBtn.Padding = new Thickness(10, 4, 10, 4);
            _unattendedOffBtn.FontSize = 12;
            _unattendedOffBtn.Margin = new Thickness(0, 0, 6, 0);
            _unattendedOffBtn.Click += UnattendedOff_Click;
            _unattendedSetupBtn = UiTheme.CreateSecondaryButton("Set up");
            _unattendedSetupBtn.Padding = new Thickness(10, 4, 10, 4);
            _unattendedSetupBtn.FontSize = 12;
            _unattendedSetupBtn.Click += UnattendedSetup_Click;
            unButtons.Children.Add(_unattendedOffBtn);
            unButtons.Children.Add(_unattendedSetupBtn);
            DockPanel.SetDock(unButtons, Dock.Right);
            unRow.Children.Add(unButtons);
            _unattendedStatusText = new TextBlock
            {
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0)
            };
            unRow.Children.Add(_unattendedStatusText);
            hStack.Children.Add(unRow);
            RefreshElevatedHelperUi();

            var hostFoot = new DockPanel { Margin = new Thickness(0, 6, 0, 0) };
            _hostToggleBtn = UiTheme.CreateSecondaryButton("Stop Sharing");
            _hostToggleBtn.Padding = new Thickness(12, 6, 12, 6);
            _hostToggleBtn.FontSize = 12;
            _hostToggleBtn.Click += ToggleHostSharing_Click;
            DockPanel.SetDock(_hostToggleBtn, Dock.Right);
            hostFoot.Children.Add(_hostToggleBtn);
            var historyBtn = UiTheme.CreateGhostButton("History");
            historyBtn.FontSize = 12;
            historyBtn.Margin = new Thickness(0, 0, 6, 0);
            historyBtn.ToolTip = "Who connected to this PC, and where you connected to";
            historyBtn.Click += (s, e) => ShowConnectionHistory();
            DockPanel.SetDock(historyBtn, Dock.Right);
            hostFoot.Children.Add(historyBtn);

            _hostStatusHint = new TextBlock
            {
                Text = "Connecting to internet relay...",
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 10, 0)
            };
            hostFoot.Children.Add(_hostStatusHint);
            hStack.Children.Add(hostFoot);

            Grid.SetColumn(hostCard, 0);
            twoCol.Children.Add(hostCard);

            // --- RIGHT CARD: CONTROL REMOTE COMPUTER ---
            var ctrlCard = UiTheme.CreateCard(null, null, false);
            ctrlCard.Margin = new Thickness(0);
            var cStack = (StackPanel)ctrlCard.Child;

            cStack.Children.Add(new TextBlock
            {
                Text = "Control Remote Computer",
                FontSize = 18,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                Margin = new Thickness(0, 0, 0, 6)
            });
            cStack.Children.Add(new TextBlock
            {
                Text = "Enter your partner's 9-digit ID and PIN to see and control their screen.",
                FontSize = 12.5,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 16)
            });

            _viewerGuide = BuildViewerGuide();
            cStack.Children.Add(_viewerGuide);

            _partnerIdInput = UiTheme.CreateTextBox(18);
            _partnerIdInput.FontFamily = new FontFamily("Consolas");
            _partnerIdInput.Padding = new Thickness(12, 10, 12, 10);
            _partnerIdInput.TextChanged += OnPartnerInputChanged;
            _partnerIdInput.KeyDown += (s, e) => { if (e.Key == Key.Enter) ConnectToPartner_Click(s, e); };
            var pidHint = UiTheme.CreateInputWithPlaceholder(_partnerIdInput, "e.g. 482 915 307 (or paste ID & PIN)");
            cStack.Children.Add(UiTheme.WrapField("Partner ID", pidHint));

            _partnerPinInput = UiTheme.CreateTextBox(18);
            _partnerPinInput.FontFamily = new FontFamily("Consolas");
            _partnerPinInput.Padding = new Thickness(12, 10, 12, 10);
            _partnerPinInput.KeyDown += (s, e) => { if (e.Key == Key.Enter) ConnectToPartner_Click(s, e); };
            var pinInHint = UiTheme.CreateInputWithPlaceholder(_partnerPinInput, "6-digit Session PIN, or unattended password");
            var pinInWrap = UiTheme.WrapField("Session PIN or password", pinInHint);
            pinInWrap.Margin = new Thickness(0, 12, 0, 0);
            cStack.Children.Add(pinInWrap);

            _connectHintText = new TextBlock
            {
                Text = "Works over the internet on any Windows 10 or 11 PC. No router or network setup needed.",
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(2, 10, 0, 14)
            };
            cStack.Children.Add(_connectHintText);

            var cBtnGrid = new Grid();
            cBtnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
            cBtnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            cBtnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });

            var goBtn = UiTheme.CreateSuccessButton("Connect");
            goBtn.FontSize = 15;
            goBtn.Padding = new Thickness(18, 12, 18, 12);
            goBtn.Click += ConnectToPartner_Click;
            Grid.SetColumn(goBtn, 0);
            cBtnGrid.Children.Add(goBtn);

            var pasteGoBtn = UiTheme.CreateSecondaryButton("Paste & Go");
            pasteGoBtn.FontSize = 13.5;
            pasteGoBtn.Padding = new Thickness(12, 12, 12, 12);
            pasteGoBtn.Click += PastePartnerAndConnect_Click;
            Grid.SetColumn(pasteGoBtn, 2);
            cBtnGrid.Children.Add(pasteGoBtn);
            cStack.Children.Add(cBtnGrid);

            _rememberPasswordCheck = UiTheme.CreateCheckBox("Remember unattended passwords on this PC");
            _rememberPasswordCheck.Margin = new Thickness(2, 10, 0, 0);
            _rememberPasswordCheck.IsChecked = true;
            _rememberPasswordCheck.ToolTip = "Saved in Windows Credential Manager for your Windows account. Session PINs are never saved.";
            cStack.Children.Add(_rememberPasswordCheck);

            // Address book: favorites and recent partner PCs
            var abHeader = new DockPanel { Margin = new Thickness(2, 14, 0, 4) };
            var recordingsBtn = UiTheme.CreateGhostButton("Recordings");
            recordingsBtn.FontSize = 11.5;
            recordingsBtn.Padding = new Thickness(8, 2, 8, 2);
            recordingsBtn.ToolTip = "Play a session you recorded (More \u25BE \u2192 Record this session in the viewer)";
            recordingsBtn.Click += (s, e) => PickAndPlayRecording(this);
            DockPanel.SetDock(recordingsBtn, Dock.Right);
            abHeader.Children.Add(recordingsBtn);
            abHeader.Children.Add(new TextBlock
            {
                Text = "Recent & favorites",
                FontSize = 11.5,
                FontWeight = FontWeights.Medium,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Bottom,
                Margin = new Thickness(0, 0, 0, 2)
            });
            cStack.Children.Add(abHeader);
            _addressBookEmptyText = new TextBlock
            {
                Text = "Computers you connect to show up here. Star the ones you use often.",
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(2, 0, 0, 0)
            };
            cStack.Children.Add(_addressBookEmptyText);
            _addressBookPanel = new StackPanel();
            cStack.Children.Add(new ScrollViewer
            {
                Content = _addressBookPanel,
                MaxHeight = 260,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto
            });
            _addressBook = _smokeTestMode ? new List<AddressBookEntry>() : _addressBookStore.Load();
            RefreshAddressBookUi();

            Grid.SetColumn(ctrlCard, 2);
            twoCol.Children.Add(ctrlCard);
            rootStack.Children.Add(twoCol);

            // --- BOTTOM INFO CARD ---
            var tipCard = UiTheme.CreateCard(null, null, false);
            var tipDock = new DockPanel();
            var qaBtn = UiTheme.CreateGhostButton("Windows Quick Assist");
            qaBtn.FontSize = 12;
            qaBtn.Click += (s, e) => LaunchQuickAssist();
            DockPanel.SetDock(qaBtn, Dock.Right);
            tipDock.Children.Add(qaBtn);

            _homeFooterHint = new TextBlock
            {
                Text = "How it works: Both PCs connect outbound to your encrypted relay (" + GetEffectiveRelayUrl() + "). All screen frames & keystrokes are E2E encrypted with AES-256 using your Session PIN.",
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0)
            };
            tipDock.Children.Add(_homeFooterHint);
            ((StackPanel)tipCard.Child).Children.Add(tipDock);
            rootStack.Children.Add(tipCard);

            scroll.Content = rootStack;
            return scroll;
        }

        // =========================================================================
        // TEAMVIEWER HOST & VIEWER LOGIC
        // =========================================================================
        private void StopHostAutoLoop()
        {
            if (_hostAutoRetryCts != null)
            {
                try { _hostAutoRetryCts.Cancel(); } catch { }
                _hostAutoRetryCts.Dispose();
                _hostAutoRetryCts = null;
            }
        }

        private async void StartHostAutoLoop()
        {
            StopHostAutoLoop();
            _hostAutoRetryCts = new CancellationTokenSource();
            var token = _hostAutoRetryCts.Token;

            try
            {
                while (!token.IsCancellationRequested)
                {
                    if (_screenHost == null || !_screenHost.IsRunning)
                    {
                        bool ok = await TryStartScreenHostAsync(false);
                        if (ok)
                        {
                            while (!token.IsCancellationRequested && _screenHost != null && _screenHost.IsRunning)
                            {
                                await Task.Delay(3000, token);
                            }
                        }
                    }

                    if (!token.IsCancellationRequested)
                        await Task.Delay(12000, token);
                }
            }
            catch (TaskCanceledException) { }
            catch { }
        }

        private async Task<bool> TryStartScreenHostAsync(bool userInitiated)
        {
            string rawUrl = GetEffectiveRelayUrl();
            string err;
            string primaryNorm = RelayHelper.NormalizeAndValidateRelayUrl(rawUrl, out err);
            if (err != null)
            {
                if (userInitiated)
                    MessageBox.Show(err, "Relay URL Required", MessageBoxButton.OK, MessageBoxImage.Warning);
                return false;
            }

            _hostToggleBtn.IsEnabled = false;
            UpdateHostPills(false, "Connecting...");

            // A stopped host may still hold the helper's pipe; release it before connecting again.
            if (_screenHost != null && !_screenHost.IsRunning)
            {
                CloseSessionBar();
                try { _screenHost.Dispose(); } catch { }
                _screenHost = null;
            }

            Func<string, Task<bool>> consentCb = viewerName =>
            {
                var tcs = new TaskCompletionSource<bool>();
                var op = Dispatcher.BeginInvoke(new Action(() =>
                {
                    bool requireConsent = _settings.AsksConsent;
                    if (!requireConsent)
                    {
                        tcs.TrySetResult(true);
                        return;
                    }
                    Activate();
                    var res = MessageBox.Show(
                        string.Format("'{0}' entered your Session PIN and wants to view and control your screen.\n\nAllow remote control?", viewerName),
                        "Incoming Remote Control Request",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Question);
                    tcs.TrySetResult(res == MessageBoxResult.Yes);
                }));
                if (op == null) tcs.TrySetResult(false);
                return tcs.Task;
            };

            IRemoteHost engine = null;
            Exception primaryEx = null;
            try
            {
                engine = await CreateHostAsync(primaryNorm, consentCb);
                await engine.StartAsync();
            }
            catch (Exception ex)
            {
                primaryEx = ex;
                if (engine != null) { try { engine.Dispose(); } catch { } engine = null; }
            }

            if (primaryEx != null)
            {
                string defErr;
                string defNorm = RelayHelper.NormalizeAndValidateRelayUrl(AppVersion.DefaultRelayUrl, out defErr);
                string fbErr;
                string fbNorm = RelayHelper.NormalizeAndValidateRelayUrl(AppVersion.FallbackRelayUrl, out fbErr);
                if (defErr == null && fbErr == null &&
                    string.Equals(primaryNorm, defNorm, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(primaryNorm, fbNorm, StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        engine = await CreateHostAsync(fbNorm, consentCb);
                        await engine.StartAsync();
                        primaryEx = null;
                    }
                    catch
                    {
                        if (engine != null) { try { engine.Dispose(); } catch { } engine = null; }
                    }
                }
            }

            _hostToggleBtn.IsEnabled = true;

            if (primaryEx != null || engine == null)
            {
                UpdateHostPills(false, "Offline (retrying)");
                _hostToggleBtn.Content = "Start Sharing";
                _hostStatusHint.Text = "Waiting for internet relay...";
                if (userInitiated)
                    MessageBox.Show("Could not connect to relay:\n\n" + (primaryEx != null ? primaryEx.Message : "Unknown error"), "Relay Offline", MessageBoxButton.OK, MessageBoxImage.Warning);
                return false;
            }

            var active = engine;
            active.StatusChanged += msg =>
            {
                var op = Dispatcher.BeginInvoke(new Action(() =>
                {
                    _hostStatusHint.Text = msg;
                    SetStatus(msg);
                    if (!active.IsRunning)
                        UpdateHostPills(false, "Reconnecting...");
                }));
                if (op == null) return;
            };
            active.ViewerConnected += viewerName =>
            {
                // Unattended sessions are logged by the helper itself (tamper-proof log in Program Files)
                _hostSessionLogged = !active.IsViewerUnattended;
                _hostSessionStartUtc = DateTime.UtcNow;
                if (_hostSessionLogged) LogConnection("in", viewerName, "pin", "connected", 0);
                var op = Dispatcher.BeginInvoke(new Action(() => ShowSessionBar(viewerName)));
                if (op == null) return;
            };
            active.ViewerDisconnected += () =>
            {
                if (_hostSessionLogged)
                {
                    _hostSessionLogged = false;
                    LogConnection("in", _hostViewerName, "pin", "ended", (int)(DateTime.UtcNow - _hostSessionStartUtc).TotalSeconds);
                }
                var op = Dispatcher.BeginInvoke(new Action(CloseSessionBar));
                if (op == null) return;
            };
            active.ClipboardTextReceived += text =>
            {
                var op = Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (_hostClipboard != null) _hostClipboard.SetFromRemote(text);
                }));
                if (op == null) return;
            };
            active.AnnotationReceived += a =>
            {
                var op = Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (_annotation == null)
                    {
                        if (a.Op == AnnotationOp.Clear) return;
                        _annotation = new AnnotationOverlay();
                        _annotation.Show();
                    }
                    _annotation.Apply(a);
                }));
                if (op == null) return;
            };
            active.ViewerRecordingChanged += on =>
            {
                var op = Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (_sessionBar != null) _sessionBar.SetRecording(on);
                    SetStatus(on ? "The partner is recording this session." : "The partner stopped recording this session.");
                }));
                if (op == null) return;
            };
            active.PrivacyModeRequested += on =>
            {
                var op = Dispatcher.BeginInvoke(new Action(() => SetPrivacyMode(active, on)));
                if (op == null) return;
            };
            active.ChatReceived += text =>
            {
                var op = Dispatcher.BeginInvoke(new Action(() =>
                {
                    ShowHostChat(false);
                    _hostChat.Panel.AddMessage(false, _hostViewerName ?? "Partner", text);
                }));
                if (op == null) return;
            };
            active.TransferProgress += p =>
            {
                string line = FileTransferManager.Describe(p);
                bool important = p.Completed || p.Failed;
                var op = Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (_sessionBar != null) _sessionBar.SetTransferStatus(line);
                    if (important) SetStatus(line);
                }));
                if (op == null) return;
            };

            _screenHost = active;
            string hostDomain = "";
            hostDomain = RelayDisplayName(active.ActiveRelayUrl);

            UpdateHostPills(true, "Ready (" + hostDomain + ")");
            _hostToggleBtn.Content = "Stop Sharing";
            _hostStatusHint.Text = "Ready — waiting for partner on " + hostDomain;
            RefreshElevatedHelperUi();
            SetStatus("Ready to receive remote control (ID: " + _myPartnerId + ")");
            return true;
        }

        /// <summary>
        /// Hosts through the SYSTEM desktop agent when the helper service is installed (so UAC prompts and the
        /// lock screen work), otherwise in this process as before.
        /// </summary>
        private async Task<IRemoteHost> CreateHostAsync(string relayUrl, Func<string, Task<bool>> consentCb)
        {
            string secret = GetEffectiveRelaySecret();
            string partnerId = _myPartnerId, pin = _mySessionPin;
            string note = null;
            bool expectAgent = HostServiceManager.IsRunning();
            IRemoteHost agent = await Task.Run(() =>
                (IRemoteHost)AgentHostClient.TryConnect(relayUrl, partnerId, pin, secret, consentCb, expectAgent, out note));
            _elevatedNote = note;
            if (agent != null) return agent;
            return new ScreenHostEngine(relayUrl, partnerId, pin, secret, consentCb);
        }

        private void RefreshElevatedHelperUi()
        {
            if (_elevatedStatusText == null) return;
            bool installed = !_smokeTestMode && HostServiceManager.IsInstalled();
            bool viaAgent = _screenHost is AgentHostClient && _screenHost.IsRunning;
            if (!installed)
                _elevatedStatusText.Text = "Admin prompts & lock screen: off. Turn on so your partner can click through UAC prompts and unlock this PC.";
            else if (viaAgent)
                _elevatedStatusText.Text = "Admin prompts & lock screen: on. Your partner can use UAC prompts, admin apps and the lock screen.";
            else if (!string.IsNullOrEmpty(_elevatedNote))
                _elevatedStatusText.Text = "Admin prompts & lock screen: " + _elevatedNote;
            else if (!HostServiceManager.IsRunning())
                _elevatedStatusText.Text = "Admin prompts & lock screen: helper is installed but not running.";
            else
                _elevatedStatusText.Text = "Admin prompts & lock screen: on (starts with the next sharing session).";
            _elevatedToggleBtn.Content = installed ? "Turn off" : "Turn on";

            if (_unattendedStatusText == null) return;
            bool unattended = !_smokeTestMode && UnattendedConfig.Exists();
            _unattendedStatusText.Text = unattended
                ? "Unattended access: on. Connect from anywhere with this PC's ID and your password, even after a restart and with OneLink closed."
                : "Unattended access: off. Set a permanent password to reach this PC when nobody is at it.";
            _unattendedSetupBtn.Content = unattended ? "Change password" : "Set up";
            _unattendedOffBtn.Visibility = unattended ? Visibility.Visible : Visibility.Collapsed;
        }

        private async void UnattendedSetup_Click(object sender, RoutedEventArgs e)
        {
            await RunUnattendedChangeAsync(() =>
                HostServiceManager.RequestUnattendedSetupAsync(_myPartnerId, GetEffectiveRelayUrl(), GetEffectiveRelaySecret()),
                UnattendedConfig.Exists() ? "Changed the unattended access password." : "Turned on unattended access.");
        }

        private async void UnattendedOff_Click(object sender, RoutedEventArgs e)
        {
            var answer = MessageBox.Show(
                "Turn off unattended access? This PC can then only be reached with the Session PIN while OneLink is open.\n\n" +
                "Windows will ask for administrator rights.",
                "Unattended access", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (answer != MessageBoxResult.Yes) return;
            await RunUnattendedChangeAsync(HostServiceManager.RequestUnattendedOffAsync, "Turned off unattended access.");
        }

        /// <summary>Runs an elevated unattended-access change. The helper restarts, so hosting is restarted around it.</summary>
        private async Task RunUnattendedChangeAsync(Func<Task<string>> change, string doneMessage)
        {
            _unattendedSetupBtn.IsEnabled = false;
            _unattendedOffBtn.IsEnabled = false;
            _elevatedToggleBtn.IsEnabled = false;
            bool wasSharing = _screenHost != null && _screenHost.IsRunning;

            StopHostAutoLoop();
            CloseSessionBar();
            if (_screenHost != null) { _screenHost.Dispose(); _screenHost = null; }

            string error = await change();
            if (error == null) await Task.Delay(2500); // the helper restarts its agent
            _elevatedNote = null;
            _unattendedSetupBtn.IsEnabled = true;
            _unattendedOffBtn.IsEnabled = true;
            _elevatedToggleBtn.IsEnabled = true;

            if (error != null && error != "Cancelled.")
                MessageBox.Show(error, "Unattended access", MessageBoxButton.OK, MessageBoxImage.Warning);
            SetStatus(error == null ? doneMessage : "Unattended access: " + error);

            if (wasSharing)
            {
                await TryStartScreenHostAsync(false);
                StartHostAutoLoop();
            }
            RefreshElevatedHelperUi();
        }

        private async void ToggleElevatedHelper_Click(object sender, RoutedEventArgs e)
        {
            bool installed = HostServiceManager.IsInstalled();
            if (!installed)
            {
                var answer = MessageBox.Show(
                    "This installs a small background helper (\"" + HostServiceManager.DisplayName + "\") in " +
                    HostServiceManager.InstallDir + ".\n\n" +
                    "While OneLink is open and sharing, a partner you let in with your PIN can then also:\n" +
                    "  • click Yes/No on admin (UAC) prompts,\n" +
                    "  • use programs running as administrator,\n" +
                    "  • see the lock screen, unlock this PC and press Ctrl+Alt+Del.\n\n" +
                    "It does nothing when OneLink is closed or sharing is stopped. Windows will ask for administrator rights.\n\nTurn it on?",
                    "Admin prompts & lock screen", MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (answer != MessageBoxResult.Yes) return;
            }
            else if (UnattendedConfig.Exists())
            {
                var answer = MessageBox.Show(
                    "Turning off the helper also turns off unattended access, so this PC can then only be reached with the Session PIN while OneLink is open.\n\nTurn it off?",
                    "Admin prompts & lock screen", MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (answer != MessageBoxResult.Yes) return;
            }

            _elevatedToggleBtn.IsEnabled = false;
            _elevatedStatusText.Text = installed ? "Turning off..." : "Installing helper...";
            bool wasSharing = _screenHost != null && _screenHost.IsRunning;

            // Stop current hosting first so the switch (agent <-> in-process) happens cleanly.
            StopHostAutoLoop();
            CloseSessionBar();
            if (_screenHost != null) { _screenHost.Dispose(); _screenHost = null; }

            string error = installed ? await HostServiceManager.RequestUninstallAsync() : await HostServiceManager.RequestInstallAsync();
            if (error == null && !installed) await Task.Delay(1500); // give the service a moment to start the agent
            _elevatedNote = null;
            _elevatedToggleBtn.IsEnabled = true;

            if (error != null && error != "Cancelled.")
                MessageBox.Show(error, "Admin prompts & lock screen", MessageBoxButton.OK, MessageBoxImage.Warning);
            SetStatus(error == null
                ? (installed ? "Turned off admin prompt & lock screen control." : "Turned on admin prompt & lock screen control.")
                : "Admin prompt & lock screen helper: " + error);

            if (wasSharing)
            {
                await TryStartScreenHostAsync(false);
                StartHostAutoLoop();
            }
            RefreshElevatedHelperUi();
        }

        private void SetPrivacyMode(IRemoteHost host, bool on)
        {
            if (!on)
            {
                if (_privacy != null)
                {
                    _privacy.Dispose();
                    _privacy = null;
                    host.SendNotice("Privacy mode is off. The screen on the partner PC is visible again.");
                    SetStatus("Privacy mode off.");
                }
                return;
            }
            if (_privacy != null || !host.IsViewerConnected) return;
            string error;
            _privacy = PrivacyMode.TryStart(out error);
            host.SendNotice(_privacy != null
                ? "Privacy mode is on: the partner PC's screen is black and its own mouse and keyboard are ignored."
                : error);
            SetStatus(_privacy != null ? "Privacy mode on (requested by the remote viewer)." : "Privacy mode refused: " + error);
        }

        private void ShowHostChat(bool activate)
        {
            if (_hostChat == null)
            {
                _hostChat = new HostChatWindow(_hostViewerName ?? "partner");
                _hostChat.Panel.SendRequested += text =>
                {
                    var host = _screenHost;
                    if (host == null || !host.IsViewerConnected) { _hostChat.Panel.AddNotice("Nobody is connected."); return; }
                    host.SendChat(text);
                    _hostChat.Panel.AddMessage(true, null, ChatCodec.Clean(text));
                };
                _hostChat.Closed += (s, e) => _hostChat = null;
                _hostChat.ShowActivated = activate;
                _hostChat.Show();
            }
            else if (activate)
            {
                _hostChat.Activate();
            }
        }

        private void ShowSessionBar(string viewerName)
        {
            CloseSessionBar();
            _hostViewerName = viewerName;
            _sessionBar = new HostSessionBar(viewerName);
            _sessionBar.ChatRequested += () => ShowHostChat(true);
            _sessionBar.PauseInputRequested += paused =>
            {
                if (_screenHost != null) _screenHost.SetInputPaused(paused);
                SetStatus(paused ? "Paused the partner's mouse and keyboard." : "Gave the partner back mouse and keyboard control.");
            };
            _sessionBar.PermissionsChanged += (clipboard, files) =>
            {
                if (_screenHost != null) _screenHost.SetTransferPermissions(clipboard, files);
                SetStatus("Partner may use: " + (clipboard ? "clipboard" : "no clipboard") + ", " + (files ? "file transfer" : "no file transfer") + ".");
            };
            _sessionBar.StopRequested += async () =>
            {
                if (_screenHost != null)
                    await _screenHost.DisconnectViewerAsync();
                CloseSessionBar();
            };
            _sessionBar.SendFileRequested += SendFilesToViewer;
            _sessionBar.OpenReceivedFolderRequested += () =>
            {
                if (_screenHost != null) OpenFolder(_screenHost.ReceiveFolder);
            };
            _sessionBar.Show();
        }

        private async void SendFilesToViewer()
        {
            var host = _screenHost;
            if (host == null || !host.IsViewerConnected) return;

            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Send files to the remote viewer",
                Multiselect = true,
                CheckFileExists = true
            };
            if (dlg.ShowDialog(_sessionBar) != true) return;

            foreach (string path in dlg.FileNames)
            {
                try { await host.SendFileAsync(path); }
                catch (Exception ex)
                {
                    SetStatus("Could not send file: " + ex.Message);
                    break;
                }
            }
        }

        /// <summary>Lets the user pick a .onelinkrec file (starting in Videos\OneLink Recordings) and plays it.</summary>
        internal static void PickAndPlayRecording(Window owner)
        {
            string folder = SessionRecordingWriter.DefaultFolder();
            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Open a OneLink recording",
                Filter = "OneLink recordings (*.onelinkrec)|*.onelinkrec|All files (*.*)|*.*",
                InitialDirectory = System.IO.Directory.Exists(folder) ? folder : Environment.GetFolderPath(Environment.SpecialFolder.MyVideos)
            };
            if (dlg.ShowDialog(owner) == true) RecordingPlayerWindow.TryOpen(owner, dlg.FileName);
        }

        internal static void OpenFolder(string folder)
        {
            try
            {
                System.IO.Directory.CreateDirectory(folder);
                Process.Start(new ProcessStartInfo("explorer.exe", "\"" + folder + "\"") { UseShellExecute = true });
            }
            catch { }
        }

        private void CloseSessionBar()
        {
            if (_privacy != null) { _privacy.Dispose(); _privacy = null; } // never outlive the session
            if (_annotation != null) { _annotation.Close(); _annotation = null; }
            if (_hostChat != null)
            {
                try { _hostChat.Panel.AddNotice("Session ended."); } catch { }
            }
            if (_sessionBar != null)
            {
                try { _sessionBar.Close(); } catch { }
                _sessionBar = null;
            }
        }

        private void UpdateHostPills(bool online, string label)
        {
            SetPill(_topNetPill, _topNetText, "● " + label, online);
            SetPill(_hostStatusPill, _hostStatusPillText, online ? "● Ready" : "● Offline", online);
        }

        private async void ToggleHostSharing_Click(object sender, RoutedEventArgs e)
        {
            if (_screenHost != null && _screenHost.IsRunning)
            {
                StopHostAutoLoop();
                CloseSessionBar();
                _screenHost.Dispose();
                _screenHost = null;
                UpdateHostPills(false, "Stopped");
                _hostToggleBtn.Content = "Start Sharing";
                _hostStatusHint.Text = UnattendedConfig.Exists()
                    ? "PIN sharing paused. Unattended access stays on (your password still works)."
                    : "Remote control sharing paused.";
                SetStatus("Stopped remote control sharing.");
                return;
            }

            bool ok = await TryStartScreenHostAsync(true);
            if (ok) StartHostAutoLoop();
        }

        private async void RegeneratePin_Click(object sender, RoutedEventArgs e)
        {
            _mySessionPin = RemoteProtocol.GenerateSessionPin();
            _myPinBox.Text = _mySessionPin;

            bool wasRunning = (_screenHost != null && _screenHost.IsRunning);
            StopHostAutoLoop();
            CloseSessionBar();
            if (_screenHost != null) { _screenHost.Dispose(); _screenHost = null; }

            if (wasRunning)
            {
                bool ok = await TryStartScreenHostAsync(true);
                if (ok) StartHostAutoLoop();
            }
            SetStatus("Generated a fresh 6-digit Session PIN.");
        }

        private async void CopyIdAndPin_Click(object sender, RoutedEventArgs e)
        {
            string shareText = string.Format("ID: {0} | PIN: {1}", _myPartnerId, _mySessionPin);
            if (SafeClipboard.TrySetText(shareText, this))
            {
                SetStatus("Copied '" + shareText + "' to clipboard!");
                _copyIdPinBtn.Content = "✓  Copied ID & PIN!";
                _copyIdPinBtn.Style = UiTheme.CreateRoundedButtonStyle(UiTheme.AccentGreenDark, UiTheme.AccentGreen, UiTheme.AccentGreen, Brushes.White, 8);
                await Task.Delay(1800);
                _copyIdPinBtn.Content = "Copy ID & Password";
                _copyIdPinBtn.Style = UiTheme.CreateRoundedButtonStyle(UiTheme.AccentBlue, UiTheme.AccentBlueHover, UiTheme.AccentBlueHover, Brushes.White, 8);
            }
            else
            {
                SetStatus("Clipboard busy — copy Your ID & PIN manually.");
            }
        }

        private void OnPartnerInputChanged(object sender, TextChangedEventArgs e)
        {
            string raw = _partnerIdInput.Text ?? "";
            if (raw.Contains("PIN") || raw.Contains("pin") || raw.Contains("|") || raw.StartsWith("onelink://", StringComparison.OrdinalIgnoreCase))
            {
                string id, pin;
                if (RemoteProtocol.TryParseSharedInviteText(raw, out id, out pin))
                {
                    _partnerIdInput.TextChanged -= OnPartnerInputChanged;
                    _partnerIdInput.Text = id;
                    _partnerIdInput.CaretIndex = id.Length;
                    _partnerIdInput.TextChanged += OnPartnerInputChanged;
                    if (!string.IsNullOrWhiteSpace(pin))
                        _partnerPinInput.Text = pin;
                }
            }
        }

        private void PastePartnerAndConnect_Click(object sender, RoutedEventArgs e)
        {
            string clip;
            if (SafeClipboard.TryGetText(out clip) && !string.IsNullOrWhiteSpace(clip))
            {
                string id, pin;
                if (RemoteProtocol.TryParseSharedInviteText(clip, out id, out pin))
                {
                    _partnerIdInput.Text = id;
                    if (!string.IsNullOrWhiteSpace(pin))
                        _partnerPinInput.Text = pin;
                }
                else
                {
                    _partnerIdInput.Text = clip.Trim();
                }
            }
            ConnectToPartner_Click(sender, e);
        }

        private void ConnectToPartner_Click(object sender, RoutedEventArgs e)
        {
            string partnerId = (_partnerIdInput.Text ?? "").Trim();
            string pin = (_partnerPinInput.Text ?? "").Trim();

            if (!RemoteProtocol.IsValidPartnerId(partnerId))
            {
                MessageBox.Show("Enter a valid 9-digit Partner ID (e.g. 482 915 307).", "Partner ID Required", MessageBoxButton.OK, MessageBoxImage.Information);
                _partnerIdInput.Focus();
                return;
            }

            bool isPin = RemoteProtocol.ClassifyCredential(pin) == CredentialKind.SessionPin;
            if (isPin ? !RemoteProtocol.IsValidPin(pin) : pin.Length < RemoteProtocol.MinUnattendedPasswordLength)
            {
                MessageBox.Show("Enter the 6-digit Session PIN shown on the remote PC, or its unattended access password.", "PIN Required", MessageBoxButton.OK, MessageBoxImage.Information);
                _partnerPinInput.Focus();
                return;
            }

            if (string.Equals(RemoteProtocol.NormalizeDigits(partnerId), RemoteProtocol.NormalizeDigits(_myPartnerId), StringComparison.Ordinal))
            {
                MessageBox.Show("That is this PC's own ID! Enter the Partner ID shown on the remote PC you want to control.", "Own PC ID", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            try
            {
                // While this PC hosts a relay, the partner may still be on the relay in Settings (for example
                // OneLink's own), so try that one too, with its own secret.
                bool hosting = _hostedRelay != null && _hostedRelay.IsRunning;
                string fallbackUrl = hosting ? GetSavedRelayUrl() : RelayHelper.FallbackFor(GetEffectiveRelayUrl());
                string fallbackSecret = hosting ? GetSavedRelaySecret() : GetEffectiveRelaySecret();
                var viewer = new RemoteViewerWindow(
                    GetEffectiveRelayUrl(),
                    fallbackUrl,
                    GetEffectiveRelaySecret(),
                    partnerId,
                    pin,
                    Environment.MachineName,
                    fallbackSecret);
                bool isPassword = RemoteProtocol.ClassifyCredential(pin) == CredentialKind.UnattendedPassword;
                bool remember = isPassword && _rememberPasswordCheck.IsChecked == true;
                DateTime? connectedAt = null;
                string via = isPassword ? "password" : "pin";
                string shownId = RemoteProtocol.FormatPartnerId(partnerId);
                viewer.Closed += (s2, e2) =>
                {
                    if (connectedAt.HasValue)
                        LogConnection("out", shownId, via, "ended", (int)(DateTime.UtcNow - connectedAt.Value).TotalSeconds);
                };
                viewer.Authenticated += remoteName =>
                {
                    if (!connectedAt.HasValue) LogConnection("out", shownId, via, "connected", 0);
                    connectedAt = DateTime.UtcNow;
                    AddressBookStore.RecordConnection(_addressBook, partnerId, remoteName, DateTime.UtcNow);
                    _addressBookStore.Save(_addressBook);
                    if (remember)
                    {
                        try { CredentialVault.SaveOneLinkPassword(partnerId, pin); }
                        catch (Exception ex) { SetStatus("Could not remember the password: " + ex.Message); }
                    }
                    RefreshAddressBookUi();
                };
                viewer.MacAddressesReceived += macs =>
                {
                    AddressBookEntry known = AddressBookStore.Find(_addressBook, partnerId);
                    if (known == null) return;
                    known.MacAddresses = macs;
                    _addressBookStore.Save(_addressBook);
                    RefreshAddressBookUi();
                };
                viewer.Show();
                SetStatus("Opened internet remote control session for " + RemoteProtocol.FormatPartnerId(partnerId) + ".");
            }
            catch (Exception ex)
            {
                MessageBox.Show("Could not open remote viewer:\n\n" + ex.Message, "Connection Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        // ------------------------------------------------------------------ connection history

        private static void LogConnection(string direction, string peer, string via, string ev, int seconds)
        {
            ConnectionLog.Append(ConnectionLog.UserLogPath, new ConnectionLogEntry
            {
                Utc = DateTime.UtcNow,
                Direction = direction,
                Peer = peer,
                Via = via,
                Event = ev,
                Seconds = seconds
            });
        }

        private void ShowConnectionHistory()
        {
            var w = new Window
            {
                Title = "OneLink connection history",
                Width = 560,
                Height = 520,
                Owner = this,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Background = UiTheme.BgCanvas
            };
            var stack = new StackPanel { Margin = new Thickness(18) };
            stack.Children.Add(new TextBlock
            {
                Text = "Sessions to and from this PC, newest first. Unattended sessions are recorded by the background helper, so they're listed even when OneLink was closed.",
                Foreground = UiTheme.TextMuted,
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 12)
            });
            List<ConnectionLogEntry> entries = ConnectionLog.ReadAll(300);
            if (entries.Count == 0)
                stack.Children.Add(new TextBlock { Text = "No sessions yet.", Foreground = UiTheme.TextSecondary });
            foreach (ConnectionLogEntry entry in entries)
            {
                var row = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
                var when = new TextBlock
                {
                    Text = entry.Utc.ToLocalTime().ToString("d MMM HH:mm"),
                    Foreground = UiTheme.TextMuted,
                    FontSize = 12,
                    Width = 96
                };
                DockPanel.SetDock(when, Dock.Left);
                row.Children.Add(when);
                bool alert = entry.Event == "wrong-credential" || entry.Event == "restart";
                row.Children.Add(new TextBlock
                {
                    Text = (entry.Direction == "in" ? "⬇ " : "⬆ ") + entry.Describe(),
                    Foreground = alert ? UiTheme.AccentAmberText : UiTheme.TextPrimary,
                    FontSize = 12.5,
                    TextWrapping = TextWrapping.Wrap
                });
                stack.Children.Add(row);
            }
            w.Content = new ScrollViewer { Content = stack, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            w.ShowDialog();
        }

        // ------------------------------------------------------------------ address book

        private void RefreshAddressBookUi()
        {
            if (_addressBookPanel == null) return;
            _addressBookPanel.Children.Clear();
            _addressBookEmptyText.Visibility = _addressBook.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            foreach (AddressBookEntry entry in _addressBook)
                _addressBookPanel.Children.Add(BuildAddressBookRow(entry));
        }

        private UIElement BuildAddressBookRow(AddressBookEntry entry)
        {
            bool hasPassword = !_smokeTestMode && CredentialVault.HasOneLinkPassword(entry.PartnerId);

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var star = UiTheme.CreateGhostButton(entry.Favorite ? "★" : "☆");
            star.FontSize = 15;
            star.Padding = new Thickness(6, 2, 6, 2);
            star.Foreground = entry.Favorite ? UiTheme.AccentAmberText : UiTheme.TextMuted;
            star.ToolTip = entry.Favorite ? "Remove from favorites" : "Add to favorites";
            star.Click += (s, e) =>
            {
                entry.Favorite = !entry.Favorite;
                AddressBookStore.Sort(_addressBook);
                _addressBookStore.Save(_addressBook);
                RefreshAddressBookUi();
            };
            Grid.SetColumn(star, 0);
            grid.Children.Add(star);

            var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 8, 0) };
            text.Children.Add(new TextBlock
            {
                Text = entry.DisplayName,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextPrimary,
                TextTrimming = TextTrimming.CharacterEllipsis
            });
            string sub = entry.DisplayId;
            if (entry.LastConnectedUtc > DateTime.MinValue) sub += "  ·  " + FormatLastUsed(entry.LastConnectedUtc);
            if (hasPassword) sub += "  ·  password saved";
            text.Children.Add(new TextBlock { Text = sub, FontSize = 11.5, Foreground = UiTheme.TextMuted });
            Grid.SetColumn(text, 1);
            grid.Children.Add(text);

            var connect = UiTheme.CreateSecondaryButton("Connect");
            connect.FontSize = 12;
            connect.Padding = new Thickness(10, 4, 10, 4);
            connect.Click += (s, e) => ConnectToAddressBookEntry(entry);
            Grid.SetColumn(connect, 2);
            grid.Children.Add(connect);

            var more = UiTheme.CreateGhostButton("⋯");
            more.FontSize = 14;
            more.Padding = new Thickness(8, 2, 8, 2);
            more.Margin = new Thickness(4, 0, 0, 0);
            more.ToolTip = "Rename, forget password, remove";
            var menu = new ContextMenu();
            var rename = new MenuItem { Header = "Rename..." };
            rename.Click += (s, e) => RenameAddressBookEntry(entry);
            menu.Items.Add(rename);
            if (hasPassword)
            {
                var forget = new MenuItem { Header = "Forget saved password" };
                forget.Click += (s, e) =>
                {
                    CredentialVault.DeleteOneLinkPassword(entry.PartnerId);
                    SetStatus("Forgot the saved password for " + entry.DisplayName + ".");
                    RefreshAddressBookUi();
                };
                menu.Items.Add(forget);
            }
            if (entry.CanWake)
            {
                var wake = new MenuItem { Header = "Wake up (Wake-on-LAN)" };
                wake.Click += (s, e) => WakeAddressBookEntry(entry);
                menu.Items.Insert(0, wake);
            }
            var remove = new MenuItem { Header = "Remove from list" };
            remove.Click += (s, e) =>
            {
                CredentialVault.DeleteOneLinkPassword(entry.PartnerId);
                _addressBook.Remove(entry);
                _addressBookStore.Save(_addressBook);
                RefreshAddressBookUi();
            };
            menu.Items.Add(remove);
            more.ContextMenu = menu;
            more.Click += (s, e) => { menu.PlacementTarget = more; menu.IsOpen = true; };
            Grid.SetColumn(more, 3);
            grid.Children.Add(more);

            var row = new Border
            {
                Background = UiTheme.BgInput,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(6, 6, 8, 6),
                Margin = new Thickness(0, 0, 0, 6),
                Child = grid,
                ToolTip = "Double-click to connect"
            };
            row.MouseLeftButtonDown += (s, e) => { if (e.ClickCount == 2) ConnectToAddressBookEntry(entry); };
            return row;
        }

        private static string FormatLastUsed(DateTime utc)
        {
            TimeSpan ago = DateTime.UtcNow - utc;
            if (ago.TotalMinutes < 1) return "just now";
            if (ago.TotalHours < 1) return (int)ago.TotalMinutes + " min ago";
            if (ago.TotalDays < 1) return (int)ago.TotalHours + " h ago";
            if (ago.TotalDays < 2) return "yesterday";
            return utc.ToLocalTime().ToString("d MMM");
        }

        /// <summary>Fills in the ID (and a saved password). Connects at once when a password is saved.</summary>
        private void ConnectToAddressBookEntry(AddressBookEntry entry)
        {
            _partnerIdInput.Text = entry.DisplayId;
            string saved;
            if (CredentialVault.TryGetOneLinkPassword(entry.PartnerId, out saved))
            {
                _partnerPinInput.Text = saved;
                ConnectToPartner_Click(this, new RoutedEventArgs());
                _partnerPinInput.Clear(); // don't leave the password on screen
                return;
            }
            _partnerPinInput.Clear();
            _partnerPinInput.Focus();
            SetStatus("Enter the PIN or password for " + entry.DisplayName + ", then click Connect.");
        }

        private void RenameAddressBookEntry(AddressBookEntry entry)
        {
            string name = PromptForText("Rename computer", "Name for " + entry.DisplayId + ":", entry.DisplayName);
            if (name == null) return;
            AddressBookStore.Rename(entry, name);
            _addressBookStore.Save(_addressBook);
            RefreshAddressBookUi();
        }

        private void WakeAddressBookEntry(AddressBookEntry entry)
        {
            try
            {
                int sent = WakeOnLan.Send(entry.MacAddresses);
                SetStatus(sent > 0
                    ? "Sent a wake-up signal to " + entry.DisplayName + ". It works when that PC is on the same network as this one and has Wake-on-LAN turned on. Give it a minute, then connect."
                    : "Could not send a wake-up signal (no usable network).");
            }
            catch (Exception ex)
            {
                SetStatus("Could not send a wake-up signal: " + ex.Message);
            }
        }

        /// <summary>Small modal text prompt. Returns null when cancelled.</summary>
        private string PromptForText(string title, string label, string initial)
        {
            var w = new Window
            {
                Title = title,
                Width = 380,
                SizeToContent = SizeToContent.Height,
                ResizeMode = ResizeMode.NoResize,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Owner = this,
                Background = UiTheme.BgCanvas,
                ShowInTaskbar = false
            };
            var stack = new StackPanel { Margin = new Thickness(20) };
            var box = UiTheme.CreateTextBox();
            box.Text = initial ?? "";
            box.MaxLength = AddressBookStore.MaxNameLength;
            stack.Children.Add(UiTheme.WrapField(label, box));
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
            var cancel = UiTheme.CreateSecondaryButton("Cancel");
            cancel.Padding = new Thickness(12, 6, 12, 6);
            cancel.Margin = new Thickness(0, 0, 8, 0);
            cancel.IsCancel = true;
            var ok = UiTheme.CreatePrimaryButton("Save");
            ok.Padding = new Thickness(12, 6, 12, 6);
            ok.IsDefault = true;
            string result = null;
            ok.Click += (s, e) => { result = box.Text; w.Close(); };
            buttons.Children.Add(cancel);
            buttons.Children.Add(ok);
            stack.Children.Add(buttons);
            w.Content = stack;
            w.Loaded += (s, e) => { box.Focus(); box.SelectAll(); };
            w.ShowDialog();
            return result;
        }

        // =========================================================================
        // VIEW 2: WINDOWS RDP PROFILES (OPTIONAL SECONDARY MODE)
        // =========================================================================
        private UIElement BuildSavedRdpView()
        {
            var body = new Grid();
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(250) });
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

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

            var sideHeader = new TextBlock { Text = "WINDOWS RDP PROFILES", FontSize = 11, FontWeight = FontWeights.Bold, Foreground = UiTheme.TextMuted, Margin = new Thickness(4, 2, 0, 10) };
            Grid.SetRow(sideHeader, 0); sideGrid.Children.Add(sideHeader);

            _profileList = new ListBox
            {
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Foreground = UiTheme.TextPrimary,
                ItemContainerStyle = UiTheme.CreateDarkListBoxItemStyle()
            };
            _profileList.SelectionChanged += ProfileList_SelectionChanged;
            Grid.SetRow(_profileList, 1); sideGrid.Children.Add(_profileList);

            var sideBtns = new Grid { Margin = new Thickness(0, 10, 0, 0) };
            sideBtns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sideBtns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            sideBtns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var addBtn = UiTheme.CreateSecondaryButton("+ New");
            addBtn.Click += AddProfile_Click;
            Grid.SetColumn(addBtn, 0); sideBtns.Children.Add(addBtn);
            var delBtn = UiTheme.CreateGhostButton("Delete");
            delBtn.Click += DeleteProfile_Click;
            Grid.SetColumn(delBtn, 2); sideBtns.Children.Add(delBtn);
            Grid.SetRow(sideBtns, 2); sideGrid.Children.Add(sideBtns);

            sidebar.Child = sideGrid;
            Grid.SetColumn(sidebar, 0); body.Children.Add(sidebar);

            var outer = new Grid();
            outer.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            outer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(0, 0, 6, 4) };
            var stack = new StackPanel();

            _riskBanner = new Border { CornerRadius = new CornerRadius(8), BorderThickness = new Thickness(1), Padding = new Thickness(14, 10, 14, 10), Margin = new Thickness(0, 0, 0, 14) };
            var riskStack = new StackPanel();
            _riskTitle = new TextBlock { FontWeight = FontWeights.SemiBold, FontSize = 13 };
            _riskDetail = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(0, 3, 0, 0) };
            riskStack.Children.Add(_riskTitle); riskStack.Children.Add(_riskDetail);
            _riskBanner.Child = riskStack;
            stack.Children.Add(_riskBanner);

            var targetCard = UiTheme.CreateCard("Windows RDP Target (LAN / VPN / RD Gateway)");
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

            var f1 = UiTheme.WrapField("Profile Name", _nameBox); Grid.SetRow(f1, 0); Grid.SetColumn(f1, 0); targetGrid.Children.Add(f1);
            var f2 = UiTheme.WrapField("RDP Port", _portBox); Grid.SetRow(f2, 0); Grid.SetColumn(f2, 2); targetGrid.Children.Add(f2);
            var f3 = UiTheme.WrapField("Hostname or VPN/LAN IP", _hostBox); f3.Margin = new Thickness(0, 10, 0, 0); Grid.SetRow(f3, 1); Grid.SetColumn(f3, 0); targetGrid.Children.Add(f3);
            var f4 = UiTheme.WrapField("Admin Username", _usernameBox); f4.Margin = new Thickness(0, 10, 0, 0); Grid.SetRow(f4, 1); Grid.SetColumn(f4, 2); targetGrid.Children.Add(f4);
            ((StackPanel)targetCard.Child).Children.Add(targetGrid);
            stack.Children.Add(targetCard);

            var vaultCard = UiTheme.CreateCard("Windows Credential Manager (DPAPI Encrypted)");
            var vaultStack = (StackPanel)vaultCard.Child;
            _vaultStatusText = new TextBlock { FontSize = 12, Foreground = UiTheme.TextMuted, Margin = new Thickness(0, 0, 0, 10), TextWrapping = TextWrapping.Wrap };
            vaultStack.Children.Add(_vaultStatusText);

            var pwGrid = new Grid();
            pwGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pwGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            pwGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            _passwordBox = UiTheme.CreatePasswordBox(); Grid.SetColumn(_passwordBox, 0); pwGrid.Children.Add(_passwordBox);
            var saveVaultBtn = UiTheme.CreateSecondaryButton("Save to Vault"); saveVaultBtn.Margin = new Thickness(8, 0, 0, 0); saveVaultBtn.Click += SaveToVault_Click; Grid.SetColumn(saveVaultBtn, 1); pwGrid.Children.Add(saveVaultBtn);
            var clearVaultBtn = UiTheme.CreateGhostButton("Remove"); clearVaultBtn.Margin = new Thickness(4, 0, 0, 0); clearVaultBtn.Click += ClearFromVault_Click; Grid.SetColumn(clearVaultBtn, 2); pwGrid.Children.Add(clearVaultBtn);
            vaultStack.Children.Add(pwGrid);
            stack.Children.Add(vaultCard);

            var secCard = UiTheme.CreateCard("RDP Options");
            var secStack = (StackPanel)secCard.Child;
            _adminCheck = UiTheme.CreateCheckBox("Administrative / Console session (/admin)");
            _nlaCheck = UiTheme.CreateCheckBox("Require Network Level Authentication (NLA)");
            _clipboardCheck = UiTheme.CreateCheckBox("Allow clipboard sharing");
            _drivesCheck = UiTheme.CreateCheckBox("Allow local drive redirection");
            secStack.Children.Add(_adminCheck); secStack.Children.Add(_nlaCheck); secStack.Children.Add(_clipboardCheck); secStack.Children.Add(_drivesCheck);

            var dropGrid = new Grid { Margin = new Thickness(0, 8, 0, 0) };
            dropGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dropGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            dropGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            _certCombo = UiTheme.CreateComboBox(new[] { "Strict — Refuse untrusted certificates", "Warn — Prompt before connecting" });
            _displayCombo = UiTheme.CreateComboBox(new[] { "Fullscreen (Single Monitor)", "Fullscreen (All Monitors)", "Windowed 1920 x 1080", "Windowed 1440 x 900" });
            var cw = UiTheme.WrapField("Certificate Verification", _certCombo); Grid.SetColumn(cw, 0); dropGrid.Children.Add(cw);
            var dw = UiTheme.WrapField("Display Mode", _displayCombo); Grid.SetColumn(dw, 2); dropGrid.Children.Add(dw);
            secStack.Children.Add(dropGrid);

            _gatewayCheck = UiTheme.CreateCheckBox("Use Corporate Remote Desktop Gateway (HTTPS / 443)");
            _gatewayCheck.Margin = new Thickness(0, 12, 0, 6);
            _gatewayCheck.Checked += (s, e) => { _gatewayHostBox.IsEnabled = true; OnTargetFieldsChanged(); };
            _gatewayCheck.Unchecked += (s, e) => { _gatewayHostBox.IsEnabled = false; OnTargetFieldsChanged(); };
            secStack.Children.Add(_gatewayCheck);
            _gatewayHostBox = UiTheme.CreateTextBox(); _gatewayHostBox.IsEnabled = false; _gatewayHostBox.TextChanged += (s, e) => OnTargetFieldsChanged();
            secStack.Children.Add(UiTheme.WrapField("RD Gateway Hostname", _gatewayHostBox));
            _notesBox = UiTheme.CreateTextBox(); _notesBox.AcceptsReturn = true; _notesBox.Height = 44; _notesBox.TextWrapping = TextWrapping.Wrap;
            var nw = UiTheme.WrapField("Notes", _notesBox); nw.Margin = new Thickness(0, 10, 0, 0); secStack.Children.Add(nw);
            stack.Children.Add(secCard);

            scroll.Content = stack;
            Grid.SetRow(scroll, 0); outer.Children.Add(scroll);

            var actions = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
            var leftBtns = new StackPanel { Orientation = Orientation.Horizontal };
            var saveBtn = UiTheme.CreateSecondaryButton("Save Profile"); saveBtn.Click += SaveProfile_Click; leftBtns.Children.Add(saveBtn);
            _testBtn = UiTheme.CreateSecondaryButton("Test Reachability"); _testBtn.Margin = new Thickness(8, 0, 0, 0); _testBtn.Click += TestConnection_Click; leftBtns.Children.Add(_testBtn);
            DockPanel.SetDock(leftBtns, Dock.Left); actions.Children.Add(leftBtns);

            _connectBtn = UiTheme.CreateSuccessButton("Launch Windows RDP"); _connectBtn.Padding = new Thickness(20, 10, 20, 10); _connectBtn.Click += Connect_Click;
            DockPanel.SetDock(_connectBtn, Dock.Right); actions.Children.Add(_connectBtn);
            Grid.SetRow(actions, 1); outer.Children.Add(actions);

            Grid.SetColumn(outer, 2); body.Children.Add(outer);
            return body;
        }

        // =========================================================================
        // VIEW 3: SETTINGS
        // =========================================================================
        private UIElement BuildSettingsView()
        {
            var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            var stack = new StackPanel { MaxWidth = 820, HorizontalAlignment = HorizontalAlignment.Left };

            var relayCard = UiTheme.CreateCard("Internet Relay Server", "Both PCs connect outbound over encrypted WSS (port 443), so no firewall ports need opening. OneLink's free relay is used unless you host your own.");
            var rStack = (StackPanel)relayCard.Child;
            var rGrid = new Grid();
            rGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
            rGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            rGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });

            _settingsRelayUrlBox = UiTheme.CreateTextBox(); _settingsRelayUrlBox.Text = GetSavedRelayUrl();
            _settingsRelayUrlBox.TextChanged += (s, e) =>
            {
                // Pasting a relay setup code into the URL box fills in the URL and the secret.
                string t = (_settingsRelayUrlBox.Text ?? "").Trim();
                if (t.StartsWith(RelayHelper.SetupCodePrefix, StringComparison.OrdinalIgnoreCase)) ApplyRelaySetupCode(t);
            };
            var ruWrap = UiTheme.WrapField("Relay URL (wss://...) or setup code", _settingsRelayUrlBox); Grid.SetColumn(ruWrap, 0); rGrid.Children.Add(ruWrap);
            _settingsRelaySecretBox = UiTheme.CreateTextBox(); _settingsRelaySecretBox.Text = GetSavedRelaySecret();
            var rsWrap = UiTheme.WrapField("Optional Relay Secret", _settingsRelaySecretBox); Grid.SetColumn(rsWrap, 2); rGrid.Children.Add(rsWrap);
            rStack.Children.Add(rGrid);

            _relayModeText = new TextBlock { FontSize = 12, Foreground = UiTheme.TextSecondary, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
            rStack.Children.Add(_relayModeText);
            UpdateRelayModeText();

            _autoStartShareCheck = UiTheme.CreateCheckBox("Automatically connect to the internet relay when the app starts");
            _autoStartShareCheck.IsChecked = !_settings.AutoStartInternetShare.HasValue || _settings.AutoStartInternetShare.Value;
            _autoStartShareCheck.Margin = new Thickness(0, 12, 0, 10);
            rStack.Children.Add(_autoStartShareCheck);

            var rActions = new StackPanel { Orientation = Orientation.Horizontal };
            var saveRelayBtn = UiTheme.CreatePrimaryButton("Save & Reconnect"); saveRelayBtn.Click += SaveRelaySettings_Click; rActions.Children.Add(saveRelayBtn);
            var checkRelayBtn = UiTheme.CreateSecondaryButton("Check Relay"); checkRelayBtn.Margin = new Thickness(8, 0, 0, 0);
            checkRelayBtn.Click += CheckRelay_Click; rActions.Children.Add(checkRelayBtn);
            var builtInRelayBtn = UiTheme.CreateSecondaryButton("Use OneLink's Relay"); builtInRelayBtn.Margin = new Thickness(8, 0, 0, 0);
            builtInRelayBtn.Click += (s, e) =>
            {
                _settingsRelayUrlBox.Text = AppVersion.DefaultRelayUrl;
                _settingsRelaySecretBox.Text = AppVersion.DefaultRelaySecret;
                SetRelayStatus("Press Save & Reconnect to switch back to OneLink's free relay.", UiTheme.TextMuted);
            };
            rActions.Children.Add(builtInRelayBtn);
            _relaySettingsStatusText = new TextBlock { FontSize = 12, Foreground = UiTheme.TextMuted, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(12, 0, 0, 0), MaxWidth = 300 };
            rActions.Children.Add(_relaySettingsStatusText);
            rStack.Children.Add(rActions);

            var selfHost = new TextBlock { FontSize = 12, Foreground = UiTheme.TextSecondary, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 16, 0, 6),
                Text = "Every PC that connects to another must use the same relay. To host one on this PC, use the card below. For a server or VPS (Linux installer, Docker, Render, OneLinkRelay.exe), see the guide." };
            rStack.Children.Add(selfHost);
            var shareActions = new StackPanel { Orientation = Orientation.Horizontal };
            var guideBtn = UiTheme.CreateGhostButton("Self-Hosting Guide");
            guideBtn.Click += (s, e) => { try { Process.Start(new ProcessStartInfo(AppVersion.SelfHostingGuideUrl) { UseShellExecute = true }); } catch { } };
            shareActions.Children.Add(guideBtn);
            var copyCodeBtn = UiTheme.CreateGhostButton("Copy Setup Code"); copyCodeBtn.Margin = new Thickness(8, 0, 0, 0);
            copyCodeBtn.Click += (s, e) =>
            {
                string err;
                string norm = RelayHelper.NormalizeAndValidateRelayUrl(_settingsRelayUrlBox.Text, out err);
                if (err != null) { MessageBox.Show(err, "Invalid Relay URL", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
                if (SafeClipboard.TrySetText(RelayHelper.BuildSetupCode(norm, _settingsRelaySecretBox.Text), this))
                    SetRelayStatus("Setup code copied. On the other PC, paste it into the Relay URL box and press Save & Reconnect.", UiTheme.AccentGreenText);
            };
            shareActions.Children.Add(copyCodeBtn);
            var pasteCodeBtn = UiTheme.CreateGhostButton("Paste Setup Code"); pasteCodeBtn.Margin = new Thickness(8, 0, 0, 0);
            pasteCodeBtn.Click += (s, e) =>
            {
                string text;
                if (!SafeClipboard.TryGetText(out text) || string.IsNullOrWhiteSpace(text))
                {
                    SetRelayStatus("The clipboard is empty. Copy the setup code first.", UiTheme.AccentAmberText);
                    return;
                }
                ApplyRelaySetupCode(text);
            };
            shareActions.Children.Add(pasteCodeBtn);
            rStack.Children.Add(shareActions);
            stack.Children.Add(relayCard);
            stack.Children.Add(BuildHostRelayCard());
            stack.Children.Add(BuildVirtualDisplayCard());

            var updCard = UiTheme.CreateCard("App Updates (Current: v" + AppVersion.Current + ")", "Checks GitHub Releases over HTTPS + TLS 1.2 and verifies SHA-256 before updating.");
            var uStack = (StackPanel)updCard.Child;
            var uRow = new Grid();
            uRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            uRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            _updateFeedBox = UiTheme.CreateTextBox(); _updateFeedBox.Text = GetEffectiveUpdateFeedUrl();
            Grid.SetColumn(_updateFeedBox, 0); uRow.Children.Add(_updateFeedBox);
            var saveCheckBtn = UiTheme.CreateSecondaryButton("Save & Check Now"); saveCheckBtn.Margin = new Thickness(10, 0, 0, 0); saveCheckBtn.Click += SaveAndCheckUpdates_Click;
            Grid.SetColumn(saveCheckBtn, 1); uRow.Children.Add(saveCheckBtn);
            uStack.Children.Add(UiTheme.WrapField("HTTPS Update Feed URL", uRow));

            _autoUpdateCheck = UiTheme.CreateCheckBox("Check for updates automatically on startup");
            _autoUpdateCheck.IsChecked = _settings.AutoCheckUpdates;
            _autoUpdateCheck.Margin = new Thickness(0, 10, 0, 6);
            _autoUpdateCheck.Checked += (s, e) => { _settings.AutoCheckUpdates = true; _settingsStore.Save(_settings); };
            _autoUpdateCheck.Unchecked += (s, e) => { _settings.AutoCheckUpdates = false; _settingsStore.Save(_settings); };
            uStack.Children.Add(_autoUpdateCheck);

            _updateStatusText = new TextBlock { FontSize = 12, Foreground = UiTheme.TextMuted, TextWrapping = TextWrapping.Wrap, Text = "Feed: " + GetEffectiveUpdateFeedUrl() };
            uStack.Children.Add(_updateStatusText);
            stack.Children.Add(updCard);

            var rdpCard = UiTheme.CreateCard("Windows RDP Readiness (Optional)", "Not needed for TeamViewer-style Remote Control — only for the Windows RDP tab.");
            var dStack = (StackPanel)rdpCard.Child;
            var pillsRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
            _rdpPill = UiTheme.CreateStatusPill(out _rdpPillText); _rdpPill.Margin = new Thickness(0, 0, 8, 0);
            _nlaPill = UiTheme.CreateStatusPill(out _nlaPillText); _nlaPill.Margin = new Thickness(0, 0, 8, 0);
            _portPill = UiTheme.CreateStatusPill(out _portPillText);
            pillsRow.Children.Add(_rdpPill); pillsRow.Children.Add(_nlaPill); pillsRow.Children.Add(_portPill);
            dStack.Children.Add(pillsRow);

            var rdpBtns = new StackPanel { Orientation = Orientation.Horizontal };
            var openWinRdpBtn = UiTheme.CreateSecondaryButton("Open Windows Remote Desktop Settings");
            openWinRdpBtn.Click += (s, e) => { try { Process.Start(new ProcessStartInfo("ms-settings:remotedesktop") { UseShellExecute = true }); } catch { } };
            rdpBtns.Children.Add(openWinRdpBtn);
            var copyDiagBtn = UiTheme.CreateGhostButton("Copy Diagnostic Script"); copyDiagBtn.Margin = new Thickness(8, 0, 0, 0);
            copyDiagBtn.Click += (s, e) => { if (SafeClipboard.TrySetText(WorkPcCheckScript, this)) SetStatus("Copied diagnostic script."); };
            rdpBtns.Children.Add(copyDiagBtn);
            dStack.Children.Add(rdpBtns);
            stack.Children.Add(rdpCard);

            scroll.Content = stack;
            return scroll;
        }

        private void RefreshRdpReadiness()
        {
            LocalHostReadiness info = HostDiscoveryHelper.InspectLocalHost();
            SetPill(_rdpPill, _rdpPillText, info.RdpEnabled ? "● RDP Enabled" : "● RDP Off", info.RdpEnabled);
            SetPill(_nlaPill, _nlaPillText, info.NlaRequired ? "● NLA Enforced" : "● NLA Off", info.NlaRequired);
            _portPill.Background = UiTheme.BgInput;
            _portPill.BorderBrush = UiTheme.BorderSubtle;
            _portPillText.Foreground = UiTheme.TextSecondary;
            _portPillText.Text = "Port " + info.RdpPort;
        }

        private static void SetPill(Border pill, TextBlock tb, string text, bool green)
        {
            pill.Background = green ? UiTheme.BgGreenTint : UiTheme.BgAmberTint;
            pill.BorderBrush = green ? UiTheme.AccentGreen : UiTheme.AccentAmber;
            tb.Foreground = green ? UiTheme.AccentGreenText : UiTheme.AccentAmberText;
            tb.Text = text;
        }

        /// <summary>The relay this PC uses: the one hosted in this app while it runs, otherwise the one in Settings.</summary>
        private string GetEffectiveRelayUrl()
        {
            if (_hostedRelay != null && _hostedRelay.IsRunning)
                return RelayHosting.BuildRelayUrl("127.0.0.1", _hostedRelay.Port, _hostedRelayPin);
            return GetSavedRelayUrl();
        }

        private string GetEffectiveRelaySecret()
        {
            if (_hostedRelay != null && _hostedRelay.IsRunning)
                return _settings.SelfHostSecret ?? "";
            return GetSavedRelaySecret();
        }

        /// <summary>
        /// How to show a relay to the user: its host name, or while this PC hosts the relay, the public address other
        /// PCs use (connecting to 127.0.0.1 is only this PC's own way in).
        /// </summary>
        private string RelayDisplayName(string relayUrl)
        {
            Uri u;
            if (!Uri.TryCreate(RelayHelper.StripPin(relayUrl ?? ""), UriKind.Absolute, out u)) return relayUrl ?? "";
            if (_hostedRelay != null && u.IsLoopback)
            {
                Uri pub;
                if (_hostedRelayPublicUrl != null && Uri.TryCreate(RelayHelper.StripPin(_hostedRelayPublicUrl), UriKind.Absolute, out pub))
                    return pub.IsDefaultPort ? pub.Host : pub.Host + ":" + pub.Port;
                return "relay on this PC";
            }
            return u.Host;
        }

        private string GetSavedRelayUrl()
        {
            if (_settings != null && !string.IsNullOrWhiteSpace(_settings.RelayServerUrl))
                return _settings.RelayServerUrl.Trim();
            return (AppVersion.DefaultRelayUrl ?? "").Trim();
        }

        private string GetSavedRelaySecret()
        {
            if (_settings != null && !string.IsNullOrWhiteSpace(_settings.RelaySecret))
                return _settings.RelaySecret.Trim();
            return (AppVersion.DefaultRelaySecret ?? "").Trim();
        }

        private void SetRelayStatus(string text, Brush color)
        {
            _relaySettingsStatusText.Text = text;
            _relaySettingsStatusText.Foreground = color;
        }

        private void UpdateRelayModeText()
        {
            if (_relayModeText == null) return;
            string url = GetEffectiveRelayUrl();
            if (_hostedRelay != null && _hostedRelay.IsRunning)
            {
                _relayModeText.Text = "This PC hosts its own relay (see below) and uses it. The relay above is used again when you stop hosting.";
                return;
            }
            _relayModeText.Text = RelayHelper.IsBuiltInRelay(url)
                ? "Using OneLink's free relay."
                : "Using your own relay. Only PCs set to this relay (and its secret) can connect to this PC.";
        }

        private void ApplyRelaySetupCode(string code)
        {
            string url, secret, err;
            if (!RelayHelper.TryParseSetupCode(code, out url, out secret, out err))
            {
                SetRelayStatus(err, UiTheme.AccentAmberText);
                return;
            }
            _settingsRelayUrlBox.Text = url;
            _settingsRelaySecretBox.Text = secret;
            SetRelayStatus("Setup code read. Press Save & Reconnect to use this relay.", UiTheme.AccentGreenText);
        }

        private async void CheckRelay_Click(object sender, RoutedEventArgs e)
        {
            var btn = sender as Button;
            if (btn != null) btn.IsEnabled = false;
            SetRelayStatus("Checking...", UiTheme.TextMuted);
            try
            {
                string problem = await RelayHelper.CheckRelayAsync(_settingsRelayUrlBox.Text, (_settingsRelaySecretBox.Text ?? "").Trim());
                if (problem == null) SetRelayStatus("The relay works and accepts the secret.", UiTheme.AccentGreenText);
                else SetRelayStatus(problem, UiTheme.AccentAmberText);
            }
            finally
            {
                if (btn != null) btn.IsEnabled = true;
            }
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
            else _settings.RelayServerUrl = "";

            _settings.RelaySecret = (_settingsRelaySecretBox.Text ?? "").Trim();
            _settings.AutoStartInternetShare = _autoStartShareCheck.IsChecked == true;
            _settingsStore.Save(_settings);
            UpdateRelayModeText();

            if (_hostedRelay != null && _hostedRelay.IsRunning)
            {
                SetRelayStatus("Saved. This PC keeps using the relay it hosts until you stop hosting.", UiTheme.TextMuted);
                return;
            }

            if (!string.IsNullOrWhiteSpace(_settings.RelayServerUrl))
            {
                bool ok = await ReconnectHostAsync(true);
                _relaySettingsStatusText.Text = ok ? "Connected to " + RelayHelper.StripPin(_settings.RelayServerUrl) : "Saved (relay offline)";
                _relaySettingsStatusText.Foreground = ok ? UiTheme.AccentGreenText : UiTheme.AccentAmberText;
            }
            else
            {
                StopHostAutoLoop();
                CloseSessionBar();
                if (_screenHost != null) { _screenHost.Dispose(); _screenHost = null; }
                _relaySettingsStatusText.Text = "Relay URL cleared.";
                _relaySettingsStatusText.Foreground = UiTheme.TextMuted;
            }
        }

        // ---- HOST A RELAY ON THIS PC ----

        /// <summary>Settings card that installs a virtual monitor, for PCs that run without one.</summary>
        private UIElement BuildVirtualDisplayCard()
        {
            var card = UiTheme.CreateCard("Virtual Screen",
                "For a PC without a monitor: Windows draws no desktop there, so a partner sees only black. A virtual screen fixes that. " +
                "It installs the free, signed Virtual Display Driver (acts like a 1080p monitor; remove it in Device Manager > Display adapters).");
            var st = (StackPanel)card.Child;
            bool installed = VirtualDisplay.IsInstalled();
            var btn = UiTheme.CreatePrimaryButton(installed ? "Virtual Screen Installed" : "Add a Virtual Screen");
            btn.HorizontalAlignment = HorizontalAlignment.Left;
            btn.IsEnabled = !installed;
            var status = new TextBlock { FontSize = 12, Foreground = UiTheme.TextMuted, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0),
                Text = "Partners with this PC's unattended access password can also add it from their viewer (More)." };
            btn.Click += async (s, e) =>
            {
                btn.IsEnabled = false;
                status.Text = "Installing the virtual screen (Windows asks for permission)...";
                string err = await HostServiceManager.RequestVirtualDisplayAsync();
                bool ok = err == null && VirtualDisplay.IsInstalled();
                status.Text = ok ? "Virtual screen added." : (err ?? "Windows did not add the virtual screen.");
                status.Foreground = ok ? UiTheme.AccentGreenText : UiTheme.AccentAmberText;
                btn.Content = ok ? "Virtual Screen Installed" : "Add a Virtual Screen";
                btn.IsEnabled = !ok;
            };
            st.Children.Add(btn);
            st.Children.Add(status);
            return card;
        }

        private UIElement BuildHostRelayCard()
        {
            var card = UiTheme.CreateCard("Host a Relay on This PC",
                "Run your own relay right here, with no server to rent. OneLink opens Windows Firewall for it and asks your router to forward the port when it can.");
            var st = (StackPanel)card.Child;

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
            _hostRelayPortBox = UiTheme.CreateTextBox();
            _hostRelayPortBox.Text = (_settings.SelfHostPort ?? RelayHosting.DefaultPort).ToString(System.Globalization.CultureInfo.InvariantCulture);
            var pWrap = UiTheme.WrapField("Port", _hostRelayPortBox); Grid.SetColumn(pWrap, 0); grid.Children.Add(pWrap);
            _hostRelayAddressBox = UiTheme.CreateTextBox();
            _hostRelayAddressBox.Text = _settings.SelfHostAddress ?? "";
            var aWrap = UiTheme.WrapField("Internet address (optional, e.g. a dynamic DNS name; blank = automatic)", _hostRelayAddressBox);
            Grid.SetColumn(aWrap, 2); grid.Children.Add(aWrap);
            st.Children.Add(grid);

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 12, 0, 0) };
            _hostRelayBtn = UiTheme.CreatePrimaryButton("Start Hosting");
            _hostRelayBtn.Click += async (s, e) =>
            {
                if (_hostedRelay != null) await StopHostedRelayAsync();
                else await StartHostedRelayAsync(true);
            };
            actions.Children.Add(_hostRelayBtn);
            _hostRelayCopyBtn = UiTheme.CreateSecondaryButton("Copy Setup Code for Other PCs");
            _hostRelayCopyBtn.Margin = new Thickness(8, 0, 0, 0);
            _hostRelayCopyBtn.IsEnabled = false;
            _hostRelayCopyBtn.Click += (s, e) =>
            {
                if (_hostedRelayPublicUrl == null)
                {
                    MessageBox.Show("OneLink couldn't find this PC's internet address. Type it (or a dynamic DNS name) in the Internet address box, then stop and start hosting.",
                        "Internet Address Needed", MessageBoxButton.OK, MessageBoxImage.Information);
                    return;
                }
                if (SafeClipboard.TrySetText(RelayHelper.BuildSetupCode(_hostedRelayPublicUrl, _settings.SelfHostSecret), this))
                    SetStatus("Setup code copied. On the other PC: Settings > Paste Setup Code > Save & Reconnect.");
            };
            actions.Children.Add(_hostRelayCopyBtn);
            st.Children.Add(actions);

            _hostRelayStatusText = new TextBlock { FontSize = 12, Foreground = UiTheme.TextMuted, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0),
                Text = "The relay runs while OneLink is open and starts again with OneLink until you stop it." };
            st.Children.Add(_hostRelayStatusText);
            return card;
        }

        private void UpdateHostRelayUi()
        {
            if (_hostRelayBtn == null) return;
            bool running = _hostedRelay != null;
            _hostRelayBtn.Content = running ? "Stop Hosting" : "Start Hosting";
            _hostRelayBtn.IsEnabled = !_hostRelayBusy;
            _hostRelayCopyBtn.IsEnabled = running && !_hostRelayBusy;
            _hostRelayPortBox.IsEnabled = !running && !_hostRelayBusy;
            _hostRelayAddressBox.IsEnabled = !running && !_hostRelayBusy;
        }

        private void SetHostRelayStatus(string text, Brush color)
        {
            if (_hostRelayStatusText == null) return;
            _hostRelayStatusText.Text = text;
            _hostRelayStatusText.Foreground = color;
        }

        /// <summary>
        /// Starts the relay in this app: certificate, firewall rule (UAC prompt only when the user pressed the button),
        /// listening socket, router port forwarding, then moves this PC's own sharing onto it.
        /// </summary>
        private async Task StartHostedRelayAsync(bool userInitiated)
        {
            if (_hostRelayBusy || _hostedRelay != null) return;
            int port;
            string portText = _hostRelayPortBox != null ? _hostRelayPortBox.Text : (_settings.SelfHostPort ?? RelayHosting.DefaultPort).ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (!int.TryParse((portText ?? "").Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) || port < 1 || port > 65535)
            {
                if (userInitiated) MessageBox.Show("Enter a port number from 1 to 65535 (443 works best).", "Invalid Port", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            string addressText = _hostRelayAddressBox != null ? _hostRelayAddressBox.Text : _settings.SelfHostAddress;
            string address = null;
            if (!string.IsNullOrWhiteSpace(addressText))
            {
                address = RelayHosting.NormalizePublicAddress(addressText);
                if (address == null)
                {
                    if (userInitiated) MessageBox.Show("Enter just a host name or IP address, like myhome.duckdns.org, or leave it blank.", "Invalid Address", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
            }

            _hostRelayBusy = true;
            UpdateHostRelayUi();
            try
            {
                _settings.SelfHostPort = port;
                _settings.SelfHostAddress = address ?? "";
                if (string.IsNullOrEmpty(_settings.SelfHostSecret)) _settings.SelfHostSecret = RelayHosting.GenerateSecret();
                _settingsStore.Save(_settings);
                string secret = _settings.SelfHostSecret;

                SetHostRelayStatus("Starting the relay...", UiTheme.TextMuted);
                System.Security.Cryptography.X509Certificates.X509Certificate2 cert;
                try { cert = await Task.Run(() => RelayHosting.GetOrCreateCertificate()); }
                catch (Exception ex)
                {
                    SetHostRelayStatus("Could not create the relay's certificate: " + ex.Message, UiTheme.AccentAmberText);
                    return;
                }

                string exe = Process.GetCurrentProcess().MainModule.FileName;
                string firewallNote;
                if (await Task.Run(() => RelayHosting.FirewallRuleExists(port, exe)))
                {
                    firewallNote = "Windows Firewall: allowed.";
                }
                else if (userInitiated)
                {
                    SetHostRelayStatus("Allowing OneLink through Windows Firewall (Windows asks for permission)...", UiTheme.TextMuted);
                    string fwErr = await HostServiceManager.RequestRelayFirewallAsync(port);
                    firewallNote = fwErr == null ? "Windows Firewall: allowed."
                        : "Windows Firewall: not changed (" + fwErr.TrimEnd('.') + "). If Windows asks whether to allow OneLink, choose Allow.";
                }
                else
                {
                    firewallNote = "Windows Firewall has no rule for the relay yet: press Stop Hosting, then Start Hosting, to add it.";
                }

                var server = new EmbeddedRelayServer(new EmbeddedRelayOptions { Port = port, Secret = secret, Certificate = cert });
                try { server.Start(); }
                catch (System.Net.Sockets.SocketException ex)
                {
                    string why = ex.SocketErrorCode == System.Net.Sockets.SocketError.AddressAlreadyInUse
                        ? "Port " + port + " is already used by another program. Try another port, such as 29473."
                        : "Could not listen on port " + port + " (" + ex.Message + ").";
                    SetHostRelayStatus(why, UiTheme.AccentAmberText);
                    return;
                }
                _hostedRelay = server;
                _hostedRelayPin = RelayHelper.CertificatePin(cert);
                _settings.SelfHostRelay = true;
                _settingsStore.Save(_settings);
                UpdateHostRelayUi();

                SetHostRelayStatus("Relay running. Setting up router port forwarding...", UiTheme.TextMuted);
                RelayHosting.PortForwardResult fwd = await Task.Run(() => RelayHosting.TryForwardPort(port));
                string publicIp = fwd.PublicAddress;
                if (address == null && publicIp == null) publicIp = await Task.Run(() => RelayHosting.LookUpPublicIPv4());
                string shownAddress = address ?? publicIp;
                // Other PCs use the router's port, which differs from the relay's when the router wouldn't forward that one.
                int publicPort = fwd.Forwarded ? fwd.ExternalPort : port;
                // The router may have refused our own port because a manual forward (or DMZ) already holds it. Check
                // through the public address which port really reaches this relay, so a manual forward wins and a
                // UPnP forward that the router swallows is never put in the setup code.
                string probeHost = address ?? publicIp;
                bool reachedOwnPort = false;
                if (probeHost != null && fwd.Forwarded && fwd.ExternalPort != port)
                {
                    string pin = _hostedRelayPin;
                    int alt = fwd.ExternalPort;
                    bool ownWorks = await Task.Run(() => RelayHosting.ProbeRelayHealth(probeHost, port, pin, 5000));
                    if (ownWorks)
                    {
                        await Task.Run(() => RelayHosting.TryRemovePortForward(alt));
                        fwd.ExternalPort = port;
                        publicPort = port;
                        reachedOwnPort = true;
                    }
                }
                _hostedRelayExternalPort = fwd.Forwarded ? fwd.ExternalPort : 0;
                _hostedRelayPublicUrl = shownAddress != null ? RelayHosting.BuildRelayUrl(shownAddress, publicPort, _hostedRelayPin) : null;

                string lan = RelayHosting.GetLanIPv4() ?? "this PC";
                string routerNote = fwd.Forwarded
                    ? (reachedOwnPort ? "Router: port " + port + " reaches this relay (forwarded in your router's settings)."
                       : publicPort == port ? "Router: port " + port + " forwarded automatically."
                                          : "Router: port " + port + " is taken on your router, so it forwards port " + publicPort + " to this relay instead.") +
                      (fwd.Problem != null ? " " + fwd.Problem : "")
                    : "Router: " + (fwd.Problem ?? "automatic port forwarding didn't work.") + " In your router's settings, forward TCP port " + port + " to " + lan + ".";
                string addrNote = _hostedRelayPublicUrl != null
                    ? "Other PCs reach it at " + RelayHelper.StripPin(_hostedRelayPublicUrl).Replace("/ws", "") + ". Press Copy Setup Code and send it to them."
                    : "OneLink couldn't find this PC's internet address. Type it in the Internet address box.";
                bool allGood = fwd.Forwarded && fwd.Problem == null && _hostedRelayPublicUrl != null && firewallNote == "Windows Firewall: allowed.";
                SetHostRelayStatus("Relay running on port " + port + ".\n" + firewallNote + "\n" + routerNote + "\n" + addrNote,
                    allGood ? UiTheme.AccentGreenText : UiTheme.AccentAmberText);

                UpdateRelayModeText();
                await ReconnectHostAsync(false);
            }
            finally
            {
                _hostRelayBusy = false;
                UpdateHostRelayUi();
            }
        }

        private async Task StopHostedRelayAsync()
        {
            if (_hostRelayBusy || _hostedRelay == null) return;
            _hostRelayBusy = true;
            UpdateHostRelayUi();
            try
            {
                int forwarded = _hostedRelayExternalPort;
                _hostedRelay.Dispose();
                _hostedRelay = null;
                _hostedRelayPublicUrl = null;
                _settings.SelfHostRelay = false;
                _settingsStore.Save(_settings);
                SetHostRelayStatus("Relay stopped. This PC uses the relay above again.", UiTheme.TextMuted);
                UpdateRelayModeText();
                if (forwarded > 0) await Task.Run(() => RelayHosting.TryRemovePortForward(forwarded));
                _hostedRelayExternalPort = 0;
                await ReconnectHostAsync(false);
            }
            finally
            {
                _hostRelayBusy = false;
                UpdateHostRelayUi();
            }
        }

        /// <summary>Drops this PC's current relay connection and connects again to the effective relay.</summary>
        private async Task<bool> ReconnectHostAsync(bool userInitiated)
        {
            bool wasSharing = _screenHost != null && _screenHost.IsRunning;
            StopHostAutoLoop();
            CloseSessionBar();
            if (_screenHost != null) { _screenHost.Dispose(); _screenHost = null; }
            if (string.IsNullOrWhiteSpace(GetEffectiveRelayUrl())) return false;
            bool autoShare = !_settings.AutoStartInternetShare.HasValue || _settings.AutoStartInternetShare.Value;
            if (userInitiated)
            {
                bool ok = await TryStartScreenHostAsync(true);
                if (ok && autoShare) StartHostAutoLoop();
                return ok;
            }
            // The auto loop connects now and keeps retrying, so sharing survives a relay that is still starting.
            if (wasSharing || autoShare) StartHostAutoLoop();
            return true;
        }

        private async Task StartupWithHostedRelayAsync()
        {
            await StartHostedRelayAsync(false);
            if (_hostedRelay != null) return; // StartHostedRelayAsync reconnected sharing to it
            bool autoShare = !_settings.AutoStartInternetShare.HasValue || _settings.AutoStartInternetShare.Value;
            if (autoShare && !string.IsNullOrWhiteSpace(GetEffectiveRelayUrl())) StartHostAutoLoop();
        }

        private void LaunchQuickAssist()
        {
            try { Process.Start(new ProcessStartInfo("ms-quick-assist:") { UseShellExecute = true }); }
            catch (Exception ex) { MessageBox.Show("Could not open Windows Quick Assist (" + ex.Message + "). Press Ctrl + Win + Q anytime.", "Quick Assist", MessageBoxButton.OK, MessageBoxImage.Information); }
        }

        // ---- SAVED RDP PROFILES HANDLERS ----
        private void BindProfileList(int selectIndex)
        {
            _profileList.Items.Clear();
            foreach (ConnectionProfile p in _profiles) _profileList.Items.Add(new ListBoxItem { Content = p.ToString() });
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
            if (idx >= 0 && idx < _profiles.Count) LoadProfileIntoForm(_profiles[idx]);
        }

        private void LoadProfileIntoForm(ConnectionProfile p)
        {
            _isLoadingForm = true;
            _current = p;
            _nameBox.Text = p.Name ?? ""; _hostBox.Text = p.Host ?? ""; _portBox.Text = p.Port.ToString(); _usernameBox.Text = p.Username ?? "";
            _adminCheck.IsChecked = p.AdminSession; _nlaCheck.IsChecked = p.RequireNla;
            _certCombo.SelectedIndex = (p.CertVerification == CertVerificationMode.Warn) ? 1 : 0;
            _displayCombo.SelectedIndex = (int)p.Display;
            _clipboardCheck.IsChecked = p.AllowClipboard; _drivesCheck.IsChecked = p.AllowLocalDrives;
            _gatewayCheck.IsChecked = p.UseRdGateway; _gatewayHostBox.Text = p.GatewayHost ?? ""; _gatewayHostBox.IsEnabled = p.UseRdGateway;
            _notesBox.Text = p.Notes ?? ""; _passwordBox.Clear();
            _isLoadingForm = false;
            OnTargetFieldsChanged();
            RefreshVaultStatus();
        }

        private bool ApplyFormToCurrentProfile(out string error)
        {
            error = null;
            if (_current == null) { error = "No profile selected."; return false; }
            int port;
            if (!int.TryParse(_portBox.Text.Trim(), out port)) { error = "Port must be 1-65535."; return false; }
            _current.Name = _nameBox.Text.Trim(); _current.Host = _hostBox.Text.Trim(); _current.Port = port; _current.Username = _usernameBox.Text.Trim();
            _current.AdminSession = _adminCheck.IsChecked == true; _current.RequireNla = _nlaCheck.IsChecked == true;
            _current.CertVerification = (_certCombo.SelectedIndex == 1) ? CertVerificationMode.Warn : CertVerificationMode.Strict;
            _current.Display = (DisplayMode)Math.Max(0, _displayCombo.SelectedIndex);
            _current.AllowClipboard = _clipboardCheck.IsChecked == true; _current.AllowLocalDrives = _drivesCheck.IsChecked == true;
            _current.UseRdGateway = _gatewayCheck.IsChecked == true; _current.GatewayHost = _gatewayHostBox.Text.Trim(); _current.Notes = _notesBox.Text ?? "";
            error = SecurityGuard.ValidateProfile(_current);
            return error == null;
        }

        private void OnTargetFieldsChanged()
        {
            if (_isLoadingForm) return;
            var assessment = SecurityGuard.AssessTarget(_hostBox.Text, _gatewayCheck.IsChecked == true, _gatewayHostBox.Text);
            _riskTitle.Text = assessment.Title; _riskDetail.Text = assessment.Detail;
            bool ok = assessment.Level == AddressRiskLevel.PrivateOrVpn || assessment.Level == AddressRiskLevel.TailscaleCgnat || assessment.Level == AddressRiskLevel.PublicIpWithGateway;
            bool bad = assessment.Level == AddressRiskLevel.PublicIpDirect || assessment.Level == AddressRiskLevel.Invalid;
            _riskBanner.Background = ok ? UiTheme.BgGreenTint : (bad ? UiTheme.BgRedTint : UiTheme.BgCard);
            _riskBanner.BorderBrush = ok ? UiTheme.AccentGreen : (bad ? UiTheme.AccentRed : UiTheme.BorderSubtle);
            _riskTitle.Foreground = ok ? UiTheme.AccentGreenText : (bad ? UiTheme.AccentRedText : UiTheme.TextPrimary);
            _riskDetail.Foreground = UiTheme.TextSecondary;
            RefreshVaultStatus();
        }

        private void RefreshVaultStatus()
        {
            string host = _hostBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(host)) { _vaultStatusText.Text = "Enter a host above to check Windows Credential Manager."; _vaultStatusText.Foreground = UiTheme.TextMuted; return; }
            string savedUser;
            if (CredentialVault.HasSavedCredential(host, out savedUser)) { _vaultStatusText.Text = "✓ Saved in Windows Vault for '" + savedUser + "'."; _vaultStatusText.Foreground = UiTheme.AccentGreenText; }
            else { _vaultStatusText.Text = "No saved credential yet for TERMSRV/" + host; _vaultStatusText.Foreground = UiTheme.TextMuted; }
        }

        private void AddProfile_Click(object sender, RoutedEventArgs e) { _profiles.Add(new ConnectionProfile { Name = "Work PC " + (_profiles.Count + 1) }); _store.Save(_profiles); BindProfileList(_profiles.Count - 1); }
        private void DeleteProfile_Click(object sender, RoutedEventArgs e) { if (_current == null || _profiles.Count <= 1) return; int idx = _profileList.SelectedIndex; _profiles.Remove(_current); _store.Save(_profiles); BindProfileList(Math.Max(0, idx - 1)); }
        private void SaveProfile_Click(object sender, RoutedEventArgs e) { string err; if (!ApplyFormToCurrentProfile(out err)) { MessageBox.Show(err, "Validation Error", MessageBoxButton.OK, MessageBoxImage.Warning); return; } int idx = _profileList.SelectedIndex; _store.Save(_profiles); BindProfileList(idx); SetStatus("Saved RDP profile."); }
        private void SaveToVault_Click(object sender, RoutedEventArgs e) { try { CredentialVault.SaveCredential(_hostBox.Text.Trim(), _usernameBox.Text.Trim(), _passwordBox.Password); _passwordBox.Clear(); RefreshVaultStatus(); SetStatus("Saved to Windows Credential Manager."); } catch (Exception ex) { MessageBox.Show(ex.Message, "Vault Error", MessageBoxButton.OK, MessageBoxImage.Warning); } }
        private void ClearFromVault_Click(object sender, RoutedEventArgs e) { CredentialVault.DeleteCredential(_hostBox.Text.Trim()); RefreshVaultStatus(); SetStatus("Removed from Windows Credential Manager."); }

        private async void TestConnection_Click(object sender, RoutedEventArgs e)
        {
            string err; if (!ApplyFormToCurrentProfile(out err)) { MessageBox.Show(err, "Validation Error", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
            _testBtn.IsEnabled = false;
            try
            {
                ReachabilityResult res = await SecurityGuard.TestReachabilityAsync(_current, 4000);
                MessageBox.Show(res.Reachable ? string.Format("Reachable ({0} ms)", res.ElapsedMs) : res.ErrorMessage, "Connection Test", MessageBoxButton.OK, res.Reachable ? MessageBoxImage.Information : MessageBoxImage.Warning);
            }
            finally { _testBtn.IsEnabled = true; }
        }

        private void Connect_Click(object sender, RoutedEventArgs e)
        {
            string err; if (!ApplyFormToCurrentProfile(out err)) { MessageBox.Show(err, "Cannot Connect", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
            try { RdpConfigBuilder.LaunchMstsc(_current, false); SetStatus("Launched Windows Remote Desktop."); }
            catch (Exception ex) { MessageBox.Show(ex.Message, "Launch Error", MessageBoxButton.OK, MessageBoxImage.Error); }
        }

        // ---- UPDATES ----
        private string GetEffectiveUpdateFeedUrl()
        {
            if (_settings != null && !string.IsNullOrWhiteSpace(_settings.UpdateFeedUrl))
                return _settings.UpdateFeedUrl.Trim();
            return (AppVersion.DefaultUpdateFeedUrl ?? "").Trim();
        }

        private void SaveAndCheckUpdates_Click(object sender, RoutedEventArgs e)
        {
            string url = (_updateFeedBox.Text ?? "").Trim();
            if (!string.IsNullOrEmpty(url) && !UpdateChecker.IsValidHttpsUrl(url)) { MessageBox.Show("Must be a valid https:// URL.", "Invalid URL", MessageBoxButton.OK, MessageBoxImage.Warning); return; }
            _settings.UpdateFeedUrl = url; _settings.AutoCheckUpdates = _autoUpdateCheck.IsChecked == true; _settingsStore.Save(_settings);
            if (!string.IsNullOrEmpty(url)) CheckForUpdatesAsync(true);
        }

        private async void CheckForUpdatesAsync(bool userInitiated)
        {
            try
            {
                string feedUrl = GetEffectiveUpdateFeedUrl();
                if (string.IsNullOrWhiteSpace(feedUrl)) return;
                if (userInitiated) SetStatus("Checking for updates...");
                UpdateCheckResult res = await UpdateChecker.CheckForUpdateAsync(feedUrl, AppVersion.Current);
                await Dispatcher.InvokeAsync(() => HandleUpdateCheckResult(res, userInitiated));
            }
            catch (Exception ex)
            {
                if (userInitiated)
                {
                    var op = Dispatcher.BeginInvoke(new Action(() => MessageBox.Show("Update check failed:\n\n" + ex.Message, "Updates", MessageBoxButton.OK, MessageBoxImage.Warning)));
                    if (op == null) return;
                }
            }
        }

        private void HandleUpdateCheckResult(UpdateCheckResult res, bool userInitiated)
        {
            if (res == null || !res.Success)
            {
                if (userInitiated) MessageBox.Show("Update check failed:\n\n" + (res != null ? res.ErrorMessage : "Unknown"), "Updates", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            if (!res.UpdateAvailable)
            {
                _updateStatusText.Text = "✓ Up to date (v" + AppVersion.Current + ").";
                _updateStatusText.Foreground = UiTheme.AccentGreenText;
                if (userInitiated) MessageBox.Show("You are already on the latest version (v" + AppVersion.Current + ").", "Up to Date", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            _pendingUpdate = res;
            _updateBannerText.Text = string.Format("New version v{0} is available (you have v{1}).", res.LatestVersion, AppVersion.Current);
            _updateBanner.Visibility = Visibility.Visible;
            var ans = MessageBox.Show(string.Format("A new version (v{0}) is available!\n\nUpdate now?", res.LatestVersion), "Update Available", MessageBoxButton.YesNo, MessageBoxImage.Information);
            if (ans == MessageBoxResult.Yes) TriggerPendingUpdateAsync();
        }

        private async void TriggerPendingUpdateAsync()
        {
            if (_pendingUpdate == null || string.IsNullOrWhiteSpace(_pendingUpdate.DownloadUrl)) return;
            _updateNowBtn.IsEnabled = false; _updateNowBtn.Content = "Downloading...";
            try
            {
                string path = await UpdateChecker.DownloadAndVerifyAsync(_pendingUpdate);
                UpdateChecker.ApplyUpdateAndRestart(path);
                Application.Current.Shutdown();
            }
            catch (Exception ex)
            {
                _updateNowBtn.IsEnabled = true; _updateNowBtn.Content = "Update Now";
                MessageBox.Show("Update failed:\n\n" + ex.Message, "Update Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void SetStatus(string text) { _statusBarText.Text = text; }
    }
}
