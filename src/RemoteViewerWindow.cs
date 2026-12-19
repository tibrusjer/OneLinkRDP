using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace SecureRdpManager
{
    /// <summary>
    /// Built-in TeamViewer-style interactive remote desktop viewer window.
    /// Connects 100% over encrypted WSS (relay.limadd.com) with AES-256 + HMAC-SHA256 E2E encryption —
    /// zero mstsc.exe, zero 127.x, zero 192.168.
    /// </summary>
    public sealed class RemoteViewerWindow : Window
    {
        private readonly string _primaryRelayUrl;
        private readonly string _fallbackRelayUrl;
        private readonly string _relaySecret;
        private readonly string _fallbackRelaySecret;
        private readonly string _partnerId;
        private readonly string _roomToken;
        private readonly string _viewerName;
        private RemoteHandshake _handshake;
        // Kept so the viewer can log in again by itself after restarting the remote PC.
        private readonly string _credential;
        private volatile bool _restartRequested;
        private DateTime _reconnectDeadlineUtc;
        private volatile bool _windowClosed;
        private volatile E2ESessionCipher _session;

        private ClientWebSocket _ws;
        private CancellationTokenSource _cts;
        private readonly SemaphoreSlim _sendLock = new SemaphoreSlim(1, 1);

        private Border _statusPill;
        private TextBlock _statusText;
        private TextBlock _statsText;
        private ComboBox _qualityCombo;
        private Image _screenImage;
        private Grid _screenSurface;
        private System.Windows.Shapes.Path _cursorShape;
        private TranslateTransform _cursorOffset;
        private WriteableBitmap _canvasBitmap;
        private ComboBox _monitorCombo;
        private bool _suppressMonitorEvent;
        private bool _awaitingKeyframe;
        private Border _overlayPanel;
        private TextBlock _overlayTitle;
        private TextBlock _overlaySub;
        private Button _clipboardBtn;
        private Button _chatBtn;
        private volatile bool _viewOnly;
        private bool _drawMode;
        private bool _drawing;
        private long _lastDrawFlush;
        private readonly List<ushort> _pendingDraw = new List<ushort>();
        private MenuItem _drawItem;
        private ShellWindow _shellWindow;
        private bool _privacyOn;
        private ChatPanel _chatPanel;
        private int _unreadChats;
        private Border _transferBar;
        private TextBlock _transferText;
        private volatile SessionRecordingWriter _recorder;
        private DispatcherTimer _recTimer;
        private TextBlock _recIndicator;
        private MenuItem _recItem;
        private string _remoteName;
        private string _lastRecordingPath;

        private volatile bool _authenticated;
        private readonly FileTransferManager _transfers;
        private ClipboardWatcher _clipboard;

        private bool _isFullscreen;
        private WindowState _prevWindowState;
        private ResizeMode _prevResizeMode;
        private long _lastMoveTicks;
        private int _framesInWindow;
        private long _bytesInWindow;
        private DateTime _statsWindowStart = DateTime.UtcNow;

        /// <summary>The partner PC accepted us. Argument: its computer name. Raised on the UI thread.</summary>
        public event Action<string> Authenticated;
        /// <summary>The host's MAC addresses (for Wake-on-LAN), raised on the UI thread.</summary>
        public event Action<List<string>> MacAddressesReceived;

        public RemoteViewerWindow(string primaryRelayUrl, string fallbackRelayUrl, string relaySecret, string partnerId, string sessionPin, string viewerName, string fallbackRelaySecret = null)
        {
            _primaryRelayUrl = primaryRelayUrl;
            _fallbackRelayUrl = fallbackRelayUrl;
            _relaySecret = (relaySecret ?? "").Trim();
            _fallbackRelaySecret = fallbackRelaySecret == null ? _relaySecret : fallbackRelaySecret.Trim();
            _partnerId = RemoteProtocol.FormatPartnerId(partnerId);
            _roomToken = RemoteProtocol.DeriveRelayRoomToken(partnerId);
            _viewerName = string.IsNullOrWhiteSpace(viewerName) ? Environment.MachineName : viewerName.Trim();
            _handshake = RemoteHandshake.ForViewer(partnerId, sessionPin);
            _credential = sessionPin;
            _transfers = new FileTransferManager(FileTransferManager.DefaultReceiveFolder(), SendEncryptedOrThrowAsync);
            _transfers.Progress += OnTransferProgress;

            Title = AppVersion.ProductName + " — Connecting to " + _partnerId;
            Width = 1180;
            Height = 760;
            MinWidth = 760;
            MinHeight = 500;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = UiTheme.Brush("#05080F");
            Foreground = UiTheme.TextPrimary;
            FontFamily = new FontFamily("Segoe UI");

            BuildUi();

            // Shared clipboard (viewer side): text copied on this PC goes to the partner PC and back.
            _clipboard = new ClipboardWatcher(this);
            _clipboard.TextCopied += text =>
            {
                if (!_authenticated) return;
                byte[] payload = TransferCodec.EncodeClipboardText(text);
                if (payload.Length <= TransferCodec.MaxClipboardBytes)
                    SendPacketFireAndForget(RemotePacketType.ClipboardText, payload);
            };

            AllowDrop = true;
            DragOver += OnViewerDragOver;
            Drop += OnViewerDrop;

            Loaded += (s, e) => StartSessionAsync();
            Closed += (s, e) => CleanupSession();
            PreviewKeyDown += OnViewerKeyDown;
            PreviewKeyUp += OnViewerKeyUp;
        }

        private void BuildUi()
        {
            var root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Toolbar
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // Screen canvas
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // File transfer status

            // Slim Dark Toolbar
            var bar = new Border
            {
                Background = UiTheme.BgHeader,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(14, 7, 14, 7)
            };
            var dock = new DockPanel();

            var rightBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _qualityCombo = UiTheme.CreateComboBox(new[] { "Smooth (720p)", "Balanced", "HD (Original)" });
            _qualityCombo.SelectedIndex = 1;
            _qualityCombo.Padding = new Thickness(8, 4, 8, 4);
            _qualityCombo.Margin = new Thickness(0, 0, 8, 0);
            _qualityCombo.SelectionChanged += (s, e) =>
            {
                byte cmd = _qualityCombo.SelectedIndex == 0 ? RemoteControlCommand.QualitySmooth :
                           (_qualityCombo.SelectedIndex == 2 ? RemoteControlCommand.QualityHD : RemoteControlCommand.QualityBalanced);
                SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { cmd });
            };

            // Only shown when the partner PC reports more than one monitor
            _monitorCombo = UiTheme.CreateComboBox(new string[0]);
            _monitorCombo.Padding = new Thickness(8, 4, 8, 4);
            _monitorCombo.Margin = new Thickness(0, 0, 8, 0);
            _monitorCombo.Visibility = Visibility.Collapsed;
            _monitorCombo.SelectionChanged += (s, e) =>
            {
                if (_suppressMonitorEvent || _monitorCombo.SelectedIndex < 0) return;
                SendPacketFireAndForget(RemotePacketType.ControlCommand,
                    new byte[] { RemoteControlCommand.SelectMonitor, (byte)_monitorCombo.SelectedIndex });
            };
            rightBtns.Children.Add(_monitorCombo);
            rightBtns.Children.Add(_qualityCombo);

            _clipboardBtn = UiTheme.CreateSecondaryButton("Clipboard: On");
            _clipboardBtn.Padding = new Thickness(10, 5, 10, 5);
            _clipboardBtn.FontSize = 12;
            _clipboardBtn.Margin = new Thickness(0, 0, 6, 0);
            _clipboardBtn.ToolTip = "Share copied text between this PC and the partner PC";
            _clipboardBtn.Click += (s, e) =>
            {
                if (_clipboard == null) return;
                _clipboard.Enabled = !_clipboard.Enabled;
                _clipboardBtn.Content = _clipboard.Enabled ? "Clipboard: On" : "Clipboard: Off";
            };
            rightBtns.Children.Add(_clipboardBtn);

            var sendFilesBtn = UiTheme.CreateSecondaryButton("Send Files");
            sendFilesBtn.Padding = new Thickness(10, 5, 10, 5);
            sendFilesBtn.FontSize = 12;
            sendFilesBtn.Margin = new Thickness(0, 0, 6, 0);
            sendFilesBtn.ToolTip = "Send files to the partner PC (or drag files onto this window)";
            sendFilesBtn.Click += (s, e) => PickAndSendFiles();
            rightBtns.Children.Add(sendFilesBtn);

            _chatBtn = UiTheme.CreateSecondaryButton("Chat");
            _chatBtn.Padding = new Thickness(10, 5, 10, 5);
            _chatBtn.FontSize = 12;
            _chatBtn.Margin = new Thickness(0, 0, 6, 0);
            _chatBtn.ToolTip = "Chat with the person at the partner PC";
            _chatBtn.Click += (s, e) => ToggleChat(_chatPanel.Visibility != Visibility.Visible);
            rightBtns.Children.Add(_chatBtn);

            // Less common actions live in a "More" menu to keep the toolbar short
            bool unattendedSession = RemoteProtocol.ClassifyCredential(_credential) == CredentialKind.UnattendedPassword;
            var moreMenu = new ContextMenu();

            var viewOnlyItem = new MenuItem { Header = "View only (send no mouse or keyboard)", IsCheckable = true };
            viewOnlyItem.Click += (s, e) => { _viewOnly = viewOnlyItem.IsChecked; };
            moreMenu.Items.Add(viewOnlyItem);

            var winKeyItem = new MenuItem { Header = "Press the Windows key" };
            winKeyItem.Click += (s, e) => SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.WinKey });
            moreMenu.Items.Add(winKeyItem);

            _drawItem = new MenuItem { Header = "Draw on the partner's screen", IsCheckable = true };
            _drawItem.Click += (s, e) => SetDrawMode(_drawItem.IsChecked);
            moreMenu.Items.Add(_drawItem);
            var clearDrawItem = new MenuItem { Header = "Clear drawings" };
            clearDrawItem.Click += (s, e) => SendDrawing(AnnotationOp.Clear, null);
            moreMenu.Items.Add(clearDrawItem);

            var shellItem = new MenuItem
            {
                Header = unattendedSession ? "Command prompt on the partner PC..." : "Command prompt (needs the unattended password)",
                IsEnabled = unattendedSession
            };
            shellItem.Click += (s, e) => OpenRemoteShell();
            moreMenu.Items.Add(shellItem);

            var infoItem = new MenuItem { Header = "System info of the partner PC..." };
            infoItem.Click += (s, e) =>
            {
                if (!_authenticated) return;
                SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RequestSystemInfo });
            };
            moreMenu.Items.Add(infoItem);

            _recItem = new MenuItem { Header = "Record this session", IsCheckable = true };
            _recItem.Click += (s, e) => { if (_recItem.IsChecked) StartRecording(); else StopRecording(null); };
            moreMenu.Items.Add(_recItem);
            var playItem = new MenuItem { Header = "Open a recording..." };
            playItem.Click += (s, e) => MainWindow.PickAndPlayRecording(this);
            moreMenu.Items.Add(playItem);

            moreMenu.Items.Add(new Separator());

            var privacyItem = new MenuItem
            {
                Header = unattendedSession ? "Privacy mode (black out the partner's screen)" : "Privacy mode (needs the unattended password)",
                IsCheckable = true,
                IsEnabled = unattendedSession
            };
            privacyItem.Click += (s, e) =>
            {
                _privacyOn = privacyItem.IsChecked;
                SendPacketFireAndForget(RemotePacketType.ControlCommand,
                    new byte[] { _privacyOn ? RemoteControlCommand.PrivacyOn : RemoteControlCommand.PrivacyOff });
            };
            moreMenu.Items.Add(privacyItem);

            var restartItem = new MenuItem
            {
                Header = unattendedSession ? "Restart the partner PC and reconnect" : "Restart the partner PC (needs the unattended password)",
                IsEnabled = unattendedSession
            };
            restartItem.Click += (s, e) => RequestRemoteRestart();
            moreMenu.Items.Add(restartItem);

            var moreBtn = UiTheme.CreateSecondaryButton("More ▾");
            moreBtn.Padding = new Thickness(10, 5, 10, 5);
            moreBtn.FontSize = 12;
            moreBtn.Margin = new Thickness(0, 0, 6, 0);
            moreBtn.ContextMenu = moreMenu;
            moreBtn.Click += (s, e) => { moreMenu.PlacementTarget = moreBtn; moreMenu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom; moreMenu.IsOpen = true; };
            rightBtns.Children.Add(moreBtn);

            var casBtn = UiTheme.CreateSecondaryButton("Ctrl+Alt+Del");
            casBtn.Padding = new Thickness(10, 5, 10, 5);
            casBtn.FontSize = 12;
            casBtn.Margin = new Thickness(0, 0, 6, 0);
            casBtn.ToolTip = "Send Ctrl+Alt+Del (works when the partner turned on admin prompt & lock screen control)";
            casBtn.Click += (s, e) => SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.SecureAttention });
            rightBtns.Children.Add(casBtn);

            var fsBtn = UiTheme.CreateSecondaryButton("Fullscreen (F11)");
            fsBtn.Padding = new Thickness(10, 5, 10, 5);
            fsBtn.FontSize = 12;
            fsBtn.Margin = new Thickness(0, 0, 8, 0);
            fsBtn.Click += (s, e) => ToggleFullscreen();
            rightBtns.Children.Add(fsBtn);

            var discBtn = UiTheme.CreateDangerButton("Disconnect");
            discBtn.Padding = new Thickness(12, 5, 12, 5);
            discBtn.FontSize = 12;
            discBtn.Click += (s, e) => Close();
            rightBtns.Children.Add(discBtn);

            DockPanel.SetDock(rightBtns, Dock.Right);
            dock.Children.Add(rightBtns);

            var leftInfo = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _statusPill = UiTheme.CreateStatusPill(out _statusText);
            _statusPill.Background = UiTheme.BgAmberTint;
            _statusPill.BorderBrush = UiTheme.AccentAmber;
            _statusText.Foreground = UiTheme.AccentAmberText;
            _statusText.Text = "● Connecting...";
            leftInfo.Children.Add(_statusPill);

            _statsText = new TextBlock
            {
                Text = "ID: " + _partnerId + "  •  E2E AES-256",
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0)
            };
            leftInfo.Children.Add(_statsText);
            _recIndicator = new TextBlock
            {
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.AccentRedText,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0),
                Visibility = Visibility.Collapsed,
                ToolTip = "This session is being recorded on this PC. More \u25BE \u2192 Stop recording."
            };
            leftInfo.Children.Add(_recIndicator);
            dock.Children.Add(leftInfo);
            bar.Child = dock;
            Grid.SetRow(bar, 0);
            root.Children.Add(bar);

            // Screen Canvas + Loading Overlay
            var canvasGrid = new Grid { Background = UiTheme.Brush("#05080F"), Focusable = true };
            _screenImage = new Image
            {
                Stretch = Stretch.Fill,
                Cursor = Cursors.Arrow,
                Focusable = true
            };
            // Clicking the remote screen takes the keyboard back from the chat box
            _screenImage.PreviewMouseDown += (s, e) => { if (!_screenImage.IsKeyboardFocused) Keyboard.Focus(_screenImage); };
            RenderOptions.SetBitmapScalingMode(_screenImage, BitmapScalingMode.HighQuality);

            _screenImage.MouseMove += OnImageMouseMove;
            _screenImage.MouseDown += OnImageMouseDown;
            _screenImage.MouseUp += OnImageMouseUp;
            _screenImage.MouseWheel += OnImageMouseWheel;

            // Remote pointer is drawn by the viewer so pointer moves never cost a screen region
            _cursorOffset = new TranslateTransform();
            _cursorShape = new System.Windows.Shapes.Path
            {
                Data = Geometry.Parse("M0,0 L0,18 L5,14 L12,14 Z"),
                Fill = Brushes.White,
                Stroke = Brushes.Black,
                StrokeThickness = 1.5,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Top,
                IsHitTestVisible = false,
                RenderTransform = _cursorOffset,
                Visibility = Visibility.Collapsed
            };

            // Fixed-size surface (remote canvas pixels) scaled to the window by the Viewbox
            _screenSurface = new Grid { Width = 1, Height = 1, ClipToBounds = true };
            _screenSurface.Children.Add(_screenImage);
            _screenSurface.Children.Add(_cursorShape);
            var viewbox = new Viewbox
            {
                Stretch = Stretch.Uniform,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Child = _screenSurface
            };
            canvasGrid.Children.Add(viewbox);

            _overlayPanel = new Border
            {
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(28, 22, 28, 22),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                MaxWidth = 480
            };
            var ovStack = new StackPanel();
            _overlayTitle = new TextBlock
            {
                Text = "Connecting to " + _partnerId + "...",
                FontSize = 16,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextPrimary,
                HorizontalAlignment = HorizontalAlignment.Center
            };
            _overlaySub = new TextBlock
            {
                Text = "Establishing end-to-end encrypted internet session via relay...",
                FontSize = 12.5,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                TextAlignment = TextAlignment.Center,
                Margin = new Thickness(0, 8, 0, 0)
            };
            ovStack.Children.Add(_overlayTitle);
            ovStack.Children.Add(_overlaySub);
            _overlayPanel.Child = ovStack;
            canvasGrid.Children.Add(_overlayPanel);

            // Screen on the left, chat (hidden until opened or a message arrives) on the right
            var middle = new Grid();
            middle.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            middle.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            middle.Children.Add(canvasGrid);
            _chatPanel = new ChatPanel("Chat with " + _partnerId) { Width = 300, Visibility = Visibility.Collapsed };
            _chatPanel.SendRequested += text =>
            {
                if (!_authenticated) { _chatPanel.AddNotice("Not connected."); return; }
                SendPacketFireAndForget(RemotePacketType.ChatMessage, ChatCodec.Encode(text));
                _chatPanel.AddMessage(true, null, ChatCodec.Clean(text));
            };
            Grid.SetColumn(_chatPanel, 1);
            middle.Children.Add(_chatPanel);
            Grid.SetRow(middle, 1);
            root.Children.Add(middle);

            _transferBar = new Border
            {
                Background = UiTheme.BgHeader,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(14, 5, 14, 5),
                Visibility = Visibility.Collapsed,
                Cursor = Cursors.Hand,
                ToolTip = "Open the folder with received files"
            };
            _transferText = new TextBlock { FontSize = 12, Foreground = UiTheme.TextMuted };
            _transferBar.Child = _transferText;
            _transferBar.MouseLeftButtonUp += (s, e) =>
            {
                if (_lastRecordingPath != null && _transferText.Text.StartsWith("Recording", StringComparison.Ordinal))
                    MainWindow.OpenFolder(Path.GetDirectoryName(_lastRecordingPath));
                else
                    MainWindow.OpenFolder(_transfers.ReceiveFolder);
            };
            Grid.SetRow(_transferBar, 2);
            root.Children.Add(_transferBar);

            Content = root;
        }

        private void ToggleChat(bool show)
        {
            _chatPanel.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
            if (show)
            {
                _unreadChats = 0;
                _chatBtn.Content = "Chat";
                _chatPanel.FocusInput();
            }
            else
            {
                Focus(); // keys go to the remote PC again
            }
        }

        private void OnChatReceived(string text)
        {
            _chatPanel.AddMessage(false, "Partner", text);
            if (_chatPanel.Visibility != Visibility.Visible)
            {
                // Open it so the message is seen, but don't steal the keyboard from the remote session
                _chatPanel.Visibility = Visibility.Visible;
            }
            if (!_chatPanel.IsKeyboardFocusWithin)
            {
                _unreadChats++;
                _chatBtn.Content = "Chat (" + _unreadChats + ")";
            }
        }

        private async void StartSessionAsync()
        {
            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;

            try
            {
                string connectedRelay = await ConnectWithFallbackAsync(token);
                string relayHost = "";
                try { relayHost = new Uri(connectedRelay).Host; } catch { relayHost = connectedRelay; }

                UpdateOverlay("Checking the PIN...", "Verifying the PIN securely over " + relayHost + ". If the partner PC asks for permission, someone there has to allow it.");

                // Start the SPAKE2 PIN-authenticated key exchange; AuthHello follows once keys are confirmed.
                await SendRawAsync(_handshake.CreateViewerShare(), token);

                // Enter receive loop
                await ReceiveLoopAsync(relayHost, token);
            }
            catch (TaskCanceledException) { }
            catch (Exception ex)
            {
                if (!(_restartRequested && !_windowClosed && DateTime.UtcNow < _reconnectDeadlineUtc))
                {
                    _restartRequested = false;
                    var op = Dispatcher.BeginInvoke(new Action(() =>
                    {
                        SetStatusPill("● Disconnected", false);
                        UpdateOverlay("Connection Closed", ex.Message);
                    }));
                    if (op == null) return;
                }
            }
            finally
            {
                _authenticated = false;
                _transfers.CancelAll("Session ended.");
            }

            if (_restartRequested && !_windowClosed)
            {
                if (DateTime.UtcNow >= _reconnectDeadlineUtc)
                {
                    _restartRequested = false;
                    SetStatusPill("● Disconnected", false);
                    UpdateOverlay("Remote PC didn't come back", "It hasn't reconnected within " + (int)ReconnectWindow.TotalMinutes +
                        " minutes. Close this window and connect again later.");
                    return;
                }
                SetStatusPill("● Reconnecting...", false);
                UpdateOverlay("Waiting for the remote PC to restart", "Reconnecting automatically. This usually takes 1-3 minutes.");
                ResetForReconnect();
                try { await Task.Delay(10000); } catch { }
                if (!_windowClosed) StartSessionAsync();
            }
        }

        private static readonly TimeSpan ReconnectWindow = TimeSpan.FromMinutes(6);

        private void RequestRemoteRestart()
        {
            if (!_authenticated) return;
            var answer = MessageBox.Show(this,
                "Restart the partner PC now?\n\nUnsaved work on that PC will be lost. OneLink reconnects with the same password when it's back.",
                "Restart remote PC", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (answer != MessageBoxResult.Yes) return;
            _restartRequested = true;
            _reconnectDeadlineUtc = DateTime.UtcNow + ReconnectWindow;
            SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RestartHost });
        }

        /// <summary>Drops the old connection and keys, and prepares a fresh handshake with the same credential.</summary>
        private void ResetForReconnect()
        {
            var shellWin = _shellWindow;
            if (shellWin != null)
                Dispatcher.BeginInvoke(new Action(() => { if (!shellWin.IsEnded) shellWin.MarkEnded("Disconnected from the partner PC."); }));
            if (_cts != null) { try { _cts.Cancel(); } catch { } _cts.Dispose(); _cts = null; }
            if (_ws != null) { try { _ws.Abort(); _ws.Dispose(); } catch { } _ws = null; }
            E2ESessionCipher old = _session;
            _session = null;
            if (old != null) { var unused = Task.Delay(2000).ContinueWith(t => old.Dispose()); }
            _handshake = RemoteHandshake.ForViewer(_partnerId, _credential);
            _strayPreHandshakeFrames = 0;
        }

        private async Task<string> ConnectWithFallbackAsync(CancellationToken token)
        {
            string err;
            string primaryNorm = RelayHelper.NormalizeAndValidateRelayUrl(_primaryRelayUrl, out err);
            if (err != null) throw new InvalidOperationException(err);

            Exception primaryEx = null;
            // Right after a session (or a wrong PIN) the host takes a moment to re-join its relay room; until then
            // the relay says the partner isn't there, so ask again briefly before giving up on this relay.
            for (int attempt = 0; attempt < 3; attempt++)
            {
                if (attempt > 0) await Task.Delay(1000, token).ConfigureAwait(false);
                try
                {
                    _ws = await ConnectSingleRelayAsync(primaryNorm, _relaySecret, token).ConfigureAwait(false);
                    return primaryNorm;
                }
                catch (AuthLockedException)
                {
                    throw; // the relay is enforcing a wrong-PIN lockout; don't retry elsewhere
                }
                catch (PartnerNotOnRelayException ex)
                {
                    primaryEx = ex;
                }
                catch (Exception ex)
                {
                    primaryEx = ex;
                    break;
                }
            }

            string fbErr;
            string fbNorm = RelayHelper.NormalizeAndValidateRelayUrl(_fallbackRelayUrl, out fbErr);
            if (fbErr == null && !string.Equals(primaryNorm, fbNorm, StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    _ws = await ConnectSingleRelayAsync(fbNorm, _fallbackRelaySecret, token).ConfigureAwait(false);
                    return fbNorm;
                }
                catch (AuthLockedException) { throw; }
                catch (Exception fbEx)
                {
                    // Both failed: "not online" on either relay is the most useful thing to say.
                    if (fbEx is PartnerNotOnRelayException && primaryEx is PartnerNotOnRelayException)
                        throw new PartnerNotOnRelayException("Partner PC (" + _partnerId + ") is not online on " +
                            RelayHostName(primaryNorm) + " or " + RelayHostName(fbNorm) + ". Check that it shows its ID and uses the same relay (Settings > Internet Relay Server).");
                    throw primaryEx is PartnerNotOnRelayException ? fbEx : primaryEx;
                }
            }

            throw primaryEx;
        }

        private sealed class PartnerNotOnRelayException : IOException
        {
            public PartnerNotOnRelayException(string message) : base(message) { }
        }

        private static string RelayHostName(string relayNormUrl)
        {
            Uri u;
            if (!Uri.TryCreate(RelayHelper.StripPin(relayNormUrl ?? ""), UriKind.Absolute, out u)) return "the relay";
            if (u.IsLoopback) return "the relay hosted on this PC";
            return u.IsDefaultPort ? u.Host : u.Host + ":" + u.Port;
        }

        /// <summary>The HTTP status the relay answered a refused WebSocket upgrade with, or 0 when there was none.</summary>
        private static int RefusedUpgradeStatus(Exception ex)
        {
            for (Exception e = ex; e != null; e = e.InnerException)
            {
                var we = e as WebException;
                if (we != null)
                {
                    var hr = we.Response as HttpWebResponse;
                    if (hr != null) return (int)hr.StatusCode;
                }
            }
            return 0;
        }

        private async Task<ClientWebSocket> ConnectSingleRelayAsync(string relayNormUrl, string relaySecret, CancellationToken token)
        {
            var ws = new ClientWebSocket();
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
            if (!string.IsNullOrEmpty(relaySecret))
                ws.Options.SetRequestHeader("X-Relay-Secret", relaySecret);

            Uri endpoint = RelayHelper.BuildWsEndpoint(relayNormUrl, "client", _roomToken);
            using (var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                timeoutCts.CancelAfter(45000);
                try
                {
                    try
                    {
                        await ws.ConnectAsync(endpoint, timeoutCts.Token).ConfigureAwait(false);
                    }
                    catch (WebSocketException wex)
                    {
                        int status = RefusedUpgradeStatus(wex);
                        if (status == 404)
                            throw new PartnerNotOnRelayException("Partner PC (" + _partnerId + ") is not online on " + RelayHostName(relayNormUrl) + ".");
                        if (status == 401)
                            throw new IOException(RelayHostName(relayNormUrl) + " refused the relay secret. Check Settings > Internet Relay Server.");
                        throw;
                    }
                    byte[] buf = new byte[1024];
                    var res = await ws.ReceiveAsync(new ArraySegment<byte>(buf), timeoutCts.Token).ConfigureAwait(false);
                    string msg = res.MessageType == WebSocketMessageType.Text ? Encoding.UTF8.GetString(buf, 0, res.Count) : "";
                    if (msg.Contains("auth_locked"))
                    {
                        var m = System.Text.RegularExpressions.Regex.Match(msg, "\"retryAfter\"\\s*:\\s*(\\d+)");
                        int secs = m.Success ? int.Parse(m.Groups[1].Value) : 0;
                        throw new AuthLockedException(secs > 0
                            ? "Too many wrong PIN attempts for this Partner ID. Try again in " + FormatWait(secs) + "."
                            : "Too many wrong PIN attempts for this Partner ID. Please wait a while and try again.");
                    }
                    if (!msg.Contains("peer_joined"))
                        throw new PartnerNotOnRelayException("Partner PC (" + _partnerId + ") is not online or not sharing right now.");
                    return ws;
                }
                catch
                {
                    ws.Dispose();
                    throw;
                }
            }
        }

        private async Task ReceiveLoopAsync(string relayHost, CancellationToken token)
        {
            byte[] buf = new byte[131072];
            while (!token.IsCancellationRequested && _ws != null && _ws.State == WebSocketState.Open)
            {
                using (var ms = new MemoryStream())
                {
                    WebSocketReceiveResult res;
                    do
                    {
                        res = await _ws.ReceiveAsync(new ArraySegment<byte>(buf), token).ConfigureAwait(false);
                        if (res.MessageType == WebSocketMessageType.Close)
                        {
                            throw new IOException("Session ended by partner PC (or wrong Session PIN).");
                        }
                        if (res.Count > 0) ms.Write(buf, 0, res.Count);
                    }
                    while (!res.EndOfMessage);

                    if (res.MessageType == WebSocketMessageType.Text)
                    {
                        string txt = Encoding.UTF8.GetString(ms.ToArray());
                        if (txt.Contains("auth_locked"))
                            throw new IOException("Too many wrong PIN attempts for this Partner ID. Please wait a while and try again.");
                        if (txt.Contains("peer_left"))
                            throw new IOException(_session == null
                                ? "Partner PC disconnected or rejected the Session PIN."
                                : "Partner PC disconnected.");
                    }
                    else if (res.MessageType == WebSocketMessageType.Binary)
                    {
                        byte[] raw = ms.ToArray();
                        E2ESessionCipher session = _session;
                        if (session == null)
                        {
                            await HandleHandshakeFrameAsync(raw, token);
                            continue;
                        }

                        RemotePacketType type;
                        byte[] payload;
                        if (!session.TryDecryptPacket(raw, out type, out payload))
                        {
                            throw new IOException("Received a tampered or replayed packet — the session was closed for your safety.");
                        }

                        SessionRecordingWriter recorder = _recorder;
                        if (recorder != null && SessionRecordingWriter.IsRecordedType(type))
                        {
                            try { recorder.Write(type, payload); }
                            catch (Exception recEx)
                            {
                                string why = recEx.Message;
                                var recOp = Dispatcher.BeginInvoke(new Action(() => StopRecording("Recording stopped: " + why)));
                                if (recOp == null) continue;
                            }
                        }

                        if (type == RemotePacketType.AuthResult)
                        {
                            bool ok = payload.Length > 0 && payload[0] == 1;
                            string msg = payload.Length > 1 ? Encoding.UTF8.GetString(payload, 1, payload.Length - 1) : "";
                            if (!ok)
                                throw new IOException(string.IsNullOrWhiteSpace(msg) ? "Access declined by partner PC." : msg);
                            _authenticated = true;
                            _remoteName = msg;
                            _restartRequested = false; // back after a restart (or a normal first login)

                            await Dispatcher.InvokeAsync(() =>
                            {
                                Title = AppVersion.ProductName + " — " + (string.IsNullOrWhiteSpace(msg) ? _partnerId : msg) + " (" + _partnerId + ")";
                                SetStatusPill("● Live (" + relayHost + ")", true);
                                _overlayPanel.Visibility = Visibility.Collapsed;
                                var h = Authenticated;
                                if (h != null) { try { h(msg); } catch { } }
                            });

                            // Ask for change-only region updates; older hosts ignore this and keep sending ScreenFrames
                            await SendEncryptedAsync(RemotePacketType.ControlCommand,
                                new byte[] { RemoteControlCommand.EnableRegionUpdates }, token).ConfigureAwait(false);
                        }
                        else if (type == RemotePacketType.ScreenFrame)
                        {
                            int sw, sh;
                            byte[] jpeg;
                            if (PacketCodec.TryDecodeScreenFrame(payload, out sw, out sh, out jpeg))
                            {
                                BitmapImage bmp = DecodeJpegOffThread(jpeg);
                                if (bmp != null)
                                {
                                    _framesInWindow++;
                                    _bytesInWindow += raw.Length;
                                    string statsLine = null;
                                    double elapsed = (DateTime.UtcNow - _statsWindowStart).TotalSeconds;
                                    if (elapsed >= 1.5)
                                    {
                                        double fps = _framesInWindow / elapsed;
                                        double kbps = (_bytesInWindow / 1024.0) / elapsed;
                                        statsLine = string.Format("ID: {0}  •  {1}x{2}  •  {3:0.0} fps  •  {4:0} KB/s  •  E2E AES-256",
                                            _partnerId, sw, sh, fps, kbps);
                                        _framesInWindow = 0;
                                        _bytesInWindow = 0;
                                        _statsWindowStart = DateTime.UtcNow;
                                    }

                                    var op = Dispatcher.BeginInvoke(new Action(() =>
                                    {
                                        _canvasBitmap = null;
                                        _cursorShape.Visibility = Visibility.Collapsed;
                                        _screenSurface.Width = bmp.PixelWidth;
                                        _screenSurface.Height = bmp.PixelHeight;
                                        _screenImage.Source = bmp;
                                        if (_overlayPanel.Visibility == Visibility.Visible)
                                            _overlayPanel.Visibility = Visibility.Collapsed;
                                        if (statsLine != null)
                                            _statsText.Text = statsLine;
                                    }));
                                    if (op == null) return;
                                }
                            }
                        }
                        else if (type == RemotePacketType.ScreenUpdate)
                        {
                            ScreenUpdate upd;
                            if (PacketCodec.TryDecodeScreenUpdate(payload, out upd))
                            {
                                // JPEG decoding stays on this background thread; the UI thread only blits pixels
                                var decoded = new List<KeyValuePair<ScreenRegion, byte[]>>(upd.Regions.Count);
                                for (int i = 0; i < upd.Regions.Count; i++)
                                {
                                    byte[] px = DecodeRegionPixels(upd.Regions[i]);
                                    if (px != null) decoded.Add(new KeyValuePair<ScreenRegion, byte[]>(upd.Regions[i], px));
                                }

                                if (upd.Regions.Count > 0) _framesInWindow++;
                                _bytesInWindow += raw.Length;
                                string statsLine = null;
                                double elapsed = (DateTime.UtcNow - _statsWindowStart).TotalSeconds;
                                if (elapsed >= 1.5)
                                {
                                    double fps = _framesInWindow / elapsed;
                                    double kbps = (_bytesInWindow / 1024.0) / elapsed;
                                    statsLine = string.Format("ID: {0}  •  {1}x{2}  •  {3:0.0} updates/s  •  {4:0} KB/s  •  E2E AES-256",
                                        _partnerId, upd.SourceWidth, upd.SourceHeight, fps, kbps);
                                    _framesInWindow = 0;
                                    _bytesInWindow = 0;
                                    _statsWindowStart = DateTime.UtcNow;
                                }

                                var op = Dispatcher.BeginInvoke(new Action(() => ApplyScreenUpdate(upd, decoded, statsLine)));
                                if (op == null) return;
                            }
                        }
                        else if (type == RemotePacketType.MonitorList)
                        {
                            List<MonitorDescriptor> monitors;
                            int active;
                            if (PacketCodec.TryDecodeMonitorList(payload, out monitors, out active))
                            {
                                var op = Dispatcher.BeginInvoke(new Action(() => ApplyMonitorList(monitors, active)));
                                if (op == null) return;
                            }
                        }
                        else if (type == RemotePacketType.Disconnect)
                        {
                            throw new IOException("Partner PC stopped the remote control session.");
                        }
                        else if (type == RemotePacketType.TotpRequired && !_authenticated)
                        {
                            // Unattended access with a second factor: ask for the code from the authenticator app.
                            string code = await Dispatcher.InvokeAsync(() =>
                            {
                                UpdateOverlay("Authenticator code needed", "Enter the 6-digit code from your authenticator app.");
                                return PromptForTotpCode();
                            });
                            if (code == null) throw new IOException("Connection cancelled.");
                            await Dispatcher.InvokeAsync(() => UpdateOverlay("Checking code...", "Verifying the authenticator code with the partner PC."));
                            await SendEncryptedAsync(RemotePacketType.TotpCode, Encoding.ASCII.GetBytes(code), token).ConfigureAwait(false);
                        }
                        else if (!_authenticated)
                        {
                            // Clipboard and files are only accepted once the host has approved the session.
                        }
                        else if (type == RemotePacketType.HostNotice)
                        {
                            string notice = payload.Length > 0 && payload.Length <= 1024 ? Encoding.UTF8.GetString(payload) : null;
                            if (!string.IsNullOrWhiteSpace(notice))
                            {
                                bool restarting = notice.StartsWith("Restarting", StringComparison.Ordinal);
                                if (!restarting) _restartRequested = false;
                                var noticeOp = Dispatcher.BeginInvoke(new Action(() =>
                                {
                                    if (restarting) UpdateOverlay("Remote PC is restarting", "OneLink reconnects automatically when it's back. This usually takes 1-3 minutes.");
                                    else ShowHostNotice(notice);
                                }));
                                if (noticeOp == null) continue;
                            }
                        }
                        else if (type == RemotePacketType.ShellOutput || type == RemotePacketType.ShellClosed)
                        {
                            string shellText = Encoding.UTF8.GetString(payload);
                            bool closed = type == RemotePacketType.ShellClosed;
                            var shellOp = Dispatcher.BeginInvoke(new Action(() =>
                            {
                                if (_shellWindow == null) return;
                                if (closed) _shellWindow.MarkEnded(shellText);
                                else _shellWindow.Append(shellText);
                            }));
                            if (shellOp == null) continue;
                        }
                        else if (type == RemotePacketType.SystemInfo)
                        {
                            List<KeyValuePair<string, string>> info = SystemInfo.Decode(payload);
                            var infoOp = Dispatcher.BeginInvoke(new Action(() => ShowSystemInfo(info)));
                            if (infoOp == null) continue;
                        }
                        else if (type == RemotePacketType.HostMacAddresses)
                        {
                            List<string> macs = WakeOnLan.DecodeList(payload);
                            if (macs.Count > 0)
                            {
                                var macOp = Dispatcher.BeginInvoke(new Action(() =>
                                {
                                    var h = MacAddressesReceived;
                                    if (h != null) { try { h(macs); } catch { } }
                                }));
                                if (macOp == null) continue;
                            }
                        }
                        else if (type == RemotePacketType.ChatMessage)
                        {
                            string chatText;
                            if (ChatCodec.TryDecode(payload, out chatText))
                            {
                                var chatOp = Dispatcher.BeginInvoke(new Action(() => OnChatReceived(chatText)));
                                if (chatOp == null) continue;
                            }
                        }
                        else if (type == RemotePacketType.ClipboardText)
                        {
                            string clipText;
                            if (TransferCodec.TryDecodeClipboardText(payload, out clipText) && clipText.Length > 0)
                            {
                                var clipOp = Dispatcher.BeginInvoke(new Action(() =>
                                {
                                    if (_clipboard != null) _clipboard.SetFromRemote(clipText);
                                }));
                                if (clipOp == null) continue;
                            }
                        }
                        else if (FileTransferManager.IsTransferPacket(type))
                        {
                            _transfers.HandlePacket(type, payload);
                        }
                    }
                }
            }
        }

        private const int MaxStrayPreHandshakeFrames = 32;
        private int _strayPreHandshakeFrames;

        private async Task HandleHandshakeFrameAsync(byte[] raw, CancellationToken token)
        {
            HandshakeMessageType hsType;
            byte[] body;
            if (!RemoteHandshake.TryDecode(raw, out hsType, out body))
            {
                // A leftover encrypted packet meant for the viewer before us (it left just as we joined): skip a
                // few of those. A real handshake frame we can't read means an incompatible version.
                if (!RemoteHandshake.HasHandshakeMagic(raw) && ++_strayPreHandshakeFrames <= MaxStrayPreHandshakeFrames)
                    return;
                throw new IOException("The partner PC runs an incompatible OneLink version. Update both PCs to the latest version.");
            }

            if (hsType == HandshakeMessageType.Error)
            {
                HandshakeErrorCode code;
                int retry;
                RemoteHandshake.TryDecodeError(body, out code, out retry);
                bool usedPassword = _handshake != null && _handshake.Kind == CredentialKind.UnattendedPassword;
                if (code == HandshakeErrorCode.WrongPin)
                    throw new IOException(usedPassword
                        ? (retry > 0
                            ? "Wrong unattended password. Too many wrong attempts: try again in " + FormatWait(retry) + "."
                            : "Wrong unattended password for this PC.")
                        : (retry > 0
                            ? "Wrong Session PIN. Too many wrong attempts: try again in " + FormatWait(retry) + "."
                            : "Wrong Session PIN — check the PIN shown on the partner PC."));
                if (code == HandshakeErrorCode.LockedOut)
                    throw new IOException("Too many wrong " + (usedPassword ? "passwords" : "PIN attempts") + ". Try again in " + FormatWait(retry) + ".");
                if (code == HandshakeErrorCode.CredentialNotAvailable)
                    throw new IOException(usedPassword
                        ? "Unattended access isn't turned on for that PC. Use the Session PIN shown on it instead."
                        : "That PC is only reachable with its unattended password right now (OneLink isn't sharing a PIN there).");
                throw new IOException("The partner PC rejected the connection. Make sure both PCs run the latest OneLink version.");
            }

            var hs = _handshake;
            if (hs == null)
                throw new IOException("Unexpected handshake message from partner PC.");

            if (hsType == HandshakeMessageType.HostShare)
            {
                byte[] confirm;
                if (!hs.TryHandleHostShare(body, out confirm))
                    throw new IOException("Invalid key exchange from partner PC.");
                await SendRawAsync(confirm, token);
                return;
            }

            if (hsType == HandshakeMessageType.HostConfirm)
            {
                _handshake = null;
                E2ESessionCipher cipher;
                if (!hs.TryHandleHostConfirm(body, out cipher))
                    throw new IOException("Could not verify the partner PC. The connection may have been tampered with.");
                _session = cipher;

                // Keys confirmed on both sides — now introduce ourselves over the encrypted channel.
                await SendEncryptedAsync(RemotePacketType.AuthHello, Encoding.UTF8.GetBytes(_viewerName), token);
                return;
            }

            throw new IOException("Unexpected handshake message from partner PC.");
        }

        private sealed class AuthLockedException : IOException
        {
            public AuthLockedException(string message) : base(message) { }
        }

        private static string FormatWait(int seconds)
        {
            if (seconds < 90) return seconds + " seconds";
            return ((seconds + 59) / 60) + " minutes";
        }

        private async Task SendRawAsync(byte[] data, CancellationToken token)
        {
            if (_ws == null || _ws.State != WebSocketState.Open) return;
            await _sendLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (_ws != null && _ws.State == WebSocketState.Open)
                    await _ws.SendAsync(new ArraySegment<byte>(data), WebSocketMessageType.Binary, true, token).ConfigureAwait(false);
            }
            finally
            {
                _sendLock.Release();
            }
        }

        private static byte[] DecodeRegionPixels(ScreenRegion region)
        {
            try
            {
                BitmapSource frame;
                using (var ms = new MemoryStream(region.Jpeg))
                {
                    var dec = new JpegBitmapDecoder(ms, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
                    frame = dec.Frames[0];
                }
                if (frame.PixelWidth != region.Width || frame.PixelHeight != region.Height) return null;
                if (frame.Format != PixelFormats.Bgr32)
                    frame = new FormatConvertedBitmap(frame, PixelFormats.Bgr32, null, 0);
                int stride = region.Width * 4;
                byte[] px = new byte[stride * region.Height];
                frame.CopyPixels(px, stride, 0);
                return px;
            }
            catch
            {
                return null;
            }
        }

        private void ApplyScreenUpdate(ScreenUpdate upd, List<KeyValuePair<ScreenRegion, byte[]>> regions, string statsLine)
        {
            bool sizeMismatch = _canvasBitmap == null ||
                                _canvasBitmap.PixelWidth != upd.CanvasWidth ||
                                _canvasBitmap.PixelHeight != upd.CanvasHeight;

            if (upd.IsKeyframe)
            {
                if (sizeMismatch)
                {
                    _canvasBitmap = new WriteableBitmap(upd.CanvasWidth, upd.CanvasHeight, 96, 96, PixelFormats.Bgr32, null);
                    _screenSurface.Width = upd.CanvasWidth;
                    _screenSurface.Height = upd.CanvasHeight;
                    _screenImage.Source = _canvasBitmap;
                }
                _awaitingKeyframe = false;
            }
            else if (sizeMismatch)
            {
                // We joined mid-stream or the host changed resolution: ask for a full refresh once
                if (!_awaitingKeyframe)
                {
                    _awaitingKeyframe = true;
                    SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RequestKeyframe });
                }
                return;
            }

            for (int i = 0; i < regions.Count; i++)
            {
                ScreenRegion r = regions[i].Key;
                _canvasBitmap.WritePixels(new Int32Rect(r.X, r.Y, r.Width, r.Height), regions[i].Value, r.Width * 4, 0);
            }

            if (upd.CursorVisible)
            {
                _cursorOffset.X = upd.CursorX / 65535.0 * (upd.CanvasWidth - 1);
                _cursorOffset.Y = upd.CursorY / 65535.0 * (upd.CanvasHeight - 1);
                _cursorShape.Visibility = Visibility.Visible;
            }
            else
            {
                _cursorShape.Visibility = Visibility.Collapsed;
            }

            if (_overlayPanel.Visibility == Visibility.Visible)
                _overlayPanel.Visibility = Visibility.Collapsed;
            if (statsLine != null)
                _statsText.Text = statsLine;
        }

        private void ApplyMonitorList(List<MonitorDescriptor> monitors, int active)
        {
            _suppressMonitorEvent = true;
            try
            {
                _monitorCombo.Items.Clear();
                foreach (MonitorDescriptor m in monitors)
                    _monitorCombo.Items.Add(m.ToString());
                if (active >= 0 && active < monitors.Count)
                    _monitorCombo.SelectedIndex = active;
                _monitorCombo.Visibility = monitors.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
            }
            finally
            {
                _suppressMonitorEvent = false;
            }
        }

        private static BitmapImage DecodeJpegOffThread(byte[] jpeg)
        {
            try
            {
                var bmp = new BitmapImage();
                using (var ms = new MemoryStream(jpeg))
                {
                    bmp.BeginInit();
                    bmp.CacheOption = BitmapCacheOption.OnLoad;
                    bmp.StreamSource = ms;
                    bmp.EndInit();
                }
                bmp.Freeze();
                return bmp;
            }
            catch
            {
                return null;
            }
        }

        // ---- MOUSE & KEYBOARD FORWARDING ----
        private bool TryGetNormalizedMouse(MouseEventArgs e, out ushort nx, out ushort ny)
        {
            nx = 0; ny = 0;
            double w = _screenImage.ActualWidth;
            double h = _screenImage.ActualHeight;
            if (w <= 1 || h <= 1) return false;

            Point p = e.GetPosition(_screenImage);
            double rx = Math.Max(0.0, Math.Min(1.0, p.X / w));
            double ry = Math.Max(0.0, Math.Min(1.0, p.Y / h));
            nx = (ushort)Math.Round(rx * 65535.0);
            ny = (ushort)Math.Round(ry * 65535.0);
            return true;
        }

        // ---- REMOTE COMMAND PROMPT ----
        private void OpenRemoteShell()
        {
            if (!_authenticated) return;
            if (_shellWindow != null && !_shellWindow.IsEnded) { _shellWindow.Activate(); return; }
            if (_shellWindow != null) _shellWindow.Close();
            var w = new ShellWindow(this, "Command prompt: " + (string.IsNullOrWhiteSpace(_remoteName) ? _partnerId : _remoteName));
            w.CommandEntered += line => SendPacketFireAndForget(RemotePacketType.ShellInput, Encoding.UTF8.GetBytes(line));
            w.Closed += (s, e) =>
            {
                if (_shellWindow != w) return;
                _shellWindow = null;
                if (!w.IsEnded && _authenticated)
                    SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.ShellClose });
            };
            _shellWindow = w;
            w.Show();
            SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.ShellOpen });
        }

        // ---- DRAWING ON THE PARTNER'S SCREEN ----
        private void SetDrawMode(bool on)
        {
            if (on && !_authenticated) on = false;
            _drawMode = on;
            if (_drawItem != null) _drawItem.IsChecked = on;
            _screenImage.Cursor = on ? Cursors.Pen : Cursors.Arrow;
            if (!on)
            {
                _drawing = false;
                if (_screenImage.IsMouseCaptured) _screenImage.ReleaseMouseCapture();
                SendDrawing(AnnotationOp.Clear, null);
            }
            else ShowHostNotice("Drawing: hold the left mouse button and draw. Your mouse doesn't control the partner PC until you turn drawing off (More \u25BE).");
        }

        private void SendDrawing(AnnotationOp op, List<ushort> points)
        {
            if (!_authenticated) return;
            SendPacketFireAndForget(RemotePacketType.Annotation, AnnotationCodec.Encode(op, AnnotationCodec.DefaultColor, points));
        }

        private void FlushDrawing(AnnotationOp op)
        {
            if (_pendingDraw.Count == 0 && op != AnnotationOp.StrokeStart) return;
            SendDrawing(op, new List<ushort>(_pendingDraw));
            _pendingDraw.Clear();
            _lastDrawFlush = Stopwatch.GetTimestamp();
        }

        private void OnImageMouseMove(object sender, MouseEventArgs e)
        {
            if (_drawMode)
            {
                ushort dx, dy;
                if (!_drawing || !TryGetNormalizedMouse(e, out dx, out dy)) return;
                _pendingDraw.Add(dx);
                _pendingDraw.Add(dy);
                if ((Stopwatch.GetTimestamp() - _lastDrawFlush) * 1000 / Stopwatch.Frequency >= 32 || _pendingDraw.Count >= AnnotationCodec.MaxPoints * 2)
                    FlushDrawing(AnnotationOp.StrokePoints);
                return;
            }
            long now = Stopwatch.GetTimestamp();
            // Throttle move events to ~30/sec to keep internet latency snappy
            if ((now - _lastMoveTicks) * 1000 / Stopwatch.Frequency < 32) return;
            _lastMoveTicks = now;

            ushort nx, ny;
            if (TryGetNormalizedMouse(e, out nx, out ny))
                SendPacketFireAndForget(RemotePacketType.MouseEvent, PacketCodec.EncodeMouseEvent(RemoteMouseAction.Move, nx, ny, 0));
        }

        private void OnImageMouseDown(object sender, MouseButtonEventArgs e)
        {
            Focus();
            ushort nx, ny;
            if (!TryGetNormalizedMouse(e, out nx, out ny)) return;
            if (_drawMode)
            {
                if (e.ChangedButton != MouseButton.Left) return;
                _drawing = true;
                _screenImage.CaptureMouse();
                _pendingDraw.Clear();
                _pendingDraw.Add(nx);
                _pendingDraw.Add(ny);
                FlushDrawing(AnnotationOp.StrokeStart);
                return;
            }

            RemoteMouseAction act;
            if (e.ChangedButton == MouseButton.Left) act = RemoteMouseAction.LeftDown;
            else if (e.ChangedButton == MouseButton.Right) act = RemoteMouseAction.RightDown;
            else if (e.ChangedButton == MouseButton.Middle) act = RemoteMouseAction.MiddleDown;
            else return;

            SendPacketFireAndForget(RemotePacketType.MouseEvent, PacketCodec.EncodeMouseEvent(act, nx, ny, 0));
        }

        private void OnImageMouseUp(object sender, MouseButtonEventArgs e)
        {
            if (_drawMode)
            {
                if (e.ChangedButton != MouseButton.Left || !_drawing) return;
                _drawing = false;
                FlushDrawing(AnnotationOp.StrokePoints);
                if (_screenImage.IsMouseCaptured) _screenImage.ReleaseMouseCapture();
                return;
            }
            ushort nx, ny;
            if (!TryGetNormalizedMouse(e, out nx, out ny)) return;

            RemoteMouseAction act;
            if (e.ChangedButton == MouseButton.Left) act = RemoteMouseAction.LeftUp;
            else if (e.ChangedButton == MouseButton.Right) act = RemoteMouseAction.RightUp;
            else if (e.ChangedButton == MouseButton.Middle) act = RemoteMouseAction.MiddleUp;
            else return;

            SendPacketFireAndForget(RemotePacketType.MouseEvent, PacketCodec.EncodeMouseEvent(act, nx, ny, 0));
        }

        private void OnImageMouseWheel(object sender, MouseWheelEventArgs e)
        {
            if (_drawMode) return;
            ushort nx, ny;
            if (TryGetNormalizedMouse(e, out nx, out ny))
                SendPacketFireAndForget(RemotePacketType.MouseEvent, PacketCodec.EncodeMouseEvent(RemoteMouseAction.Wheel, nx, ny, e.Delta));
        }

        private void OnViewerKeyDown(object sender, KeyEventArgs e)
        {
            Key key = (e.Key == Key.System) ? e.SystemKey : e.Key;
            if (key == Key.F11)
            {
                ToggleFullscreen();
                e.Handled = true;
                return;
            }
            if (_overlayPanel.Visibility == Visibility.Visible) return;
            if (_chatPanel != null && _chatPanel.IsKeyboardFocusWithin) return; // typing a chat message

            int vk = KeyInterop.VirtualKeyFromKey(key);
            if (vk > 0 && vk <= 0xFE)
            {
                SendPacketFireAndForget(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(false, (ushort)vk));
                e.Handled = true;
            }
        }

        private void OnViewerKeyUp(object sender, KeyEventArgs e)
        {
            if (_overlayPanel.Visibility == Visibility.Visible) return;
            if (_chatPanel != null && _chatPanel.IsKeyboardFocusWithin) return;
            Key key = (e.Key == Key.System) ? e.SystemKey : e.Key;
            int vk = KeyInterop.VirtualKeyFromKey(key);
            if (vk > 0 && vk <= 0xFE)
            {
                SendPacketFireAndForget(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(true, (ushort)vk));
                e.Handled = true;
            }
        }

        private void ToggleFullscreen()
        {
            if (!_isFullscreen)
            {
                _prevWindowState = WindowState;
                _prevResizeMode = ResizeMode;
                WindowStyle = WindowStyle.None;
                ResizeMode = ResizeMode.NoResize;
                WindowState = WindowState.Maximized;
                _isFullscreen = true;
            }
            else
            {
                WindowStyle = WindowStyle.SingleBorderWindow;
                ResizeMode = _prevResizeMode;
                WindowState = _prevWindowState;
                _isFullscreen = false;
            }
        }

        private void SetStatusPill(string text, bool green)
        {
            _statusPill.Background = green ? UiTheme.BgGreenTint : UiTheme.BgRedTint;
            _statusPill.BorderBrush = green ? UiTheme.AccentGreen : UiTheme.AccentRed;
            _statusText.Foreground = green ? UiTheme.AccentGreenText : UiTheme.AccentRedText;
            _statusText.Text = text;
        }

        private void UpdateOverlay(string title, string sub)
        {
            var op = Dispatcher.BeginInvoke(new Action(() =>
            {
                _overlayTitle.Text = title;
                _overlaySub.Text = sub;
                _overlayPanel.Visibility = Visibility.Visible;
            }));
            if (op == null) return;
        }

        private void SendPacketFireAndForget(RemotePacketType type, byte[] payload)
        {
            if (_viewOnly && IsInputPacket(type, payload)) return;
            if (_ws == null || _ws.State != WebSocketState.Open || _cts == null || _cts.IsCancellationRequested) return;
            var token = _cts.Token;
            var unused = Task.Run(() => SendEncryptedAsync(type, payload, token), token);
        }

        private static bool IsInputPacket(RemotePacketType type, byte[] payload)
        {
            if (type == RemotePacketType.MouseEvent || type == RemotePacketType.KeyEvent) return true;
            if (type != RemotePacketType.ControlCommand || payload == null || payload.Length == 0) return false;
            byte cmd = payload[0];
            return cmd == RemoteControlCommand.WinKey || cmd == RemoteControlCommand.SecureAttention;
        }

        /// <summary>One-line notice from the host in the bottom bar (no dialog, so it never interrupts).</summary>
        /// <summary>Modal prompt for a 6-digit authenticator code. Returns null when cancelled.</summary>
        private string PromptForTotpCode()
        {
            var w = new Window
            {
                Title = "Authenticator code",
                Width = 360,
                SizeToContent = SizeToContent.Height,
                ResizeMode = ResizeMode.NoResize,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Owner = this,
                Background = UiTheme.BgCanvas,
                ShowInTaskbar = false
            };
            var stack = new StackPanel { Margin = new Thickness(20) };
            var box = UiTheme.CreateTextBox();
            box.MaxLength = 7;
            stack.Children.Add(UiTheme.WrapField("Code from the authenticator app for " + _partnerId + ":", box));
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
            var cancel = UiTheme.CreateSecondaryButton("Cancel");
            cancel.Padding = new Thickness(12, 6, 12, 6);
            cancel.Margin = new Thickness(0, 0, 8, 0);
            cancel.IsCancel = true;
            var ok = UiTheme.CreatePrimaryButton("Connect");
            ok.Padding = new Thickness(12, 6, 12, 6);
            ok.IsDefault = true;
            ok.IsEnabled = false;
            box.TextChanged += (s, e) => { ok.IsEnabled = Totp.Normalize(box.Text) != null; };
            string result = null;
            ok.Click += (s, e) => { result = Totp.Normalize(box.Text); if (result != null) w.Close(); };
            buttons.Children.Add(cancel);
            buttons.Children.Add(ok);
            stack.Children.Add(buttons);
            w.Content = stack;
            w.Loaded += (s, e) => box.Focus();
            w.ShowDialog();
            return result;
        }

        private void ShowHostNotice(string text)
        {
            _transferText.Text = "Partner PC: " + text;
            _transferBar.Visibility = Visibility.Visible;
        }

        // ---- FILE TRANSFER ----
        private void PickAndSendFiles()
        {
            if (!_authenticated)
            {
                MessageBox.Show(this, "Wait until the session is live before sending files.", "Send Files", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Send files to " + _partnerId,
                Multiselect = true,
                CheckFileExists = true
            };
            if (dlg.ShowDialog(this) == true)
                SendFiles(dlg.FileNames);
        }

        private void OnViewerDragOver(object sender, DragEventArgs e)
        {
            e.Effects = _authenticated && e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
            e.Handled = true;
        }

        private void OnViewerDrop(object sender, DragEventArgs e)
        {
            if (!_authenticated || !e.Data.GetDataPresent(DataFormats.FileDrop)) return;
            var paths = e.Data.GetData(DataFormats.FileDrop) as string[];
            if (paths != null) SendFiles(paths);
            e.Handled = true;
        }

        private async void SendFiles(string[] paths)
        {
            if (_cts == null) return;
            var token = _cts.Token;
            bool skippedFolder = false;
            foreach (string path in paths)
            {
                if (Directory.Exists(path)) { skippedFolder = true; continue; }
                if (token.IsCancellationRequested || !_authenticated) break;
                try { await _transfers.SendFileAsync(path, token); }
                catch { break; }
            }
            if (skippedFolder)
                ShowTransferStatus("Folders can't be sent yet — zip the folder and send the .zip file.");
        }

        private void OnTransferProgress(FileTransferProgress p)
        {
            string line = FileTransferManager.Describe(p);
            if (p.Completed && p.Incoming)
                line += " — click to open folder";
            var op = Dispatcher.BeginInvoke(new Action(() => ShowTransferStatus(line)));
            if (op == null) return;
        }

        private void ShowTransferStatus(string line)
        {
            _transferText.Text = line;
            _transferBar.Visibility = string.IsNullOrEmpty(line) ? Visibility.Collapsed : Visibility.Visible;
        }

        /// <summary>Send used by file transfers: unlike SendEncryptedAsync it reports failures.</summary>
        private async Task SendEncryptedOrThrowAsync(RemotePacketType type, byte[] payload, CancellationToken token)
        {
            var ws = _ws;
            if (ws == null || ws.State != WebSocketState.Open)
                throw new IOException("Not connected to the partner PC.");
            E2ESessionCipher session = _session;
            if (session == null)
                throw new IOException("The secure session is not established yet.");
            await _sendLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                // Encrypt under the send lock so sequence numbers reach the wire in order.
                byte[] enc = session.EncryptPacket(type, payload);
                await ws.SendAsync(new ArraySegment<byte>(enc), WebSocketMessageType.Binary, true, token).ConfigureAwait(false);
            }
            finally
            {
                _sendLock.Release();
            }
        }

        private async Task SendEncryptedAsync(RemotePacketType type, byte[] payload, CancellationToken token)
        {
            if (_ws == null || _ws.State != WebSocketState.Open) return;
            await _sendLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                // Encrypt under the send lock so sequence numbers reach the wire in order.
                E2ESessionCipher session = _session;
                if (session == null) return;
                byte[] enc = session.EncryptPacket(type, payload);
                if (_ws != null && _ws.State == WebSocketState.Open)
                    await _ws.SendAsync(new ArraySegment<byte>(enc), WebSocketMessageType.Binary, true, token).ConfigureAwait(false);
            }
            catch { }
            finally
            {
                _sendLock.Release();
            }
        }

        private void ShowSystemInfo(List<KeyValuePair<string, string>> info)
        {
            if (info.Count == 0) { ShowHostNotice("No system info was sent."); return; }
            var w = new Window
            {
                Title = "System info: " + (string.IsNullOrWhiteSpace(_remoteName) ? _partnerId : _remoteName),
                Width = 560,
                SizeToContent = SizeToContent.Height,
                MaxHeight = 700,
                ResizeMode = ResizeMode.CanResize,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Owner = this,
                Background = UiTheme.BgCanvas,
                ShowInTaskbar = false
            };
            var grid = new Grid { Margin = new Thickness(20, 16, 20, 8) };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var text = new StringBuilder();
            for (int i = 0; i < info.Count; i++)
            {
                grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var label = new TextBlock { Text = info[i].Key, Foreground = UiTheme.TextMuted, FontSize = 12.5, Margin = new Thickness(0, 3, 16, 3) };
                var value = new TextBox
                {
                    Text = info[i].Value, IsReadOnly = true, BorderThickness = new Thickness(0), Background = Brushes.Transparent,
                    Foreground = UiTheme.TextPrimary, FontSize = 12.5, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 3)
                };
                Grid.SetRow(label, i); Grid.SetRow(value, i); Grid.SetColumn(value, 1);
                grid.Children.Add(label); grid.Children.Add(value);
                text.Append(info[i].Key).Append(": ").Append(info[i].Value).Append("\r\n");
            }
            var copy = UiTheme.CreateSecondaryButton("Copy all");
            copy.Padding = new Thickness(12, 5, 12, 5);
            copy.HorizontalAlignment = HorizontalAlignment.Right;
            copy.Margin = new Thickness(20, 4, 20, 16);
            copy.Click += (s, e) => { try { Clipboard.SetText(text.ToString()); } catch { } };
            var stack = new StackPanel();
            stack.Children.Add(new ScrollViewer { Content = grid, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = 600 });
            stack.Children.Add(copy);
            w.Content = stack;
            w.Show();
        }

        // ---- SESSION RECORDING ----
        private void StartRecording()
        {
            if (_recorder != null) return;
            if (!_authenticated)
            {
                _recItem.IsChecked = false;
                MessageBox.Show(this, "Wait until the session is live before recording.", "Record session", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            try
            {
                string path = SessionRecordingWriter.NewFilePath(SessionRecordingWriter.DefaultFolder(), _partnerId, DateTime.Now);
                _recorder = new SessionRecordingWriter(path, _partnerId, _remoteName, DateTime.UtcNow);
            }
            catch (Exception ex)
            {
                _recItem.IsChecked = false;
                MessageBox.Show(this, "Could not start recording:\n\n" + ex.Message, "Record session", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            _recItem.IsChecked = true;
            // A recording starts with a full picture; the host also gets told so it can show the person there.
            SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RecordingStarted });
            SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RequestKeyframe });
            int seconds = 0;
            _recTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _recTimer.Tick += (s, e) =>
            {
                SessionRecordingWriter rec = _recorder;
                if (rec == null) return;
                seconds++;
                // A full picture every 30 s keeps seeking in the player quick.
                if (seconds % 30 == 0)
                    SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RequestKeyframe });
                _recIndicator.Text = "\u25CF REC " + RecordingPlayerWindow.FormatTime(rec.Duration.TotalMilliseconds) +
                                     "  " + (rec.BytesWritten / (1024.0 * 1024.0)).ToString("0.0") + " MB";
            };
            _recTimer.Start();
            _recIndicator.Text = "\u25CF REC 0:00";
            _recIndicator.Visibility = Visibility.Visible;
        }

        private void StopRecording(string reason)
        {
            SessionRecordingWriter rec = _recorder;
            _recorder = null;
            if (_recTimer != null) { _recTimer.Stop(); _recTimer = null; }
            if (_recItem != null) _recItem.IsChecked = false;
            if (_recIndicator != null) _recIndicator.Visibility = Visibility.Collapsed;
            if (rec == null) return;
            rec.Dispose();
            if (!_windowClosed && _authenticated)
                SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RecordingStopped });
            _lastRecordingPath = rec.FilePath;
            if (!_windowClosed)
            {
                _transferText.Text = (reason ?? "Recording saved") + ": " + Path.GetFileName(rec.FilePath) + " (Videos\\OneLink Recordings)";
                _transferBar.Visibility = Visibility.Visible;
            }
        }

        private void CleanupSession()
        {
            StopRecording(null);
            if (_shellWindow != null) { var sw = _shellWindow; _shellWindow = null; try { sw.Close(); } catch { } }
            _windowClosed = true;
            _authenticated = false;
            _transfers.CancelAll("Viewer closed.");
            if (_clipboard != null) { _clipboard.Dispose(); _clipboard = null; }
            E2ESessionCipher session = _session;
            if (_ws != null && _ws.State == WebSocketState.Open && session != null)
            {
                try
                {
                    if (_sendLock.Wait(500))
                    {
                        try
                        {
                            byte[] bye = session.EncryptPacket(RemotePacketType.Disconnect, new byte[0]);
                            _ws.SendAsync(new ArraySegment<byte>(bye), WebSocketMessageType.Binary, true, CancellationToken.None).Wait(500);
                        }
                        finally { _sendLock.Release(); }
                    }
                }
                catch { }
            }
            if (_cts != null) { try { _cts.Cancel(); } catch { } _cts.Dispose(); _cts = null; }
            if (_ws != null) { try { _ws.Abort(); _ws.Dispose(); } catch { } _ws = null; }
            _session = null;
            _handshake = null;
            if (session != null) session.Dispose();
            _sendLock.Dispose();
        }
    }
}
