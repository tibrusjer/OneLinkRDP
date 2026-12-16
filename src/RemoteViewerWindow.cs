using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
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
        private readonly string _partnerId;
        private readonly string _roomToken;
        private readonly string _viewerName;
        private RemoteHandshake _handshake;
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
        private Border _transferBar;
        private TextBlock _transferText;

        private volatile bool _authenticated;
        private readonly FileTransferManager _transfers;
        private ClipboardWatcher _clipboard;

        private bool _isFullscreen;
        private WindowState _prevWindowState;
        private ResizeMode _prevResizeMode;
        private int _framesInWindow;
        private long _bytesInWindow;
        private DateTime _statsWindowStart = DateTime.UtcNow;

        // Ordered outgoing packets: input must reach the host in the order it happened (no stuck keys)
        private sealed class OutgoingPacket
        {
            public RemotePacketType Type;
            public byte[] Payload;
            public bool IsAbsoluteMove;
            public bool IsRelativeFlush;
        }
        private readonly ConcurrentQueue<OutgoingPacket> _outQueue = new ConcurrentQueue<OutgoingPacket>();
        private readonly SemaphoreSlim _outSignal = new SemaphoreSlim(0);

        // Host features (HostCapabilities packet) and game mode
        private volatile uint _hostCaps;
        private volatile bool _decoderAvailable;
        private bool _gameModeRequested;
        private Button _gameModeBtn;
        private Button _lockMouseBtn;
        private Button _soundBtn;
        private bool _soundWanted = true;
        private bool _soundRequested;
        private AacDecoder _aacDecoder;
        private int _aacRate;
        private WaveOutPlayer _player;
        private bool _soundFailed;

        // Direct link to the host (skips the relay once both sides switch)
        private TcpClient _directClient;
        private volatile NetworkStream _directStream;
        private volatile bool _directSend;
        private bool _directRequested;
        private volatile string _endReason;

        // Controllers on this PC (XInput), forwarded while this window is active
        private volatile bool _windowActive;
        private Thread _padThread;
        private bool _padHintShown;
        private Border _hintBanner;
        private TextBlock _hintText;
        private DispatcherTimer _hintTimer;

        // H.264 game-mode video (decoded on the receive thread, blitted on the UI thread)
        private H264Decoder _decoder;
        private int _decoderW, _decoderH;
        private bool _videoSynced;
        private long _lastKeyframeRequestTicks;
        private bool _viewerDecodeFailed;
        private WriteableBitmap _videoBitmap;
        private readonly object _videoLock = new object();
        private byte[] _pendingVideo;
        private VideoFrameHeader _pendingVideoHeader;
        private byte[] _spareVideo;
        private bool _videoRenderScheduled;

        // Mouse lock (raw relative mouse for game camera control)
        private bool _mouseLocked;
        private HwndSource _hwndSource;
        private int _relDx, _relDy, _relFlushQueued;
        private int _lockedButtons;
        private IntPtr _rawBuffer = IntPtr.Zero;

        public RemoteViewerWindow(string primaryRelayUrl, string fallbackRelayUrl, string relaySecret, string partnerId, string sessionPin, string viewerName)
        {
            _primaryRelayUrl = primaryRelayUrl;
            _fallbackRelayUrl = fallbackRelayUrl;
            _relaySecret = (relaySecret ?? "").Trim();
            _partnerId = RemoteProtocol.FormatPartnerId(partnerId);
            _roomToken = RemoteProtocol.DeriveRelayRoomToken(partnerId);
            _viewerName = string.IsNullOrWhiteSpace(viewerName) ? Environment.MachineName : viewerName.Trim();
            _handshake = RemoteHandshake.ForViewer(partnerId, sessionPin);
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
            SourceInitialized += (s, e) =>
            {
                _hwndSource = HwndSource.FromHwnd(new WindowInteropHelper(this).Handle);
                if (_hwndSource != null) _hwndSource.AddHook(WndProc);
            };
            Deactivated += (s, e) => { _windowActive = false; SetMouseLock(false); };
            Activated += (s, e) => _windowActive = true;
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

            // Shown once the partner PC says it can stream H.264 video
            _gameModeBtn = UiTheme.CreateSecondaryButton("Game mode: Off");
            _gameModeBtn.Padding = new Thickness(10, 5, 10, 5);
            _gameModeBtn.FontSize = 12;
            _gameModeBtn.Margin = new Thickness(0, 0, 6, 0);
            _gameModeBtn.ToolTip = "Smooth 60 fps video for games and movies (uses the graphics card on the partner PC when it can)";
            _gameModeBtn.Visibility = Visibility.Collapsed;
            _gameModeBtn.Click += (s, e) => ToggleGameMode();
            rightBtns.Children.Add(_gameModeBtn);

            // Shown once the partner PC understands relative mouse input
            _lockMouseBtn = UiTheme.CreateSecondaryButton("Lock mouse");
            _lockMouseBtn.Padding = new Thickness(10, 5, 10, 5);
            _lockMouseBtn.FontSize = 12;
            _lockMouseBtn.Margin = new Thickness(0, 0, 6, 0);
            _lockMouseBtn.ToolTip = "Send raw mouse movement for game camera control. Press Ctrl+Alt+M to lock or release.";
            _lockMouseBtn.Visibility = Visibility.Collapsed;
            _lockMouseBtn.Click += (s, e) => SetMouseLock(!_mouseLocked);
            rightBtns.Children.Add(_lockMouseBtn);

            // Shown once the partner PC can send its sound
            _soundBtn = UiTheme.CreateSecondaryButton("Sound: On");
            _soundBtn.Padding = new Thickness(10, 5, 10, 5);
            _soundBtn.FontSize = 12;
            _soundBtn.Margin = new Thickness(0, 0, 6, 0);
            _soundBtn.ToolTip = "Play the partner PC's sound on this PC";
            _soundBtn.Visibility = Visibility.Collapsed;
            _soundBtn.Click += (s, e) =>
            {
                _soundWanted = !_soundWanted;
                _soundBtn.Content = _soundWanted ? "Sound: On" : "Sound: Off";
                _soundRequested = _soundWanted;
                SendPacketFireAndForget(RemotePacketType.ControlCommand,
                    new byte[] { _soundWanted ? RemoteControlCommand.EnableAudio : RemoteControlCommand.DisableAudio });
            };
            rightBtns.Children.Add(_soundBtn);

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

            var winKeyBtn = UiTheme.CreateSecondaryButton("Win Key");
            winKeyBtn.Padding = new Thickness(10, 5, 10, 5);
            winKeyBtn.FontSize = 12;
            winKeyBtn.Margin = new Thickness(0, 0, 6, 0);
            winKeyBtn.Click += (s, e) => SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.WinKey });
            rightBtns.Children.Add(winKeyBtn);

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
            dock.Children.Add(leftInfo);
            bar.Child = dock;
            Grid.SetRow(bar, 0);
            root.Children.Add(bar);

            // Screen Canvas + Loading Overlay
            var canvasGrid = new Grid { Background = UiTheme.Brush("#05080F"), Focusable = true };
            _screenImage = new Image
            {
                Stretch = Stretch.Fill,
                Cursor = Cursors.Arrow
            };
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

            _hintText = new TextBlock { FontSize = 13, Foreground = UiTheme.TextPrimary, TextAlignment = TextAlignment.Center };
            _hintBanner = new Border
            {
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(14, 8, 14, 8),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 16, 0, 0),
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed,
                Child = _hintText
            };
            canvasGrid.Children.Add(_hintBanner);

            Grid.SetRow(canvasGrid, 1);
            root.Children.Add(canvasGrid);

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
            _transferBar.MouseLeftButtonUp += (s, e) => MainWindow.OpenFolder(_transfers.ReceiveFolder);
            Grid.SetRow(_transferBar, 2);
            root.Children.Add(_transferBar);

            Content = root;
        }

        private async void StartSessionAsync()
        {
            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var unusedPump = Task.Run(() => SendPumpAsync(token), token);
            _padThread = new Thread(() => GamepadLoop(token)) { IsBackground = true, Name = "OneLink controller" };
            _padThread.Start();

            try
            {
                string connectedRelay = await ConnectWithFallbackAsync(token);
                string relayHost = "";
                try { relayHost = new Uri(connectedRelay).Host; } catch { relayHost = connectedRelay; }

                UpdateOverlay("Waiting for Host Approval...", "Verifying Session PIN securely over " + relayHost + "...");

                // Start the SPAKE2 PIN-authenticated key exchange; AuthHello follows once keys are confirmed.
                await SendRawAsync(_handshake.CreateViewerShare(), token);

                // Enter receive loop
                await ReceiveLoopAsync(relayHost, token);
            }
            catch (TaskCanceledException) { }
            catch (Exception ex)
            {
                var op = Dispatcher.BeginInvoke(new Action(() =>
                {
                    SetStatusPill("● Disconnected", false);
                    UpdateOverlay("Connection Closed", _endReason ?? ex.Message);
                }));
                if (op == null) return;
            }
            finally
            {
                _authenticated = false;
                _transfers.CancelAll("Session ended.");
                // Decoders are only used by the receive loop, which has ended here
                if (_player != null) { _player.Dispose(); _player = null; }
                if (_aacDecoder != null) { _aacDecoder.Dispose(); _aacDecoder = null; }
                if (_decoder != null) { _decoder.Dispose(); _decoder = null; }
                var endOp = Dispatcher.BeginInvoke(new Action(() =>
                {
                    SetMouseLock(false);
                    _gameModeBtn.Visibility = Visibility.Collapsed;
                    _lockMouseBtn.Visibility = Visibility.Collapsed;
                    _soundBtn.Visibility = Visibility.Collapsed;
                }));
                if (endOp == null) { }
            }
        }

        private async Task<string> ConnectWithFallbackAsync(CancellationToken token)
        {
            string err;
            string primaryNorm = RelayHelper.NormalizeAndValidateRelayUrl(_primaryRelayUrl, out err);
            if (err != null) throw new InvalidOperationException(err);

            Exception primaryEx = null;
            try
            {
                _ws = await ConnectSingleRelayAsync(primaryNorm, token).ConfigureAwait(false);
                return primaryNorm;
            }
            catch (AuthLockedException)
            {
                throw; // the relay is enforcing a wrong-PIN lockout; don't retry elsewhere
            }
            catch (Exception ex)
            {
                primaryEx = ex;
            }

            string fbErr;
            string fbNorm = RelayHelper.NormalizeAndValidateRelayUrl(_fallbackRelayUrl, out fbErr);
            if (fbErr == null && !string.Equals(primaryNorm, fbNorm, StringComparison.OrdinalIgnoreCase))
            {
                _ws = await ConnectSingleRelayAsync(fbNorm, token).ConfigureAwait(false);
                return fbNorm;
            }

            throw primaryEx;
        }

        private async Task<ClientWebSocket> ConnectSingleRelayAsync(string relayNormUrl, CancellationToken token)
        {
            var ws = new ClientWebSocket();
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
            if (!string.IsNullOrEmpty(_relaySecret))
                ws.Options.SetRequestHeader("X-Relay-Secret", _relaySecret);

            Uri endpoint = RelayHelper.BuildWsEndpoint(relayNormUrl, "client", _roomToken);
            using (var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                timeoutCts.CancelAfter(45000);
                try
                {
                    await ws.ConnectAsync(endpoint, timeoutCts.Token).ConfigureAwait(false);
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
                        throw new IOException("Partner PC (" + _partnerId + ") is not online or not sharing right now.");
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
                        await HandleBinaryFrameAsync(ms.ToArray(), relayHost, token).ConfigureAwait(false);
                    }
                }
            }
        }

        /// <summary>One binary frame from the relay or the direct connection.</summary>
        private async Task HandleBinaryFrameAsync(byte[] raw, string relayHost, CancellationToken token)
        {
            E2ESessionCipher session = _session;
            if (session == null)
            {
                await HandleHandshakeFrameAsync(raw, token);
                return;
            }

            RemotePacketType type;
            byte[] payload;
            if (!session.TryDecryptPacket(raw, out type, out payload))
            {
                throw new IOException("Received a tampered or replayed packet — the session was closed for your safety.");
            }

            if (type == RemotePacketType.AuthResult)
            {
                bool ok = payload.Length > 0 && payload[0] == 1;
                string msg = payload.Length > 1 ? Encoding.UTF8.GetString(payload, 1, payload.Length - 1) : "";
                if (!ok)
                    throw new IOException(string.IsNullOrWhiteSpace(msg) ? "Access declined by partner PC." : msg);
                _authenticated = true;

                await Dispatcher.InvokeAsync(() =>
                {
                    Title = AppVersion.ProductName + " — " + (string.IsNullOrWhiteSpace(msg) ? _partnerId : msg) + " (" + _partnerId + ")";
                    SetStatusPill("● Live (" + relayHost + ")", true);
                    _overlayPanel.Visibility = Visibility.Collapsed;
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
            else if (type == RemotePacketType.HostCapabilities)
            {
                uint caps;
                if (PacketCodec.TryDecodeHostCapabilities(payload, out caps))
                {
                    _hostCaps = caps;
                    if ((caps & HostCapability.VideoH264) != 0 && !_decoderAvailable && !_viewerDecodeFailed)
                        _decoderAvailable = H264Decoder.IsAvailable();
                    var op = Dispatcher.BeginInvoke(new Action(ApplyHostCapabilities));
                    if (op == null) return;
                }
            }
            else if (type == RemotePacketType.Ping)
            {
                // Echo straight away (not through the input queue) so the host measures the network, not us
                await SendEncryptedAsync(RemotePacketType.Ping, payload, token).ConfigureAwait(false);
            }
            else if (type == RemotePacketType.DirectOffer)
            {
                byte[] dtoken; List<System.Net.IPEndPoint> cands;
                if (_directClient == null && DirectLink.TryDecodeOffer(payload, out dtoken, out cands))
                {
                    var unusedDirect = Task.Run(() => TryDirectAsync(cands, dtoken, token));
                }
            }
            else if (type == RemotePacketType.DirectSwitch)
            {
                // Host's last relay packet: everything else arrives over the direct link
                NetworkStream ds = _directStream;
                if (ds != null)
                {
                    var unusedRead = Task.Run(() => DirectReadLoopAsync(ds, relayHost, token));
                    var pillOp = Dispatcher.BeginInvoke(new Action(() => SetStatusPill("● Live (direct)", true)));
                    if (pillOp == null) return;
                }
            }
            else if (type == RemotePacketType.AudioFrame)
            {
                HandleAudioFrame(payload);
            }
            else if (type == RemotePacketType.VideoFrame)
            {
                HandleVideoFrame(payload, raw.Length);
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
            else if (!_authenticated)
            {
                // Clipboard and files are only accepted once the host has approved the session.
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
                    if (clipOp == null) return;
                }
            }
            else if (FileTransferManager.IsTransferPacket(type))
            {
                _transfers.HandlePacket(type, payload);
            }
        }

        private async Task HandleHandshakeFrameAsync(byte[] raw, CancellationToken token)
        {
            HandshakeMessageType hsType;
            byte[] body;
            if (!RemoteHandshake.TryDecode(raw, out hsType, out body))
                throw new IOException("The partner PC runs an incompatible OneLink version. Update both PCs to the latest version.");

            if (hsType == HandshakeMessageType.Error)
            {
                HandshakeErrorCode code;
                int retry;
                RemoteHandshake.TryDecodeError(body, out code, out retry);
                if (code == HandshakeErrorCode.WrongPin)
                    throw new IOException(retry > 0
                        ? "Wrong Session PIN. Too many wrong attempts: try again in " + FormatWait(retry) + "."
                        : "Wrong Session PIN — check the PIN shown on the partner PC.");
                if (code == HandshakeErrorCode.LockedOut)
                    throw new IOException("Too many wrong PIN attempts. Try again in " + FormatWait(retry) + ".");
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
                if (sizeMismatch || _screenImage.Source != _canvasBitmap)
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

        private void OnImageMouseMove(object sender, MouseEventArgs e)
        {
            if (_mouseLocked) return;
            // No throttle: the send queue drops moves that are already outdated, so the host pointer
            // always ends where the local one is
            ushort nx, ny;
            if (TryGetNormalizedMouse(e, out nx, out ny))
                EnqueuePacket(new OutgoingPacket
                {
                    Type = RemotePacketType.MouseEvent,
                    Payload = PacketCodec.EncodeMouseEvent(RemoteMouseAction.Move, nx, ny, 0),
                    IsAbsoluteMove = true
                });
        }

        private void OnImageMouseDown(object sender, MouseButtonEventArgs e)
        {
            Focus();
            if (_mouseLocked) return;
            ushort nx, ny;
            if (!TryGetNormalizedMouse(e, out nx, out ny)) return;

            RemoteMouseAction act;
            if (e.ChangedButton == MouseButton.Left) act = RemoteMouseAction.LeftDown;
            else if (e.ChangedButton == MouseButton.Right) act = RemoteMouseAction.RightDown;
            else if (e.ChangedButton == MouseButton.Middle) act = RemoteMouseAction.MiddleDown;
            else return;

            SendPacketFireAndForget(RemotePacketType.MouseEvent, PacketCodec.EncodeMouseEvent(act, nx, ny, 0));
        }

        private void OnImageMouseUp(object sender, MouseButtonEventArgs e)
        {
            if (_mouseLocked) return;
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
            if (_mouseLocked) return;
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
            if (key == Key.M && (Keyboard.Modifiers & (ModifierKeys.Control | ModifierKeys.Alt)) == (ModifierKeys.Control | ModifierKeys.Alt)
                && (_hostCaps & HostCapability.RelativeMouse) != 0)
            {
                SetMouseLock(!_mouseLocked);
                e.Handled = true;
                return;
            }
            if (_overlayPanel.Visibility == Visibility.Visible) return;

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
            EnqueuePacket(new OutgoingPacket { Type = type, Payload = payload });
        }

        private void EnqueuePacket(OutgoingPacket p)
        {
            if (_ws == null || _ws.State != WebSocketState.Open || _cts == null || _cts.IsCancellationRequested) return;
            _outQueue.Enqueue(p);
            try { _outSignal.Release(); } catch (ObjectDisposedException) { }
        }

        /// <summary>Sends queued packets one at a time, in order. Absolute moves superseded by a newer move are skipped.</summary>
        private async Task SendPumpAsync(CancellationToken token)
        {
            try
            {
                while (!token.IsCancellationRequested)
                {
                    await _outSignal.WaitAsync(token).ConfigureAwait(false);
                    OutgoingPacket p;
                    while (_outQueue.TryDequeue(out p))
                    {
                        if (p.IsAbsoluteMove)
                        {
                            OutgoingPacket next;
                            if (_outQueue.TryPeek(out next) && next.IsAbsoluteMove) continue;
                        }
                        if (p.IsRelativeFlush)
                        {
                            Interlocked.Exchange(ref _relFlushQueued, 0);
                            int dx = Interlocked.Exchange(ref _relDx, 0);
                            int dy = Interlocked.Exchange(ref _relDy, 0);
                            if (dx == 0 && dy == 0) continue;
                            p.Type = RemotePacketType.MouseEvent;
                            p.Payload = PacketCodec.EncodeRelativeMouseEvent(RemoteMouseAction.Move, dx, dy, 0);
                        }
                        await SendEncryptedAsync(p.Type, p.Payload, token).ConfigureAwait(false);
                    }
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        }

        // ---- GAME MODE (H.264 VIDEO) ----
        private void ApplyHostCapabilities()
        {
            uint caps = _hostCaps;
            bool canVideo = (caps & HostCapability.VideoH264) != 0 && _decoderAvailable && !_viewerDecodeFailed;
            bool active = (caps & HostCapability.VideoActive) != 0;
            _gameModeBtn.Visibility = canVideo || active ? Visibility.Visible : Visibility.Collapsed;
            _gameModeBtn.Content = active ? "Game mode: On" : (_gameModeRequested && canVideo ? "Game mode: Starting..." : "Game mode: Off");
            if (!active && _gameModeRequested && !canVideo)
            {
                _gameModeRequested = false;
                ShowHint("Game mode isn't available on this connection. Using the normal picture stream.", 5);
            }
            if (!active && !_gameModeRequested) _gameModeBtn.Content = "Game mode: Off";
            if (active) _gameModeRequested = true;
            _lockMouseBtn.Visibility = (caps & HostCapability.RelativeMouse) != 0 ? Visibility.Visible : Visibility.Collapsed;
            if ((caps & HostCapability.Direct) != 0 && !_directRequested)
            {
                _directRequested = true;
                SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RequestDirect });
            }
            bool canSound = (caps & HostCapability.Audio) != 0 && !_soundFailed;
            _soundBtn.Visibility = canSound ? Visibility.Visible : Visibility.Collapsed;
            if (canSound && _soundWanted && !_soundRequested)
            {
                _soundRequested = true;
                SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.EnableAudio });
            }
        }

        /// <summary>Sleeps until the token is cancelled or the time passes. A token whose source was already disposed counts as cancelled.</summary>
        private static bool WaitCancelled(CancellationToken token, int ms)
        {
            if (token.IsCancellationRequested) return true;
            try { return token.WaitHandle.WaitOne(ms); }
            catch (ObjectDisposedException) { return true; }
        }

        /// <summary>Polls XInput ~125 times a second and sends each controller's state when it changes.</summary>
        private void GamepadLoop(CancellationToken token)
        {
            var last = new GamepadState[GamepadCodec.MaxPads];
            var known = new bool[GamepadCodec.MaxPads];
            var clock = Stopwatch.StartNew();
            long lastProbe = -10000;
            while (!WaitCancelled(token, 8))
            {
                if (!_authenticated) continue;
                bool probe = clock.ElapsedMilliseconds - lastProbe >= 2000;
                if (probe) lastProbe = clock.ElapsedMilliseconds;
                bool hostPads = (_hostCaps & HostCapability.Gamepad) != 0;
                bool any = false;
                for (int i = 0; i < GamepadCodec.MaxPads; i++)
                {
                    // Unplugged pads are slow to query: check them only every ~2 s
                    if (!known[i] && !probe) continue;
                    GamepadState st;
                    bool connected = XInputReader.TryGetState(i, out st);
                    if (!connected)
                    {
                        if (known[i] && hostPads) SendPacketFireAndForget(RemotePacketType.GamepadState, GamepadCodec.Encode(i, new GamepadState()));
                        known[i] = false;
                        continue;
                    }
                    any = true;
                    if (!_windowActive) st = new GamepadState(); // never steer the partner PC from another window
                    if (!hostPads)
                    {
                        if (!_padHintShown && _hostCaps != 0 && _windowActive)
                        {
                            _padHintShown = true;
                            var op = Dispatcher.BeginInvoke(new Action(() => ShowHint(
                                "Controller found. To use it, install the free ViGEmBus driver on the partner PC.", 7)));
                            if (op == null) return;
                        }
                        known[i] = true;
                        continue;
                    }
                    if (!known[i] || !st.SameAs(last[i]))
                        SendPacketFireAndForget(RemotePacketType.GamepadState, GamepadCodec.Encode(i, st));
                    last[i] = st;
                    known[i] = true;
                }
                if (!any && WaitCancelled(token, 100)) break; // nothing plugged in: poll gently
            }
        }

        /// <summary>Connects straight to the host; on success the next packet we send over the relay is the switch marker.</summary>
        private async Task TryDirectAsync(List<System.Net.IPEndPoint> candidates, byte[] dtoken, CancellationToken token)
        {
            try
            {
                TcpClient client = await DirectLink.ConnectAsync(candidates, dtoken, 4000, token).ConfigureAwait(false);
                if (client == null || token.IsCancellationRequested) { if (client != null) client.Close(); return; }
                _directClient = client;
                _directStream = client.GetStream();
                EnqueuePacket(new OutgoingPacket { Type = RemotePacketType.DirectSwitch, Payload = new byte[0] });
            }
            catch { }
        }

        private async Task DirectReadLoopAsync(NetworkStream stream, string relayHost, CancellationToken token)
        {
            try
            {
                while (!token.IsCancellationRequested)
                {
                    byte[] frame = await DirectLink.ReadFrameAsync(stream, token).ConfigureAwait(false);
                    if (frame == null) throw new IOException("Partner PC closed the direct connection.");
                    await HandleBinaryFrameAsync(frame, relayHost, token).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                if (token.IsCancellationRequested) return;
                _endReason = ex is IOException ? ex.Message : "Direct connection lost: " + ex.Message;
                // Ending the relay socket ends the session through the normal path
                try { var ws = _ws; if (ws != null) ws.Abort(); } catch { }
            }
        }

        /// <summary>Receive thread: decode one AAC frame and queue it on the speakers.</summary>
        private void HandleAudioFrame(byte[] payload)
        {
            int rate, off, len;
            if (_soundFailed || !_soundWanted || !PacketCodec.TryDecodeAudioFrame(payload, out rate, out off, out len)) return;
            try
            {
                if (_aacDecoder == null || _aacRate != rate)
                {
                    if (_aacDecoder != null) { _aacDecoder.Dispose(); _aacDecoder = null; }
                    if (_player != null) { _player.Dispose(); _player = null; }
                    string err;
                    _aacDecoder = AacDecoder.TryCreate(rate, out err);
                    if (_aacDecoder == null) throw new InvalidOperationException(err);
                    _player = new WaveOutPlayer(rate);
                    _aacRate = rate;
                }
                byte[] pcm = _aacDecoder.Decode(payload, off, len);
                _player.Play(pcm);
            }
            catch (Exception ex)
            {
                _soundFailed = true;
                SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.DisableAudio });
                string msg = "Sound can't play on this PC: " + ex.Message;
                var op = Dispatcher.BeginInvoke(new Action(() => { ApplyHostCapabilities(); ShowHint(msg, 6); }));
                if (op == null) return;
            }
        }

        private void ToggleGameMode()
        {
            bool active = (_hostCaps & HostCapability.VideoActive) != 0;
            if (active || _gameModeRequested)
            {
                _gameModeRequested = false;
                _gameModeBtn.Content = "Game mode: Off";
                SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.DisableVideo });
            }
            else
            {
                _gameModeRequested = true;
                _gameModeBtn.Content = "Game mode: Starting...";
                SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.EnableVideo });
                if ((_hostCaps & HostCapability.RelativeMouse) != 0)
                    ShowHint("Game mode on. Press Ctrl+Alt+M to lock the mouse for camera control.", 4);
            }
        }

        /// <summary>Receive thread: decode one H.264 frame and hand the newest picture to the UI thread.</summary>
        private void HandleVideoFrame(byte[] payload, int wireBytes)
        {
            VideoFrameHeader h;
            int off, len;
            if (!PacketCodec.TryDecodeVideoFrame(payload, out h, out off, out len)) return;

            _bytesInWindow += wireBytes;
            if (len == 0)
            {
                // Pointer moved, picture unchanged
                var op = Dispatcher.BeginInvoke(new Action(() => ApplyVideoCursor(h)));
                if (op == null) return;
                return;
            }
            if (_viewerDecodeFailed) return;

            if (_decoder == null || _decoderW != h.VideoWidth || _decoderH != h.VideoHeight)
            {
                if (_decoder != null) { _decoder.Dispose(); _decoder = null; }
                string err;
                _decoder = H264Decoder.TryCreate(out err);
                if (_decoder == null)
                {
                    FailVideo("Game mode video could not start on this PC: " + err);
                    return;
                }
                _decoderW = h.VideoWidth;
                _decoderH = h.VideoHeight;
                _videoSynced = false;
            }

            if (!_videoSynced)
            {
                if (!h.IsKeyframe) { RequestKeyframeThrottled(); return; }
                _videoSynced = true;
            }

            DecodedFrame frame;
            try
            {
                frame = _decoder.Decode(payload, off, len);
            }
            catch (Exception)
            {
                _decoder.Dispose();
                _decoder = null;
                _videoSynced = false;
                RequestKeyframeThrottled();
                return;
            }
            if (frame == null) return;
            if (frame.CodedWidth < h.VideoWidth || frame.CodedHeight < h.VideoHeight) return;

            byte[] bgra;
            lock (_videoLock)
            {
                bgra = _spareVideo;
                _spareVideo = null;
            }
            int need = h.VideoWidth * h.VideoHeight * 4;
            if (bgra == null || bgra.Length != need) bgra = new byte[need];
            YuvConverter.Nv12ToBgra(frame.Nv12, frame.Stride, frame.UvOffset, h.VideoWidth, h.VideoHeight, bgra);
            _framesInWindow++;

            bool schedule;
            lock (_videoLock)
            {
                if (_pendingVideo != null && _spareVideo == null) _spareVideo = _pendingVideo; // UI was behind: drop the older picture
                _pendingVideo = bgra;
                _pendingVideoHeader = h;
                schedule = !_videoRenderScheduled;
                _videoRenderScheduled = true;
            }
            if (schedule)
            {
                var op = Dispatcher.BeginInvoke(DispatcherPriority.Render, new Action(RenderPendingVideo));
                if (op == null) return;
            }
        }

        private void RequestKeyframeThrottled()
        {
            long now = Stopwatch.GetTimestamp();
            if ((now - _lastKeyframeRequestTicks) * 1000 / Stopwatch.Frequency < 500) return;
            _lastKeyframeRequestTicks = now;
            SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RequestKeyframe });
        }

        private void FailVideo(string message)
        {
            _viewerDecodeFailed = true;
            SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.DisableVideo });
            var op = Dispatcher.BeginInvoke(new Action(() =>
            {
                _gameModeRequested = false;
                ApplyHostCapabilities();
                ShowHint(message, 6);
            }));
            if (op == null) return;
        }

        private void RenderPendingVideo()
        {
            byte[] bgra;
            VideoFrameHeader h;
            lock (_videoLock)
            {
                bgra = _pendingVideo;
                h = _pendingVideoHeader;
                _pendingVideo = null;
                _videoRenderScheduled = false;
            }
            if (bgra == null || h == null) return;

            if (_videoBitmap == null || _videoBitmap.PixelWidth != h.VideoWidth || _videoBitmap.PixelHeight != h.VideoHeight)
                _videoBitmap = new WriteableBitmap(h.VideoWidth, h.VideoHeight, 96, 96, PixelFormats.Bgr32, null);
            _videoBitmap.WritePixels(new Int32Rect(0, 0, h.VideoWidth, h.VideoHeight), bgra, h.VideoWidth * 4, 0);
            if (_screenImage.Source != _videoBitmap)
            {
                _canvasBitmap = null; // going back to region updates starts from a keyframe
                _screenSurface.Width = h.VideoWidth;
                _screenSurface.Height = h.VideoHeight;
                _screenImage.Source = _videoBitmap;
            }
            ApplyVideoCursor(h);

            lock (_videoLock)
            {
                if (_spareVideo == null) _spareVideo = bgra;
            }

            double elapsed = (DateTime.UtcNow - _statsWindowStart).TotalSeconds;
            if (elapsed >= 1.5)
            {
                _statsText.Text = string.Format("ID: {0}  •  {1}x{2} video  •  {3:0} fps  •  {4:0} KB/s  •  E2E AES-256",
                    _partnerId, h.VideoWidth, h.VideoHeight, _framesInWindow / elapsed, (_bytesInWindow / 1024.0) / elapsed);
                _framesInWindow = 0;
                _bytesInWindow = 0;
                _statsWindowStart = DateTime.UtcNow;
            }
            if (_overlayPanel.Visibility == Visibility.Visible)
                _overlayPanel.Visibility = Visibility.Collapsed;
        }

        private void ApplyVideoCursor(VideoFrameHeader h)
        {
            if (_screenImage.Source != _videoBitmap || _videoBitmap == null) return;
            if (h.CursorVisible && !_mouseLocked)
            {
                _cursorOffset.X = h.CursorX / 65535.0 * (h.VideoWidth - 1);
                _cursorOffset.Y = h.CursorY / 65535.0 * (h.VideoHeight - 1);
                _cursorShape.Visibility = Visibility.Visible;
            }
            else
            {
                _cursorShape.Visibility = Visibility.Collapsed;
            }
        }

        private void ShowHint(string text, int seconds)
        {
            _hintText.Text = text;
            _hintBanner.Visibility = Visibility.Visible;
            if (_hintTimer == null)
            {
                _hintTimer = new DispatcherTimer();
                _hintTimer.Tick += (s, e) => { _hintTimer.Stop(); _hintBanner.Visibility = Visibility.Collapsed; };
            }
            _hintTimer.Stop();
            _hintTimer.Interval = TimeSpan.FromSeconds(seconds);
            _hintTimer.Start();
        }

        // ---- MOUSE LOCK (RAW INPUT) ----
        [StructLayout(LayoutKind.Sequential)]
        private struct RAWINPUTDEVICE
        {
            public ushort usUsagePage;
            public ushort usUsage;
            public uint dwFlags;
            public IntPtr hwndTarget;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RAWINPUTHEADER
        {
            public uint dwType;
            public uint dwSize;
            public IntPtr hDevice;
            public IntPtr wParam;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeRect
        {
            public int Left, Top, Right, Bottom;
        }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool RegisterRawInputDevices([In] RAWINPUTDEVICE[] devices, uint count, uint size);

        [DllImport("user32.dll")]
        private static extern uint GetRawInputData(IntPtr hRawInput, uint command, IntPtr data, ref uint size, uint headerSize);

        [DllImport("user32.dll")]
        private static extern bool ClipCursor(ref NativeRect rect);

        [DllImport("user32.dll", EntryPoint = "ClipCursor")]
        private static extern bool ClipCursorNone(IntPtr rect);

        private const int WM_INPUT = 0x00FF;
        private const uint RID_INPUT = 0x10000003;
        private const uint RIDEV_REMOVE = 0x00000001;
        private const int RawMouseOffset = 24; // sizeof(RAWINPUTHEADER) on x64
        private const int RawBufferSize = 64;

        private void SetMouseLock(bool locked)
        {
            if (locked == _mouseLocked) return;
            if (locked && (!_authenticated || (_hostCaps & HostCapability.RelativeMouse) == 0 || _hwndSource == null)) return;

            var dev = new RAWINPUTDEVICE[1];
            dev[0].usUsagePage = 0x01; // generic desktop
            dev[0].usUsage = 0x02;     // mouse
            if (locked)
            {
                dev[0].dwFlags = 0;
                dev[0].hwndTarget = _hwndSource.Handle;
                if (!RegisterRawInputDevices(dev, 1, (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICE)))) return;
                if (_rawBuffer == IntPtr.Zero) _rawBuffer = Marshal.AllocHGlobal(RawBufferSize);
                _mouseLocked = true;
                Focus();
                Mouse.OverrideCursor = Cursors.None;
                ConfineCursorToCenter();
                _cursorShape.Visibility = Visibility.Collapsed;
                _lockMouseBtn.Content = "Unlock mouse";
                ShowHint("Mouse locked for game control. Press Ctrl+Alt+M to release it.", 4);
            }
            else
            {
                _mouseLocked = false;
                dev[0].dwFlags = RIDEV_REMOVE;
                dev[0].hwndTarget = IntPtr.Zero;
                RegisterRawInputDevices(dev, 1, (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICE)));
                ClipCursorNone(IntPtr.Zero);
                Mouse.OverrideCursor = null;
                // Never leave a button held down on the partner PC
                if ((_lockedButtons & 1) != 0) SendRelative(RemoteMouseAction.LeftUp, 0);
                if ((_lockedButtons & 2) != 0) SendRelative(RemoteMouseAction.RightUp, 0);
                if ((_lockedButtons & 4) != 0) SendRelative(RemoteMouseAction.MiddleUp, 0);
                _lockedButtons = 0;
                if (_lockMouseBtn != null) _lockMouseBtn.Content = "Lock mouse";
            }
        }

        private void ConfineCursorToCenter()
        {
            try
            {
                FrameworkElement target = _screenImage.ActualWidth > 1 ? (FrameworkElement)_screenImage : this;
                Point c = target.PointToScreen(new Point(target.ActualWidth / 2, target.ActualHeight / 2));
                var r = new NativeRect { Left = (int)c.X, Top = (int)c.Y, Right = (int)c.X + 1, Bottom = (int)c.Y + 1 };
                ClipCursor(ref r);
            }
            catch (InvalidOperationException) { }
        }

        private void SendRelative(RemoteMouseAction action, int wheel)
        {
            SendPacketFireAndForget(RemotePacketType.MouseEvent, PacketCodec.EncodeRelativeMouseEvent(action, 0, 0, wheel));
        }

        private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            if (msg != WM_INPUT || !_mouseLocked || _rawBuffer == IntPtr.Zero) return IntPtr.Zero;

            uint size = RawBufferSize;
            uint headerSize = (uint)Marshal.SizeOf(typeof(RAWINPUTHEADER));
            uint read = GetRawInputData(lParam, RID_INPUT, _rawBuffer, ref size, headerSize);
            if (read == uint.MaxValue || read < RawMouseOffset + 20) return IntPtr.Zero;
            if (Marshal.ReadInt32(_rawBuffer, 0) != 0) return IntPtr.Zero; // RIM_TYPEMOUSE

            ushort usFlags = (ushort)Marshal.ReadInt16(_rawBuffer, RawMouseOffset);
            ushort buttons = (ushort)Marshal.ReadInt16(_rawBuffer, RawMouseOffset + 4);
            short buttonData = Marshal.ReadInt16(_rawBuffer, RawMouseOffset + 6);
            int lastX = Marshal.ReadInt32(_rawBuffer, RawMouseOffset + 12);
            int lastY = Marshal.ReadInt32(_rawBuffer, RawMouseOffset + 16);

            if ((usFlags & 0x01) == 0 && (lastX != 0 || lastY != 0)) // relative device (not a tablet / remote session)
            {
                Interlocked.Add(ref _relDx, lastX);
                Interlocked.Add(ref _relDy, lastY);
                if (Interlocked.Exchange(ref _relFlushQueued, 1) == 0)
                    EnqueuePacket(new OutgoingPacket { IsRelativeFlush = true });
            }

            if (buttons != 0)
            {
                if ((buttons & 0x0001) != 0) { _lockedButtons |= 1; SendRelative(RemoteMouseAction.LeftDown, 0); }
                if ((buttons & 0x0002) != 0) { _lockedButtons &= ~1; SendRelative(RemoteMouseAction.LeftUp, 0); }
                if ((buttons & 0x0004) != 0) { _lockedButtons |= 2; SendRelative(RemoteMouseAction.RightDown, 0); }
                if ((buttons & 0x0008) != 0) { _lockedButtons &= ~2; SendRelative(RemoteMouseAction.RightUp, 0); }
                if ((buttons & 0x0010) != 0) { _lockedButtons |= 4; SendRelative(RemoteMouseAction.MiddleDown, 0); }
                if ((buttons & 0x0020) != 0) { _lockedButtons &= ~4; SendRelative(RemoteMouseAction.MiddleUp, 0); }
                if ((buttons & 0x0400) != 0) SendRelative(RemoteMouseAction.Wheel, buttonData);
            }
            return IntPtr.Zero;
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
                NetworkStream direct = _directStream;
                if (_directSend && direct != null) await DirectLink.WriteFrameAsync(direct, enc, token).ConfigureAwait(false);
                else await ws.SendAsync(new ArraySegment<byte>(enc), WebSocketMessageType.Binary, true, token).ConfigureAwait(false);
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
                NetworkStream direct = _directStream;
                if (_directSend && direct != null)
                {
                    await DirectLink.WriteFrameAsync(direct, enc, token).ConfigureAwait(false);
                }
                else if (_ws != null && _ws.State == WebSocketState.Open)
                {
                    await _ws.SendAsync(new ArraySegment<byte>(enc), WebSocketMessageType.Binary, true, token).ConfigureAwait(false);
                    if (type == RemotePacketType.DirectSwitch) _directSend = true; // our last relay packet
                }
            }
            catch { }
            finally
            {
                _sendLock.Release();
            }
        }

        private void CleanupSession()
        {
            SetMouseLock(false);
            if (_rawBuffer != IntPtr.Zero) { Marshal.FreeHGlobal(_rawBuffer); _rawBuffer = IntPtr.Zero; }
            if (_hwndSource != null) { _hwndSource.RemoveHook(WndProc); _hwndSource = null; }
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
                            NetworkStream direct = _directStream;
                            if (_directSend && direct != null) DirectLink.WriteFrameAsync(direct, bye, CancellationToken.None).Wait(500);
                            else _ws.SendAsync(new ArraySegment<byte>(bye), WebSocketMessageType.Binary, true, CancellationToken.None).Wait(500);
                        }
                        finally { _sendLock.Release(); }
                    }
                }
                catch { }
            }
            if (_cts != null) { try { _cts.Cancel(); } catch { } _cts.Dispose(); _cts = null; }
            if (_ws != null) { try { _ws.Abort(); _ws.Dispose(); } catch { } _ws = null; }
            if (_directClient != null) { try { _directClient.Close(); } catch { } _directClient = null; }
            _directStream = null;
            _session = null;
            _handshake = null;
            if (session != null) session.Dispose();
            _sendLock.Dispose();
        }
    }
}
