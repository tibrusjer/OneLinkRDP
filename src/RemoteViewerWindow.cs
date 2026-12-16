using System;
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
        private Border _overlayPanel;
        private TextBlock _overlayTitle;
        private TextBlock _overlaySub;

        private bool _isFullscreen;
        private WindowState _prevWindowState;
        private ResizeMode _prevResizeMode;
        private long _lastMoveTicks;
        private int _framesInWindow;
        private long _bytesInWindow;
        private DateTime _statsWindowStart = DateTime.UtcNow;

        public RemoteViewerWindow(string primaryRelayUrl, string fallbackRelayUrl, string relaySecret, string partnerId, string sessionPin, string viewerName)
        {
            _primaryRelayUrl = primaryRelayUrl;
            _fallbackRelayUrl = fallbackRelayUrl;
            _relaySecret = (relaySecret ?? "").Trim();
            _partnerId = RemoteProtocol.FormatPartnerId(partnerId);
            _roomToken = RemoteProtocol.DeriveRelayRoomToken(partnerId);
            _viewerName = string.IsNullOrWhiteSpace(viewerName) ? Environment.MachineName : viewerName.Trim();
            _handshake = RemoteHandshake.ForViewer(partnerId, sessionPin);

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
                byte cmd = _qualityCombo.SelectedIndex == 0 ? (byte)StreamQuality.Smooth :
                           (_qualityCombo.SelectedIndex == 2 ? (byte)StreamQuality.HD : (byte)StreamQuality.Balanced);
                SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { cmd });
            };
            rightBtns.Children.Add(_qualityCombo);

            var winKeyBtn = UiTheme.CreateSecondaryButton("Win Key");
            winKeyBtn.Padding = new Thickness(10, 5, 10, 5);
            winKeyBtn.FontSize = 12;
            winKeyBtn.Margin = new Thickness(0, 0, 6, 0);
            winKeyBtn.Click += (s, e) => SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { 5 });
            rightBtns.Children.Add(winKeyBtn);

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
                Stretch = Stretch.Uniform,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Cursor = Cursors.Arrow
            };
            RenderOptions.SetBitmapScalingMode(_screenImage, BitmapScalingMode.HighQuality);

            _screenImage.MouseMove += OnImageMouseMove;
            _screenImage.MouseDown += OnImageMouseDown;
            _screenImage.MouseUp += OnImageMouseUp;
            _screenImage.MouseWheel += OnImageMouseWheel;
            canvasGrid.Children.Add(_screenImage);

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

            Grid.SetRow(canvasGrid, 1);
            root.Children.Add(canvasGrid);
            Content = root;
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
                    UpdateOverlay("Connection Closed", ex.Message);
                }));
                if (op == null) return;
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

                        if (type == RemotePacketType.AuthResult)
                        {
                            bool ok = payload.Length > 0 && payload[0] == 1;
                            string msg = payload.Length > 1 ? Encoding.UTF8.GetString(payload, 1, payload.Length - 1) : "";
                            if (!ok)
                                throw new IOException(string.IsNullOrWhiteSpace(msg) ? "Access declined by partner PC." : msg);

                            await Dispatcher.InvokeAsync(() =>
                            {
                                Title = AppVersion.ProductName + " — " + (string.IsNullOrWhiteSpace(msg) ? _partnerId : msg) + " (" + _partnerId + ")";
                                SetStatusPill("● Live (" + relayHost + ")", true);
                                _overlayPanel.Visibility = Visibility.Collapsed;
                            });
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
                        else if (type == RemotePacketType.Disconnect)
                        {
                            throw new IOException("Partner PC stopped the remote control session.");
                        }
                    }
                }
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

            RemoteMouseAction act;
            if (e.ChangedButton == MouseButton.Left) act = RemoteMouseAction.LeftDown;
            else if (e.ChangedButton == MouseButton.Right) act = RemoteMouseAction.RightDown;
            else if (e.ChangedButton == MouseButton.Middle) act = RemoteMouseAction.MiddleDown;
            else return;

            SendPacketFireAndForget(RemotePacketType.MouseEvent, PacketCodec.EncodeMouseEvent(act, nx, ny, 0));
        }

        private void OnImageMouseUp(object sender, MouseButtonEventArgs e)
        {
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
            if (_ws == null || _ws.State != WebSocketState.Open || _cts == null || _cts.IsCancellationRequested) return;
            var token = _cts.Token;
            var unused = Task.Run(() => SendEncryptedAsync(type, payload, token), token);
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

        private void CleanupSession()
        {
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
