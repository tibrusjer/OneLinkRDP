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
        private readonly E2ESessionCipher _cipher;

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
            _cipher = new E2ESessionCipher(partnerId, sessionPin);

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

            var winKeyBtn = UiTheme.CreateSecondaryButton("Win Key");
            winKeyBtn.Padding = new Thickness(10, 5, 10, 5);
            winKeyBtn.FontSize = 12;
            winKeyBtn.Margin = new Thickness(0, 0, 6, 0);
            winKeyBtn.Click += (s, e) => SendPacketFireAndForget(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.WinKey });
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

                UpdateOverlay("Waiting for Host Approval...", "Authenticating encrypted PIN over " + relayHost + "...");

                // Send encrypted AuthHello with our computer name
                byte[] helloPayload = Encoding.UTF8.GetBytes(_viewerName);
                await SendEncryptedAsync(RemotePacketType.AuthHello, helloPayload, token);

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
                        if (txt.Contains("peer_left"))
                            throw new IOException("Partner PC disconnected or rejected the Session PIN.");
                    }
                    else if (res.MessageType == WebSocketMessageType.Binary)
                    {
                        byte[] raw = ms.ToArray();
                        RemotePacketType type;
                        byte[] payload;
                        if (!_cipher.TryDecryptPacket(raw, out type, out payload))
                        {
                            throw new IOException("Authentication failed — check that your Session PIN matches the partner PC.");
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
                    }
                }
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
            byte[] enc = _cipher.EncryptPacket(type, payload);
            await _sendLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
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
            if (_ws != null && _ws.State == WebSocketState.Open)
            {
                try
                {
                    byte[] bye = _cipher.EncryptPacket(RemotePacketType.Disconnect, new byte[0]);
                    _ws.SendAsync(new ArraySegment<byte>(bye), WebSocketMessageType.Binary, true, CancellationToken.None).Wait(500);
                }
                catch { }
            }
            if (_cts != null) { try { _cts.Cancel(); } catch { } _cts.Dispose(); _cts = null; }
            if (_ws != null) { try { _ws.Abort(); _ws.Dispose(); } catch { } _ws = null; }
            _cipher.Dispose();
            _sendLock.Dispose();
        }
    }
}
