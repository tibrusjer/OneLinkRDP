using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace SecureRdpManager
{
    /// <summary>Plays a .onelinkrec session recording: play/pause, seek, 1x/2x/4x/8x speed.</summary>
    public sealed class RecordingPlayerWindow : Window
    {
        private readonly SessionRecordingReader _rec;
        private readonly Image _image;
        private readonly Grid _surface;
        private readonly System.Windows.Shapes.Path _cursor;
        private readonly TranslateTransform _cursorOffset = new TranslateTransform();
        private readonly Slider _slider;
        private readonly TextBlock _timeText;
        private readonly Button _playBtn;
        private readonly DispatcherTimer _timer;
        private readonly Stopwatch _tick = new Stopwatch();

        private WriteableBitmap _canvas;
        private int _next;          // next entry to draw
        private double _positionMs; // playback clock
        private double _speed = 1;
        private bool _playing;
        private bool _sliderFromCode;

        public static bool TryOpen(Window owner, string path)
        {
            SessionRecordingReader rec;
            try { rec = SessionRecordingReader.Open(path); }
            catch (Exception ex)
            {
                MessageBox.Show(owner, "Could not open the recording:\n\n" + ex.Message, "OneLink recording", MessageBoxButton.OK, MessageBoxImage.Warning);
                return false;
            }
            if (rec.Entries.Count == 0)
            {
                rec.Dispose();
                MessageBox.Show(owner, "This recording has no picture in it.", "OneLink recording", MessageBoxButton.OK, MessageBoxImage.Information);
                return false;
            }
            var w = new RecordingPlayerWindow(rec, path);
            if (owner != null && owner.IsVisible) w.Owner = owner;
            w.Show();
            return true;
        }

        public RecordingPlayerWindow(SessionRecordingReader rec, string path)
        {
            _rec = rec;
            string who = string.IsNullOrWhiteSpace(rec.RemoteName) ? RemoteProtocol.FormatPartnerId(rec.PartnerId) : rec.RemoteName;
            string when = rec.StartedUtc > DateTime.MinValue ? rec.StartedUtc.ToLocalTime().ToString("g") : Path.GetFileNameWithoutExtension(path);
            Title = "Recording: " + who + " (" + when + ")";
            Width = 1100;
            Height = 720;
            Background = UiTheme.BgCanvas;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;

            var root = new DockPanel();

            var bar = new DockPanel { Background = UiTheme.BgHeader, LastChildFill = true };
            DockPanel.SetDock(bar, Dock.Bottom);
            var left = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(10, 8, 10, 8) };
            _playBtn = UiTheme.CreatePrimaryButton("Pause");
            _playBtn.Padding = new Thickness(14, 5, 14, 5);
            _playBtn.Width = 80;
            _playBtn.Click += (s, e) => SetPlaying(!_playing);
            left.Children.Add(_playBtn);
            var speed = new ComboBox { Margin = new Thickness(8, 0, 0, 0), Width = 64, VerticalContentAlignment = VerticalAlignment.Center };
            foreach (string sp in new[] { "1x", "2x", "4x", "8x" }) speed.Items.Add(sp);
            speed.SelectedIndex = 0;
            speed.SelectionChanged += (s, e) => { _speed = Math.Pow(2, speed.SelectedIndex); };
            left.Children.Add(speed);
            _timeText = new TextBlock { Foreground = UiTheme.TextSecondary, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 0, 0), FontSize = 12.5 };
            left.Children.Add(_timeText);
            DockPanel.SetDock(left, Dock.Left);
            bar.Children.Add(left);
            _slider = new Slider { Minimum = 0, Maximum = Math.Max(1, rec.DurationMs), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 14, 0), IsMoveToPointEnabled = true };
            _slider.ValueChanged += (s, e) => { if (!_sliderFromCode) SeekTo(_slider.Value); };
            bar.Children.Add(_slider);
            root.Children.Add(bar);

            _image = new Image { Stretch = Stretch.Fill };
            RenderOptions.SetBitmapScalingMode(_image, BitmapScalingMode.HighQuality);
            _cursor = new System.Windows.Shapes.Path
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
            _surface = new Grid();
            _surface.Children.Add(_image);
            _surface.Children.Add(_cursor);
            root.Children.Add(new Viewbox { Child = _surface, Stretch = Stretch.Uniform, Margin = new Thickness(6) });
            Content = root;

            KeyDown += (s, e) =>
            {
                if (e.Key == Key.Space) { SetPlaying(!_playing); e.Handled = true; }
                else if (e.Key == Key.Right) { SeekTo(_positionMs + 10000); e.Handled = true; }
                else if (e.Key == Key.Left) { SeekTo(_positionMs - 10000); e.Handled = true; }
            };

            _timer = new DispatcherTimer(DispatcherPriority.Render) { Interval = TimeSpan.FromMilliseconds(33) };
            _timer.Tick += (s, e) => OnTick();
            Closed += (s, e) => { _timer.Stop(); _rec.Dispose(); };
            Loaded += (s, e) => { SeekTo(0); SetPlaying(true); };
        }

        private void SetPlaying(bool play)
        {
            if (play && _positionMs >= _rec.DurationMs) SeekTo(0); // replay from the start
            _playing = play;
            _playBtn.Content = play ? "Pause" : "Play";
            if (play) { _tick.Restart(); _timer.Start(); }
            else _timer.Stop();
        }

        private void OnTick()
        {
            double dt = _tick.Elapsed.TotalMilliseconds;
            _tick.Restart();
            _positionMs = Math.Min(_rec.DurationMs, _positionMs + dt * _speed);
            DrawUpTo(_positionMs);
            UpdateTimeline();
            if (_positionMs >= _rec.DurationMs) SetPlaying(false);
        }

        private void SeekTo(double ms)
        {
            ms = Math.Max(0, Math.Min(_rec.DurationMs, ms));
            _positionMs = ms;
            _canvas = null;
            _next = _rec.KeyframeIndexAtOrBefore((long)ms);
            DrawUpTo(ms);
            UpdateTimeline();
        }

        private void DrawUpTo(double ms)
        {
            var entries = _rec.Entries;
            while (_next < entries.Count && entries[_next].Milliseconds <= ms)
            {
                RecordingEntry e = entries[_next++];
                byte[] payload = _rec.ReadPayload(e);
                if (payload == null) continue;
                if (e.Type == RemotePacketType.ScreenFrame) DrawFrame(payload);
                else if (e.Type == RemotePacketType.ScreenUpdate) DrawUpdate(payload);
            }
        }

        private void DrawFrame(byte[] payload)
        {
            int sw, sh;
            byte[] jpeg;
            if (!PacketCodec.TryDecodeScreenFrame(payload, out sw, out sh, out jpeg)) return;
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
                _canvas = null;
                _cursor.Visibility = Visibility.Collapsed;
                _surface.Width = bmp.PixelWidth;
                _surface.Height = bmp.PixelHeight;
                _image.Source = bmp;
            }
            catch { }
        }

        private void DrawUpdate(byte[] payload)
        {
            ScreenUpdate upd;
            if (!PacketCodec.TryDecodeScreenUpdate(payload, out upd)) return;
            bool mismatch = _canvas == null || _canvas.PixelWidth != upd.CanvasWidth || _canvas.PixelHeight != upd.CanvasHeight;
            if (upd.IsKeyframe && mismatch)
            {
                _canvas = new WriteableBitmap(upd.CanvasWidth, upd.CanvasHeight, 96, 96, PixelFormats.Bgr32, null);
                _surface.Width = upd.CanvasWidth;
                _surface.Height = upd.CanvasHeight;
                _image.Source = _canvas;
            }
            else if (mismatch) return; // wait for the next keyframe

            foreach (ScreenRegion r in upd.Regions)
            {
                byte[] px = DecodeRegion(r);
                if (px != null) _canvas.WritePixels(new Int32Rect(r.X, r.Y, r.Width, r.Height), px, r.Width * 4, 0);
            }
            if (upd.CursorVisible)
            {
                _cursorOffset.X = upd.CursorX / 65535.0 * (upd.CanvasWidth - 1);
                _cursorOffset.Y = upd.CursorY / 65535.0 * (upd.CanvasHeight - 1);
                _cursor.Visibility = Visibility.Visible;
            }
            else _cursor.Visibility = Visibility.Collapsed;
        }

        private static byte[] DecodeRegion(ScreenRegion region)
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
                if (frame.Format != PixelFormats.Bgr32) frame = new FormatConvertedBitmap(frame, PixelFormats.Bgr32, null, 0);
                int stride = region.Width * 4;
                byte[] px = new byte[stride * region.Height];
                frame.CopyPixels(px, stride, 0);
                return px;
            }
            catch { return null; }
        }

        private void UpdateTimeline()
        {
            _sliderFromCode = true;
            _slider.Value = _positionMs;
            _sliderFromCode = false;
            _timeText.Text = FormatTime(_positionMs) + " / " + FormatTime(_rec.DurationMs);
        }

        public static string FormatTime(double ms)
        {
            var t = TimeSpan.FromMilliseconds(Math.Max(0, ms));
            return t.TotalHours >= 1 ? string.Format("{0}:{1:00}:{2:00}", (int)t.TotalHours, t.Minutes, t.Seconds)
                                     : string.Format("{0}:{1:00}", (int)t.TotalMinutes, t.Seconds);
        }
    }
}
