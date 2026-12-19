using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace SecureRdpManager
{
    /// <summary>
    /// Shows the viewer's drawings on the host: a transparent, click-through, topmost window over the whole
    /// virtual desktop. Positioned in physical pixels with SetWindowPos and drawn in pixels (scaled by the DPI),
    /// so the strokes land where the viewer drew them. Strokes fade 30 s after they were drawn.
    /// </summary>
    public sealed class AnnotationOverlay : Window
    {
        private const double StrokeLifetimeSeconds = 30;
        private readonly Canvas _canvas = new Canvas { IsHitTestVisible = false };
        private readonly List<KeyValuePair<Polyline, DateTime>> _strokes = new List<KeyValuePair<Polyline, DateTime>>();
        private readonly DispatcherTimer _fade;
        private Polyline _current;
        private int _originX, _originY;

        public AnnotationOverlay()
        {
            WindowStyle = WindowStyle.None;
            AllowsTransparency = true;
            Background = Brushes.Transparent;
            Topmost = true;
            ShowInTaskbar = false;
            ShowActivated = false;
            ResizeMode = ResizeMode.NoResize;
            Title = "OneLink drawing";
            Content = _canvas;
            SourceInitialized += (s, e) => PlaceOverVirtualDesktop();
            _fade = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _fade.Tick += (s, e) => FadeOld();
            _fade.Start();
            Closed += (s, e) => _fade.Stop();
        }

        private void PlaceOverVirtualDesktop()
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            int ex = GetWindowLong(hwnd, GWL_EXSTYLE);
            SetWindowLong(hwnd, GWL_EXSTYLE, ex | WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE);
            _originX = GetSystemMetrics(SM_XVIRTUALSCREEN);
            _originY = GetSystemMetrics(SM_YVIRTUALSCREEN);
            int w = GetSystemMetrics(SM_CXVIRTUALSCREEN), h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            SetWindowPos(hwnd, HWND_TOPMOST, _originX, _originY, w, h, SWP_NOACTIVATE | SWP_SHOWWINDOW);
            // Draw in physical pixels: undo WPF's DPI scaling.
            var src = PresentationSource.FromVisual(this);
            if (src != null && src.CompositionTarget != null)
            {
                Matrix m = src.CompositionTarget.TransformFromDevice;
                _canvas.LayoutTransform = new ScaleTransform(m.M11, m.M22);
            }
        }

        public void Apply(AnnotationEvent e)
        {
            if (e.Op == AnnotationOp.Clear)
            {
                _canvas.Children.Clear();
                _strokes.Clear();
                _current = null;
                return;
            }
            if (e.Op == AnnotationOp.StrokeStart || _current == null)
            {
                byte[] c = BitConverter.GetBytes(e.Color);
                _current = new Polyline
                {
                    Stroke = new SolidColorBrush(Color.FromArgb(0xFF, c[2], c[1], c[0])),
                    StrokeThickness = 5,
                    StrokeLineJoin = PenLineJoin.Round,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    Opacity = 0.9
                };
                _canvas.Children.Add(_current);
                _strokes.Add(new KeyValuePair<Polyline, DateTime>(_current, DateTime.UtcNow));
            }
            for (int i = 0; i + 1 < e.Points.Count; i += 2)
                _current.Points.Add(new Point(e.Points[i] - _originX, e.Points[i + 1] - _originY));
            if (_strokes.Count > 0) _strokes[_strokes.Count - 1] = new KeyValuePair<Polyline, DateTime>(_current, DateTime.UtcNow);
        }

        private void FadeOld()
        {
            DateTime now = DateTime.UtcNow;
            for (int i = _strokes.Count - 1; i >= 0; i--)
            {
                double age = (now - _strokes[i].Value).TotalSeconds;
                if (age >= StrokeLifetimeSeconds)
                {
                    _canvas.Children.Remove(_strokes[i].Key);
                    if (_strokes[i].Key == _current) _current = null;
                    _strokes.RemoveAt(i);
                }
                else if (age > StrokeLifetimeSeconds - 5)
                    _strokes[i].Key.Opacity = 0.9 * (StrokeLifetimeSeconds - age) / 5;
            }
        }

        private const int GWL_EXSTYLE = -20;
        private const int WS_EX_TRANSPARENT = 0x20, WS_EX_LAYERED = 0x80000, WS_EX_TOOLWINDOW = 0x80, WS_EX_NOACTIVATE = 0x08000000;
        private const int SM_XVIRTUALSCREEN = 76, SM_YVIRTUALSCREEN = 77, SM_CXVIRTUALSCREEN = 78, SM_CYVIRTUALSCREEN = 79;
        private static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
        private const uint SWP_NOACTIVATE = 0x0010, SWP_SHOWWINDOW = 0x0040;

        [DllImport("user32.dll")] private static extern int GetWindowLong(IntPtr hWnd, int nIndex);
        [DllImport("user32.dll")] private static extern int SetWindowLong(IntPtr hWnd, int nIndex, int dwNewLong);
        [DllImport("user32.dll")] private static extern int GetSystemMetrics(int index);
        [DllImport("user32.dll")] private static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
    }
}
