using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Threading;
using System.Windows.Forms;
using SecureRdpManager;

// Measures how much data the change-only screen stream sends, using the same capture, tile diff, pacing
// and JPEG encoder as ScreenHostEngine.RegionStreamLoop, on a still desktop and on a few busy scenarios
// that the tool animates itself. Also checks that the GDI fallback can capture every monitor.
//
// Usage: StreamBench.exe [outDir] [secondsPerRun] [--gdi]
public static class StreamBench
{
    const int MinUpdateIntervalMs = 33; // keep in step with ScreenHostEngine
    static bool _forceGdi;

    [STAThread]
    public static int Main(string[] args)
    {
        string outDir = args.Length > 0 && !args[0].StartsWith("--") ? args[0] : ".";
        int seconds = args.Length > 1 && !args[1].StartsWith("--") ? int.Parse(args[1]) : 10;
        foreach (string a in args) if (a == "--gdi") _forceGdi = true;
        Directory.CreateDirectory(outDir);
        int failures = 0;

        Console.WriteLine("== Monitors ==");
        List<MonitorDescriptor> mons = ScreenCapturerFactory.ListMonitors();
        foreach (var m in mons) Console.WriteLine("  [" + m.Index + "] " + m + " at " + m.Left + "," + m.Top + " " + m.Name);

        Console.WriteLine("== GDI fallback, every monitor ==");
        for (int i = 0; i < mons.Count; i++)
        {
            try
            {
                using (var cap = new GdiScreenCapturer(i))
                using (var tracker = new DirtyTileTracker(cap.Width, cap.Height))
                {
                    var cursor = new CursorState();
                    CaptureStatus st = cap.Capture(tracker, 100, ref cursor);
                    bool sizeOk = cap.Width == mons[i].Width && cap.Height == mons[i].Height;
                    double nonBlack = NonBlackFraction(tracker);
                    string png = Path.Combine(outDir, "gdi-monitor-" + (i + 1) + ".png");
                    SaveTracker(tracker, png);
                    Console.WriteLine(string.Format("  [{0}] {1} {2}x{3} from {4},{5} sizeMatches={6} nonBlack={7:P0} cursor={8},{9} visible={10} -> {11}",
                        i, st, cap.Width, cap.Height, cap.Left, cap.Top, sizeOk, nonBlack, cursor.X, cursor.Y, cursor.Visible, Path.GetFileName(png)));
                    if (st != CaptureStatus.Frame || !sizeOk || nonBlack < 0.02) failures++;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("  [" + i + "] FAILED: " + ex.Message);
                failures++;
            }
        }

        int primary = 0;
        for (int i = 0; i < mons.Count; i++) if (mons[i].IsPrimary) { primary = i; break; }
        MonitorDescriptor pm = mons[primary];

        // UI thread for the busy scenarios
        Form form = null;
        var ready = new ManualResetEvent(false);
        var ui = new Thread(() =>
        {
            Application.EnableVisualStyles();
            form = new Form { FormBorderStyle = FormBorderStyle.None, StartPosition = FormStartPosition.Manual, TopMost = true, ShowInTaskbar = false };
            form.Bounds = new Rectangle(0, 0, 10, 10);
            form.Load += (s, e) => ready.Set();
            Application.Run(form);
        });
        ui.SetApartmentState(ApartmentState.STA);
        ui.IsBackground = true;
        ui.Start();
        ready.WaitOne();
        form.Invoke((Action)(() => form.Hide()));

        var scenarios = new List<Scenario>
        {
            new Scenario("Still desktop", null),
            new Scenario("Typing (8 chars/s)", f => Typing(f, pm)),
            new Scenario("Scrolling a page", f => Scrolling(f, pm)),
            new Scenario("Dragging a window", f => Dragging(f, pm)),
            new Scenario("Video 640x360 @30fps", f => Video(f, pm, 640, 360)),
        };

        Console.WriteLine("== Data use on the main monitor (" + pm.Width + "x" + pm.Height + "), " + seconds + " s per run ==");
        Console.WriteLine("  Scenario               | Quality  | Keyframe   | Avg KB/s | Peak KB/s (1s) | Updates/s | Capturer");
        foreach (Scenario sc in scenarios)
        {
            foreach (StreamQuality q in new[] { StreamQuality.Smooth, StreamQuality.Balanced, StreamQuality.HD })
            {
                Action stop = null;
                if (sc.Start != null) form.Invoke((Action)(() => { stop = sc.Start(form); }));
                Thread.Sleep(400);
                Result r = Run(primary, q, seconds);
                if (stop != null) form.Invoke(stop);
                Console.WriteLine(string.Format("  {0,-22} | {1,-8} | {2,7:N0} KB | {3,8:N1} | {4,14:N1} | {5,9:N1} | {6}",
                    sc.Name, q, r.KeyframeBytes / 1024.0, r.AvgBytesPerSec / 1024.0, r.PeakBytesPerSec / 1024.0, r.UpdatesPerSec, r.Kind));
                if (r.Kind == null) failures++;
            }
        }

        form.Invoke((Action)(() => form.Close()));
        Console.WriteLine(failures == 0 ? "BENCH PASS" : "BENCH FAIL (" + failures + ")");
        return failures == 0 ? 0 : 1;
    }

    sealed class Scenario
    {
        public string Name; public Func<Form, Action> Start;
        public Scenario(string n, Func<Form, Action> s) { Name = n; Start = s; }
    }

    sealed class Result
    {
        public long KeyframeBytes; public double AvgBytesPerSec; public double PeakBytesPerSec; public double UpdatesPerSec; public string Kind;
    }

    /// <summary>Wire size of one encrypted packet: type byte + AES-CBC padding + seq + IV + HMAC tag + WebSocket header.</summary>
    static long WireBytes(int payloadLength)
    {
        int plain = 1 + payloadLength;
        int cipher = (plain / 16 + 1) * 16;
        int body = E2ESessionCipher.SequenceSize + E2ESessionCipher.IvSize + cipher + E2ESessionCipher.TagSize;
        return body + (body < 126 ? 2 : (body < 65536 ? 4 : 10));
    }

    /// <summary>Mirrors RegionStreamLoop: pace to 33 ms, capture, diff tiles, encode the changed regions.</summary>
    static Result Run(int monitor, StreamQuality quality, int seconds)
    {
        var res = new Result();
        string err;
        IScreenCapturer capturer = _forceGdi ? new GdiScreenCapturer(monitor) : ScreenCapturerFactory.Create(monitor, out err);
        if (capturer == null) return res;
        res.Kind = capturer.Kind;
        var encoder = new RegionFrameEncoder();
        using (capturer)
        using (var tracker = new DirtyTileTracker(capturer.Width, capturer.Height))
        {
            var cursor = new CursorState();
            var sentCursor = new CursorState { X = -1, Y = -1 };
            bool keyframe = true, haveImage = false;
            long total = 0, windowBytes = 0, peak = 0; int updates = 0;
            var sinceSend = Stopwatch.StartNew();
            var clock = Stopwatch.StartNew();
            var window = Stopwatch.StartNew();
            Stopwatch measured = null;

            while (measured == null || measured.ElapsedMilliseconds < seconds * 1000)
            {
                long waitMs = MinUpdateIntervalMs - sinceSend.ElapsedMilliseconds;
                if (waitMs > 0) Thread.Sleep((int)waitMs);

                CaptureStatus st = capturer.Capture(tracker, 100, ref cursor);
                if (st == CaptureStatus.Frame) haveImage = true;
                if (st == CaptureStatus.AccessLost || st == CaptureStatus.Failed) { Thread.Sleep(100); continue; }

                if (measured != null && window.ElapsedMilliseconds >= 1000)
                {
                    peak = Math.Max(peak, windowBytes * 1000 / Math.Max(1, window.ElapsedMilliseconds));
                    windowBytes = 0; window.Restart();
                }
                if (!haveImage) continue;

                List<PixelRect> dirty = tracker.TakeDirtyRects();
                bool cursorMoved = !cursor.SameAs(sentCursor);
                if (!keyframe && dirty.Count == 0 && !cursorMoved)
                {
                    if (!capturer.BlocksUntilChange) Thread.Sleep(40);
                    continue;
                }

                long bytes = 0;
                foreach (ScreenUpdate u in encoder.Encode(tracker, dirty, keyframe, quality, (byte)monitor, cursor))
                    bytes += WireBytes(PacketCodec.EncodeScreenUpdate(u).Length);

                if (keyframe)
                {
                    res.KeyframeBytes = bytes;
                    measured = Stopwatch.StartNew(); // steady state starts after the first full picture
                    window.Restart();
                }
                else
                {
                    total += bytes; windowBytes += bytes; updates++;
                }
                keyframe = false;
                sentCursor = cursor;
                sinceSend.Restart();
            }
            double secs = measured.ElapsedMilliseconds / 1000.0;
            res.AvgBytesPerSec = total / secs;
            res.PeakBytesPerSec = Math.Max(peak, windowBytes);
            res.UpdatesPerSec = updates / secs;
        }
        return res;
    }

    // ---- Busy scenarios (each returns an Action that stops it; all run on the UI thread) ----

    static Action Typing(Form f, MonitorDescriptor pm)
    {
        var box = new TextBox { Multiline = true, Dock = DockStyle.Fill, Font = new Font("Segoe UI", 12f), ScrollBars = ScrollBars.Vertical };
        Show(f, box, new Rectangle(Logical(pm, 0.25, 0.25), new Size(800, 500)));
        const string text = "The quick brown fox jumps over the lazy dog while the remote helper watches the cursor move. ";
        int i = 0;
        var t = new System.Windows.Forms.Timer { Interval = 125 };
        t.Tick += (s, e) => { box.AppendText(text[i++ % text.Length].ToString()); };
        t.Start();
        return () => { t.Stop(); t.Dispose(); Hide(f, box); };
    }

    static Action Scrolling(Form f, MonitorDescriptor pm)
    {
        var sb = new System.Text.StringBuilder();
        for (int i = 0; i < 3000; i++) sb.AppendLine("Line " + i + ": Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore.");
        var box = new RichTextBox { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 11f), Text = sb.ToString(), ReadOnly = true };
        Show(f, box, new Rectangle(Logical(pm, 0.1, 0.05), new Size(1200, 900)));
        var t = new System.Windows.Forms.Timer { Interval = 50 };
        const int WM_VSCROLL = 0x115, SB_LINEDOWN = 1;
        t.Tick += (s, e) => { for (int k = 0; k < 2; k++) SendMessage(box.Handle, WM_VSCROLL, new IntPtr(SB_LINEDOWN), IntPtr.Zero); };
        t.Start();
        return () => { t.Stop(); t.Dispose(); Hide(f, box); };
    }

    static Action Dragging(Form f, MonitorDescriptor pm)
    {
        var panel = new Label { Dock = DockStyle.Fill, BackColor = Color.SteelBlue, ForeColor = Color.White, Font = new Font("Segoe UI", 20f), Text = "Dragged window", TextAlign = ContentAlignment.MiddleCenter };
        Point origin = Logical(pm, 0.1, 0.2);
        Show(f, panel, new Rectangle(origin, new Size(600, 400)));
        int step = 0;
        var t = new System.Windows.Forms.Timer { Interval = 16 };
        t.Tick += (s, e) => { step++; f.Location = new Point(origin.X + (step * 6) % 700, origin.Y + (int)(80 * Math.Sin(step / 20.0))); };
        t.Start();
        return () => { t.Stop(); t.Dispose(); Hide(f, panel); };
    }

    static Action Video(Form f, MonitorDescriptor pm, int w, int h)
    {
        var pic = new PictureBox { Dock = DockStyle.Fill, SizeMode = PictureBoxSizeMode.Normal };
        Show(f, pic, new Rectangle(Logical(pm, 0.3, 0.3), new Size(w, h)));
        var bmp = new Bitmap(w, h, PixelFormat.Format32bppRgb);
        int frame = 0;
        var rnd = new Random(1);
        var t = new System.Windows.Forms.Timer { Interval = 33 };
        t.Tick += (s, e) =>
        {
            frame++;
            using (var g = Graphics.FromImage(bmp))
            {
                // Moving gradient sky, drifting shapes and a little noise: compresses like real footage, not like flat UI
                using (var br = new System.Drawing.Drawing2D.LinearGradientBrush(new Rectangle(0, 0, w, h),
                    Color.FromArgb(40, 90 + (int)(60 * Math.Sin(frame / 30.0)), 160), Color.FromArgb(220, 160, 80), 45f + frame % 360))
                    g.FillRectangle(br, 0, 0, w, h);
                for (int k = 0; k < 12; k++)
                {
                    int cx = (int)((w / 2) + (w / 3) * Math.Sin(frame / 25.0 + k));
                    int cy = (int)((h / 2) + (h / 3) * Math.Cos(frame / 33.0 + k * 1.7));
                    using (var b = new SolidBrush(Color.FromArgb(160, (k * 40) % 255, (k * 90) % 255, (k * 20 + 100) % 255)))
                        g.FillEllipse(b, cx - 40, cy - 40, 80 + k * 4, 80 + k * 4);
                }
                for (int k = 0; k < 400; k++) bmp.SetPixel(rnd.Next(w), rnd.Next(h), Color.FromArgb(rnd.Next(256), rnd.Next(256), rnd.Next(256)));
            }
            pic.Image = bmp;
            pic.Invalidate();
        };
        t.Start();
        return () => { t.Stop(); t.Dispose(); pic.Image = null; Hide(f, pic); bmp.Dispose(); };
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    /// <summary>A point inside the main monitor in this (DPI-unaware) form's coordinates.</summary>
    static Point Logical(MonitorDescriptor pm, double fx, double fy)
    {
        Rectangle b = Screen.PrimaryScreen.Bounds;
        return new Point(b.Left + (int)(b.Width * fx), b.Top + (int)(b.Height * fy));
    }

    static void Show(Form f, Control c, Rectangle bounds)
    {
        f.Controls.Add(c);
        f.Bounds = bounds;
        f.Show();
        f.BringToFront();
    }

    static void Hide(Form f, Control c)
    {
        f.Hide();
        f.Controls.Remove(c);
        c.Dispose();
    }

    static double NonBlackFraction(DirtyTileTracker t)
    {
        byte[] px = t.Pixels; long nonBlack = 0, samples = 0;
        for (int i = 0; i < px.Length; i += 4 * 97) { samples++; if (px[i] > 8 || px[i + 1] > 8 || px[i + 2] > 8) nonBlack++; }
        return samples == 0 ? 0 : (double)nonBlack / samples;
    }

    static void SaveTracker(DirtyTileTracker t, string path)
    {
        using (var bmp = new Bitmap(t.Width, t.Height, t.Stride, PixelFormat.Format32bppRgb, t.PixelPointer))
        using (var small = new Bitmap(bmp, new Size(Math.Max(1, t.Width / 2), Math.Max(1, t.Height / 2))))
            small.Save(path, ImageFormat.Png);
    }
}
