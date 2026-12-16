using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;

namespace SecureRdpManager
{
    /// <summary>Integer rectangle in pixels (no System.Drawing dependency so it is cheap to test).</summary>
    public struct PixelRect
    {
        public int X;
        public int Y;
        public int Width;
        public int Height;

        public PixelRect(int x, int y, int width, int height)
        {
            X = x; Y = y; Width = width; Height = height;
        }

        public int Right { get { return X + Width; } }
        public int Bottom { get { return Y + Height; } }
        public long Area { get { return (long)Width * Height; } }

        public override string ToString()
        {
            return X + "," + Y + " " + Width + "x" + Height;
        }
    }

    /// <summary>Mouse pointer position in source (monitor) pixels.</summary>
    public struct CursorState
    {
        public int X;
        public int Y;
        public bool Visible;

        public bool SameAs(CursorState other)
        {
            return X == other.X && Y == other.Y && Visible == other.Visible;
        }
    }

    /// <summary>
    /// Keeps the last captured frame (BGRA, 4 bytes per pixel) and tracks which fixed-size tiles really
    /// changed. Capturers feed it candidate regions (all of the screen for GDI, only the OS-reported dirty
    /// and move rectangles for Desktop Duplication); pixels are compared before they are copied, so a
    /// region that was repainted with identical content does not cost any bandwidth.
    /// </summary>
    public sealed class DirtyTileTracker : IDisposable
    {
        public const int BytesPerPixel = 4;
        public const int DefaultTileSize = 64;

        private readonly int _width;
        private readonly int _height;
        private readonly int _stride;
        private readonly int _tileSize;
        private readonly int _tilesX;
        private readonly int _tilesY;
        private readonly byte[] _pixels;
        private readonly bool[] _dirty;
        private readonly byte[] _scratch;
        private GCHandle _pin;
        private IntPtr _base;
        private int _dirtyCount;

        private static bool _memcmpAvailable = true;

        [DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl, EntryPoint = "memcmp")]
        private static extern int NativeMemcmp(IntPtr a, IntPtr b, UIntPtr count);

        public DirtyTileTracker(int width, int height) : this(width, height, DefaultTileSize) { }

        public DirtyTileTracker(int width, int height, int tileSize)
        {
            if (width <= 0 || height <= 0) throw new ArgumentException("Frame size must be positive.");
            if (tileSize < 8) throw new ArgumentException("Tile size must be at least 8.");
            _width = width;
            _height = height;
            _stride = width * BytesPerPixel;
            _tileSize = tileSize;
            _tilesX = (width + tileSize - 1) / tileSize;
            _tilesY = (height + tileSize - 1) / tileSize;
            _pixels = new byte[_stride * height];
            _dirty = new bool[_tilesX * _tilesY];
            _scratch = new byte[tileSize * BytesPerPixel];
            _pin = GCHandle.Alloc(_pixels, GCHandleType.Pinned);
            _base = _pin.AddrOfPinnedObject();
        }

        public int Width { get { return _width; } }
        public int Height { get { return _height; } }
        public int Stride { get { return _stride; } }
        public int TileSize { get { return _tileSize; } }
        public byte[] Pixels { get { return _pixels; } }
        public IntPtr PixelPointer { get { return _base; } }
        public int DirtyTileCount { get { return _dirtyCount; } }

        public void MarkAllDirty()
        {
            for (int i = 0; i < _dirty.Length; i++) _dirty[i] = true;
            _dirtyCount = _dirty.Length;
        }

        /// <summary>
        /// Copies rect (x,y,w,h) from a full source surface (origin at 0,0, BGRA) into the frame buffer and
        /// marks the tiles whose pixels differ. Returns the number of tiles that became dirty.
        /// </summary>
        public int UpdateFromSurface(IntPtr surface, int surfaceStride, int x, int y, int w, int h)
        {
            if (surface == IntPtr.Zero) return 0;
            int x0 = Math.Max(0, x), y0 = Math.Max(0, y);
            int x1 = Math.Min(_width, x + w), y1 = Math.Min(_height, y + h);
            if (x1 <= x0 || y1 <= y0) return 0;

            int before = _dirtyCount;
            int firstTx = x0 / _tileSize;
            int lastTx = (x1 - 1) / _tileSize;

            for (int row = y0; row < y1; row++)
            {
                int tileRow = (row / _tileSize) * _tilesX;
                long srcRow = (long)row * surfaceStride;
                int dstRow = row * _stride;

                for (int tx = firstTx; tx <= lastTx; tx++)
                {
                    int segX0 = Math.Max(x0, tx * _tileSize);
                    int segX1 = Math.Min(x1, (tx + 1) * _tileSize);
                    int len = (segX1 - segX0) * BytesPerPixel;
                    IntPtr src = new IntPtr(surface.ToInt64() + srcRow + (long)segX0 * BytesPerPixel);
                    int dstOff = dstRow + segX0 * BytesPerPixel;
                    int tileIdx = tileRow + tx;

                    if (_dirty[tileIdx])
                    {
                        Marshal.Copy(src, _pixels, dstOff, len);
                        continue;
                    }

                    if (!SegmentEquals(src, dstOff, len))
                    {
                        _dirty[tileIdx] = true;
                        _dirtyCount++;
                        Marshal.Copy(src, _pixels, dstOff, len);
                    }
                }
            }
            return _dirtyCount - before;
        }

        private bool SegmentEquals(IntPtr src, int dstOff, int len)
        {
            if (_memcmpAvailable)
            {
                try
                {
                    return NativeMemcmp(src, new IntPtr(_base.ToInt64() + dstOff), new UIntPtr((uint)len)) == 0;
                }
                catch (DllNotFoundException) { _memcmpAvailable = false; }
                catch (EntryPointNotFoundException) { _memcmpAvailable = false; }
            }

            Marshal.Copy(src, _scratch, 0, len);
            for (int i = 0; i < len; i++)
            {
                if (_scratch[i] != _pixels[dstOff + i]) return false;
            }
            return true;
        }

        /// <summary>
        /// Returns the changed area as a small set of rectangles (horizontal runs of dirty tiles, merged
        /// vertically when they line up) in source pixels, and clears the dirty state.
        /// </summary>
        public List<PixelRect> TakeDirtyRects()
        {
            var result = new List<PixelRect>();
            if (_dirtyCount == 0) return result;

            // Open runs from the previous tile row, keyed by "startTx:endTx" -> index in result
            var open = new Dictionary<long, int>();
            for (int ty = 0; ty < _tilesY; ty++)
            {
                var nextOpen = new Dictionary<long, int>();
                int tx = 0;
                while (tx < _tilesX)
                {
                    if (!_dirty[ty * _tilesX + tx]) { tx++; continue; }
                    int start = tx;
                    while (tx < _tilesX && _dirty[ty * _tilesX + tx])
                    {
                        _dirty[ty * _tilesX + tx] = false;
                        tx++;
                    }
                    int end = tx; // exclusive

                    int px = start * _tileSize;
                    int py = ty * _tileSize;
                    int pw = Math.Min(_width, end * _tileSize) - px;
                    int ph = Math.Min(_height, (ty + 1) * _tileSize) - py;
                    long key = ((long)start << 32) | (uint)end;

                    int idx;
                    if (open.TryGetValue(key, out idx))
                    {
                        PixelRect r = result[idx];
                        r.Height = (py + ph) - r.Y;
                        result[idx] = r;
                        nextOpen[key] = idx;
                    }
                    else
                    {
                        result.Add(new PixelRect(px, py, pw, ph));
                        nextOpen[key] = result.Count - 1;
                    }
                }
                open = nextOpen;
            }
            _dirtyCount = 0;
            return result;
        }

        public void Dispose()
        {
            if (_pin.IsAllocated) _pin.Free();
            _base = IntPtr.Zero;
        }
    }

    public enum CaptureStatus
    {
        Frame,       // Tracker was refreshed (it may still contain no changed tiles)
        NoChange,    // Nothing new on screen (pointer may have moved)
        AccessLost,  // Desktop switched / mode changed: recreate the capturer
        Failed
    }

    public interface IScreenCapturer : IDisposable
    {
        int Width { get; }
        int Height { get; }
        string Kind { get; }
        bool BlocksUntilChange { get; }
        CaptureStatus Capture(DirtyTileTracker tracker, int timeoutMs, ref CursorState cursor);
    }

    public static class ScreenCapturerFactory
    {
        /// <summary>
        /// Prefers Desktop Duplication (GPU, change-driven) and falls back to GDI on systems where
        /// duplication is unavailable (e.g. RDP sessions, old drivers). Both paths can capture any monitor.
        /// </summary>
        public static IScreenCapturer Create(int monitorIndex, out string error)
        {
            error = null;
            string ddError;
            IScreenCapturer dd = DesktopDuplicationCapturer.TryCreate(monitorIndex, out ddError);
            if (dd != null) return dd;

            try
            {
                return new GdiScreenCapturer(monitorIndex);
            }
            catch (Exception ex)
            {
                error = "Desktop Duplication: " + ddError + "; GDI: " + ex.Message;
                return null;
            }
        }

        /// <summary>
        /// Monitors in physical desktop pixels. Uses the DXGI output order (the same order Desktop
        /// Duplication uses), falling back to EnumDisplayMonitors and finally to the primary screen.
        /// </summary>
        public static List<MonitorDescriptor> ListMonitors()
        {
            List<MonitorDescriptor> list = null;
            try { list = DxgiInterop.EnumerateMonitors(); }
            catch { list = null; }

            if (list == null || list.Count == 0)
            {
                try { list = GdiMonitors.Enumerate(); }
                catch { list = null; }
            }

            if (list == null || list.Count == 0)
            {
                int w, h;
                NativeInputAndScreen.GetPhysicalPrimaryScreenSize(out w, out h);
                list = new List<MonitorDescriptor>();
                list.Add(new MonitorDescriptor { Index = 0, Left = 0, Top = 0, Width = w, Height = h, IsPrimary = true, Name = "Primary" });
            }
            return list;
        }
    }

    /// <summary>
    /// Switches the calling thread to per-monitor DPI awareness for the lifetime of the scope, so GDI
    /// coordinates (BitBlt, GetCursorPos, monitor rectangles) are physical pixels on every monitor and
    /// line up with DXGI desktop coordinates. No-op before Windows 10 1607.
    /// </summary>
    internal struct PhysicalPixelScope : IDisposable
    {
        private static readonly IntPtr PerMonitorAwareV2 = new IntPtr(-4);
        private static readonly IntPtr PerMonitorAware = new IntPtr(-3);
        private static bool _unsupported;

        [DllImport("user32.dll")]
        private static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);

        private IntPtr _previous;

        public static PhysicalPixelScope Enter()
        {
            var scope = new PhysicalPixelScope();
            if (_unsupported) return scope;
            try
            {
                scope._previous = SetThreadDpiAwarenessContext(PerMonitorAwareV2);
                if (scope._previous == IntPtr.Zero) scope._previous = SetThreadDpiAwarenessContext(PerMonitorAware);
            }
            catch (EntryPointNotFoundException) { _unsupported = true; }
            return scope;
        }

        public void Dispose()
        {
            if (_previous != IntPtr.Zero)
            {
                try { SetThreadDpiAwarenessContext(_previous); } catch { }
                _previous = IntPtr.Zero;
            }
        }
    }

    /// <summary>EnumDisplayMonitors fallback for when DXGI cannot list outputs.</summary>
    internal static class GdiMonitors
    {
        private const uint MONITORINFOF_PRIMARY = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT { public int Left; public int Top; public int Right; public int Bottom; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct MONITORINFOEX
        {
            public int cbSize;
            public RECT rcMonitor;
            public RECT rcWork;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string szDevice;
        }

        private delegate bool MonitorEnumProc(IntPtr hMonitor, IntPtr hdc, IntPtr rect, IntPtr data);

        [DllImport("user32.dll")]
        private static extern bool EnumDisplayMonitors(IntPtr hdc, IntPtr clip, MonitorEnumProc callback, IntPtr data);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MONITORINFOEX info);

        public static List<MonitorDescriptor> Enumerate()
        {
            var list = new List<MonitorDescriptor>();
            using (PhysicalPixelScope.Enter())
            {
                MonitorEnumProc proc = (hMon, hdc, rect, data) =>
                {
                    var mi = new MONITORINFOEX();
                    mi.cbSize = Marshal.SizeOf(typeof(MONITORINFOEX));
                    if (GetMonitorInfo(hMon, ref mi))
                    {
                        list.Add(new MonitorDescriptor
                        {
                            Index = list.Count,
                            Left = mi.rcMonitor.Left,
                            Top = mi.rcMonitor.Top,
                            Width = mi.rcMonitor.Right - mi.rcMonitor.Left,
                            Height = mi.rcMonitor.Bottom - mi.rcMonitor.Top,
                            IsPrimary = (mi.dwFlags & MONITORINFOF_PRIMARY) != 0,
                            Name = (mi.szDevice ?? "").Replace("\\\\.\\", "")
                        });
                    }
                    return true;
                };
                EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, proc, IntPtr.Zero);
                GC.KeepAlive(proc);
            }
            return list;
        }
    }

    /// <summary>
    /// Fallback path: BitBlt of one monitor (any of them, by the same index the monitor list uses), diffed
    /// in software. Runs per-monitor DPI aware so scaled and mixed-DPI setups capture at full resolution.
    /// </summary>
    public sealed class GdiScreenCapturer : IScreenCapturer
    {
        private const int SRCCOPY = 0x00CC0020;
        private const int SM_XVIRTUALSCREEN = 76, SM_YVIRTUALSCREEN = 77, SM_CXVIRTUALSCREEN = 78, SM_CYVIRTUALSCREEN = 79;

        [DllImport("user32.dll")] private static extern bool GetCursorPos(out NativePoint lpPoint);
        [DllImport("user32.dll")] private static extern IntPtr GetDC(IntPtr hWnd);
        [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);
        [DllImport("user32.dll")] private static extern int GetSystemMetrics(int index);
        [DllImport("gdi32.dll")] private static extern bool BitBlt(IntPtr dst, int x, int y, int w, int h, IntPtr src, int sx, int sy, int rop);

        [StructLayout(LayoutKind.Sequential)]
        private struct NativePoint { public int X; public int Y; }

        private readonly int _left;
        private readonly int _top;
        private readonly int _width;
        private readonly int _height;
        private readonly int _virtualSignature;
        private Bitmap _bmp;

        public GdiScreenCapturer() : this(-1) { }

        /// <param name="monitorIndex">Index into ScreenCapturerFactory.ListMonitors(); out of range = primary.</param>
        public GdiScreenCapturer(int monitorIndex)
        {
            List<MonitorDescriptor> mons = ScreenCapturerFactory.ListMonitors();
            MonitorDescriptor target = null;
            if (monitorIndex >= 0 && monitorIndex < mons.Count) target = mons[monitorIndex];
            if (target == null)
            {
                for (int i = 0; i < mons.Count; i++) if (mons[i].IsPrimary) { target = mons[i]; break; }
            }
            if (target == null) target = mons[0];
            if (target.Width <= 0 || target.Height <= 0) throw new InvalidOperationException("Monitor has no size.");

            _left = target.Left;
            _top = target.Top;
            _width = target.Width;
            _height = target.Height;
            _virtualSignature = VirtualScreenSignature();
            _bmp = new Bitmap(_width, _height, PixelFormat.Format32bppRgb);
        }

        public int Left { get { return _left; } }
        public int Top { get { return _top; } }
        public int Width { get { return _width; } }
        public int Height { get { return _height; } }
        public string Kind { get { return "GDI"; } }
        public bool BlocksUntilChange { get { return false; } }

        private static int VirtualScreenSignature()
        {
            using (PhysicalPixelScope.Enter())
            {
                unchecked
                {
                    int h = GetSystemMetrics(SM_XVIRTUALSCREEN);
                    h = h * 31 + GetSystemMetrics(SM_YVIRTUALSCREEN);
                    h = h * 31 + GetSystemMetrics(SM_CXVIRTUALSCREEN);
                    h = h * 31 + GetSystemMetrics(SM_CYVIRTUALSCREEN);
                    return h;
                }
            }
        }

        public CaptureStatus Capture(DirtyTileTracker tracker, int timeoutMs, ref CursorState cursor)
        {
            // Any resolution, scaling or arrangement change moves the virtual screen: rebuild the capturer
            if (VirtualScreenSignature() != _virtualSignature) return CaptureStatus.AccessLost;

            using (PhysicalPixelScope.Enter())
            {
                bool ok;
                IntPtr screen = GetDC(IntPtr.Zero);
                if (screen == IntPtr.Zero) return CaptureStatus.Failed;
                try
                {
                    using (var g = Graphics.FromImage(_bmp))
                    {
                        IntPtr dst = g.GetHdc();
                        try { ok = BitBlt(dst, 0, 0, _width, _height, screen, _left, _top, SRCCOPY); }
                        finally { g.ReleaseHdc(dst); }
                    }
                }
                catch { ok = false; }
                finally { ReleaseDC(IntPtr.Zero, screen); }

                // Typically the secure desktop (UAC / lock screen) is active
                if (!ok) return CaptureStatus.Failed;

                BitmapData data = _bmp.LockBits(new Rectangle(0, 0, _width, _height), ImageLockMode.ReadOnly, PixelFormat.Format32bppRgb);
                try
                {
                    tracker.UpdateFromSurface(data.Scan0, data.Stride, 0, 0, _width, _height);
                }
                finally
                {
                    _bmp.UnlockBits(data);
                }

                NativePoint pt;
                if (GetCursorPos(out pt))
                {
                    cursor.X = pt.X - _left;
                    cursor.Y = pt.Y - _top;
                    cursor.Visible = cursor.X >= 0 && cursor.Y >= 0 && cursor.X < _width && cursor.Y < _height;
                }
            }
            return CaptureStatus.Frame;
        }

        public void Dispose()
        {
            if (_bmp != null) { _bmp.Dispose(); _bmp = null; }
        }
    }

    /// <summary>
    /// Raw COM vtable interop for DXGI / Direct3D 11 (no SharpDX dependency; the app is compiled with the
    /// in-box csc.exe). Slot numbers were checked against the dxgi.h / dxgi1_2.h / d3d11.h vtables.
    /// </summary>
    internal static class DxgiInterop
    {
        public const int DXGI_ERROR_NOT_FOUND = unchecked((int)0x887A0002);
        public const int DXGI_ERROR_MORE_DATA = unchecked((int)0x887A0003);
        public const int DXGI_ERROR_ACCESS_LOST = unchecked((int)0x887A0026);
        public const int DXGI_ERROR_WAIT_TIMEOUT = unchecked((int)0x887A0027);

        public static Guid IID_IDXGIFactory1 = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
        public static Guid IID_IDXGIOutput1 = new Guid("00cddea8-939b-4b83-a340-a685226666cc");
        public static Guid IID_ID3D11Texture2D = new Guid("6f15aaf2-d208-4e89-9ab4-489535d34f9c");

        // IDXGIFactory
        public const int Factory_EnumAdapters = 7;
        // IDXGIAdapter
        public const int Adapter_EnumOutputs = 7;
        // IDXGIOutput / IDXGIOutput1
        public const int Output_GetDesc = 7;
        public const int Output1_DuplicateOutput = 22;
        // IDXGIOutputDuplication
        public const int Dupl_GetDesc = 7;
        public const int Dupl_AcquireNextFrame = 8;
        public const int Dupl_GetFrameDirtyRects = 9;
        public const int Dupl_GetFrameMoveRects = 10;
        public const int Dupl_ReleaseFrame = 14;
        // ID3D11Device
        public const int Device_CreateTexture2D = 5;
        // ID3D11DeviceContext
        public const int Context_Map = 14;
        public const int Context_Unmap = 15;
        public const int Context_CopyResource = 47;

        [StructLayout(LayoutKind.Sequential)]
        public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }

        [StructLayout(LayoutKind.Sequential)]
        public struct POINT { public int X; public int Y; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct DXGI_OUTPUT_DESC
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string DeviceName;
            public RECT DesktopCoordinates;
            public int AttachedToDesktop;
            public int Rotation;
            public IntPtr Monitor;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct DXGI_OUTDUPL_DESC
        {
            public uint Width;
            public uint Height;
            public uint RefreshNumerator;
            public uint RefreshDenominator;
            public uint Format;
            public uint ScanlineOrdering;
            public uint Scaling;
            public int Rotation;
            public int DesktopImageInSystemMemory;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct DXGI_OUTDUPL_FRAME_INFO
        {
            public long LastPresentTime;
            public long LastMouseUpdateTime;
            public uint AccumulatedFrames;
            public int RectsCoalesced;
            public int ProtectedContentMaskedOut;
            public POINT PointerPosition;
            public int PointerVisible;
            public uint TotalMetadataBufferSize;
            public uint PointerShapeBufferSize;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct DXGI_OUTDUPL_MOVE_RECT
        {
            public POINT SourcePoint;
            public RECT DestinationRect;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct D3D11_TEXTURE2D_DESC
        {
            public uint Width;
            public uint Height;
            public uint MipLevels;
            public uint ArraySize;
            public uint Format;
            public uint SampleCount;
            public uint SampleQuality;
            public uint Usage;
            public uint BindFlags;
            public uint CPUAccessFlags;
            public uint MiscFlags;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct D3D11_MAPPED_SUBRESOURCE
        {
            public IntPtr pData;
            public uint RowPitch;
            public uint DepthPitch;
        }

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int EnumObjectFn(IntPtr self, uint index, out IntPtr obj);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int OutputGetDescFn(IntPtr self, out DXGI_OUTPUT_DESC desc);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int DuplicateOutputFn(IntPtr self, IntPtr device, out IntPtr duplication);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void DuplGetDescFn(IntPtr self, out DXGI_OUTDUPL_DESC desc);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int AcquireNextFrameFn(IntPtr self, uint timeoutMs, out DXGI_OUTDUPL_FRAME_INFO info, out IntPtr resource);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int GetDirtyRectsFn(IntPtr self, uint bufferSize, [Out] RECT[] buffer, out uint required);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int GetMoveRectsFn(IntPtr self, uint bufferSize, [Out] DXGI_OUTDUPL_MOVE_RECT[] buffer, out uint required);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NoArgFn(IntPtr self);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int CreateTexture2DFn(IntPtr self, ref D3D11_TEXTURE2D_DESC desc, IntPtr initialData, out IntPtr texture);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int MapFn(IntPtr self, IntPtr resource, uint subresource, uint mapType, uint mapFlags, out D3D11_MAPPED_SUBRESOURCE mapped);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void UnmapFn(IntPtr self, IntPtr resource, uint subresource);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void CopyResourceFn(IntPtr self, IntPtr dst, IntPtr src);

        [DllImport("dxgi.dll")]
        public static extern int CreateDXGIFactory1(ref Guid riid, out IntPtr factory);

        [DllImport("d3d11.dll")]
        public static extern int D3D11CreateDevice(IntPtr adapter, int driverType, IntPtr software, uint flags,
            IntPtr featureLevels, uint featureLevelCount, uint sdkVersion,
            out IntPtr device, out int featureLevel, out IntPtr immediateContext);

        public static T Method<T>(IntPtr comObject, int slot) where T : class
        {
            IntPtr vtbl = Marshal.ReadIntPtr(comObject);
            IntPtr fn = Marshal.ReadIntPtr(vtbl, slot * IntPtr.Size);
            return Marshal.GetDelegateForFunctionPointer(fn, typeof(T)) as T;
        }

        public static void SafeRelease(ref IntPtr p)
        {
            if (p != IntPtr.Zero)
            {
                try { Marshal.Release(p); } catch { }
                p = IntPtr.Zero;
            }
        }

        public sealed class OutputRef
        {
            public int AdapterIndex;
            public int OutputIndex;
            public DXGI_OUTPUT_DESC Desc;
        }

        /// <summary>All outputs attached to the desktop, in a stable adapter/output order. Monitor indexes refer to this order.</summary>
        public static List<OutputRef> EnumerateOutputs()
        {
            var result = new List<OutputRef>();
            IntPtr factory;
            Guid iid = IID_IDXGIFactory1;
            if (CreateDXGIFactory1(ref iid, out factory) < 0 || factory == IntPtr.Zero) return result;
            try
            {
                var enumAdapters = Method<EnumObjectFn>(factory, Factory_EnumAdapters);
                for (uint a = 0; a < 16; a++)
                {
                    IntPtr adapter;
                    if (enumAdapters(factory, a, out adapter) < 0 || adapter == IntPtr.Zero) break;
                    try
                    {
                        var enumOutputs = Method<EnumObjectFn>(adapter, Adapter_EnumOutputs);
                        for (uint o = 0; o < 16; o++)
                        {
                            IntPtr output;
                            if (enumOutputs(adapter, o, out output) < 0 || output == IntPtr.Zero) break;
                            try
                            {
                                DXGI_OUTPUT_DESC desc;
                                if (Method<OutputGetDescFn>(output, Output_GetDesc)(output, out desc) >= 0 && desc.AttachedToDesktop != 0)
                                    result.Add(new OutputRef { AdapterIndex = (int)a, OutputIndex = (int)o, Desc = desc });
                            }
                            finally { SafeRelease(ref output); }
                        }
                    }
                    finally { SafeRelease(ref adapter); }
                }
            }
            finally { SafeRelease(ref factory); }
            return result;
        }

        public static List<MonitorDescriptor> EnumerateMonitors()
        {
            var list = new List<MonitorDescriptor>();
            List<OutputRef> outputs = EnumerateOutputs();
            for (int i = 0; i < outputs.Count; i++)
            {
                RECT r = outputs[i].Desc.DesktopCoordinates;
                list.Add(new MonitorDescriptor
                {
                    Index = i,
                    Left = r.Left,
                    Top = r.Top,
                    Width = r.Right - r.Left,
                    Height = r.Bottom - r.Top,
                    IsPrimary = r.Left == 0 && r.Top == 0,
                    Name = (outputs[i].Desc.DeviceName ?? "").Replace("\\\\.\\", "")
                });
            }
            return list;
        }
    }

    /// <summary>
    /// Windows 8+ Desktop Duplication API capturer. AcquireNextFrame blocks until the desktop or pointer
    /// changes, and the OS tells us exactly which rectangles were repainted or moved, so an idle screen
    /// costs no CPU and a blinking caret costs a single tile.
    /// </summary>
    public sealed class DesktopDuplicationCapturer : IScreenCapturer
    {
        private const uint DXGI_FORMAT_B8G8R8A8_UNORM = 87;
        private const uint D3D11_USAGE_STAGING = 3;
        private const uint D3D11_CPU_ACCESS_READ = 0x20000;
        private const uint D3D11_MAP_READ = 1;
        private const uint D3D11_CREATE_DEVICE_BGRA_SUPPORT = 0x20;
        private const uint D3D11_SDK_VERSION = 7;

        private IntPtr _device;
        private IntPtr _context;
        private IntPtr _duplication;
        private IntPtr _staging;
        private int _width;
        private int _height;
        private bool _needFullCopy = true;
        private int _monitorIndex;
        private readonly System.Diagnostics.Stopwatch _sinceCreate = System.Diagnostics.Stopwatch.StartNew();
        private long _lastSeedMs = -1;

        private DxgiInterop.AcquireNextFrameFn _acquire;
        private DxgiInterop.NoArgFn _releaseFrame;
        private DxgiInterop.GetDirtyRectsFn _getDirty;
        private DxgiInterop.GetMoveRectsFn _getMoves;
        private DxgiInterop.MapFn _map;
        private DxgiInterop.UnmapFn _unmap;
        private DxgiInterop.CopyResourceFn _copy;

        private DxgiInterop.RECT[] _dirtyBuf = new DxgiInterop.RECT[64];
        private DxgiInterop.DXGI_OUTDUPL_MOVE_RECT[] _moveBuf = new DxgiInterop.DXGI_OUTDUPL_MOVE_RECT[16];

        private DesktopDuplicationCapturer() { }

        public int Width { get { return _width; } }
        public int Height { get { return _height; } }
        public string Kind { get { return "Desktop Duplication"; } }
        public bool BlocksUntilChange { get { return true; } }

        public static DesktopDuplicationCapturer TryCreate(int monitorIndex, out string error)
        {
            error = null;
            var cap = new DesktopDuplicationCapturer();
            try
            {
                cap.Init(monitorIndex);
                cap._monitorIndex = monitorIndex;
                return cap;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                cap.Dispose();
                return null;
            }
        }

        private void Init(int monitorIndex)
        {
            List<DxgiInterop.OutputRef> outputs = DxgiInterop.EnumerateOutputs();
            if (outputs.Count == 0) throw new InvalidOperationException("No DXGI outputs attached to the desktop.");
            if (monitorIndex < 0 || monitorIndex >= outputs.Count) monitorIndex = 0;
            DxgiInterop.OutputRef target = outputs[monitorIndex];
            if (target.Desc.Rotation > 1)
                throw new NotSupportedException("Rotated monitors are not supported by the duplication path yet.");

            IntPtr factory = IntPtr.Zero, adapter = IntPtr.Zero, output = IntPtr.Zero, output1 = IntPtr.Zero;
            try
            {
                Guid iidFactory = DxgiInterop.IID_IDXGIFactory1;
                Check(DxgiInterop.CreateDXGIFactory1(ref iidFactory, out factory), "CreateDXGIFactory1");
                Check(DxgiInterop.Method<DxgiInterop.EnumObjectFn>(factory, DxgiInterop.Factory_EnumAdapters)(factory, (uint)target.AdapterIndex, out adapter), "EnumAdapters");
                Check(DxgiInterop.Method<DxgiInterop.EnumObjectFn>(adapter, DxgiInterop.Adapter_EnumOutputs)(adapter, (uint)target.OutputIndex, out output), "EnumOutputs");

                int featureLevel;
                // D3D_DRIVER_TYPE_UNKNOWN (0) is required when an explicit adapter is given
                Check(DxgiInterop.D3D11CreateDevice(adapter, 0, IntPtr.Zero, D3D11_CREATE_DEVICE_BGRA_SUPPORT, IntPtr.Zero, 0,
                    D3D11_SDK_VERSION, out _device, out featureLevel, out _context), "D3D11CreateDevice");

                Guid iidOutput1 = DxgiInterop.IID_IDXGIOutput1;
                Check(Marshal.QueryInterface(output, ref iidOutput1, out output1), "QueryInterface(IDXGIOutput1)");
                Check(DxgiInterop.Method<DxgiInterop.DuplicateOutputFn>(output1, DxgiInterop.Output1_DuplicateOutput)(output1, _device, out _duplication), "DuplicateOutput");

                DxgiInterop.DXGI_OUTDUPL_DESC dd;
                DxgiInterop.Method<DxgiInterop.DuplGetDescFn>(_duplication, DxgiInterop.Dupl_GetDesc)(_duplication, out dd);
                _width = (int)dd.Width;
                _height = (int)dd.Height;
                if (_width <= 0 || _height <= 0) throw new InvalidOperationException("Duplication reported an empty desktop.");

                var td = new DxgiInterop.D3D11_TEXTURE2D_DESC
                {
                    Width = (uint)_width,
                    Height = (uint)_height,
                    MipLevels = 1,
                    ArraySize = 1,
                    Format = DXGI_FORMAT_B8G8R8A8_UNORM,
                    SampleCount = 1,
                    SampleQuality = 0,
                    Usage = D3D11_USAGE_STAGING,
                    BindFlags = 0,
                    CPUAccessFlags = D3D11_CPU_ACCESS_READ,
                    MiscFlags = 0
                };
                Check(DxgiInterop.Method<DxgiInterop.CreateTexture2DFn>(_device, DxgiInterop.Device_CreateTexture2D)(_device, ref td, IntPtr.Zero, out _staging), "CreateTexture2D");

                _acquire = DxgiInterop.Method<DxgiInterop.AcquireNextFrameFn>(_duplication, DxgiInterop.Dupl_AcquireNextFrame);
                _releaseFrame = DxgiInterop.Method<DxgiInterop.NoArgFn>(_duplication, DxgiInterop.Dupl_ReleaseFrame);
                _getDirty = DxgiInterop.Method<DxgiInterop.GetDirtyRectsFn>(_duplication, DxgiInterop.Dupl_GetFrameDirtyRects);
                _getMoves = DxgiInterop.Method<DxgiInterop.GetMoveRectsFn>(_duplication, DxgiInterop.Dupl_GetFrameMoveRects);
                _map = DxgiInterop.Method<DxgiInterop.MapFn>(_context, DxgiInterop.Context_Map);
                _unmap = DxgiInterop.Method<DxgiInterop.UnmapFn>(_context, DxgiInterop.Context_Unmap);
                _copy = DxgiInterop.Method<DxgiInterop.CopyResourceFn>(_context, DxgiInterop.Context_CopyResource);
            }
            finally
            {
                DxgiInterop.SafeRelease(ref output1);
                DxgiInterop.SafeRelease(ref output);
                DxgiInterop.SafeRelease(ref adapter);
                DxgiInterop.SafeRelease(ref factory);
            }
        }

        private static void Check(int hr, string what)
        {
            if (hr < 0) throw new InvalidOperationException(what + " failed (0x" + hr.ToString("X8") + ").");
        }

        /// <summary>
        /// Desktop Duplication only hands out an image once something is presented, so a completely still
        /// screen (or one that is powered down) can leave a new duplicator with no picture at all. Until the
        /// first real frame arrives, fill the tracker with a one-off GDI grab so the viewer has something to show.
        /// </summary>
        private CaptureStatus SeedFromGdi(DirtyTileTracker tracker, ref CursorState cursor)
        {
            long now = _sinceCreate.ElapsedMilliseconds;
            if (now < 200 || (_lastSeedMs >= 0 && now - _lastSeedMs < 1000)) return CaptureStatus.NoChange;
            _lastSeedMs = now;
            try
            {
                using (var gdi = new GdiScreenCapturer(_monitorIndex))
                {
                    if (gdi.Width != _width || gdi.Height != _height) return CaptureStatus.NoChange;
                    return gdi.Capture(tracker, 0, ref cursor) == CaptureStatus.Frame ? CaptureStatus.Frame : CaptureStatus.NoChange;
                }
            }
            catch { return CaptureStatus.NoChange; }
        }

        public CaptureStatus Capture(DirtyTileTracker tracker, int timeoutMs, ref CursorState cursor)
        {
            if (_duplication == IntPtr.Zero) return CaptureStatus.Failed;
            if (tracker.Width != _width || tracker.Height != _height) return CaptureStatus.AccessLost;

            DxgiInterop.DXGI_OUTDUPL_FRAME_INFO info;
            IntPtr resource;
            int hr = _acquire(_duplication, (uint)Math.Max(0, timeoutMs), out info, out resource);
            if (hr == DxgiInterop.DXGI_ERROR_WAIT_TIMEOUT) return _needFullCopy ? SeedFromGdi(tracker, ref cursor) : CaptureStatus.NoChange;
            if (hr == DxgiInterop.DXGI_ERROR_ACCESS_LOST) return CaptureStatus.AccessLost;
            if (hr < 0) return CaptureStatus.Failed;

            try
            {
                if (info.LastMouseUpdateTime != 0)
                {
                    cursor.X = info.PointerPosition.X;
                    cursor.Y = info.PointerPosition.Y;
                    cursor.Visible = info.PointerVisible != 0;
                }

                // Pointer-only update: desktop image unchanged
                if (info.LastPresentTime == 0 && !_needFullCopy)
                    return CaptureStatus.NoChange;

                IntPtr texture;
                Guid iidTex = DxgiInterop.IID_ID3D11Texture2D;
                if (Marshal.QueryInterface(resource, ref iidTex, out texture) < 0) return CaptureStatus.Failed;
                try
                {
                    _copy(_context, _staging, texture);
                }
                finally
                {
                    DxgiInterop.SafeRelease(ref texture);
                }

                List<PixelRect> regions = _needFullCopy ? null : ReadChangedRegions(info.TotalMetadataBufferSize);

                DxgiInterop.D3D11_MAPPED_SUBRESOURCE mapped;
                if (_map(_context, _staging, 0, D3D11_MAP_READ, 0, out mapped) < 0) return CaptureStatus.Failed;
                try
                {
                    int pitch = (int)mapped.RowPitch;
                    if (regions == null)
                    {
                        tracker.UpdateFromSurface(mapped.pData, pitch, 0, 0, _width, _height);
                    }
                    else
                    {
                        for (int i = 0; i < regions.Count; i++)
                        {
                            PixelRect r = regions[i];
                            tracker.UpdateFromSurface(mapped.pData, pitch, r.X, r.Y, r.Width, r.Height);
                        }
                    }
                }
                finally
                {
                    _unmap(_context, _staging, 0);
                }
                _needFullCopy = false;
                return CaptureStatus.Frame;
            }
            finally
            {
                DxgiInterop.SafeRelease(ref resource);
                _releaseFrame(_duplication);
            }
        }

        /// <summary>Dirty rects plus move-rect destinations. Returns null (= copy everything) if metadata is unavailable.</summary>
        private List<PixelRect> ReadChangedRegions(uint metadataSize)
        {
            var list = new List<PixelRect>();
            if (metadataSize == 0) return list;

            uint required;
            int moveSize = Marshal.SizeOf(typeof(DxgiInterop.DXGI_OUTDUPL_MOVE_RECT));
            int hr = _getMoves(_duplication, (uint)(_moveBuf.Length * moveSize), _moveBuf, out required);
            if (hr == DxgiInterop.DXGI_ERROR_MORE_DATA)
            {
                _moveBuf = new DxgiInterop.DXGI_OUTDUPL_MOVE_RECT[required / moveSize + 8];
                hr = _getMoves(_duplication, (uint)(_moveBuf.Length * moveSize), _moveBuf, out required);
            }
            if (hr < 0) return null;
            int moves = (int)(required / moveSize);
            for (int i = 0; i < moves; i++)
            {
                DxgiInterop.RECT d = _moveBuf[i].DestinationRect;
                list.Add(new PixelRect(d.Left, d.Top, d.Right - d.Left, d.Bottom - d.Top));
            }

            int rectSize = Marshal.SizeOf(typeof(DxgiInterop.RECT));
            hr = _getDirty(_duplication, (uint)(_dirtyBuf.Length * rectSize), _dirtyBuf, out required);
            if (hr == DxgiInterop.DXGI_ERROR_MORE_DATA)
            {
                _dirtyBuf = new DxgiInterop.RECT[required / rectSize + 16];
                hr = _getDirty(_duplication, (uint)(_dirtyBuf.Length * rectSize), _dirtyBuf, out required);
            }
            if (hr < 0) return null;
            int dirty = (int)(required / rectSize);
            for (int i = 0; i < dirty; i++)
            {
                DxgiInterop.RECT d = _dirtyBuf[i];
                list.Add(new PixelRect(d.Left, d.Top, d.Right - d.Left, d.Bottom - d.Top));
            }
            return list;
        }

        public void Dispose()
        {
            DxgiInterop.SafeRelease(ref _staging);
            DxgiInterop.SafeRelease(ref _duplication);
            DxgiInterop.SafeRelease(ref _context);
            DxgiInterop.SafeRelease(ref _device);
        }
    }

    /// <summary>
    /// Turns changed source rectangles into JPEG regions on a (possibly downscaled) canvas and packs them
    /// into ScreenUpdate packets that stay well under the relay's 2 MB frame limit.
    /// </summary>
    public sealed class RegionFrameEncoder
    {
        public const int MaxPacketBytes = 1536 * 1024;
        public const int KeyframeBandHeight = 128;
        /// <summary>If more than this fraction of the canvas changed, send full-width bands instead of many small tiles.</summary>
        public const double FullRefreshThreshold = 0.55;

        public static void GetCanvasSize(StreamQuality quality, int sourceW, int sourceH, out int canvasW, out int canvasH)
        {
            int maxWidth = quality == StreamQuality.Smooth ? 1280 : (quality == StreamQuality.Balanced ? 1600 : sourceW);
            if (sourceW > maxWidth && maxWidth > 0)
            {
                canvasW = maxWidth;
                canvasH = Math.Max(1, (int)Math.Round((double)sourceH * maxWidth / sourceW));
            }
            else
            {
                canvasW = sourceW;
                canvasH = sourceH;
            }
        }

        public static long GetJpegQuality(StreamQuality quality)
        {
            return quality == StreamQuality.Smooth ? 50L : (quality == StreamQuality.Balanced ? 65L : 80L);
        }

        /// <summary>Maps source rectangles onto the canvas (1px margin when scaling so bilinear edges blend).</summary>
        public static List<PixelRect> MapToCanvas(List<PixelRect> sourceRects, int sourceW, int sourceH, int canvasW, int canvasH)
        {
            var result = new List<PixelRect>(sourceRects.Count);
            bool scaled = canvasW != sourceW || canvasH != sourceH;
            double sx = (double)canvasW / sourceW;
            double sy = (double)canvasH / sourceH;
            for (int i = 0; i < sourceRects.Count; i++)
            {
                PixelRect r = sourceRects[i];
                int x0, y0, x1, y1;
                if (!scaled)
                {
                    x0 = r.X; y0 = r.Y; x1 = r.Right; y1 = r.Bottom;
                }
                else
                {
                    x0 = (int)Math.Floor(r.X * sx) - 1;
                    y0 = (int)Math.Floor(r.Y * sy) - 1;
                    x1 = (int)Math.Ceiling(r.Right * sx) + 1;
                    y1 = (int)Math.Ceiling(r.Bottom * sy) + 1;
                }
                x0 = Math.Max(0, x0); y0 = Math.Max(0, y0);
                x1 = Math.Min(canvasW, x1); y1 = Math.Min(canvasH, y1);
                if (x1 > x0 && y1 > y0) result.Add(new PixelRect(x0, y0, x1 - x0, y1 - y0));
            }
            return result;
        }

        public static List<PixelRect> FullCanvasBands(int canvasW, int canvasH)
        {
            var bands = new List<PixelRect>();
            for (int y = 0; y < canvasH; y += KeyframeBandHeight)
                bands.Add(new PixelRect(0, y, canvasW, Math.Min(KeyframeBandHeight, canvasH - y)));
            return bands;
        }

        public List<ScreenUpdate> Encode(DirtyTileTracker frame, List<PixelRect> dirtySource, bool keyframe,
            StreamQuality quality, byte monitorIndex, CursorState cursor)
        {
            int sw = frame.Width, sh = frame.Height;
            int cw, ch;
            GetCanvasSize(quality, sw, sh, out cw, out ch);

            List<PixelRect> canvasRects;
            if (keyframe)
            {
                canvasRects = FullCanvasBands(cw, ch);
            }
            else
            {
                canvasRects = MapToCanvas(dirtySource ?? new List<PixelRect>(), sw, sh, cw, ch);
                long area = 0;
                for (int i = 0; i < canvasRects.Count; i++) area += canvasRects[i].Area;
                if (area > (long)(FullRefreshThreshold * cw * ch))
                    canvasRects = FullCanvasBands(cw, ch);
            }

            var regions = new List<ScreenRegion>(canvasRects.Count);
            if (canvasRects.Count > 0)
            {
                long jpegQuality = GetJpegQuality(quality);
                using (var source = new Bitmap(sw, sh, frame.Stride, PixelFormat.Format32bppRgb, frame.PixelPointer))
                {
                    for (int i = 0; i < canvasRects.Count; i++)
                    {
                        PixelRect r = canvasRects[i];
                        regions.Add(new ScreenRegion
                        {
                            X = r.X,
                            Y = r.Y,
                            Width = r.Width,
                            Height = r.Height,
                            Jpeg = EncodeRegion(frame, source, r, sw, sh, cw, ch, jpegQuality)
                        });
                    }
                }
            }

            ushort curX = 0, curY = 0;
            bool curVisible = cursor.Visible && cursor.X >= 0 && cursor.Y >= 0 && cursor.X < sw && cursor.Y < sh;
            if (curVisible)
            {
                curX = (ushort)Math.Round(cursor.X * 65535.0 / Math.Max(1, sw - 1));
                curY = (ushort)Math.Round(cursor.Y * 65535.0 / Math.Max(1, sh - 1));
            }

            var updates = new List<ScreenUpdate>();
            ScreenUpdate current = null;
            int currentSize = 0;
            int ri = 0;
            do
            {
                if (current == null)
                {
                    current = new ScreenUpdate
                    {
                        MonitorIndex = monitorIndex,
                        IsKeyframe = keyframe && updates.Count == 0,
                        CursorVisible = curVisible,
                        CursorX = curX,
                        CursorY = curY,
                        SourceWidth = sw,
                        SourceHeight = sh,
                        CanvasWidth = cw,
                        CanvasHeight = ch
                    };
                    currentSize = 32;
                    updates.Add(current);
                }
                if (ri >= regions.Count) break;

                int size = PacketCodec.MeasureScreenRegion(regions[ri]);
                if (current.Regions.Count > 0 &&
                    (currentSize + size > MaxPacketBytes || current.Regions.Count >= PacketCodec.MaxRegionsPerUpdate))
                {
                    current = null;
                    continue;
                }
                current.Regions.Add(regions[ri]);
                currentSize += size;
                ri++;
            }
            while (ri < regions.Count);

            return updates;
        }

        private static byte[] EncodeRegion(DirtyTileTracker frame, Bitmap source, PixelRect r, int sw, int sh, int cw, int ch, long jpegQuality)
        {
            using (var ms = new MemoryStream())
            {
                if (cw == sw && ch == sh)
                {
                    // 1:1 — wrap the frame buffer directly, no pixel copy
                    IntPtr scan0 = new IntPtr(frame.PixelPointer.ToInt64() + (long)r.Y * frame.Stride + (long)r.X * DirtyTileTracker.BytesPerPixel);
                    using (var view = new Bitmap(r.Width, r.Height, frame.Stride, PixelFormat.Format32bppRgb, scan0))
                    {
                        SaveJpeg(view, ms, jpegQuality);
                    }
                }
                else
                {
                    double fx = (double)sw / cw;
                    double fy = (double)sh / ch;
                    using (var tile = new Bitmap(r.Width, r.Height, PixelFormat.Format24bppRgb))
                    using (var g = Graphics.FromImage(tile))
                    using (var attrs = new ImageAttributes())
                    {
                        attrs.SetWrapMode(WrapMode.TileFlipXY); // no dark seams at region edges
                        g.InterpolationMode = InterpolationMode.Bilinear;
                        g.PixelOffsetMode = PixelOffsetMode.Half;
                        g.CompositingMode = CompositingMode.SourceCopy;
                        g.CompositingQuality = CompositingQuality.HighSpeed;
                        g.DrawImage(source, new Rectangle(0, 0, r.Width, r.Height),
                            (float)(r.X * fx), (float)(r.Y * fy), (float)(r.Width * fx), (float)(r.Height * fy),
                            GraphicsUnit.Pixel, attrs);
                        g.Flush();
                        SaveJpeg(tile, ms, jpegQuality);
                    }
                }
                return ms.ToArray();
            }
        }

        private static void SaveJpeg(Bitmap bmp, Stream output, long quality)
        {
            ImageCodecInfo codec = GetJpegCodec();
            if (codec == null)
            {
                bmp.Save(output, ImageFormat.Jpeg);
                return;
            }
            using (var ep = new EncoderParameters(1))
            {
                ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, quality);
                bmp.Save(output, codec, ep);
            }
        }

        private static ImageCodecInfo _jpegCodec;
        private static ImageCodecInfo GetJpegCodec()
        {
            if (_jpegCodec != null) return _jpegCodec;
            foreach (var c in ImageCodecInfo.GetImageEncoders())
            {
                if (c.MimeType == "image/jpeg") { _jpegCodec = c; break; }
            }
            return _jpegCodec;
        }
    }
}
