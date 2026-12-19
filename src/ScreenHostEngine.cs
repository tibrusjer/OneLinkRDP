using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SecureRdpManager
{
    public enum StreamQuality
    {
        Smooth = 2,   // Max 1280px wide, JPEG 50
        Balanced = 3, // Max 1600px wide, JPEG 65
        HD = 4        // Native resolution, JPEG 80
    }

    /// <summary>
    /// What MainWindow needs from a host: either the in-process ScreenHostEngine, or AgentHostClient, which
    /// runs the same engine inside the SYSTEM desktop agent so UAC prompts and the lock screen work.
    /// </summary>
    public interface IRemoteHost : IDisposable
    {
        bool IsRunning { get; }
        bool IsViewerConnected { get; }
        /// <summary>The connected viewer got in with the unattended password.</summary>
        bool IsViewerUnattended { get; }
        string ActiveRelayUrl { get; }
        string ReceiveFolder { get; }
        event Action<string> StatusChanged;
        event Action<string> ViewerConnected;
        event Action ViewerDisconnected;
        event Action<string> ClipboardTextReceived;
        event Action<FileTransferProgress> TransferProgress;
        /// <summary>A chat message from the viewer. Raised on a background thread.</summary>
        event Action<string> ChatReceived;
        Task StartAsync();
        Task DisconnectViewerAsync();
        void SendClipboardText(string text);
        Task SendFileAsync(string path);
        void SendChat(string text);
        /// <summary>Pauses (or resumes) the viewer's mouse and keyboard. The viewer keeps seeing the screen.</summary>
        void SetInputPaused(bool paused);
        /// <summary>Allows or blocks the shared clipboard and file transfer for this session (both allowed at each login).</summary>
        void SetTransferPermissions(bool clipboard, bool files);
        /// <summary>The viewer asked for privacy mode on (true) or off. Only raised for unattended sessions.</summary>
        event Action<bool> PrivacyModeRequested;
        /// <summary>The viewer started (true) or stopped recording the session on their PC.</summary>
        event Action<bool> ViewerRecordingChanged;
        /// <summary>The viewer draws on this PC's screen (desktop pixel coordinates).</summary>
        event Action<AnnotationEvent> AnnotationReceived;
        /// <summary>Shows a one-line notice in the viewer.</summary>
        void SendNotice(string text);
    }

    public static class NativeInputAndScreen
    {
        private const int DESKTOPHORZRES = 118;
        private const int DESKTOPVERTRES = 117;

        private const uint INPUT_MOUSE = 0;
        private const uint INPUT_KEYBOARD = 1;

        private const uint MOUSEEVENTF_MOVE = 0x0001;
        private const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
        private const uint MOUSEEVENTF_LEFTUP = 0x0004;
        private const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
        private const uint MOUSEEVENTF_RIGHTUP = 0x0010;
        private const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
        private const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
        private const uint MOUSEEVENTF_WHEEL = 0x0800;
        private const uint MOUSEEVENTF_VIRTUALDESK = 0x4000;
        private const uint MOUSEEVENTF_ABSOLUTE = 0x8000;

        private const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
        private const uint KEYEVENTF_KEYUP = 0x0002;
        private const uint KEYEVENTF_SCANCODE = 0x0008;
        private const uint MAPVK_VK_TO_VSC_EX = 4;

        [DllImport("user32.dll")]
        private static extern uint MapVirtualKey(uint code, uint mapType);

        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("gdi32.dll")]
        private static extern int GetDeviceCaps(IntPtr hdc, int nIndex);

        [DllImport("user32.dll")]
        private static extern bool GetCursorPos(out POINT lpPoint);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT
        {
            public int X;
            public int Y;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INPUT
        {
            public uint type;
            public INPUTUNION u;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct INPUTUNION
        {
            [FieldOffset(0)]
            public MOUSEINPUT mi;
            [FieldOffset(0)]
            public KEYBDINPUT ki;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MOUSEINPUT
        {
            public int dx;
            public int dy;
            public uint mouseData;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct KEYBDINPUT
        {
            public ushort wVk;
            public ushort wScan;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        public static void GetPhysicalPrimaryScreenSize(out int width, out int height)
        {
            width = 0; height = 0;
            try
            {
                IntPtr hdc = GetDC(IntPtr.Zero);
                try
                {
                    width = GetDeviceCaps(hdc, DESKTOPHORZRES);
                    height = GetDeviceCaps(hdc, DESKTOPVERTRES);
                }
                finally
                {
                    if (hdc != IntPtr.Zero) ReleaseDC(IntPtr.Zero, hdc);
                }
            }
            catch (DllNotFoundException) { } // no desktop (tests on Linux)
            catch (EntryPointNotFoundException) { }

            if (width <= 0 || height <= 0)
            {
                width = 1920;
                height = 1080;
            }
        }

        public static byte[] CapturePrimaryScreenJpeg(StreamQuality quality, out int screenW, out int screenH)
        {
            InputDesktop.Sync();
            GetPhysicalPrimaryScreenSize(out screenW, out screenH);

            int maxWidth = quality == StreamQuality.Smooth ? 1280 : (quality == StreamQuality.Balanced ? 1600 : screenW);
            long jpegQuality = quality == StreamQuality.Smooth ? 50L : (quality == StreamQuality.Balanced ? 65L : 80L);

            using (var rawBmp = new Bitmap(screenW, screenH, PixelFormat.Format24bppRgb))
            {
                using (var g = Graphics.FromImage(rawBmp))
                {
                    g.CopyFromScreen(0, 0, 0, 0, new Size(screenW, screenH), CopyPixelOperation.SourceCopy);

                    // Draw subtle cursor indicator so viewer always sees exact pointer location
                    POINT pt;
                    if (GetCursorPos(out pt) && pt.X >= 0 && pt.Y >= 0 && pt.X < screenW && pt.Y < screenH)
                    {
                        using (var penOutline = new Pen(Color.Black, 2f))
                        using (var brushFill = new SolidBrush(Color.White))
                        {
                            Point[] arrow = new[]
                            {
                                new Point(pt.X, pt.Y),
                                new Point(pt.X, pt.Y + 18),
                                new Point(pt.X + 5, pt.Y + 14),
                                new Point(pt.X + 12, pt.Y + 14)
                            };
                            g.FillPolygon(brushFill, arrow);
                            g.DrawPolygon(penOutline, arrow);
                        }
                    }
                }

                Bitmap toEncode = rawBmp;
                Bitmap scaledBmp = null;
                try
                {
                    if (screenW > maxWidth && maxWidth > 0)
                    {
                        int targetW = maxWidth;
                        int targetH = Math.Max(1, (int)Math.Round((double)screenH * targetW / screenW));
                        scaledBmp = new Bitmap(targetW, targetH, PixelFormat.Format24bppRgb);
                        using (var sg = Graphics.FromImage(scaledBmp))
                        {
                            sg.InterpolationMode = InterpolationMode.Bilinear;
                            sg.CompositingQuality = CompositingQuality.HighSpeed;
                            sg.DrawImage(rawBmp, 0, 0, targetW, targetH);
                        }
                        toEncode = scaledBmp;
                    }

                    using (var ms = new MemoryStream())
                    {
                        ImageCodecInfo jpegCodec = GetJpegCodec();
                        if (jpegCodec != null)
                        {
                            using (var ep = new EncoderParameters(1))
                            {
                                ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, jpegQuality);
                                toEncode.Save(ms, jpegCodec, ep);
                            }
                        }
                        else
                        {
                            toEncode.Save(ms, ImageFormat.Jpeg);
                        }
                        return ms.ToArray();
                    }
                }
                finally
                {
                    if (scaledBmp != null) scaledBmp.Dispose();
                }
            }
        }

        private static ImageCodecInfo _cachedJpegCodec;
        private static ImageCodecInfo GetJpegCodec()
        {
            if (_cachedJpegCodec != null) return _cachedJpegCodec;
            foreach (var c in ImageCodecInfo.GetImageEncoders())
            {
                if (c.MimeType == "image/jpeg")
                {
                    _cachedJpegCodec = c;
                    return c;
                }
            }
            return null;
        }

        /// <summary>
        /// Converts a 0..65535 position inside one monitor into 0..65535 across the whole virtual desktop
        /// (the bounding box of all monitors), as expected by SendInput with MOUSEEVENTF_VIRTUALDESK.
        /// </summary>
        public static void MapMonitorToVirtualDesktop(ushort normX, ushort normY, MonitorDescriptor monitor, IList<MonitorDescriptor> all,
            out ushort virtX, out ushort virtY)
        {
            int left = int.MaxValue, top = int.MaxValue, right = int.MinValue, bottom = int.MinValue;
            for (int i = 0; i < all.Count; i++)
            {
                left = Math.Min(left, all[i].Left);
                top = Math.Min(top, all[i].Top);
                right = Math.Max(right, all[i].Left + all[i].Width);
                bottom = Math.Max(bottom, all[i].Top + all[i].Height);
            }
            double px = monitor.Left + normX / 65535.0 * (monitor.Width - 1);
            double py = monitor.Top + normY / 65535.0 * (monitor.Height - 1);
            double vx = (px - left) * 65535.0 / Math.Max(1, right - left - 1);
            double vy = (py - top) * 65535.0 / Math.Max(1, bottom - top - 1);
            virtX = (ushort)Math.Max(0, Math.Min(65535, Math.Round(vx)));
            virtY = (ushort)Math.Max(0, Math.Min(65535, Math.Round(vy)));
        }

        public static void InjectMouse(RemoteMouseAction action, ushort normX, ushort normY, int wheelDelta)
        {
            InjectMouse(action, normX, normY, wheelDelta, false);
        }

        public static void InjectMouse(RemoteMouseAction action, ushort normX, ushort normY, int wheelDelta, bool virtualDesk)
        {
            uint flags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE;
            if (virtualDesk) flags |= MOUSEEVENTF_VIRTUALDESK;
            uint mouseData = 0;

            switch (action)
            {
                case RemoteMouseAction.LeftDown: flags |= MOUSEEVENTF_LEFTDOWN; break;
                case RemoteMouseAction.LeftUp: flags |= MOUSEEVENTF_LEFTUP; break;
                case RemoteMouseAction.RightDown: flags |= MOUSEEVENTF_RIGHTDOWN; break;
                case RemoteMouseAction.RightUp: flags |= MOUSEEVENTF_RIGHTUP; break;
                case RemoteMouseAction.MiddleDown: flags |= MOUSEEVENTF_MIDDLEDOWN; break;
                case RemoteMouseAction.MiddleUp: flags |= MOUSEEVENTF_MIDDLEUP; break;
                case RemoteMouseAction.Wheel:
                    flags |= MOUSEEVENTF_WHEEL;
                    mouseData = unchecked((uint)wheelDelta);
                    break;
            }

            InputDesktop.Sync();
            var inputs = new INPUT[1];
            inputs[0].type = INPUT_MOUSE;
            inputs[0].u.mi = new MOUSEINPUT
            {
                dx = normX,
                dy = normY,
                mouseData = mouseData,
                dwFlags = flags,
                time = 0,
                dwExtraInfo = IntPtr.Zero
            };
            SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
        }

        /// <summary>
        /// Relative mouse input for games (pointer lock on the viewer): moves by dx/dy without an absolute
        /// position, and buttons/wheel are pressed wherever the pointer already is.
        /// </summary>
        public static void InjectRelativeMouse(RemoteMouseAction action, int dx, int dy, int wheelDelta)
        {
            uint flags = 0;
            uint mouseData = 0;
            switch (action)
            {
                case RemoteMouseAction.Move: if (dx == 0 && dy == 0) return; flags = MOUSEEVENTF_MOVE; break;
                case RemoteMouseAction.LeftDown: flags = MOUSEEVENTF_LEFTDOWN; break;
                case RemoteMouseAction.LeftUp: flags = MOUSEEVENTF_LEFTUP; break;
                case RemoteMouseAction.RightDown: flags = MOUSEEVENTF_RIGHTDOWN; break;
                case RemoteMouseAction.RightUp: flags = MOUSEEVENTF_RIGHTUP; break;
                case RemoteMouseAction.MiddleDown: flags = MOUSEEVENTF_MIDDLEDOWN; break;
                case RemoteMouseAction.MiddleUp: flags = MOUSEEVENTF_MIDDLEUP; break;
                case RemoteMouseAction.Wheel: flags = MOUSEEVENTF_WHEEL; mouseData = unchecked((uint)wheelDelta); break;
                default: return;
            }
            if (action != RemoteMouseAction.Move) { dx = 0; dy = 0; }

            InputDesktop.Sync();
            var inputs = new INPUT[1];
            inputs[0].type = INPUT_MOUSE;
            inputs[0].u.mi = new MOUSEINPUT
            {
                dx = dx,
                dy = dy,
                mouseData = mouseData,
                dwFlags = flags,
                time = 0,
                dwExtraInfo = IntPtr.Zero
            };
            SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
        }

        /// <summary>
        /// Injects a key as a hardware scan code when the key has one. Games that read DirectInput or raw
        /// input ignore virtual-key-only events, so scan codes make WASD and friends work in games.
        /// </summary>
        public static void InjectKey(bool isKeyUp, ushort vkCode)
        {
            if (vkCode == 0 || vkCode > 0xFE) return;
            uint flags = isKeyUp ? KEYEVENTF_KEYUP : 0;
            ushort scan = 0;
            uint mapped = 0;
            try { mapped = MapVirtualKey(vkCode, MAPVK_VK_TO_VSC_EX); } catch { mapped = 0; }
            if ((mapped & 0xFF) != 0 && !IsScanCodeUnsafe(vkCode))
            {
                scan = (ushort)(mapped & 0xFF);
                flags |= KEYEVENTF_SCANCODE;
                if ((mapped & 0xFF00) == 0xE000 || (mapped & 0xFF00) == 0xE100 || IsExtendedKey(vkCode))
                    flags |= KEYEVENTF_EXTENDEDKEY;
            }
            else if (IsExtendedKey(vkCode))
            {
                flags |= KEYEVENTF_EXTENDEDKEY;
            }

            InputDesktop.Sync();
            var inputs = new INPUT[1];
            inputs[0].type = INPUT_KEYBOARD;
            inputs[0].u.ki = new KEYBDINPUT
            {
                wVk = vkCode,
                wScan = scan,
                dwFlags = flags,
                time = 0,
                dwExtraInfo = IntPtr.Zero
            };
            SendInput(1, inputs, Marshal.SizeOf(typeof(INPUT)));
        }

        /// <summary>Keys whose scan code is ambiguous or layout-dependent in ways that break as scan codes.</summary>
        private static bool IsScanCodeUnsafe(ushort vk)
        {
            switch (vk)
            {
                case 0x13: // Pause (E1 sequence)
                case 0x2C: // Print Screen
                case 0x90: // Num Lock
                    return true;
                default:
                    return vk >= 0xA6 && vk <= 0xB7; // browser / media / launch keys
            }
        }

        private static bool IsExtendedKey(ushort vk)
        {
            switch (vk)
            {
                case 0x6F: // Numpad divide
                case 0x5D: // Apps / menu
                case 0x21: // PageUp
                case 0x22: // PageDown
                case 0x23: // End
                case 0x24: // Home
                case 0x25: // Left
                case 0x26: // Up
                case 0x27: // Right
                case 0x28: // Down
                case 0x2D: // Insert
                case 0x2E: // Delete
                case 0x5B: // LWin
                case 0x5C: // RWin
                case 0xA3: // RCtrl
                case 0xA5: // RAlt
                    return true;
                default:
                    return false;
            }
        }
    }

    /// <summary>
    /// TeamViewer-style Host engine: connects outbound via WSS to relay.limadd.com using the
    /// derived Partner ID room token, authenticates incoming viewers with the E2E Session PIN
    /// (+ optional user consent callback), streams live JPEG screen frames, and injects mouse/keyboard input.
    /// </summary>
    public sealed class ScreenHostEngine : IRemoteHost
    {
        private readonly string _relayWsUrl;
        private readonly string _relaySecret;
        private readonly string _partnerId;
        private readonly string _roomToken;
        /// <summary>The temporary session PIN and who answers its consent prompt. Null while no PIN is set.</summary>
        private sealed class PinCredential
        {
            public BigInteger Scalar;
            public Func<string, Task<bool>> Consent;
        }

        private volatile PinCredential _pin;
        private readonly PinAttemptLimiter _pinLimiter;
        // Unattended password (opt-in, set by an administrator). Its own wrong-guess limiter.
        private readonly bool _hasUnattended;
        private readonly BigInteger _unattendedScalar;
        private readonly PinAttemptLimiter _unattendedLimiter;
        // How the current viewer got in. Only set once the SPAKE2 confirmation checked out.
        private volatile PinCredential _sessionPin;
        private volatile CredentialKind _sessionKind;

        // Per-viewer session state. Only touched from the receive loop, except _session which the
        // streaming task and DisconnectViewerAsync read (encrypt-and-send happens under _sendLock).
        private RemoteHandshake _handshake;
        private PinCredential _handshakePin;
        private volatile E2ESessionCipher _session;

        private CancellationTokenSource _cts;
        private ClientWebSocket _ws;
        private readonly SemaphoreSlim _sendLock = new SemaphoreSlim(1, 1);
        private volatile bool _viewerAuthenticated;
        private volatile StreamQuality _quality = StreamQuality.Balanced;
        private CancellationTokenSource _streamCts;
        private readonly FileTransferManager _transfers;
        private Thread _regionThread;

        // Region-update mode (Desktop Duplication + changed rectangles). Off until the viewer announces support,
        // so older viewers keep receiving full JPEG ScreenFrames.
        private volatile bool _regionMode;
        private volatile int _selectedMonitor;
        private volatile bool _keyframeRequested;
        private volatile List<MonitorDescriptor> _monitors;

        // Game mode: H.264 video instead of JPEG regions. Only on when the viewer asks and this PC can encode.
        private volatile bool _videoMode;
        private volatile bool _videoFailed;
        private static readonly System.Diagnostics.Stopwatch Clock = System.Diagnostics.Stopwatch.StartNew();
        // Last round-trip time from a Ping echo (ms) and a counter so the video loop sees each one once
        private double _lastRttMs;
        private int _rttSeq;

        // Game sound: a capture thread runs while the viewer wants audio
        private Thread _audioThread;
        private CancellationTokenSource _audioCts;
        private static int _audioAvailable = -1;

        // Controllers: virtual Xbox 360 pads, created when the viewer's first controller report arrives
        private VirtualGamepads _pads;
        private bool _padsFailed;
        private static int _padsAvailable = -1;

        // Direct link (skips the relay): listener while waiting, then the accepted connection
        private readonly object _directLock = new object();
        private TcpListener _directListener;
        private TcpClient _directClient;
        private NetworkStream _directStream;
        private volatile bool _directSend;
        private UpnpPortMapper _upnp;
        private CancellationTokenSource _directCts;
        private int _directGen;
        /// <summary>Set to false to never offer a direct link (tests, locked-down networks).</summary>
        public bool AllowDirect { get; set; }
        /// <summary>Tests without a desktop turn screen capture off; everything else still runs.</summary>
        public bool StreamScreen { get; set; }
        /// <summary>Ask the router (UPnP) to forward the direct-link port for viewers outside this network.</summary>
        public bool AllowUpnp { get; set; }
        /// <summary>True while packets go over the direct link instead of the relay.</summary>
        public bool IsDirect { get { return _directSend; } }

        /// <summary>Minimum time between screen updates (~30 fps cap).</summary>
        private const int MinUpdateIntervalMs = 33;
        /// <summary>Game mode frame pacing (~60 fps).</summary>
        private const int VideoFrameIntervalMs = 16;

        /// <summary>Game-mode encoder, set while video streaming runs (for status / tests).</summary>
        public string VideoEncoderName { get; private set; }

        /// <summary>Counters from the last game-mode stream (for diagnostics and tests).</summary>
        public string VideoDiagnostics
        {
            get
            {
                return "captures " + _vdFrame + " frame/" + _vdNoChange + " same/" + _vdLost + " lost/" + _vdFailed + " failed, recreated " + _vdRecreate +
                    ", encoded " + _vdEncoded + " (" + _vdEmpty + " empty), bitrate changes " + _vdRate + ", skipped idle " + _vdIdle;
            }
        }
        private int _vdFrame, _vdNoChange, _vdLost, _vdFailed, _vdRecreate, _vdEncoded, _vdEmpty, _vdRate, _vdIdle;

        public event Action<string> StatusChanged;
        public event Action<string> ViewerConnected;
        public event Action ViewerDisconnected;
        /// <summary>Text the viewer copied on their PC. Raised on a background thread.</summary>
        public event Action<string> ClipboardTextReceived;
        /// <summary>File transfer progress in either direction. Raised on a background thread.</summary>
        public event Action<FileTransferProgress> TransferProgress;
        public event Action<string> ChatReceived;
        public event Action<bool> PrivacyModeRequested;
        public event Action<bool> ViewerRecordingChanged;
        public event Action<AnnotationEvent> AnnotationReceived;
        private bool _annotationUnsupportedSent;

        /// <summary>
        /// Starts the command prompt for a viewer. Null: a prompt as this process's user, refused when this process
        /// is SYSTEM. The unattended host sets it to start cmd.exe as the signed-in user (null result = nobody signed in).
        /// </summary>
        public Func<IRemoteShell> ShellFactory { get; set; }
        private readonly object _shellLock = new object();
        private IRemoteShell _shell;
        private Task _shellSendChain = Task.FromResult(true);
        public bool IsShellOpen { get { lock (_shellLock) return _shell != null; } }
        /// <summary>A viewer used a wrong PIN or password. Raised on a background thread.</summary>
        public event Action<CredentialKind> WrongCredential;

        public bool IsRunning { get; private set; }
        public string ActiveRelayUrl { get { return _relayWsUrl; } }

        /// <summary>
        /// Handles the viewer's Ctrl+Alt+Del button. Only the SYSTEM desktop agent sets it (the Secure Attention
        /// Sequence can only be generated by a service); returns false if it could not be sent.
        /// </summary>
        public Func<bool> SecureAttentionHandler { get; set; }

        /// <summary>
        /// Restarts the PC. Only the unattended host sets it, and it's only used for viewers who got in with the
        /// unattended password, since they can reconnect after the restart and PIN viewers can't.
        /// </summary>
        public Func<bool> RestartHandler { get; set; }

        /// <summary>
        /// Restarts the PC in Safe Mode with networking (one boot). Same rules as <see cref="RestartHandler"/>.
        /// Returns null on success, otherwise the reason it failed.
        /// </summary>
        public Func<string> SafeModeRestartHandler { get; set; }

        /// <summary>
        /// Installs a virtual monitor (VirtualDisplay.Install) for a PC without one. Set by unattended access, whose
        /// helper runs with the rights a driver install needs. Returns null on success, otherwise the reason.
        /// </summary>
        public Func<string> VirtualDisplayHandler { get; set; }

        private volatile bool _inputPaused;
        private volatile bool _clipboardBlocked;
        private volatile bool _filesBlocked;

        /// <summary>Optional second factor for unattended-password sessions (RFC 6238 secret). Null = off.</summary>
        public byte[] UnattendedTotpSecret { get; set; }
        private bool _awaitingTotp;
        private string _pendingViewerName;
        private long _lastTotpStep = -1;

        public bool InputPaused { get { return _inputPaused; } }

        public bool ClipboardAllowed { get { return !_clipboardBlocked; } }
        public bool FilesAllowed { get { return !_filesBlocked; } }

        public void SetTransferPermissions(bool clipboard, bool files)
        {
            bool changed = _clipboardBlocked == clipboard || _filesBlocked == files;
            _clipboardBlocked = !clipboard;
            _filesBlocked = !files;
            if (!changed) return;
            if (!files) _transfers.CancelAll("The person at the partner PC turned off file transfer.", true);
            SendNotice("The person at the partner PC " + (clipboard && files ? "allowed clipboard sync and file transfer." :
                !clipboard && !files ? "turned off clipboard sync and file transfer." :
                clipboard ? "allowed clipboard sync and turned off file transfer." : "turned off clipboard sync and allowed file transfer."));
        }

        public void SetInputPaused(bool paused)
        {
            if (_inputPaused == paused) return;
            _inputPaused = paused;
            if (paused) CloseShell("The person at the partner PC paused your control, so the command prompt was closed.");
            if (!_viewerAuthenticated || _cts == null) return;
            byte[] notice = Encoding.UTF8.GetBytes(paused
                ? "The person at the partner PC paused your mouse and keyboard. You can still see the screen."
                : "The person at the partner PC gave you back mouse and keyboard control.");
            var token = _cts.Token;
            var unused = Task.Run(async () =>
            {
                try { await SendEncryptedAsync(RemotePacketType.HostNotice, notice, token).ConfigureAwait(false); }
                catch { }
            });
        }

        public ScreenHostEngine(string relayUrl, string partnerId, string sessionPin, string relaySecret, Func<string, Task<bool>> consentCallback)
            : this(relayUrl, partnerId, sessionPin, relaySecret, consentCallback, null, null)
        {
        }

        /// <param name="receiveFolder">Where incoming files go (null = this user's Downloads\OneLink Received).</param>
        /// <param name="fileAccessScope">Optional wrapper for file-system calls (see FileTransferManager.FileAccessScope).</param>
        public ScreenHostEngine(string relayUrl, string partnerId, string sessionPin, string relaySecret, Func<string, Task<bool>> consentCallback,
            string receiveFolder, Func<IDisposable> fileAccessScope)
            : this(relayUrl, partnerId, sessionPin, relaySecret, consentCallback, receiveFolder, fileAccessScope, null)
        {
            if (sessionPin == null) throw new ArgumentNullException("sessionPin");
        }

        /// <param name="sessionPin">Temporary PIN, or null to start without one (see <see cref="SetSessionPin"/>).</param>
        /// <param name="unattendedScalar">From <see cref="RemoteHandshake.DeriveUnattendedScalar"/>: lets viewers in with the
        /// unattended password and without a consent prompt. Null = PIN only.</param>
        public ScreenHostEngine(string relayUrl, string partnerId, string sessionPin, string relaySecret, Func<string, Task<bool>> consentCallback,
            string receiveFolder, Func<IDisposable> fileAccessScope, BigInteger? unattendedScalar)
        {
            string err;
            _relayWsUrl = RelayHelper.NormalizeAndValidateRelayUrl(relayUrl, out err);
            if (err != null) throw new ArgumentException(err);

            _partnerId = RemoteProtocol.FormatPartnerId(partnerId);
            _roomToken = RemoteProtocol.DeriveRelayRoomToken(partnerId);
            _relaySecret = (relaySecret ?? "").Trim();
            if (sessionPin != null)
                _pin = new PinCredential { Scalar = RemoteHandshake.DerivePinScalar(partnerId, sessionPin), Consent = consentCallback };
            _pinLimiter = new PinAttemptLimiter();
            AllowDirect = true;
            StreamScreen = true;
            AllowUpnp = true;
            _hasUnattended = unattendedScalar.HasValue;
            if (_hasUnattended) _unattendedScalar = unattendedScalar.Value;
            _unattendedLimiter = new PinAttemptLimiter();
            _transfers = new FileTransferManager(string.IsNullOrEmpty(receiveFolder) ? FileTransferManager.DefaultReceiveFolder() : receiveFolder, SendEncryptedAsync);
            _transfers.FileAccessScope = fileAccessScope;
            _transfers.Progress += p => { var h = TransferProgress; if (h != null) h(p); };
        }

        public bool IsViewerConnected { get { return _viewerAuthenticated; } }

        /// <summary>True when the connected viewer got in with the unattended password (no consent prompt).</summary>
        public bool IsViewerUnattended { get { return _viewerAuthenticated && _sessionKind == CredentialKind.UnattendedPassword; } }

        public string PartnerId { get { return _partnerId; } }
        public bool HasSessionPin { get { return _pin != null; } }
        public bool HasUnattendedPassword { get { return _hasUnattended; } }

        /// <summary>
        /// Sets (or replaces) the temporary session PIN. A viewer who got in with the previous PIN is disconnected,
        /// just as a new PIN does without the helper.
        /// </summary>
        public void SetSessionPin(string sessionPin, Func<string, Task<bool>> consentCallback)
        {
            var cred = new PinCredential { Scalar = RemoteHandshake.DerivePinScalar(_partnerId, sessionPin), Consent = consentCallback };
            PinCredential old = _pin;
            _pin = cred;
            if (old != null) DisconnectIfUsing(old);
        }

        /// <summary>Removes the session PIN (the OneLink window stopped sharing). Unattended viewers stay connected.</summary>
        public void ClearSessionPin()
        {
            PinCredential old = _pin;
            _pin = null;
            if (old != null) DisconnectIfUsing(old);
        }

        private void DisconnectIfUsing(PinCredential cred)
        {
            if (_sessionPin == cred)
            {
                var unused = DisconnectViewerAsync();
            }
        }
        public string ReceiveFolder
        {
            get { return _transfers.ReceiveFolder; }
            set { _transfers.ReceiveFolder = value; }
        }

        /// <summary>Sends text copied on this PC to the connected viewer's clipboard.</summary>
        public void SendClipboardText(string text)
        {
            if (!_viewerAuthenticated || string.IsNullOrEmpty(text) || _cts == null || _clipboardBlocked) return;
            byte[] payload = TransferCodec.EncodeClipboardText(text);
            if (payload.Length > TransferCodec.MaxClipboardBytes) return;
            var token = _cts.Token;
            var unused = Task.Run(async () =>
            {
                try { await SendEncryptedAsync(RemotePacketType.ClipboardText, payload, token).ConfigureAwait(false); }
                catch { }
            });
        }

        public void SendNotice(string text)
        {
            if (!_viewerAuthenticated || _cts == null || string.IsNullOrEmpty(text)) return;
            byte[] payload = Encoding.UTF8.GetBytes(text.Length > 300 ? text.Substring(0, 300) : text);
            var token = _cts.Token;
            var unused = Task.Run(async () =>
            {
                try { await SendEncryptedAsync(RemotePacketType.HostNotice, payload, token).ConfigureAwait(false); }
                catch { }
            });
        }

        /// <summary>Sends a chat message to the connected viewer.</summary>
        public void SendChat(string text)
        {
            if (!_viewerAuthenticated || _cts == null) return;
            byte[] payload;
            try { payload = ChatCodec.Encode(text); } catch (ArgumentException) { return; }
            var token = _cts.Token;
            var unused = Task.Run(async () =>
            {
                try { await SendEncryptedAsync(RemotePacketType.ChatMessage, payload, token).ConfigureAwait(false); }
                catch { }
            });
        }

        /// <summary>Sends a file from this PC to the connected viewer.</summary>
        public Task SendFileAsync(string path)
        {
            if (!_viewerAuthenticated || _cts == null)
                throw new InvalidOperationException("No viewer is connected.");
            return _transfers.SendFileAsync(path, _cts.Token);
        }

        public async Task StartAsync()
        {
            Stop();
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            _cts = new CancellationTokenSource();
            _ws = new ClientWebSocket();
            _ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
            if (!string.IsNullOrEmpty(_relaySecret))
                _ws.Options.SetRequestHeader("X-Relay-Secret", _relaySecret);

            Uri endpoint = RelayHelper.BuildWsEndpoint(_relayWsUrl, "host", _roomToken);
            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token))
            {
                connectCts.CancelAfter(45000);
                await _ws.ConnectAsync(endpoint, connectCts.Token).ConfigureAwait(false);
            }

            // Wait for {"type":"registered"}
            byte[] buf = new byte[1024];
            using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token))
            {
                hsCts.CancelAfter(10000);
                var res = await _ws.ReceiveAsync(new ArraySegment<byte>(buf), hsCts.Token).ConfigureAwait(false);
                string txt = res.MessageType == WebSocketMessageType.Text ? Encoding.UTF8.GetString(buf, 0, res.Count) : "";
                if (!txt.Contains("registered"))
                    throw new IOException("Relay server did not acknowledge host registration.");
            }

            IsRunning = true;
            RaiseStatus("Ready for remote control (ID: " + _partnerId + ")");
            var token = _cts.Token;
            var unused = Task.Run(() => ReceiveLoopAsync(token), token);
        }

        public async Task DisconnectViewerAsync()
        {
            StopStreaming();
            _transfers.CancelAll("Session ended.");
            if (_viewerAuthenticated)
            {
                _viewerAuthenticated = false;
                try { await SendEncryptedAsync(RemotePacketType.Disconnect, new byte[0], CancellationToken.None).ConfigureAwait(false); }
                catch { }
                ResetViewerSession();
                RaiseViewerDisconnected();
            }
        }

        private async Task ReceiveLoopAsync(CancellationToken token)
        {
            byte[] buf = new byte[65536];
            try
            {
                while (!token.IsCancellationRequested && _ws != null && _ws.State == WebSocketState.Open)
                {
                    using (var ms = new MemoryStream())
                    {
                        WebSocketReceiveResult res;
                        do
                        {
                            res = await _ws.ReceiveAsync(new ArraySegment<byte>(buf), token).ConfigureAwait(false);
                            if (res.MessageType == WebSocketMessageType.Close) return;
                            if (res.Count > 0) ms.Write(buf, 0, res.Count);
                        }
                        while (!res.EndOfMessage);

                        if (res.MessageType == WebSocketMessageType.Text)
                        {
                            string txt = Encoding.UTF8.GetString(ms.ToArray());
                            if (txt.Contains("peer_joined"))
                            {
                                StopStreaming();
                                _transfers.CancelAll("A new viewer connected.");
                                _viewerAuthenticated = false;
                                ResetViewerSession();
                                _regionMode = false;
                                _videoMode = false;
                                _selectedMonitor = 0;
                                RaiseStatus("Viewer connecting — verifying PIN...");
                            }
                            else if (txt.Contains("peer_left"))
                            {
                                StopStreaming();
                                _transfers.CancelAll("Viewer disconnected.");
                                bool wasAuth = _viewerAuthenticated;
                                _viewerAuthenticated = false;
                                ResetViewerSession();
                                if (wasAuth) RaiseViewerDisconnected();
                                RaiseStatus("Viewer disconnected — ready for next session.");
                            }
                        }
                        else if (res.MessageType == WebSocketMessageType.Binary)
                        {
                            await HandleEncryptedFrameAsync(ms.ToArray(), token).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch { }
            finally
            {
                StopStreaming();
                _transfers.CancelAll("Connection to relay lost.");
                if (_viewerAuthenticated)
                {
                    _viewerAuthenticated = false;
                    RaiseViewerDisconnected();
                }
                IsRunning = false;
                RaiseStatus("Remote sharing stopped.");
            }
        }

        private async Task HandleEncryptedFrameAsync(byte[] frame, CancellationToken token)
        {
            E2ESessionCipher session = _session;
            if (session == null)
            {
                await HandleHandshakeFrameAsync(frame, token).ConfigureAwait(false);
                return;
            }

            RemotePacketType type;
            byte[] payload;
            if (!session.TryDecryptPacket(frame, out type, out payload))
            {
                // Tampered, replayed or out-of-order packet: the channel can no longer be trusted. End the session.
                StopStreaming();
                bool wasAuth = _viewerAuthenticated;
                _viewerAuthenticated = false;
                ResetViewerSession();
                _transfers.CancelAll("Session ended (tampered or replayed packet).");
                if (wasAuth) RaiseViewerDisconnected();
                RaiseStatus("Blocked a tampered or replayed packet — session ended.");
                await SendControlTextAsync("{\"type\":\"local_closed\"}", token).ConfigureAwait(false);
                return;
            }

            if (type == RemotePacketType.AuthHello)
            {
                if (_viewerAuthenticated) return; // one AuthHello per session
                string viewerName = payload.Length > 0 ? Encoding.UTF8.GetString(payload).Trim() : "Remote Viewer";
                if (string.IsNullOrWhiteSpace(viewerName)) viewerName = "Remote Viewer";
                if (viewerName.Length > 64) viewerName = viewerName.Substring(0, 64);

                // PIN sessions ask the person at this PC (if they turned that on). Unattended-password sessions
                // don't: nobody may be there, which is the point of unattended access.
                if (_awaitingTotp) return; // already asked for the code
                if (_sessionKind == CredentialKind.UnattendedPassword && UnattendedTotpSecret != null)
                {
                    _awaitingTotp = true;
                    _pendingViewerName = viewerName;
                    await SendEncryptedAsync(RemotePacketType.TotpRequired, new byte[0], token).ConfigureAwait(false);
                    return;
                }

                bool approved = true;
                PinCredential pinCred = _sessionPin;
                if (_sessionKind == CredentialKind.SessionPin)
                {
                    if (pinCred == null || pinCred != _pin) approved = false; // PIN changed or removed meanwhile
                    else if (pinCred.Consent != null)
                    {
                        try { approved = await pinCred.Consent(viewerName).ConfigureAwait(false); }
                        catch { approved = false; }
                    }
                }

                if (!approved)
                {
                    byte[] denyMsg = BuildAuthResultPayload(false, "Host declined the remote control request.");
                    await SendEncryptedAsync(RemotePacketType.AuthResult, denyMsg, token).ConfigureAwait(false);
                    RaiseStatus("Declined remote control request from '" + viewerName + "'.");
                    return;
                }

                await CompleteLoginAsync(viewerName, token).ConfigureAwait(false);
                return;
            }

            if (type == RemotePacketType.TotpCode && _awaitingTotp && !_viewerAuthenticated)
            {
                _awaitingTotp = false;
                string code = payload.Length <= 16 ? Encoding.ASCII.GetString(payload) : "";
                byte[] secret = UnattendedTotpSecret;
                long step = secret == null ? -1 : Totp.Verify(secret, code, DateTime.UtcNow);
                if (step < 0 || step <= _lastTotpStep) // wrong, or a code that was already used
                {
                    TimeSpan lockout = _unattendedLimiter.RecordFailure();
                    var wrong = WrongCredential;
                    if (wrong != null) { try { wrong(CredentialKind.UnattendedPassword); } catch { } }
                    RaiseStatus("Blocked connection attempt (wrong authenticator code)" +
                        (lockout > TimeSpan.Zero ? ". New attempts locked for " + (int)Math.Ceiling(lockout.TotalSeconds) + " s." : "."));
                    await SendEncryptedAsync(RemotePacketType.AuthResult, BuildAuthResultPayload(false, "Wrong authenticator code."), token).ConfigureAwait(false);
                    await SendControlTextAsync("{\"type\":\"auth_failed\"}", token).ConfigureAwait(false);
                    return;
                }
                _lastTotpStep = step;
                _unattendedLimiter.RecordSuccess();
                await CompleteLoginAsync(_pendingViewerName ?? "Remote Viewer", token).ConfigureAwait(false);
                return;
            }

            if (!_viewerAuthenticated)
                return;

            if (type == RemotePacketType.FileOffer && _filesBlocked)
            {
                uint offerId; long offerSize; string offerName;
                if (TransferCodec.TryDecodeFileOffer(payload, out offerId, out offerSize, out offerName))
                    await SendEncryptedAsync(RemotePacketType.FileCancel, TransferCodec.EncodeFileCancel(offerId, TransferCodec.CancelByReceiver,
                        "The person at the partner PC turned off file transfer."), token).ConfigureAwait(false);
                return;
            }

            if (_transfers.HandlePacket(type, payload))
                return;

            switch (type)
            {
                case RemotePacketType.GamepadState:
                    int pad;
                    GamepadState gs;
                    if (GamepadCodec.TryDecode(payload, out pad, out gs) && !_padsFailed)
                    {
                        if (_pads == null)
                        {
                            string err;
                            _pads = VirtualGamepads.TryOpen(out err);
                            if (_pads == null) { _padsFailed = true; RaiseStatus("Controller from the viewer can't be used: " + err); break; }
                            RaiseStatus("Viewer's controller connected as an Xbox controller.");
                        }
                        _pads.Submit(pad, gs);
                    }
                    break;

                case RemotePacketType.DirectSwitch:
                    await SwitchToDirectAsync(token).ConfigureAwait(false);
                    break;

                case RemotePacketType.Ping:
                    if (payload.Length >= 8)
                    {
                        long sent = BitConverter.ToInt64(payload, 0);
                        long now = Clock.ElapsedMilliseconds;
                        if (sent > 0 && sent <= now && now - sent < 60000)
                        {
                            Interlocked.Exchange(ref _lastRttMs, now - sent);
                            Interlocked.Increment(ref _rttSeq);
                        }
                    }
                    break;

                case RemotePacketType.ChatMessage:
                    string chatText;
                    if (ChatCodec.TryDecode(payload, out chatText))
                    {
                        var chat = ChatReceived;
                        if (chat != null) chat(chatText);
                    }
                    break;

                case RemotePacketType.ShellInput:
                {
                    IRemoteShell sh;
                    lock (_shellLock) sh = _shell;
                    if (sh != null && !_inputPaused && payload.Length <= PipeShell.MaxLineChars * 4)
                        sh.WriteLine(Encoding.UTF8.GetString(payload));
                    break;
                }

                case RemotePacketType.Annotation:
                {
                    AnnotationOp aop; uint color; List<ushort> pts;
                    if (!AnnotationCodec.TryDecode(payload, out aop, out color, out pts)) break;
                    var draw = AnnotationReceived;
                    if (draw == null)
                    {
                        if (!_annotationUnsupportedSent)
                        {
                            _annotationUnsupportedSent = true;
                            SendNotice("Drawing needs OneLink to be open on the partner PC.");
                        }
                        break;
                    }
                    List<MonitorDescriptor> mons = _monitors;
                    if (mons == null) { try { mons = ScreenCapturerFactory.ListMonitors(); } catch { mons = null; } }
                    int sel = _selectedMonitor;
                    MonitorDescriptor mon = null;
                    if (mons != null && mons.Count > 0)
                    {
                        mon = sel >= 0 && sel < mons.Count ? mons[sel] : mons[0];
                        if (!_regionMode) foreach (var m in mons) if (m.IsPrimary) mon = m;
                    }
                    if (mon == null) break;
                    var evt = new AnnotationEvent { Op = aop, Color = color };
                    for (int i = 0; i + 1 < pts.Count; i += 2)
                    {
                        int px, py;
                        AnnotationCodec.ToPixels(pts[i], pts[i + 1], mon, out px, out py);
                        evt.Points.Add(px);
                        evt.Points.Add(py);
                    }
                    try { draw(evt); } catch { }
                    break;
                }

                case RemotePacketType.ClipboardText:
                    if (_clipboardBlocked) break;
                    string clipText;
                    if (TransferCodec.TryDecodeClipboardText(payload, out clipText) && clipText.Length > 0)
                    {
                        var ch = ClipboardTextReceived;
                        if (ch != null) ch(clipText);
                    }
                    break;

                case RemotePacketType.MouseEvent:
                    if (_inputPaused) break;
                    RemoteMouseAction act;
                    ushort nx, ny;
                    int wheel;
                    if (PacketCodec.TryDecodeMouseEvent(payload, out act, out nx, out ny, out wheel))
                    {
                        bool relative;
                        act = PacketCodec.SplitMouseAction(act, out relative);
                        if (relative)
                            NativeInputAndScreen.InjectRelativeMouse(act, unchecked((short)nx), unchecked((short)ny), wheel);
                        else
                            InjectMouseForActiveMonitor(act, nx, ny, wheel);
                    }
                    break;

                case RemotePacketType.KeyEvent:
                    if (_inputPaused) break;
                    bool isUp;
                    ushort vk;
                    if (PacketCodec.TryDecodeKeyEvent(payload, out isUp, out vk))
                        NativeInputAndScreen.InjectKey(isUp, vk);
                    break;

                case RemotePacketType.ControlCommand:
                    if (payload.Length >= 1)
                    {
                        byte cmd = payload[0];
                        if (cmd == RemoteControlCommand.QualitySmooth) _quality = StreamQuality.Smooth;
                        else if (cmd == RemoteControlCommand.QualityBalanced) _quality = StreamQuality.Balanced;
                        else if (cmd == RemoteControlCommand.QualityHD) _quality = StreamQuality.HD;
                        else if (cmd == RemoteControlCommand.RequestKeyframe) _keyframeRequested = true;
                        else if (_inputPaused && (cmd == RemoteControlCommand.WinKey || cmd == RemoteControlCommand.SecureAttention ||
                                                  cmd == RemoteControlCommand.RestartHost || cmd == RemoteControlCommand.RestartHostSafeMode))
                        {
                            // Paused by the person at this PC: no input of any kind.
                        }
                        else if (cmd == RemoteControlCommand.WinKey)
                        {
                            NativeInputAndScreen.InjectKey(false, 0x5B); // LWin down
                            NativeInputAndScreen.InjectKey(true, 0x5B);  // LWin up
                        }
                        else if (cmd == RemoteControlCommand.SecureAttention)
                        {
                            Func<bool> sas = SecureAttentionHandler;
                            bool sent = false;
                            if (sas != null) { try { sent = sas(); } catch { sent = false; } }
                            RaiseStatus(sent
                                ? "Partner sent Ctrl+Alt+Del."
                                : "Partner pressed Ctrl+Alt+Del, but that needs admin prompt & lock screen control turned on.");
                        }
                        else if (cmd == RemoteControlCommand.RestartHost)
                        {
                            Func<bool> restart = RestartHandler;
                            string notice;
                            if (restart == null || _sessionKind != CredentialKind.UnattendedPassword)
                                notice = "This PC can only be restarted remotely in a session opened with its unattended access password.";
                            else
                            {
                                bool ok;
                                try { ok = restart(); } catch { ok = false; }
                                notice = ok ? "Restarting now. OneLink reconnects when the PC is back." : "Windows refused to restart the PC.";
                                RaiseStatus(ok ? "Partner restarted this PC." : "Partner asked for a restart, but Windows refused.");
                            }
                            await SendEncryptedAsync(RemotePacketType.HostNotice, Encoding.UTF8.GetBytes(notice), token).ConfigureAwait(false);
                        }
                        else if (cmd == RemoteControlCommand.RestartHostSafeMode)
                        {
                            Func<string> restart = SafeModeRestartHandler;
                            string notice;
                            if (restart == null || _sessionKind != CredentialKind.UnattendedPassword)
                                notice = "This PC can only be restarted in Safe Mode in a session opened with its unattended access password.";
                            else
                            {
                                string error;
                                try { error = restart(); } catch (Exception ex) { error = ex.Message; }
                                notice = error == null
                                    ? "Restarting in Safe Mode with networking. OneLink reconnects when the PC is back. The restart after that goes back to normal Windows."
                                    : error;
                                RaiseStatus(error == null ? "Partner restarted this PC in Safe Mode." : "Partner asked for a Safe Mode restart: " + error);
                            }
                            await SendEncryptedAsync(RemotePacketType.HostNotice, Encoding.UTF8.GetBytes(notice), token).ConfigureAwait(false);
                        }
                        else if (cmd == RemoteControlCommand.AddVirtualDisplay)
                        {
                            Func<string> add = VirtualDisplayHandler;
                            string notice;
                            if (add == null || _sessionKind != CredentialKind.UnattendedPassword)
                                notice = "A virtual screen can only be added remotely in a session opened with this PC's unattended access password. At the PC, use Settings > Add a Virtual Screen.";
                            else
                            {
                                await SendEncryptedAsync(RemotePacketType.HostNotice, Encoding.UTF8.GetBytes("Adding a virtual screen. This takes up to a minute..."), token).ConfigureAwait(false);
                                string err;
                                try { err = await Task.Run(add).ConfigureAwait(false); } catch (Exception ex) { err = ex.Message; }
                                notice = err == null ? "Virtual screen added. The picture should appear in a few seconds." : err;
                                RaiseStatus(err == null ? "Partner added a virtual screen to this PC." : "Partner asked for a virtual screen: " + err);
                                if (err == null) _keyframeRequested = true;
                            }
                            await SendEncryptedAsync(RemotePacketType.HostNotice, Encoding.UTF8.GetBytes(notice), token).ConfigureAwait(false);
                        }
                        else if (cmd == RemoteControlCommand.ShellOpen)
                        {
                            OpenShell(token);
                        }
                        else if (cmd == RemoteControlCommand.ShellClose)
                        {
                            CloseShell(null);
                        }
                        else if (cmd == RemoteControlCommand.RequestSystemInfo)
                        {
                            byte[] info = await Task.Run(() => SystemInfo.Encode(SystemInfo.Collect())).ConfigureAwait(false);
                            await SendEncryptedAsync(RemotePacketType.SystemInfo, info, token).ConfigureAwait(false);
                        }
                        else if (cmd == RemoteControlCommand.RecordingStarted || cmd == RemoteControlCommand.RecordingStopped)
                        {
                            bool on = cmd == RemoteControlCommand.RecordingStarted;
                            RaiseStatus(on ? "The partner started recording this session." : "The partner stopped recording this session.");
                            var rec = ViewerRecordingChanged;
                            if (rec != null) { try { rec(on); } catch { } }
                        }
                        else if (cmd == RemoteControlCommand.PrivacyOn || cmd == RemoteControlCommand.PrivacyOff)
                        {
                            bool on = cmd == RemoteControlCommand.PrivacyOn;
                            var privacy = PrivacyModeRequested;
                            if (on && _sessionKind != CredentialKind.UnattendedPassword)
                                SendNotice("Privacy mode is only available in sessions opened with the PC's unattended access password.");
                            else if (privacy == null)
                                SendNotice(on ? "Privacy mode needs OneLink to be open on the partner PC." : null);
                            else
                                privacy(on);
                        }
                        else if (cmd == RemoteControlCommand.EnableRegionUpdates && !_regionMode)
                        {
                            _regionMode = true;
                            _monitors = ScreenCapturerFactory.ListMonitors();
                            int primary = 0;
                            for (int i = 0; i < _monitors.Count; i++) if (_monitors[i].IsPrimary) { primary = i; break; }
                            _selectedMonitor = primary;
                            await SendEncryptedAsync(RemotePacketType.MonitorList, PacketCodec.EncodeMonitorList(_monitors, primary), token).ConfigureAwait(false);
                            await SendCapabilitiesAsync(token).ConfigureAwait(false);
                            StartStreaming(token);
                        }
                        else if (cmd == RemoteControlCommand.EnableVideo && _regionMode && !_videoMode)
                        {
                            if (H264Encoder.IsAvailable())
                            {
                                _videoFailed = false;
                                _videoMode = true; // the capture thread switches over on its next frame
                                RaiseStatus("Game mode on (60 fps video).");
                            }
                            await SendCapabilitiesAsync(token).ConfigureAwait(false);
                        }
                        else if (cmd == RemoteControlCommand.EnableAudio && _regionMode)
                        {
                            StartAudio(token);
                        }
                        else if (cmd == RemoteControlCommand.DisableAudio)
                        {
                            StopAudio();
                        }
                        else if (cmd == RemoteControlCommand.RequestDirect && AllowDirect && _regionMode)
                        {
                            StartDirectOffer(token);
                        }
                        else if (cmd == RemoteControlCommand.DisableVideo && _videoMode)
                        {
                            _videoMode = false;
                            RaiseStatus("Game mode off.");
                            await SendCapabilitiesAsync(token).ConfigureAwait(false);
                        }
                        else if (cmd == RemoteControlCommand.SelectMonitor && payload.Length >= 2 && _regionMode)
                        {
                            List<MonitorDescriptor> mons = _monitors;
                            int idx = payload[1];
                            if (mons != null && idx < mons.Count && idx != _selectedMonitor)
                            {
                                _selectedMonitor = idx;
                                await SendEncryptedAsync(RemotePacketType.MonitorList, PacketCodec.EncodeMonitorList(mons, idx), token).ConfigureAwait(false);
                            }
                        }
                    }
                    break;

                case RemotePacketType.Disconnect:
                    StopStreaming();
                    _transfers.CancelAll("Viewer ended the session.");
                    _viewerAuthenticated = false;
                    ResetViewerSession();
                    RaiseViewerDisconnected();
                    RaiseStatus("Viewer ended the session.");
                    break;
            }
        }

        private async Task HandleHandshakeFrameAsync(byte[] frame, CancellationToken token)
        {
            HandshakeMessageType hsType;
            byte[] body;
            if (!RemoteHandshake.TryDecode(frame, out hsType, out body))
            {
                // Not a v2 handshake (e.g. an outdated OneLink viewer): reject without counting it as a PIN guess.
                RaiseStatus("Blocked a connection from an outdated or unknown OneLink version.");
                await SendRawAsync(RemoteHandshake.EncodeError(HandshakeErrorCode.Protocol, 0), token).ConfigureAwait(false);
                await SendControlTextAsync("{\"type\":\"local_closed\"}", token).ConfigureAwait(false);
                return;
            }

            if (hsType == HandshakeMessageType.ViewerShare || hsType == HandshakeMessageType.ViewerSharePassword)
            {
                bool unattended = hsType == HandshakeMessageType.ViewerSharePassword;
                PinCredential pin = _pin;
                if (unattended ? !_hasUnattended : pin == null)
                {
                    RaiseStatus(unattended
                        ? "Blocked a connection attempt with a password: unattended access isn't turned on."
                        : "Blocked a connection attempt with a PIN: this PC isn't sharing with a PIN right now.");
                    await SendRawAsync(RemoteHandshake.EncodeError(HandshakeErrorCode.CredentialNotAvailable, 0), token).ConfigureAwait(false);
                    await SendControlTextAsync("{\"type\":\"local_closed\"}", token).ConfigureAwait(false);
                    return;
                }

                TimeSpan remaining;
                if ((unattended ? _unattendedLimiter : _pinLimiter).IsLockedOut(out remaining))
                {
                    int secs = (int)Math.Ceiling(remaining.TotalSeconds);
                    RaiseStatus("Blocked a connection attempt — too many wrong " + (unattended ? "passwords" : "PINs") + " (locked for " + secs + " s).");
                    await SendRawAsync(RemoteHandshake.EncodeError(HandshakeErrorCode.LockedOut, secs), token).ConfigureAwait(false);
                    await SendControlTextAsync("{\"type\":\"local_closed\"}", token).ConfigureAwait(false);
                    return;
                }

                var hs = unattended
                    ? RemoteHandshake.ForHost(_partnerId, _unattendedScalar, CredentialKind.UnattendedPassword)
                    : RemoteHandshake.ForHost(_partnerId, pin.Scalar, CredentialKind.SessionPin);
                _handshakePin = unattended ? null : pin;
                byte[] reply;
                if (!hs.TryHandleViewerShare(body, out reply))
                {
                    await SendRawAsync(RemoteHandshake.EncodeError(HandshakeErrorCode.Protocol, 0), token).ConfigureAwait(false);
                    await SendControlTextAsync("{\"type\":\"local_closed\"}", token).ConfigureAwait(false);
                    return;
                }
                _handshake = hs;
                await SendRawAsync(reply, token).ConfigureAwait(false);
                return;
            }

            if (hsType == HandshakeMessageType.ViewerConfirm && _handshake != null)
            {
                var hs = _handshake;
                _handshake = null;
                byte[] reply;
                E2ESessionCipher cipher;
                bool unattended = hs.Kind == CredentialKind.UnattendedPassword;
                PinAttemptLimiter limiter = unattended ? _unattendedLimiter : _pinLimiter;
                string what = unattended ? "wrong unattended password" : "wrong Session PIN";
                if (!hs.TryHandleViewerConfirm(body, out reply, out cipher))
                {
                    TimeSpan lockout = limiter.RecordFailure();
                    var wrong = WrongCredential;
                    if (wrong != null) { try { wrong(hs.Kind); } catch { } }
                    int secs = (int)Math.Ceiling(lockout.TotalSeconds);
                    RaiseStatus(secs > 0
                        ? "Blocked connection attempt (" + what + "). New attempts locked for " + secs + " s."
                        : "Blocked connection attempt (" + what + ").");
                    await SendRawAsync(RemoteHandshake.EncodeError(HandshakeErrorCode.WrongPin, secs), token).ConfigureAwait(false);
                    // Tells the relay to count a failed attempt for this room/IP and drop the viewer.
                    await SendControlTextAsync("{\"type\":\"auth_failed\"}", token).ConfigureAwait(false);
                    return;
                }

                // With an authenticator code still to come, the password alone doesn't clear earlier failures,
                // or someone who knows the password could guess codes forever.
                if (!(unattended && UnattendedTotpSecret != null)) limiter.RecordSuccess();
                _sessionKind = hs.Kind;
                _sessionPin = unattended ? null : _handshakePin;
                _handshakePin = null;
                await _sendLock.WaitAsync(token).ConfigureAwait(false);
                try
                {
                    if (_ws != null && _ws.State == WebSocketState.Open)
                        await WsSendAsync(reply, WebSocketMessageType.Binary).ConfigureAwait(false);
                    _session = cipher;
                }
                finally
                {
                    _sendLock.Release();
                }
                await SendControlTextAsync("{\"type\":\"auth_ok\"}", token).ConfigureAwait(false);
                return;
            }

            // Anything else out of order: drop the viewer.
            _handshake = null;
            await SendRawAsync(RemoteHandshake.EncodeError(HandshakeErrorCode.Protocol, 0), token).ConfigureAwait(false);
            await SendControlTextAsync("{\"type\":\"local_closed\"}", token).ConfigureAwait(false);
        }

        private void StartDirectOffer(CancellationToken sessionToken)
        {
            CloseDirect();
            int gen;
            CancellationTokenSource cts;
            lock (_directLock)
            {
                gen = ++_directGen;
                cts = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
                _directCts = cts;
            }
            var unused = Task.Run(async () =>
            {
                TcpListener listener = null;
                UpnpPortMapper upnp = null;
                try
                {
                    listener = new TcpListener(IPAddress.Any, 0);
                    listener.Start();
                    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                    lock (_directLock) { if (gen != _directGen) return; _directListener = listener; }

                    var candidates = new List<IPEndPoint>();
                    foreach (IPAddress a in DirectLink.LocalAddresses()) candidates.Add(new IPEndPoint(a, port));
                    if (AllowUpnp) upnp = await UpnpPortMapper.TryMapAsync(port, 3600, 2500).ConfigureAwait(false);
                    if (upnp != null)
                    {
                        candidates.Insert(0, new IPEndPoint(upnp.ExternalIp, port));
                        lock (_directLock) { if (gen == _directGen) _upnp = upnp; }
                    }
                    if (candidates.Count == 0 || cts.IsCancellationRequested) return;

                    byte[] dtoken = DirectLink.NewToken();
                    await SendEncryptedAsync(RemotePacketType.DirectOffer, DirectLink.EncodeOffer(dtoken, candidates), sessionToken).ConfigureAwait(false);

                    using (var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token))
                    {
                        acceptCts.CancelAfter(20000);
                        TcpClient client = await DirectLink.AcceptAsync(listener, dtoken, acceptCts.Token).ConfigureAwait(false);
                        lock (_directLock)
                        {
                            if (client != null && gen == _directGen) _directClient = client;
                            else if (client != null) client.Close();
                        }
                    }
                }
                catch { }
                finally
                {
                    try { if (listener != null) listener.Stop(); } catch { }
                    bool keepMapping;
                    lock (_directLock)
                    {
                        if (gen == _directGen) _directListener = null;
                        keepMapping = gen == _directGen && _directClient != null;
                    }
                    if (upnp != null && !keepMapping)
                    {
                        lock (_directLock) { if (_upnp == upnp) _upnp = null; }
                        var unusedRemove = upnp.RemoveAsync();
                    }
                }
            });
        }

        /// <summary>The viewer's DirectSwitch arrived over the relay: read from the direct link from now on, then send ours.</summary>
        private async Task SwitchToDirectAsync(CancellationToken token)
        {
            TcpClient client;
            int gen;
            lock (_directLock) { client = _directClient; gen = _directGen; }
            // The viewer sends its switch marker as soon as its side of the direct handshake is done, which can be
            // before our accept loop has checked the token and stored the client. Give it a moment.
            for (int i = 0; i < 50 && client == null && !_directSend && !token.IsCancellationRequested; i++)
            {
                await Task.Delay(100).ConfigureAwait(false);
                lock (_directLock) { client = _directClient; gen = _directGen; }
            }
            if (client == null || _directSend) return;
            NetworkStream stream = client.GetStream();
            _directStream = stream;
            var unused = Task.Run(() => DirectReceiveLoopAsync(stream, gen, token));

            await _sendLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                E2ESessionCipher session = _session;
                if (session != null && _ws != null && _ws.State == WebSocketState.Open)
                {
                    byte[] marker = session.EncryptPacket(RemotePacketType.DirectSwitch, new byte[0]);
                    await WsSendAsync(marker, WebSocketMessageType.Binary).ConfigureAwait(false);
                    _directSend = true;
                }
            }
            finally { _sendLock.Release(); }
            RaiseStatus(_upnp != null ? "Direct connection active (through your router), skipping the relay." : "Direct connection active (same network), skipping the relay.");
        }

        private async Task DirectReceiveLoopAsync(NetworkStream stream, int gen, CancellationToken token)
        {
            try
            {
                while (!token.IsCancellationRequested)
                {
                    byte[] frame = await DirectLink.ReadFrameAsync(stream, token).ConfigureAwait(false);
                    if (frame == null) break;
                    await HandleEncryptedFrameAsync(frame, token).ConfigureAwait(false);
                }
            }
            catch { }
            if (gen != _directGen || token.IsCancellationRequested) return;
            // The direct link broke mid-session: end this viewer's session cleanly
            StopStreaming();
            _transfers.CancelAll("Direct connection lost.");
            bool wasAuth = _viewerAuthenticated;
            _viewerAuthenticated = false;
            ResetViewerSession();
            if (wasAuth) RaiseViewerDisconnected();
            RaiseStatus("Direct connection lost — ready for next session.");
            try { await SendControlTextAsync("{\"type\":\"local_closed\"}", CancellationToken.None).ConfigureAwait(false); } catch { }
        }

        private void CloseDirect()
        {
            TcpListener listener; TcpClient client; UpnpPortMapper upnp; CancellationTokenSource cts;
            lock (_directLock)
            {
                _directGen++;
                _directSend = false;
                listener = _directListener; _directListener = null;
                client = _directClient; _directClient = null;
                upnp = _upnp; _upnp = null;
                cts = _directCts; _directCts = null;
                _directStream = null;
            }
            if (cts != null) { try { cts.Cancel(); } catch { } }
            try { if (listener != null) listener.Stop(); } catch { }
            try { if (client != null) client.Close(); } catch { }
            if (upnp != null) { var unused = upnp.RemoveAsync(); }
        }

        private async Task CompleteLoginAsync(string viewerName, CancellationToken token)
        {
            _inputPaused = false; // every session starts with control (the session bar starts as "Pause control")
            _clipboardBlocked = false;
            _filesBlocked = false;
            _annotationUnsupportedSent = false;
            _viewerAuthenticated = true;
            byte[] okMsg = BuildAuthResultPayload(true, Environment.MachineName);
            await SendEncryptedAsync(RemotePacketType.AuthResult, okMsg, token).ConfigureAwait(false);
            RaiseStatus("Remote control active (" + viewerName + (_sessionKind == CredentialKind.UnattendedPassword ? ", unattended" : "") + ")");
            RaiseViewerConnected(viewerName);
            // Lets the viewer wake this PC later (Wake-on-LAN); older viewers ignore unknown packets.
            byte[] macs = WakeOnLan.EncodeList(WakeOnLan.GetLocalMacs());
            if (macs.Length > 0)
            {
                try { await SendEncryptedAsync(RemotePacketType.HostMacAddresses, macs, token).ConfigureAwait(false); } catch { }
            }
            StartStreaming(token);
        }

        private void OpenShell(CancellationToken token)
        {
            string refusal = null;
            if (_sessionKind != CredentialKind.UnattendedPassword)
                refusal = "The command prompt is only available in sessions opened with the PC's unattended access password.";
            else if (_inputPaused)
                refusal = "The person at the partner PC paused your control.";
            if (refusal == null)
            {
                lock (_shellLock) { if (_shell != null) return; } // already open
                IRemoteShell shell = null;
                try
                {
                    Func<IRemoteShell> factory = ShellFactory;
                    if (factory != null) shell = factory();
                    else if (!PipeShell.RunningAsSystem()) shell = PipeShell.StartAsCurrentUser();
                    if (shell == null) refusal = "Nobody is signed in to the partner PC, so there is no user to run the command prompt as.";
                }
                catch (Exception ex)
                {
                    refusal = "Could not start the command prompt: " + ex.Message;
                }
                if (shell != null)
                {
                    IRemoteShell opened = shell;
                    opened.Output += text => QueueShellPacket(RemotePacketType.ShellOutput, text, token);
                    opened.Exited += code =>
                    {
                        bool mine;
                        lock (_shellLock) { mine = _shell == opened; if (mine) _shell = null; }
                        if (mine) QueueShellPacket(RemotePacketType.ShellClosed, "The command prompt ended (exit code " + code + ").", token);
                        try { opened.Dispose(); } catch { }
                    };
                    lock (_shellLock) _shell = opened;
                    RaiseStatus("The partner opened a command prompt on this PC.");
                    return;
                }
            }
            QueueShellPacket(RemotePacketType.ShellClosed, refusal, token);
        }

        /// <summary>Closes the command prompt; tells the viewer why when <paramref name="reason"/> is set.</summary>
        private void CloseShell(string reason)
        {
            IRemoteShell sh;
            lock (_shellLock) { sh = _shell; _shell = null; }
            if (sh == null) return;
            try { sh.Dispose(); } catch { }
            RaiseStatus("The partner's command prompt was closed.");
            CancellationTokenSource cts = _cts;
            if (reason != null && cts != null && _viewerAuthenticated) QueueShellPacket(RemotePacketType.ShellClosed, reason, cts.Token);
        }

        /// <summary>Shell packets go out strictly in order (output chunks must not overtake each other).</summary>
        private void QueueShellPacket(RemotePacketType type, string text, CancellationToken token)
        {
            if (string.IsNullOrEmpty(text)) return;
            byte[] payload = Encoding.UTF8.GetBytes(text);
            lock (_shellLock)
            {
                _shellSendChain = _shellSendChain.ContinueWith(async t =>
                {
                    if (token.IsCancellationRequested || !_viewerAuthenticated) return;
                    for (int off = 0; off < payload.Length; off += 16384)
                    {
                        int n = Math.Min(16384, payload.Length - off);
                        byte[] part = new byte[n];
                        Buffer.BlockCopy(payload, off, part, 0, n);
                        try { await SendEncryptedAsync(type, part, token).ConfigureAwait(false); } catch { return; }
                    }
                }, TaskScheduler.Default).Unwrap();
            }
        }

        private void ResetViewerSession()
        {
            CloseDirect();
            var pads = _pads;
            _pads = null;
            _padsFailed = false;
            if (pads != null) { try { pads.Dispose(); } catch { } }
            CloseShell(null);
            _awaitingTotp = false;
            _pendingViewerName = null;
            _handshake = null;
            _handshakePin = null;
            _sessionPin = null;
            var old = _session;
            _session = null;
            // Keys are wiped when the next session replaces them; disposing here could race a send in flight.
            if (old != null) { var unused = Task.Delay(2000).ContinueWith(t => old.Dispose()); }
        }

        private uint CurrentCapabilities()
        {
            uint flags = HostCapability.RelativeMouse;
            if (AllowDirect) flags |= HostCapability.Direct;
            if (H264Encoder.IsAvailable() && !_videoFailed) flags |= HostCapability.VideoH264;
            if (_videoMode) flags |= HostCapability.VideoActive;
            if (IsAudioAvailable()) flags |= HostCapability.Audio;
            if (_padsAvailable < 0) _padsAvailable = VirtualGamepads.IsAvailable() ? 1 : 0;
            if (_padsAvailable == 1) flags |= HostCapability.Gamepad;
            return flags;
        }

        private Task SendCapabilitiesAsync(CancellationToken token)
        {
            return SendEncryptedAsync(RemotePacketType.HostCapabilities, PacketCodec.EncodeHostCapabilities(CurrentCapabilities()), token);
        }

        private void InjectMouseForActiveMonitor(RemoteMouseAction act, ushort nx, ushort ny, int wheel)
        {
            List<MonitorDescriptor> mons = _monitors;
            int sel = _selectedMonitor;
            if (_regionMode && mons != null && mons.Count > 1 && sel >= 0 && sel < mons.Count)
            {
                ushort vx, vy;
                NativeInputAndScreen.MapMonitorToVirtualDesktop(nx, ny, mons[sel], mons, out vx, out vy);
                NativeInputAndScreen.InjectMouse(act, vx, vy, wheel, true);
            }
            else
            {
                NativeInputAndScreen.InjectMouse(act, nx, ny, wheel);
            }
        }

        private void StartStreaming(CancellationToken parentToken)
        {
            StopStreaming();
            if (!StreamScreen) return;
            _streamCts = CancellationTokenSource.CreateLinkedTokenSource(parentToken);
            var stToken = _streamCts.Token;

            if (_regionMode)
            {
                // Desktop Duplication blocks in AcquireNextFrame, so it gets its own thread instead of the pool
                _regionThread = new Thread(() => CaptureThreadMain(stToken, parentToken));
                _regionThread.IsBackground = true;
                _regionThread.Name = "OneLink screen capture";
                _regionThread.Start();
                return;
            }

            var unused = Task.Run(async () =>
            {
                int lastHash = 0;
                int idleTicks = 0;
                while (!stToken.IsCancellationRequested && _viewerAuthenticated && _ws != null && _ws.State == WebSocketState.Open)
                {
                    bool errored = false;
                    try
                    {
                        int sw, sh;
                        byte[] jpeg = NativeInputAndScreen.CapturePrimaryScreenJpeg(_quality, out sw, out sh);

                        // Simple fast hash so idle screens don't burn bandwidth, while still sending keyframes periodically
                        int h = QuickSampleHash(jpeg);
                        if (h == lastHash && idleTicks < 12)
                        {
                            idleTicks++;
                            await Task.Delay(90, stToken).ConfigureAwait(false);
                            continue;
                        }
                        lastHash = h;
                        idleTicks = 0;

                        byte[] payload = PacketCodec.EncodeScreenFrame(sw, sh, jpeg);
                        await SendEncryptedAsync(RemotePacketType.ScreenFrame, payload, stToken).ConfigureAwait(false);
                        await Task.Delay(55, stToken).ConfigureAwait(false); // ~12-16 FPS smooth target
                    }
                    catch (TaskCanceledException) { break; }
                    catch
                    {
                        errored = true;
                    }

                    if (errored)
                    {
                        try { await Task.Delay(250, stToken).ConfigureAwait(false); }
                        catch (TaskCanceledException) { break; }
                    }
                }
            }, stToken);
        }

        /// <summary>Sleeps until the token is cancelled or the time passes. A token whose source was already disposed counts as cancelled.</summary>

        /// <summary>
        /// After a few seconds without any picture, tells the viewer once why its window stays black. The usual
        /// causes are a PC that someone used with Windows Remote Desktop (its own screen is then disconnected),
        /// a PC with no monitor turned on, or the screen being off or asleep.
        /// </summary>
        private void MaybeSendNoPictureNotice(ref bool sent, System.Diagnostics.Stopwatch sinceImage, string problem, CancellationToken token)
        {
            if (sent || sinceImage.ElapsedMilliseconds < 5000) return;
            sent = true;
            string why = string.IsNullOrWhiteSpace(problem) ? "" : " (" + problem.Trim().TrimEnd('.') + ")";
            string notice = "The partner PC can't capture its screen right now" + why + ". If Windows Remote Desktop was used on it, " +
                "its own screen is disconnected: sign in at that PC, or use Ctrl+Alt+Del. A PC without a monitor needs a virtual screen (More > Add a virtual screen), a monitor turned on, or a dummy display plug.";
            try { SendEncryptedAsync(RemotePacketType.HostNotice, Encoding.UTF8.GetBytes(notice), token).GetAwaiter().GetResult(); }
            catch { }
            RaiseStatus("No screen picture to send" + why + ".");
        }

        private static bool WaitCancelled(CancellationToken token, int ms)
        {
            if (token.IsCancellationRequested) return true;
            try { return token.WaitHandle.WaitOne(ms); }
            catch (ObjectDisposedException) { return true; }
        }

        private void CaptureThreadMain(CancellationToken streamToken, CancellationToken sessionToken)
        {
            while (!streamToken.IsCancellationRequested && _viewerAuthenticated && _ws != null && _ws.State == WebSocketState.Open)
            {
                bool video = _videoMode;
                if (video) VideoStreamLoop(streamToken, sessionToken);
                else RegionStreamLoop(streamToken, sessionToken);
                // A loop that ended without a mode switch hit an error: don't spin
                if (video == _videoMode && WaitCancelled(streamToken, 250)) break;
            }
        }

        /// <summary>
        /// Change-driven streaming: capture (Desktop Duplication, falling back to GDI), keep only tiles whose
        /// pixels changed, and send those as JPEG regions. Idle screens send nothing; pointer-only moves send
        /// a 25-byte header.
        /// </summary>
        private void RegionStreamLoop(CancellationToken streamToken, CancellationToken sessionToken)
        {
            IScreenCapturer capturer = null;
            DirtyTileTracker tracker = null;
            var encoder = new RegionFrameEncoder();
            int activeMonitor = -1;
            StreamQuality activeQuality = _quality;
            CursorState cursor = new CursorState();
            CursorState sentCursor = new CursorState { X = -1, Y = -1 };
            bool keyframe = true;
            bool haveImage = false;
            int failures = 0;
            var sinceSend = System.Diagnostics.Stopwatch.StartNew();
            // Tell the viewer when no picture comes, instead of leaving it on a black window.
            var sinceImage = System.Diagnostics.Stopwatch.StartNew();
            bool noPictureNoticeSent = false;
            string captureProblem = null;

            try
            {
                while (!streamToken.IsCancellationRequested && _viewerAuthenticated && _ws != null && _ws.State == WebSocketState.Open && !_videoMode)
                {
                    // Desktop agent only: follow the input desktop (normal desktop <-> UAC / lock screen).
                    // A capturer belongs to the desktop it was created on, so rebuild it after a switch.
                    if (InputDesktop.Sync() && capturer != null)
                    {
                        capturer.Dispose(); capturer = null;
                        if (tracker != null) { tracker.Dispose(); tracker = null; }
                    }

                    int wantMonitor = _selectedMonitor;
                    if (capturer == null || wantMonitor != activeMonitor)
                    {
                        if (capturer != null) { capturer.Dispose(); capturer = null; }
                        if (tracker != null) { tracker.Dispose(); tracker = null; }

                        string err;
                        capturer = ScreenCapturerFactory.Create(wantMonitor, out err);
                        if (capturer == null)
                        {
                            captureProblem = err;
                            MaybeSendNoPictureNotice(ref noPictureNoticeSent, sinceImage, captureProblem, sessionToken);
                            // Secure desktop (UAC / lock screen) or a mode change in progress: retry shortly
                            if (WaitCancelled(streamToken, 500)) break;
                            continue;
                        }
                        tracker = new DirtyTileTracker(capturer.Width, capturer.Height);
                        activeMonitor = wantMonitor;
                        keyframe = true;
                        haveImage = false;
                    }

                    if (_keyframeRequested) { _keyframeRequested = false; keyframe = true; }
                    if (_quality != activeQuality) { activeQuality = _quality; keyframe = true; }

                    // Pace before capturing so the frame we send is as fresh as possible
                    long waitMs = MinUpdateIntervalMs - sinceSend.ElapsedMilliseconds;
                    if (waitMs > 0 && WaitCancelled(streamToken, (int)waitMs)) break;

                    CaptureStatus st = capturer.Capture(tracker, 100, ref cursor);
                    if (st == CaptureStatus.AccessLost || (st == CaptureStatus.Failed && ++failures >= 5))
                    {
                        capturer.Dispose();
                        capturer = null;
                        failures = 0;
                        continue;
                    }
                    if (st == CaptureStatus.Failed)
                    {
                        captureProblem = "screen capture failed";
                        MaybeSendNoPictureNotice(ref noPictureNoticeSent, sinceImage, captureProblem, sessionToken);
                        if (WaitCancelled(streamToken, 100)) break;
                        continue;
                    }
                    failures = 0;
                    if (st == CaptureStatus.Frame) haveImage = true;
                    if (!haveImage)
                    {
                        MaybeSendNoPictureNotice(ref noPictureNoticeSent, sinceImage, captureProblem ?? "Windows isn't drawing this PC's screen", sessionToken);
                        continue;
                    }
                    sinceImage.Restart();

                    List<PixelRect> dirty = tracker.TakeDirtyRects();
                    bool cursorMoved = !cursor.SameAs(sentCursor);
                    if (!keyframe && dirty.Count == 0 && !cursorMoved)
                    {
                        if (!capturer.BlocksUntilChange && WaitCancelled(streamToken, 40)) break;
                        continue;
                    }

                    List<ScreenUpdate> updates = encoder.Encode(tracker, dirty, keyframe, activeQuality, (byte)activeMonitor, cursor);
                    for (int i = 0; i < updates.Count && !streamToken.IsCancellationRequested; i++)
                    {
                        byte[] payload = PacketCodec.EncodeScreenUpdate(updates[i]);
                        // Send on the session token: cancelling a ClientWebSocket send aborts the whole socket
                        SendEncryptedAsync(RemotePacketType.ScreenUpdate, payload, sessionToken).GetAwaiter().GetResult();
                    }
                    keyframe = false;
                    sentCursor = cursor;
                    sinceSend.Restart();
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (Exception ex)
            {
                RaiseStatus("Screen capture stopped: " + ex.Message);
            }
            finally
            {
                if (capturer != null) capturer.Dispose();
                if (tracker != null) tracker.Dispose();
            }
        }

        /// <summary>Game-mode size cap and bitrate per quality preset.</summary>
        public static void GetVideoSettings(StreamQuality q, out int maxWidth, out int bitrate)
        {
            if (q == StreamQuality.Smooth) { maxWidth = 1280; bitrate = 4000000; }
            else if (q == StreamQuality.HD) { maxWidth = 0; bitrate = 16000000; }
            else { maxWidth = 1920; bitrate = 8000000; }
        }

        /// <summary>
        /// Game mode: capture at up to 60 fps and send H.264 video. Static screens still cost nothing: after
        /// a change it keeps encoding briefly so the picture sharpens, then goes quiet until the next change.
        /// </summary>
        private void VideoStreamLoop(CancellationToken streamToken, CancellationToken sessionToken)
        {
            IScreenCapturer capturer = null;
            DirtyTileTracker tracker = null;
            H264Encoder encoder = null;
            int activeMonitor = -1;
            StreamQuality activeQuality = _quality;
            CursorState cursor = new CursorState();
            CursorState sentCursor = new CursorState { X = -1, Y = -1 };
            bool keyframe = true;
            bool haveImage = false;
            int failures = 0;
            int settleFrames = 0;
            byte[] nv12 = null;
            int vw = 0, vh = 0;
            AdaptiveBitrate abr = null;
            int seenRtt = _rttSeq;
            long lastPing = 0;
            var sinceSend = System.Diagnostics.Stopwatch.StartNew();
            bool timerRaised = false;
            _vdFrame = _vdNoChange = _vdLost = _vdFailed = _vdRecreate = _vdEncoded = _vdEmpty = _vdRate = _vdIdle = 0;

            try
            {
                timerRaised = TimeBeginPeriod(1) == 0; // 1 ms sleeps for 60 fps pacing
                while (!streamToken.IsCancellationRequested && _viewerAuthenticated && _ws != null && _ws.State == WebSocketState.Open && _videoMode)
                {
                    // Desktop agent only: follow the input desktop (normal desktop <-> UAC / lock screen)
                    if (InputDesktop.Sync() && capturer != null)
                    {
                        capturer.Dispose(); capturer = null;
                        if (tracker != null) { tracker.Dispose(); tracker = null; }
                    }

                    int wantMonitor = _selectedMonitor;
                    if (capturer == null || wantMonitor != activeMonitor)
                    {
                        if (capturer != null) { capturer.Dispose(); capturer = null; }
                        if (tracker != null) { tracker.Dispose(); tracker = null; }
                        string err;
                        capturer = ScreenCapturerFactory.Create(wantMonitor, out err);
                        _vdRecreate++;
                        if (capturer == null)
                        {
                            if (WaitCancelled(streamToken, 500)) break;
                            continue;
                        }
                        tracker = new DirtyTileTracker(capturer.Width, capturer.Height);
                        activeMonitor = wantMonitor;
                        keyframe = true;
                        haveImage = false;
                    }

                    if (_quality != activeQuality) { activeQuality = _quality; abr = null; if (encoder != null) { encoder.Dispose(); encoder = null; } }
                    if (_keyframeRequested) { _keyframeRequested = false; keyframe = true; }

                    int maxWidth, bitrate;
                    GetVideoSettings(activeQuality, out maxWidth, out bitrate);
                    if (abr == null) abr = new AdaptiveBitrate(bitrate, 1500000);
                    bitrate = encoder != null ? encoder.Bitrate : abr.Bitrate;
                    int wantW, wantH;
                    YuvConverter.GetVideoSize(capturer.Width, capturer.Height, maxWidth, out wantW, out wantH);
                    if (encoder == null || wantW != vw || wantH != vh)
                    {
                        if (encoder != null) { encoder.Dispose(); encoder = null; }
                        string err;
                        encoder = H264Encoder.TryCreate(wantW, wantH, 60, bitrate, true, out err);
                        if (encoder == null)
                        {
                            _videoFailed = true;
                            _videoMode = false;
                            RaiseStatus("Game mode unavailable: " + err);
                            try { SendCapabilitiesAsync(sessionToken).GetAwaiter().GetResult(); } catch { }
                            break;
                        }
                        VideoEncoderName = encoder.Name;
                        RaiseStatus("Game mode: " + wantW + "x" + wantH + " @ 60 fps, " + (bitrate / 1000000) + " Mbit/s (" + encoder.Name + ")");
                        vw = wantW; vh = wantH;
                        nv12 = new byte[vw * vh * 3 / 2];
                        keyframe = true; // a new encoder starts with an IDR
                    }

                    // Round-trip probe twice a second (viewers that understand game mode echo it)
                    long nowMs = Clock.ElapsedMilliseconds;
                    if (nowMs - lastPing >= 500)
                    {
                        lastPing = nowMs;
                        SendEncryptedAsync(RemotePacketType.Ping, BitConverter.GetBytes(nowMs), sessionToken).GetAwaiter().GetResult();
                    }
                    int rttSeq = _rttSeq;
                    if (rttSeq != seenRtt)
                    {
                        seenRtt = rttSeq;
                        abr.OnRtt(Interlocked.CompareExchange(ref _lastRttMs, 0, 0), nowMs);
                    }

                    int interval = abr.FrameIntervalMs;
                    long waitMs = interval - sinceSend.ElapsedMilliseconds;
                    if (waitMs > 0 && WaitCancelled(streamToken, (int)waitMs)) break;

                    CaptureStatus st = capturer.Capture(tracker, settleFrames > 0 || keyframe ? interval : 100, ref cursor);
                    if (st == CaptureStatus.Frame) _vdFrame++;
                    else if (st == CaptureStatus.NoChange) _vdNoChange++;
                    else if (st == CaptureStatus.AccessLost) _vdLost++;
                    else _vdFailed++;
                    if (st == CaptureStatus.AccessLost || (st == CaptureStatus.Failed && ++failures >= 5))
                    {
                        capturer.Dispose();
                        capturer = null;
                        failures = 0;
                        continue;
                    }
                    if (st == CaptureStatus.Failed)
                    {
                        if (WaitCancelled(streamToken, 100)) break;
                        continue;
                    }
                    failures = 0;
                    if (st == CaptureStatus.Frame) haveImage = true;
                    if (!haveImage) continue;

                    bool changed = tracker.TakeDirtyRects().Count > 0;
                    if (changed) settleFrames = 20;
                    bool cursorMoved = !cursor.SameAs(sentCursor);

                    var header = new VideoFrameHeader
                    {
                        MonitorIndex = (byte)activeMonitor,
                        SourceWidth = capturer.Width,
                        SourceHeight = capturer.Height,
                        VideoWidth = vw,
                        VideoHeight = vh
                    };
                    bool curVisible = cursor.Visible && cursor.X >= 0 && cursor.Y >= 0 && cursor.X < capturer.Width && cursor.Y < capturer.Height;
                    header.CursorVisible = curVisible;
                    if (curVisible)
                    {
                        header.CursorX = (ushort)Math.Round(cursor.X * 65535.0 / Math.Max(1, capturer.Width - 1));
                        header.CursorY = (ushort)Math.Round(cursor.Y * 65535.0 / Math.Max(1, capturer.Height - 1));
                    }

                    if (!keyframe && !changed && settleFrames == 0)
                    {
                        _vdIdle++;
                        if (cursorMoved)
                        {
                            SendEncryptedAsync(RemotePacketType.VideoFrame, PacketCodec.EncodeVideoFrame(header, null, 0, 0), sessionToken).GetAwaiter().GetResult();
                            sentCursor = cursor;
                            sinceSend.Restart();
                        }
                        continue;
                    }
                    if (!changed && settleFrames > 0) settleFrames--;

                    YuvConverter.BgraToNv12(tracker.Pixels, tracker.Width, tracker.Height, tracker.Stride, nv12, vw, vh);
                    if (keyframe && !encoder.ForceKeyframe())
                    {
                        // Encoder can't force an IDR: a fresh encoder always starts with one
                        encoder.Dispose();
                        encoder = null;
                        continue;
                    }

                    byte[] h264 = encoder.Encode(nv12);
                    sinceSend.Restart();
                    if (h264 == null || h264.Length == 0) { _vdEmpty++; continue; }
                    _vdEncoded++;
                    if (h264.Length > PacketCodec.MaxVideoFrameBytes)
                    {
                        keyframe = true; // way over budget: drop it and resync
                        continue;
                    }
                    header.IsKeyframe = H264Bitstream.ContainsIdr(h264, 0, h264.Length);
                    long sendStart = Clock.ElapsedTicks;
                    SendEncryptedAsync(RemotePacketType.VideoFrame, PacketCodec.EncodeVideoFrame(header, h264, 0, h264.Length), sessionToken).GetAwaiter().GetResult();
                    double sendMs = (Clock.ElapsedTicks - sendStart) * 1000.0 / System.Diagnostics.Stopwatch.Frequency;
                    sentCursor = cursor;
                    if (abr.OnFrameSent(sendMs, Clock.ElapsedMilliseconds) && abr.Bitrate != encoder.Bitrate)
                    {
                        _vdRate++;
                        if (!encoder.SetBitrate(abr.Bitrate))
                        {
                            encoder.Dispose(); // recreated at the new bitrate on the next pass
                            encoder = null;
                        }
                        RaiseStatus("Game mode: connection " + (abr.Bitrate < bitrate ? "busy" : "clear") + ", now " +
                            (abr.Bitrate / 100000) / 10.0 + " Mbit/s at " + (1000 / abr.FrameIntervalMs) + " fps.");
                    }
                    if (header.IsKeyframe) keyframe = false;
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (Exception ex)
            {
                _videoFailed = true;
                _videoMode = false;
                RaiseStatus("Game mode stopped: " + ex.Message);
                try { SendCapabilitiesAsync(sessionToken).GetAwaiter().GetResult(); } catch { }
            }
            finally
            {
                if (timerRaised) TimeEndPeriod(1);
                if (encoder != null) encoder.Dispose();
                if (capturer != null) capturer.Dispose();
                if (tracker != null) tracker.Dispose();
                VideoEncoderName = null;
            }
        }

        [DllImport("winmm.dll", EntryPoint = "timeBeginPeriod")]
        private static extern uint TimeBeginPeriod(uint ms);

        [DllImport("winmm.dll", EntryPoint = "timeEndPeriod")]
        private static extern uint TimeEndPeriod(uint ms);

        private static int QuickSampleHash(byte[] data)
        {
            if (data == null || data.Length == 0) return 0;
            int hash = data.Length;
            int step = Math.Max(1, data.Length / 64);
            for (int i = 0; i < data.Length; i += step)
                hash = (hash * 31) ^ data[i];
            return hash;
        }

        private static bool IsAudioAvailable()
        {
            if (_audioAvailable >= 0) return _audioAvailable == 1;
            bool ok = false;
            try
            {
                string err;
                AacEncoder e = AacEncoder.TryCreate(48000, 16000, out err);
                if (e != null) { ok = true; e.Dispose(); }
            }
            catch { ok = false; }
            _audioAvailable = ok ? 1 : 0;
            return ok;
        }

        private void StartAudio(CancellationToken sessionToken)
        {
            StopAudio();
            if (!IsAudioAvailable()) return;
            _audioCts = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
            var token = _audioCts.Token;
            _audioThread = new Thread(() => AudioStreamLoop(token, sessionToken));
            _audioThread.IsBackground = true;
            _audioThread.Name = "OneLink sound capture";
            _audioThread.Start();
        }

        private void StopAudio()
        {
            if (_audioCts != null) { try { _audioCts.Cancel(); } catch { } }
            Thread t = _audioThread;
            _audioThread = null;
            if (t != null && t != Thread.CurrentThread) { try { t.Join(1000); } catch { } }
            if (_audioCts != null) { _audioCts.Dispose(); _audioCts = null; }
        }

        /// <summary>Captures what this PC plays and sends it as AAC (128 kbit/s) every ~10 ms.</summary>
        private void AudioStreamLoop(CancellationToken token, CancellationToken sessionToken)
        {
            LoopbackCapture capture = null;
            AacEncoder encoder = null;
            PcmConverter.StereoResampler resampler = null;
            var pcm = new List<short>(4096);
            try
            {
                while (!token.IsCancellationRequested && _viewerAuthenticated && _ws != null && _ws.State == WebSocketState.Open)
                {
                    if (capture == null)
                    {
                        string err;
                        capture = LoopbackCapture.TryCreate(out err);
                        if (capture == null)
                        {
                            if (WaitCancelled(token, 2000)) break; // no output device right now
                            continue;
                        }
                        int rate = capture.SampleRate == 44100 || capture.SampleRate == 48000 ? capture.SampleRate : 48000;
                        resampler = new PcmConverter.StereoResampler(capture.SampleRate, rate);
                        if (encoder == null || encoder.SampleRate != rate)
                        {
                            if (encoder != null) encoder.Dispose();
                            encoder = AacEncoder.TryCreate(rate, 16000, out err);
                            if (encoder == null) { RaiseStatus("Sound unavailable: " + err); break; }
                        }
                    }

                    if (WaitCancelled(token, 10)) break;
                    pcm.Clear();
                    if (!capture.Read(pcm))
                    {
                        capture.Dispose(); // default device changed or unplugged: reopen
                        capture = null;
                        continue;
                    }
                    if (pcm.Count == 0) continue;
                    List<short> resampled = resampler.Process(pcm);
                    short[] samples = resampled.ToArray();
                    List<byte[]> frames = encoder.Encode(samples, samples.Length);
                    for (int i = 0; i < frames.Count; i++)
                        SendEncryptedAsync(RemotePacketType.AudioFrame, PacketCodec.EncodeAudioFrame(encoder.SampleRate, frames[i]), sessionToken).GetAwaiter().GetResult();
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (Exception ex) { RaiseStatus("Sound stopped: " + ex.Message); }
            finally
            {
                if (capture != null) capture.Dispose();
                if (encoder != null) encoder.Dispose();
            }
        }

        private void StopStreaming()
        {
            StopAudio();
            if (_streamCts != null)
            {
                try { _streamCts.Cancel(); } catch { }
            }

            // Let the capture thread release its duplication before a new one is created for the same output
            Thread t = _regionThread;
            _regionThread = null;
            if (t != null && t != Thread.CurrentThread)
            {
                try { t.Join(1500); } catch { }
            }

            if (_streamCts != null)
            {
                _streamCts.Dispose();
                _streamCts = null;
            }
        }

        /// <summary>
        /// Sends on the relay connection. Never cancelled by a session's token (see below); only a send stuck for 30 s
        /// gives up, which aborts the connection because it is dead anyway.
        /// </summary>
        private async Task WsSendAsync(byte[] data, WebSocketMessageType type)
        {
            using (var stuck = new CancellationTokenSource(30000))
                await _ws.SendAsync(new ArraySegment<byte>(data), type, true, stuck.Token).ConfigureAwait(false);
        }

        // The token only cancels waiting for our turn to send. It is never passed to ClientWebSocket.SendAsync:
        // cancelling a send in progress aborts the whole relay connection (the relay sees a TCP reset and drops
        // this host from its room, so the next viewer gets "host not online"). That happened whenever a session
        // ended while a screen update was being sent.
        private async Task SendEncryptedAsync(RemotePacketType type, byte[] payload, CancellationToken token)
        {
            if (_ws == null || _ws.State != WebSocketState.Open) return;
            await _sendLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (token.IsCancellationRequested) return; // e.g. a screen update for a session that just ended
                // Encrypt under the send lock so sequence numbers reach the wire in order.
                E2ESessionCipher session = _session;
                if (session == null) return;
                byte[] encrypted = session.EncryptPacket(type, payload);
                NetworkStream direct = _directStream;
                if (_directSend && direct != null)
                    await DirectLink.WriteFrameAsync(direct, encrypted, token).ConfigureAwait(false);
                else if (_ws != null && _ws.State == WebSocketState.Open)
                    await WsSendAsync(encrypted, WebSocketMessageType.Binary).ConfigureAwait(false);
            }
            finally
            {
                _sendLock.Release();
            }
        }

        private async Task SendRawAsync(byte[] data, CancellationToken token)
        {
            if (_ws == null || _ws.State != WebSocketState.Open) return;
            await _sendLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (_ws != null && _ws.State == WebSocketState.Open)
                    await WsSendAsync(data, WebSocketMessageType.Binary).ConfigureAwait(false);
            }
            finally
            {
                _sendLock.Release();
            }
        }

        private async Task SendControlTextAsync(string json, CancellationToken token)
        {
            if (_ws == null || _ws.State != WebSocketState.Open) return;
            byte[] bytes = Encoding.UTF8.GetBytes(json);
            await _sendLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (_ws != null && _ws.State == WebSocketState.Open)
                    await WsSendAsync(bytes, WebSocketMessageType.Text).ConfigureAwait(false);
            }
            finally
            {
                _sendLock.Release();
            }
        }

        private static byte[] BuildAuthResultPayload(bool accepted, string message)
        {
            byte[] msgBytes = Encoding.UTF8.GetBytes(message ?? "");
            byte[] buf = new byte[1 + msgBytes.Length];
            buf[0] = (byte)(accepted ? 1 : 0);
            Buffer.BlockCopy(msgBytes, 0, buf, 1, msgBytes.Length);
            return buf;
        }

        private void RaiseStatus(string msg) { var h = StatusChanged; if (h != null) h(msg); }
        private void RaiseViewerConnected(string name) { var h = ViewerConnected; if (h != null) h(name); }
        private void RaiseViewerDisconnected() { var h = ViewerDisconnected; if (h != null) h(); }

        public void Stop()
        {
            IsRunning = false;
            _viewerAuthenticated = false;
            StopStreaming();
            if (_transfers != null) _transfers.CancelAll("Sharing stopped.");
            if (_cts != null) { try { _cts.Cancel(); } catch { } _cts.Dispose(); _cts = null; }
            if (_ws != null) { try { _ws.Abort(); _ws.Dispose(); } catch { } _ws = null; }
        }

        public void Dispose()
        {
            Stop();
            _transfers.Dispose();
            ResetViewerSession();
            _sendLock.Dispose();
        }
    }
}
