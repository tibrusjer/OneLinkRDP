// Manual Windows check for unattended access (see docs/unattended-access.md). Not part of CI: it needs the
// helper service installed with an unattended config, which tests/run-unattended-live-check.ps1 sets up.
//
//   UnattendedLiveCheck.exe --write-config <partnerId> <relayUrl> <relaySecret> <password>   (elevated)
//   UnattendedLiveCheck.exe <relayUrl> <relaySecret> <outputFolder> <partnerId> <password>   (normal user)
//
// The second form acts as a remote viewer (and, for one step, as the OneLink window) against the SYSTEM
// desktop agent, which hosts on its own because unattended access is on.
using System;
using System.Drawing;
using System.IO;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using SecureRdpManager;

public static class UnattendedLiveCheck
{
    private static int _failed;
    private static string _outDir = ".";

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")]
    private static extern bool CloseDesktop(IntPtr h);

    private static void Check(bool ok, string name)
    {
        Console.WriteLine((ok ? "  [PASS] " : "  [FAIL] ") + name);
        if (!ok) _failed++;
    }

    private static bool SecureDesktopShowing()
    {
        IntPtr h = OpenInputDesktop(0, false, 0x0001);
        if (h == IntPtr.Zero) return true;
        CloseDesktop(h);
        return false;
    }

    private static bool WaitFor(Func<bool> cond, int ms)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < until)
        {
            if (cond()) return true;
            Thread.Sleep(100);
        }
        return cond();
    }

    public static int Main(string[] args)
    {
        if (args.Length >= 5 && args[0] == "--write-config")
        {
            UnattendedConfig.Create(args[1], args[2], args[3], args[4]).Save();
            Console.WriteLine("config written: " + UnattendedConfig.FilePath);
            return 0;
        }

        string relay = args[0], secret = args[1];
        _outDir = Path.GetFullPath(args[2]);
        string partnerId = args[3], password = args[4];
        Directory.CreateDirectory(_outDir);

        Check(UnattendedConfig.Exists(), "Unattended config exists and a normal user can see that it's on");
        bool readable = true;
        try { File.ReadAllText(UnattendedConfig.FilePath); } catch (UnauthorizedAccessException) { readable = false; } catch { }
        Check(!readable, "A normal user can't read the unattended config");

        // 1. No OneLink window: the agent hosts on its own. Viewer gets in with the password, no consent.
        using (var v = new Viewer())
        {
            string r = v.Connect(relay, secret, partnerId, password).GetAwaiter().GetResult();
            Check(r == "accepted", "Viewer gets in with the unattended password while OneLink is closed (" + r + ")");
            if (r == "accepted")
            {
                v.StartReading();
                Check(WaitFor(() => v.Frames > 0, 8000), "Viewer receives screen frames from the unattended host (" + v.Frames + ")");
                v.Save(Path.Combine(_outDir, "1-unattended-desktop.jpg"));

                // Windows security screen (secure desktop, like the sign-in screen) through the unattended session
                v.Send(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.SecureAttention });
                bool sas = WaitFor(SecureDesktopShowing, 6000);
                Check(sas, "Ctrl+Alt+Del works in an unattended session");
                if (sas)
                {
                    int before = v.Frames;
                    Thread.Sleep(3000);
                    Check(v.Frames > before && v.NotBlack(), "Viewer sees the Windows security screen (" + (v.Frames - before) + " frames)");
                    v.Save(Path.Combine(_outDir, "2-security-screen.jpg"));
                    v.SendKey(0x1B);
                    Check(WaitFor(() => !SecureDesktopShowing(), 8000), "Escape from the viewer closes the security screen");
                }
            }
        }

        Thread.Sleep(1500);
        string pinResult = Viewer.TryOnce(relay, secret, partnerId, "739412");
        Check(pinResult == "error:CredentialNotAvailable", "A PIN is refused while OneLink isn't sharing (" + pinResult + ")");

        // 2. The OneLink window starts sharing: its PIN joins the same host.
        string reason;
        var window = AgentHostClient.TryConnect(relay, partnerId, "739412", secret, n => Task.FromResult(true), true, out reason);
        Check(window != null, "OneLink window connects to the agent (" + (reason ?? "ok") + ")");
        if (window != null)
        {
            try
            {
                window.StartAsync().GetAwaiter().GetResult();
                Check(window.IsRunning, "Window's PIN sharing starts on the unattended host's relay room");
                string r = Viewer.TryOnce(relay, secret, partnerId, "739412");
                Check(r == "accepted", "PIN works while unattended access is on (" + r + ")");
                Thread.Sleep(1500);
                r = Viewer.TryOnce(relay, secret, partnerId, password);
                Check(r == "accepted", "Password works while the window shares a PIN (" + r + ")");
            }
            catch (Exception ex) { Check(false, "Window sharing threw: " + ex.Message); }
            finally { window.Dispose(); }
        }

        // 3. Window stops sharing: PIN gone, unattended access stays.
        Thread.Sleep(2000);
        pinResult = Viewer.TryOnce(relay, secret, partnerId, "739412");
        Check(pinResult == "error:CredentialNotAvailable", "PIN stops working after Stop Sharing (" + pinResult + ")");
        Thread.Sleep(1500);
        string pw = Viewer.TryOnce(relay, secret, partnerId, password);
        Check(pw == "accepted", "Password keeps working after Stop Sharing (" + pw + ")");
        Thread.Sleep(1500);
        string wrong = Viewer.TryOnce(relay, secret, partnerId, password + "x");
        Check(wrong == "error:WrongPin", "Wrong password is refused (" + wrong + ")");

        Console.WriteLine(_failed == 0 ? "ALL PASSED" : _failed + " FAILED");
        return _failed == 0 ? 0 : 1;
    }

    private sealed class Viewer : IDisposable
    {
        private ClientWebSocket _ws;
        private E2ESessionCipher _cipher;
        private readonly SemaphoreSlim _sendLock = new SemaphoreSlim(1, 1);
        private volatile byte[] _lastJpeg;
        private int _frames;

        public int Frames { get { return _frames; } }

        public static string TryOnce(string relay, string secret, string partnerId, string credential)
        {
            using (var v = new Viewer())
            {
                try { return v.Connect(relay, secret, partnerId, credential).GetAwaiter().GetResult(); }
                catch (Exception ex) { return "exception:" + ex.Message; }
            }
        }

        public async Task<string> Connect(string relay, string secret, string partnerId, string credential)
        {
            string err;
            string norm = RelayHelper.NormalizeAndValidateRelayUrl(relay, out err);
            _ws = new ClientWebSocket();
            if (!string.IsNullOrEmpty(secret)) _ws.Options.SetRequestHeader("X-Relay-Secret", secret);
            await _ws.ConnectAsync(RelayHelper.BuildWsEndpoint(norm, "client", RemoteProtocol.DeriveRelayRoomToken(partnerId)), CancellationToken.None);

            var hs = RemoteHandshake.ForViewer(partnerId, credential);
            await SendRaw(hs.CreateViewerShare());
            HandshakeMessageType t; byte[] body; byte[] confirm; HandshakeErrorCode code; int retry;
            byte[] m = await ReceiveBinary();
            // Like the real viewer: skip leftover encrypted packets meant for the viewer before us.
            for (int stray = 0; m != null && !RemoteHandshake.HasHandshakeMagic(m) && stray < 32; stray++) m = await ReceiveBinary();
            if (m == null || !RemoteHandshake.TryDecode(m, out t, out body)) return "no-host-share";
            if (t == HandshakeMessageType.Error) { RemoteHandshake.TryDecodeError(body, out code, out retry); return "error:" + code; }
            if (t != HandshakeMessageType.HostShare || !hs.TryHandleHostShare(body, out confirm)) return "bad-host-share";
            await SendRaw(confirm);
            m = await ReceiveBinary();
            if (m == null || !RemoteHandshake.TryDecode(m, out t, out body)) return "no-host-confirm";
            if (t == HandshakeMessageType.Error) { RemoteHandshake.TryDecodeError(body, out code, out retry); return "error:" + code; }
            E2ESessionCipher cipher;
            if (t != HandshakeMessageType.HostConfirm || !hs.TryHandleHostConfirm(body, out cipher)) return "bad-host-confirm";
            await SendRaw(cipher.EncryptPacket(RemotePacketType.AuthHello, Encoding.UTF8.GetBytes("UnattendedLiveCheck")));
            byte[] reply = await ReceiveBinary();
            RemotePacketType type; byte[] payload;
            if (reply == null || !cipher.TryDecryptPacket(reply, out type, out payload) || type != RemotePacketType.AuthResult) return "no-auth-result";
            if (payload.Length == 0 || payload[0] != 1) return "declined";
            _cipher = cipher;
            return "accepted";
        }

        public void StartReading()
        {
            Task.Run(() =>
            {
                try
                {
                    while (true)
                    {
                        byte[] m = ReceiveBinary().GetAwaiter().GetResult();
                        if (m == null) return;
                        RemotePacketType type; byte[] payload;
                        if (!_cipher.TryDecryptPacket(m, out type, out payload)) return;
                        int w, h; byte[] jpeg;
                        if (type == RemotePacketType.ScreenFrame && PacketCodec.TryDecodeScreenFrame(payload, out w, out h, out jpeg))
                        {
                            _lastJpeg = jpeg;
                            Interlocked.Increment(ref _frames);
                        }
                    }
                }
                catch { }
            });
        }

        public void Send(RemotePacketType type, byte[] payload)
        {
            _sendLock.Wait();
            try
            {
                byte[] enc = _cipher.EncryptPacket(type, payload);
                _ws.SendAsync(new ArraySegment<byte>(enc), WebSocketMessageType.Binary, true, CancellationToken.None).GetAwaiter().GetResult();
            }
            finally { _sendLock.Release(); }
        }

        public void SendKey(ushort vk)
        {
            Send(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(false, vk));
            Thread.Sleep(50);
            Send(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(true, vk));
        }

        public void Save(string path)
        {
            byte[] j = _lastJpeg;
            if (j != null) File.WriteAllBytes(path, j);
        }

        /// <summary>
        /// True when the last frame shows something: either it is not dark overall, or it has enough bright
        /// pixels to be text on a dark background (the Ctrl+Alt+Del screen is almost all black).
        /// </summary>
        public bool NotBlack()
        {
            byte[] jpeg = _lastJpeg;
            if (jpeg == null) return false;
            using (var bmp = new Bitmap(new MemoryStream(jpeg)))
            {
                long sum = 0; int n = 0, bright = 0;
                for (int y = 0; y < bmp.Height; y += 4)
                    for (int x = 0; x < bmp.Width; x += 4)
                    {
                        Color c = bmp.GetPixel(x, y);
                        int v = c.R + c.G + c.B;
                        sum += v; n++;
                        if (v > 3 * 120) bright++;
                    }
                return n > 0 && (sum / (3.0 * n) > 8 || bright >= 30);
            }
        }

        private async Task SendRaw(byte[] data)
        {
            await _ws.SendAsync(new ArraySegment<byte>(data), WebSocketMessageType.Binary, true, CancellationToken.None);
        }

        private async Task<byte[]> ReceiveBinary()
        {
            var buf = new byte[1 << 16];
            using (var cts = new CancellationTokenSource(20000))
            {
                try
                {
                    while (true)
                    {
                        using (var ms = new MemoryStream())
                        {
                            WebSocketReceiveResult r;
                            do
                            {
                                r = await _ws.ReceiveAsync(new ArraySegment<byte>(buf), cts.Token);
                                if (r.MessageType == WebSocketMessageType.Close) return null;
                                ms.Write(buf, 0, r.Count);
                            } while (!r.EndOfMessage);
                            if (r.MessageType == WebSocketMessageType.Binary) return ms.ToArray();
                        }
                    }
                }
                catch { return null; }
            }
        }

        public void Dispose()
        {
            try { if (_ws != null) { _ws.Abort(); _ws.Dispose(); } } catch { }
        }
    }
}
