// Manual Windows check for the admin prompt & lock screen helper. Not part of CI: it needs the helper
// service installed ("OneLinkRDP.exe --install-service") and a person at the PC, because it opens a real
// UAC prompt and then dismisses it remotely with Escape (it never clicks Yes).
//
//   AgentLiveCheck.exe <relayUrl> <relaySecret> <outputFolder>
//
// Acts as both sides: the OneLink window (AgentHostClient -> desktop agent) and a remote viewer connected
// through the relay. Saves what the viewer sees before and during the UAC prompt as JPEGs.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using SecureRdpManager;

public static class AgentLiveCheck
{
    private static int _failed;
    private static string _outDir = ".";
    private static ClientWebSocket _ws;
    private static E2ESessionCipher _cipher;
    private static volatile byte[] _lastJpeg;
    private static int _frames, _updates, _monitorLists;
    private static readonly SemaphoreSlim SendLock = new SemaphoreSlim(1, 1);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")]
    private static extern bool CloseDesktop(IntPtr h);

    private static void Check(bool ok, string name)
    {
        Console.WriteLine((ok ? "  [PASS] " : "  [FAIL] ") + name);
        if (!ok) _failed++;
    }

    /// <summary>A normal user process can't open the Winlogon desktop, so failure means UAC/lock screen is showing.</summary>
    private static bool SecureDesktopShowing()
    {
        IntPtr h = OpenInputDesktop(0, false, 0x0001 /* DESKTOP_READOBJECTS */);
        if (h == IntPtr.Zero) return true;
        CloseDesktop(h);
        return false;
    }

    public static int Main(string[] args)
    {
        string relay = args[0], secret = args.Length > 1 ? args[1] : "", outDir = args.Length > 2 ? args[2] : ".";
        Directory.CreateDirectory(outDir);
        _outDir = Path.GetFullPath(outDir);
        string partnerId = RemoteProtocol.GeneratePartnerId();
        string pin = "739412";

        Console.WriteLine("Helper service installed and running: " + HostServiceManagerProbe());
        string reason;
        var host = AgentHostClient.TryConnect(relay, partnerId, pin, secret, n => Task.FromResult(true), true, out reason);
        Check(host != null, "OneLink window connects to the SYSTEM desktop agent (" + (reason ?? "ok") + ")");
        if (host == null) return 1;

        try
        {
            host.StatusChanged += s => Console.WriteLine("    agent: " + s);
            host.StartAsync().GetAwaiter().GetResult();
            Check(host.IsRunning, "Agent registered on the relay as host");

            ConnectViewer(relay, secret, partnerId, pin).GetAwaiter().GetResult();
            Check(_cipher != null, "Viewer passed the SPAKE2 PIN check against the agent");
            var reader = Task.Run(() => ReadLoop());

            Thread.Sleep(3000);
            Check(_frames > 0 && host.IsViewerConnected, "Viewer receives screen frames from the agent (" + _frames + ")");
            Save("1-normal-desktop.jpg");

            // --- UAC prompt, legacy JPEG stream (GDI capture)
            Check(UacRound("2-uac-prompt-legacy.jpg", () => _frames), "Legacy stream: UAC prompt captured and dismissed remotely");

            // --- Ctrl+Alt+Del through the service (legacy stream, so the picture can be saved)
            SendEncrypted(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.SecureAttention });
            bool sasShown = WaitFor(SecureDesktopShowing, 5000);
            Check(sasShown, "Ctrl+Alt+Del button opens the Windows security screen");
            if (sasShown)
            {
                Thread.Sleep(2500);
                Save("3-ctrl-alt-del-screen.jpg");
                SendKey(0x1B);
                Check(WaitFor(() => !SecureDesktopShowing(), 8000), "Escape from the viewer closes the security screen");
                Thread.Sleep(1000);
            }

            // --- Region updates (Desktop Duplication), what real viewers use
            SendEncrypted(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.EnableRegionUpdates });
            Thread.Sleep(2000);
            Check(_monitorLists > 0 && _updates > 0, "Region mode: monitor list and screen updates arrive (" + _updates + ")");
            Check(UacRound(null, () => _updates), "Region mode: screen updates keep flowing on the UAC prompt, and Escape dismisses it");

            host.DisconnectViewerAsync().GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            Check(false, "Live check threw: " + ex);
        }
        finally
        {
            host.Dispose();
            if (_ws != null) _ws.Abort();
        }
        Console.WriteLine(_failed == 0 ? "=== All agent checks passed ===" : "=== " + _failed + " agent check(s) failed ===");
        return _failed == 0 ? 0 : 1;
    }

    private static string HostServiceManagerProbe()
    {
        try
        {
            var p = Process.Start(new ProcessStartInfo("sc.exe", "query OneLinkRemote") { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true });
            string o = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return o.Contains("RUNNING") ? "yes" : "no";
        }
        catch { return "unknown"; }
    }

    /// <summary>Opens a UAC prompt for a harmless command, checks the viewer sees it, then presses Escape remotely.</summary>
    private static bool UacRound(string saveAs, Func<int> counter)
    {
        var uac = Task.Run(() =>
        {
            try
            {
                using (var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c exit") { UseShellExecute = true, Verb = "runas" }))
                    if (p != null) p.WaitForExit();
                return "approved";
            }
            catch (Win32Exception ex) { return ex.NativeErrorCode == 1223 ? "cancelled" : "error " + ex.NativeErrorCode; }
        });

        bool shown = WaitFor(SecureDesktopShowing, 10000);
        Check(shown, "  UAC prompt is on the secure desktop");
        if (!shown) return false;

        int before = counter();
        Thread.Sleep(1000); // let the agent switch desktops
        SendEncrypted(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RequestKeyframe });
        Thread.Sleep(1500);
        int during = counter() - before;
        Check(during > 0, "  viewer kept receiving the screen while the UAC prompt showed (" + during + " packets)");
        bool stillShowing = SecureDesktopShowing();
        Check(stillShowing, "  UAC prompt still open when the viewer acts (nobody answered it locally)");
        if (saveAs != null)
        {
            Save(saveAs);
            Check(NotBlack(_lastJpeg), "  captured UAC picture is not black");
        }
        if (!stillShowing)
        {
            bool fin = uac.Wait(10000);
            Console.WriteLine("    prompt was answered before the viewer acted: " + (fin ? uac.Result : "still pending"));
            return false;
        }

        SendKey(0x1B); // Escape = No
        bool done = uac.Wait(10000);
        Check(done && uac.Result == "cancelled", "  Escape sent from the viewer cancelled the UAC prompt (" + (done ? uac.Result : "still open") + ")");
        WaitFor(() => !SecureDesktopShowing(), 5000);
        Thread.Sleep(1000);
        return shown && during > 0 && done && uac.Result == "cancelled";
    }

    private static bool WaitFor(Func<bool> cond, int ms)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < ms)
        {
            if (cond()) return true;
            Thread.Sleep(100);
        }
        return cond();
    }

    private static void Save(string name)
    {
        byte[] j = _lastJpeg;
        if (j != null) File.WriteAllBytes(Path.Combine(_outDir, name), j);
    }

    private static bool NotBlack(byte[] jpeg)
    {
        if (jpeg == null) return false;
        using (var bmp = new Bitmap(new MemoryStream(jpeg)))
        {
            long sum = 0; int n = 0;
            for (int y = 0; y < bmp.Height; y += 16)
                for (int x = 0; x < bmp.Width; x += 16)
                {
                    Color c = bmp.GetPixel(x, y);
                    sum += c.R + c.G + c.B; n++;
                }
            return n > 0 && sum / (3.0 * n) > 8;
        }
    }

    private static void SendKey(ushort vk)
    {
        SendEncrypted(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(false, vk));
        Thread.Sleep(50);
        SendEncrypted(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(true, vk));
    }

    private static void SendEncrypted(RemotePacketType type, byte[] payload)
    {
        SendLock.Wait();
        try
        {
            byte[] enc = _cipher.EncryptPacket(type, payload);
            _ws.SendAsync(new ArraySegment<byte>(enc), WebSocketMessageType.Binary, true, CancellationToken.None).GetAwaiter().GetResult();
        }
        finally { SendLock.Release(); }
    }

    private static async Task ConnectViewer(string relay, string secret, string partnerId, string pin)
    {
        string err;
        string norm = RelayHelper.NormalizeAndValidateRelayUrl(relay, out err);
        _ws = new ClientWebSocket();
        if (!string.IsNullOrEmpty(secret)) _ws.Options.SetRequestHeader("X-Relay-Secret", secret);
        await _ws.ConnectAsync(RelayHelper.BuildWsEndpoint(norm, "client", RemoteProtocol.DeriveRelayRoomToken(partnerId)), CancellationToken.None);

        var hs = RemoteHandshake.ForViewer(partnerId, pin);
        await SendRaw(hs.CreateViewerShare());
        HandshakeMessageType t; byte[] body; byte[] confirm;
        if (!RemoteHandshake.TryDecode(await ReceiveBinary(), out t, out body) || t != HandshakeMessageType.HostShare ||
            !hs.TryHandleHostShare(body, out confirm)) return;
        await SendRaw(confirm);
        E2ESessionCipher cipher;
        if (!RemoteHandshake.TryDecode(await ReceiveBinary(), out t, out body) || t != HandshakeMessageType.HostConfirm ||
            !hs.TryHandleHostConfirm(body, out cipher)) return;
        await SendRaw(cipher.EncryptPacket(RemotePacketType.AuthHello, Encoding.UTF8.GetBytes("AgentLiveCheck")));
        RemotePacketType type; byte[] payload;
        byte[] reply = await ReceiveBinary();
        if (cipher.TryDecryptPacket(reply, out type, out payload) && type == RemotePacketType.AuthResult && payload.Length > 0 && payload[0] == 1)
            _cipher = cipher;
    }

    private static async Task SendRaw(byte[] data)
    {
        await _ws.SendAsync(new ArraySegment<byte>(data), WebSocketMessageType.Binary, true, CancellationToken.None);
    }

    private static async Task<byte[]> ReceiveBinary()
    {
        var buf = new byte[1 << 16];
        while (true)
        {
            using (var ms = new MemoryStream())
            {
                WebSocketReceiveResult r;
                do
                {
                    r = await _ws.ReceiveAsync(new ArraySegment<byte>(buf), CancellationToken.None);
                    if (r.MessageType == WebSocketMessageType.Close) return null;
                    ms.Write(buf, 0, r.Count);
                } while (!r.EndOfMessage);
                if (r.MessageType == WebSocketMessageType.Binary) return ms.ToArray();
            }
        }
    }

    private static void ReadLoop()
    {
        try
        {
            while (true)
            {
                byte[] m = ReceiveBinary().GetAwaiter().GetResult();
                if (m == null) return;
                RemotePacketType type; byte[] payload;
                if (!_cipher.TryDecryptPacket(m, out type, out payload)) continue;
                int w, h; byte[] jpeg;
                if (type == RemotePacketType.ScreenFrame && PacketCodec.TryDecodeScreenFrame(payload, out w, out h, out jpeg))
                {
                    _lastJpeg = jpeg;
                    Interlocked.Increment(ref _frames);
                }
                else if (type == RemotePacketType.ScreenUpdate) Interlocked.Increment(ref _updates);
                else if (type == RemotePacketType.MonitorList) Interlocked.Increment(ref _monitorLists);
            }
        }
        catch { }
    }
}
