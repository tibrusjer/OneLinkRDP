using System;
using System.IO;
using System.Threading.Tasks;
using SecureRdpManager;

/// <summary>
/// Test host for relay-server/test/web-viewer.test.js: hosts a Partner ID with a PIN and an unattended password
/// so the browser viewer's protocol code can be checked against the real C# host.
/// Usage: WebViewerHost.exe relayUrl relaySecret partnerId pin password  (prints READY, exits on stdin EOF)
/// </summary>
public static class WebViewerHost
{
    public static int Main(string[] args)
    {
        var scalar = RemoteHandshake.DeriveUnattendedScalar(args[2], args[4]);
        var host = new ScreenHostEngine(args[0], args[2], null, args[1] == "-" ? "" : args[1], null,
            Path.Combine(Path.GetTempPath(), "OneLink WebViewer Test"), null, scalar);
        host.StartAsync().GetAwaiter().GetResult();
        host.SetSessionPin(args[3], name => Task.FromResult(true));
        Console.WriteLine("READY");
        Console.Out.Flush();
        Console.In.ReadToEnd();
        host.Dispose();
        return 0;
    }
}
