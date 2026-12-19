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
        // Pretend restarts work (prints RESTART), so the browser viewer's reconnect can be tested
        host.RestartHandler = () => { Console.WriteLine("RESTART"); Console.Out.Flush(); return true; };
        host.SafeModeRestartHandler = () => { Console.WriteLine("RESTART:safe"); Console.Out.Flush(); return null; };
        host.StatusChanged += text => Console.Error.WriteLine("HOST STATUS: " + text); // shows in the test log
        host.StartAsync().GetAwaiter().GetResult();
        host.SetSessionPin(args[3], name => Task.FromResult(true));
        // Report what the browser viewer sent, for the test to check
        host.ClipboardTextReceived += text => { Console.WriteLine("CLIP:" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(text))); Console.Out.Flush(); };
        host.TransferProgress += p =>
        {
            if (p.Incoming && p.Completed && p.SavedPath != null)
            {
                Console.WriteLine("FILE:" + p.FileName + ":" + Convert.ToBase64String(File.ReadAllBytes(p.SavedPath)));
                Console.Out.Flush();
            }
            else if (p.Failed) { Console.WriteLine("FILEFAIL:" + p.Error); Console.Out.Flush(); }
        };
        Console.WriteLine("READY");
        Console.Out.Flush();
        Console.In.ReadToEnd();
        host.Dispose();
        return 0;
    }
}
