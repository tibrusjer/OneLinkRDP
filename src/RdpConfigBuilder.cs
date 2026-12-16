using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Tasks;

namespace SecureRdpManager
{
    public static class RdpConfigBuilder
    {
        public static string BuildRdpContent(ConnectionProfile profile, bool forceCredentialPrompt)
        {
            string validationError = SecurityGuard.ValidateProfile(profile);
            if (validationError != null)
                throw new InvalidOperationException(validationError);

            var sb = new StringBuilder();
            string cleanHost = profile.Host.Trim();
            string address;
            if (profile.Port == 3389)
            {
                address = cleanHost;
            }
            else if (cleanHost.Contains(":") && !cleanHost.StartsWith("["))
            {
                // Bracket raw IPv6 literals when appending a custom port
                address = string.Format("[{0}]:{1}", cleanHost, profile.Port);
            }
            else
            {
                address = string.Format("{0}:{1}", cleanHost, profile.Port);
            }

            // Core connection
            sb.AppendLine("full address:s:" + address);
            if (!string.IsNullOrWhiteSpace(profile.Username))
            {
                sb.AppendLine("username:s:" + profile.Username.Trim());
            }

            // Administrative / Console session
            sb.AppendLine("administrative session:i:" + (profile.AdminSession ? "1" : "0"));

            // Hardened security settings
            sb.AppendLine("enablecredsspsupport:i:" + (profile.RequireNla ? "1" : "0"));
            sb.AppendLine("negotiate security layer:i:1");
            int authLevel = (profile.CertVerification == CertVerificationMode.Warn) ? 1 : 2;
            sb.AppendLine("authentication level:i:" + authLevel);
            // 0 = reuse Windows Credential Manager / "Remember me" automatically when saved, prompt normally if not yet saved.
            // 1 = always force a fresh credential prompt even when saved.
            sb.AppendLine("prompt for credentials:i:" + (forceCredentialPrompt ? "1" : "0"));
            sb.AppendLine("promptcredentialonce:i:1");
            sb.AppendLine("use redirection server name:i:0");
            sb.AppendLine("enableworkspacereconnect:i:0");

            // Least-privilege device redirection defaults
            sb.AppendLine("redirectclipboard:i:" + (profile.AllowClipboard ? "1" : "0"));
            sb.AppendLine("drivestoredirect:s:" + (profile.AllowLocalDrives ? "*" : ""));
            sb.AppendLine("redirectprinters:i:0");
            sb.AppendLine("redirectcomports:i:0");
            sb.AppendLine("redirectsmartcards:i:0");
            sb.AppendLine("redirectposdevices:i:0");
            sb.AppendLine("audiocapturemode:i:0");

            // Display configuration
            switch (profile.Display)
            {
                case DisplayMode.AllMonitors:
                    sb.AppendLine("screen mode id:i:2");
                    sb.AppendLine("use multimon:i:1");
                    break;
                case DisplayMode.Windowed1920x1080:
                    sb.AppendLine("screen mode id:i:1");
                    sb.AppendLine("use multimon:i:0");
                    sb.AppendLine("desktopwidth:i:1920");
                    sb.AppendLine("desktopheight:i:1080");
                    sb.AppendLine("smart sizing:i:1");
                    break;
                case DisplayMode.Windowed1440x900:
                    sb.AppendLine("screen mode id:i:1");
                    sb.AppendLine("use multimon:i:0");
                    sb.AppendLine("desktopwidth:i:1440");
                    sb.AppendLine("desktopheight:i:900");
                    sb.AppendLine("smart sizing:i:1");
                    break;
                case DisplayMode.Fullscreen:
                default:
                    sb.AppendLine("screen mode id:i:2");
                    sb.AppendLine("use multimon:i:0");
                    break;
            }

            // Reliability (disable UDP auto-detect on local tunnel ports so mstsc doesn't stall)
            sb.AppendLine("session bpp:i:32");
            sb.AppendLine("compression:i:1");
            sb.AppendLine("autoreconnection enabled:i:1");
            if (cleanHost.StartsWith("127.", StringComparison.Ordinal))
            {
                sb.AppendLine("networkautodetect:i:0");
                sb.AppendLine("bandwidthautodetect:i:1");
                sb.AppendLine("connection type:i:6");
            }

            // Optional RD Gateway (HTTPS tunnel over TCP 443)
            if (profile.UseRdGateway && !string.IsNullOrWhiteSpace(profile.GatewayHost))
            {
                sb.AppendLine("gatewayhostname:s:" + profile.GatewayHost.Trim());
                sb.AppendLine("gatewayusagemethod:i:1");
                sb.AppendLine("gatewayprofileusagemethod:i:1");
                sb.AppendLine("gatewaycredentialssource:i:4");
                sb.AppendLine("gatewaybrokeringtype:i:0");
            }
            else
            {
                sb.AppendLine("gatewayusagemethod:i:0");
            }

            return sb.ToString();
        }

        public static string GetTempDirectory()
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string dir = Path.Combine(localAppData, "OneLinkRDP", "tmp");
            if (!Directory.Exists(dir))
                Directory.CreateDirectory(dir);
            return dir;
        }

        public static void CleanupStaleTempFiles()
        {
            try
            {
                string dir = GetTempDirectory();
                foreach (string file in Directory.GetFiles(dir, "*.rdp"))
                {
                    try { File.Delete(file); } catch { }
                }
            }
            catch { }
        }

        public static Process LaunchMstsc(ConnectionProfile profile, bool forceCredentialPrompt)
        {
            string content = BuildRdpContent(profile, forceCredentialPrompt);
            string tempDir = GetTempDirectory();
            string tempFile = Path.Combine(tempDir, "session_" + Guid.NewGuid().ToString("N") + ".rdp");

            // UTF-8 with BOM is standard for Windows mstsc.exe .rdp files
            File.WriteAllText(tempFile, content, new UTF8Encoding(true));

            string mstscPath = Path.Combine(Environment.SystemDirectory, "mstsc.exe");
            if (!File.Exists(mstscPath))
                throw new FileNotFoundException("Windows Remote Desktop client (mstsc.exe) was not found.", mstscPath);

            string args = profile.AdminSession
                ? string.Format("\"{0}\" /admin", tempFile)
                : string.Format("\"{0}\"", tempFile);

            var psi = new ProcessStartInfo
            {
                FileName = mstscPath,
                Arguments = args,
                UseShellExecute = false,
                WorkingDirectory = tempDir
            };

            Process proc = Process.Start(psi);

            // Clean up temp .rdp file after mstsc exits (or after a short delay if mstsc delegates)
            Task.Run(async () =>
            {
                try
                {
                    if (proc != null)
                    {
                        await Task.Delay(15000).ConfigureAwait(false);
                        try { File.Delete(tempFile); } catch { }
                        proc.WaitForExit();
                    }
                }
                catch { }
                finally
                {
                    try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
                }
            });

            return proc;
        }
    }
}
