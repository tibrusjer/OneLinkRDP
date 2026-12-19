using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Microsoft.Win32;

namespace SecureRdpManager
{
    /// <summary>
    /// A virtual monitor for PCs without one. With no monitor attached, Windows draws no desktop and OneLink has
    /// nothing to send. This installs the free, open-source Virtual Display Driver
    /// (https://github.com/VirtualDrivers/Virtual-Display-Driver, MIT, signed through SignPath Foundation),
    /// the same way its own silent-install script does: nefcon (https://github.com/nefarius/nefcon) creates the
    /// device. Both downloads are pinned to a SHA-256 hash, so a changed file is never installed.
    /// Needs administrator rights (UAC, or the SYSTEM helper of unattended access).
    /// </summary>
    public static class VirtualDisplay
    {
        public const string HardwareId = @"Root\MttVDD";
        public const string SettingsFolder = @"C:\VirtualDisplayDriver";

        internal const string NefconUrl = "https://github.com/nefarius/nefcon/releases/download/v1.14.0/nefcon_v1.14.0.zip";
        internal const string NefconSha256 = "a15557da24a9efca203158de3b43b0eaf982db231f0194031f1ed428bc13e669";
        internal const string DriverUrl = "https://github.com/VirtualDrivers/Virtual-Display-Driver/releases/download/25.7.23/VirtualDisplayDriver-x86.Driver.Only.zip";
        internal const string DriverSha256 = "e24210692b442b39af763536330ce78b423f19342b7a7792c26de3944e418b3a";

        /// <summary>True when a Virtual Display Driver device exists on this PC.</summary>
        public static bool IsInstalled()
        {
            try
            {
                using (RegistryKey root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\ROOT\DISPLAY"))
                {
                    if (root == null) return false;
                    foreach (string name in root.GetSubKeyNames())
                    {
                        using (RegistryKey dev = root.OpenSubKey(name))
                        {
                            var ids = dev == null ? null : dev.GetValue("HardwareID") as string[];
                            if (ids == null) continue;
                            foreach (string id in ids)
                                if (string.Equals(id, HardwareId, StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(id, "MttVDD", StringComparison.OrdinalIgnoreCase))
                                    return true;
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        /// <summary>
        /// Downloads, checks and installs the driver. Returns null on success, otherwise a short reason.
        /// Must run with administrator rights.
        /// </summary>
        public static string Install()
        {
            if (IsInstalled()) return null;
            // Unpack and run from a folder only administrators and SYSTEM can write to, so no program running as
            // the user can swap a file between the checksum check and the install.
            // (Windows\Temp: users may create entries there but not delete or rename other people's.)
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp",
                "OneLinkVirtualDisplay-" + Guid.NewGuid().ToString("N"));
            var addedCerts = new X509Certificate2Collection();
            bool ok = false;
            try
            {
                CreateAdminOnlyDirectory(dir);
                string nefZip = Path.Combine(dir, "nefcon.zip");
                string vddZip = Path.Combine(dir, "vdd.zip");
                string err = Download(NefconUrl, NefconSha256, nefZip) ?? Download(DriverUrl, DriverSha256, vddZip);
                if (err != null) return err;
                err = Extract(nefZip, dir) ?? Extract(vddZip, dir);
                if (err != null) return err;

                string driverDir = Path.Combine(dir, "VirtualDisplayDriver");
                string inf = Path.Combine(driverDir, "MttVDD.inf");
                string cat = Path.Combine(driverDir, "mttvdd.cat");
                string nefcon = Path.Combine(dir, Environment.Is64BitOperatingSystem ? "x64" : "x86", "nefconw.exe");
                if (!File.Exists(inf) || !File.Exists(cat) || !File.Exists(nefcon)) return "The driver download is incomplete.";

                // Trust the driver's publisher so Windows installs it without asking. Only the signing certificate
                // itself (not the CAs above it) goes into Trusted Publishers, and it comes out again if the install fails.
                var certs = new X509Certificate2Collection();
                certs.Import(File.ReadAllBytes(cat));
                using (var store = new X509Store(StoreName.TrustedPublisher, StoreLocation.LocalMachine))
                {
                    store.Open(OpenFlags.ReadWrite);
                    foreach (X509Certificate2 c in PublisherCertificates(certs))
                    {
                        if (store.Certificates.Find(X509FindType.FindByThumbprint, c.Thumbprint, false).Count > 0) continue;
                        store.Add(c);
                        addedCerts.Add(c);
                    }
                }

                // The driver reads its monitor list from C:\VirtualDisplayDriver\vdd_settings.xml; keep an existing one.
                string settings = Path.Combine(driverDir, "vdd_settings.xml");
                if (File.Exists(settings))
                {
                    Directory.CreateDirectory(SettingsFolder);
                    string target = Path.Combine(SettingsFolder, "vdd_settings.xml");
                    if (!File.Exists(target)) File.Copy(settings, target);
                }

                int code = Run(nefcon, "install \"" + inf + "\" \"" + HardwareId + "\"", dir, 120000);
                for (int i = 0; i < 20 && !IsInstalled(); i++) System.Threading.Thread.Sleep(500);
                if (IsInstalled()) { ok = true; return null; }
                return code == 0 ? "Windows did not add the virtual screen." : "Installing the virtual screen driver failed (code " + code + ").";
            }
            catch (Exception ex)
            {
                return "Could not install the virtual screen: " + ex.Message;
            }
            finally
            {
                if (!ok && addedCerts.Count > 0)
                {
                    try
                    {
                        using (var store = new X509Store(StoreName.TrustedPublisher, StoreLocation.LocalMachine))
                        {
                            store.Open(OpenFlags.ReadWrite);
                            foreach (X509Certificate2 c in addedCerts) store.Remove(c);
                        }
                    }
                    catch { }
                }
                try { Directory.Delete(dir, true); } catch { }
            }
        }

        /// <summary>The end-entity (code signing) certificates of a signature: those that are not a CA.</summary>
        internal static System.Collections.Generic.List<X509Certificate2> PublisherCertificates(X509Certificate2Collection certs)
        {
            var list = new System.Collections.Generic.List<X509Certificate2>();
            foreach (X509Certificate2 c in certs)
            {
                bool isCa = false;
                foreach (X509Extension ext in c.Extensions)
                {
                    var bc = ext as X509BasicConstraintsExtension;
                    if (bc != null && bc.CertificateAuthority) isCa = true;
                }
                if (!isCa && !string.Equals(c.Subject, c.Issuer, StringComparison.Ordinal)) list.Add(c);
            }
            return list;
        }

        private static void CreateAdminOnlyDirectory(string dir)
        {
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            if (Directory.Exists(dir)) throw new IOException("The install folder already exists.");
            Directory.CreateDirectory(dir, sec);
        }

        internal static bool HashMatches(byte[] data, string sha256Hex)
        {
            using (var sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(data);
                var sb = new System.Text.StringBuilder(64);
                foreach (byte b in h) sb.Append(b.ToString("x2"));
                return string.Equals(sb.ToString(), sha256Hex, StringComparison.OrdinalIgnoreCase);
            }
        }

        private static string Download(string url, string sha256, string path)
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                byte[] data;
                using (var wc = new WebClient())
                {
                    wc.Headers[HttpRequestHeader.UserAgent] = "OneLink";
                    data = wc.DownloadData(url);
                }
                if (!HashMatches(data, sha256)) return "A downloaded driver file didn't match its expected checksum, so it was not installed.";
                File.WriteAllBytes(path, data);
                return null;
            }
            catch (Exception ex)
            {
                return "Could not download the virtual screen driver (" + ex.Message.TrimEnd('.') + ").";
            }
        }

        // tar.exe ships with Windows 10 1803 and later and unpacks zip files.
        private static string Extract(string zip, string dir)
        {
            string tar = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "tar.exe");
            if (!File.Exists(tar)) return "This version of Windows can't unpack the driver (tar.exe is missing).";
            return Run(tar, "-xf \"" + zip + "\" -C \"" + dir + "\"", dir, 60000) == 0 ? null : "Could not unpack the driver download.";
        }

        private static int Run(string exe, string args, string workDir, int timeoutMs)
        {
            var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = workDir };
            using (Process p = Process.Start(psi))
            {
                if (p == null) return -1;
                if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return -2; }
                return p.ExitCode;
            }
        }
    }
}
