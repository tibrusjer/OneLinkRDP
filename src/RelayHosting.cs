using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace SecureRdpManager
{
    /// <summary>
    /// The Windows side of "Host a relay on this PC": the relay's self-signed certificate, the Windows Firewall
    /// rule, router port forwarding over UPnP, and working out this PC's addresses.
    /// </summary>
    public static class RelayHosting
    {
        public const string CertificateSubject = "CN=OneLink Relay";
        public const string FirewallRuleName = "OneLink Relay";
        public const string UpnpDescription = "OneLink Relay";
        public const int DefaultPort = 443;

        // ------------------------------------------------------------------ certificate

        /// <summary>
        /// The relay's certificate from the current user's certificate store, created on first use (RSA 2048, valid
        /// 10 years). Keeping the same certificate keeps the pin in setup codes that were already shared valid.
        /// </summary>
        public static X509Certificate2 GetOrCreateCertificate()
        {
            var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            try
            {
                X509Certificate2 best = null;
                foreach (X509Certificate2 c in store.Certificates)
                {
                    if (c.Subject != CertificateSubject || !c.HasPrivateKey) continue;
                    if (c.NotAfter < DateTime.Now.AddDays(30)) continue;
                    if (best == null || c.NotAfter > best.NotAfter) best = c;
                }
                if (best != null) return best;

                X509Certificate2 created = CreateCertificate();
                store.Add(created);
                return created;
            }
            finally { store.Close(); }
        }

        public static X509Certificate2 CreateCertificate()
        {
            using (RSA rsa = RSA.Create())
            {
                rsa.KeySize = 2048;
                var req = new CertificateRequest(CertificateSubject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
                var eku = new OidCollection();
                eku.Add(new Oid("1.3.6.1.5.5.7.3.1")); // server authentication
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
                using (X509Certificate2 temp = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10)))
                {
                    // Round-trip through PFX so the private key is persisted (SChannel can't use an ephemeral key).
                    string pw = Convert.ToBase64String(Guid.NewGuid().ToByteArray());
                    byte[] pfx = temp.Export(X509ContentType.Pfx, pw);
                    return new X509Certificate2(pfx, pw, X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.UserKeySet);
                }
            }
        }

        // ------------------------------------------------------------------ Windows Firewall

        /// <summary>True when an enabled inbound allow rule for this program and port exists (no admin rights needed).</summary>
        public static bool FirewallRuleExists(int port, string programPath)
        {
            try
            {
                Type t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", false);
                if (t == null) return false;
                object policy = Activator.CreateInstance(t);
                object rules = Get(policy, "Rules");
                object rule;
                try { rule = rules.GetType().InvokeMember("Item", BindingFlags.InvokeMethod, null, rules, new object[] { FirewallRuleName }); }
                catch { return false; }
                string ports = Convert.ToString(Get(rule, "LocalPorts"));
                string app = Convert.ToString(Get(rule, "ApplicationName"));
                bool enabled = Convert.ToBoolean(Get(rule, "Enabled"));
                int action = Convert.ToInt32(Get(rule, "Action")); // 1 = allow
                int direction = Convert.ToInt32(Get(rule, "Direction")); // 1 = inbound
                return enabled && action == 1 && direction == 1 &&
                       ports == port.ToString(System.Globalization.CultureInfo.InvariantCulture) &&
                       string.Equals(Path.GetFullPath(app ?? ""), Path.GetFullPath(programPath), StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        /// <summary>Elevated: replaces the "OneLink Relay" rule with one allowing this program on the TCP port. Returns netsh's exit code.</summary>
        public static int AddFirewallRuleElevated(int port, string programPath)
        {
            RunNetsh("advfirewall firewall delete rule name=\"" + FirewallRuleName + "\"");
            return RunNetsh("advfirewall firewall add rule name=\"" + FirewallRuleName + "\" dir=in action=allow protocol=TCP localport=" +
                port.ToString(System.Globalization.CultureInfo.InvariantCulture) + " program=\"" + programPath + "\" profile=any enable=yes");
        }

        public static int RemoveFirewallRuleElevated()
        {
            return RunNetsh("advfirewall firewall delete rule name=\"" + FirewallRuleName + "\"");
        }

        private static int RunNetsh(string args)
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"), args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (Process p = Process.Start(psi))
            {
                p.StandardOutput.ReadToEnd();
                p.WaitForExit(30000);
                return p.HasExited ? p.ExitCode : -1;
            }
        }

        // ------------------------------------------------------------------ router port forwarding (UPnP)

        public sealed class PortForwardResult
        {
            /// <summary>The router accepted a forwarding rule.</summary>
            public bool Forwarded;
            /// <summary>The port other PCs use on the router; can differ from the relay's port when that one is taken.</summary>
            public int ExternalPort;
            /// <summary>The router's public IPv4 address, when it reported a public one.</summary>
            public string PublicAddress;
            /// <summary>What went wrong or needs attention, for the user; null when all is well.</summary>
            public string Problem;
        }

        /// <summary>
        /// Asks the router over UPnP to forward a TCP port to the relay on this PC. Tries the relay's own port first and,
        /// when the router refuses it (it may use that port itself, e.g. for remote admin), 29473, 21443 and 23443 (ports few routers, games or business services use).
        /// 8443 is left out: ASUS routers serve their own HTTPS settings page there, so a forward on it is accepted but never works.
        /// Never touches another device's forwarding. Can take several seconds; call it off the UI thread.
        /// </summary>
        public static PortForwardResult TryForwardPort(int port)
        {
            var r = new PortForwardResult { ExternalPort = port };
            string lan = GetLanIPv4();
            if (lan == null) { r.Problem = "This PC has no network address."; return r; }
            object mappings;
            try
            {
                Type t = Type.GetTypeFromProgID("HNetCfg.NATUPnP", false);
                if (t == null) { r.Problem = "UPnP is not available on this PC."; return r; }
                mappings = Get(Activator.CreateInstance(t), "StaticPortMappingCollection");
            }
            catch (Exception ex)
            {
                r.Problem = "Automatic port forwarding is not available (" + Unwrap(ex).Message.Trim() + ").";
                return r;
            }
            if (mappings == null) { r.Problem = "The router doesn't offer automatic port forwarding (UPnP is off or unsupported)."; return r; }

            var candidates = new System.Collections.Generic.List<int> { port };
            foreach (int alt in new[] { 29473, 21443, 23443 }) if (!candidates.Contains(alt)) candidates.Add(alt);
            string lastError = null;
            foreach (int external in candidates)
            {
                object existing = null;
                try { existing = mappings.GetType().InvokeMember("Item", BindingFlags.InvokeMethod, null, mappings, new object[] { external, "TCP" }); }
                catch { }
                if (existing != null)
                {
                    string client = Convert.ToString(Get(existing, "InternalClient"));
                    int internalPort = Convert.ToInt32(Get(existing, "InternalPort"));
                    if (!string.Equals(client, lan, StringComparison.OrdinalIgnoreCase)) continue; // another device's forward: leave it alone
                    if (internalPort == port) { FinishForward(r, existing, external); return r; }
                    try { mappings.GetType().InvokeMember("Remove", BindingFlags.InvokeMethod, null, mappings, new object[] { external, "TCP" }); }
                    catch { continue; }
                }
                try
                {
                    object mapping = mappings.GetType().InvokeMember("Add", BindingFlags.InvokeMethod, null, mappings,
                        new object[] { external, "TCP", port, lan, true, UpnpDescription });
                    FinishForward(r, mapping, external);
                    return r;
                }
                catch (Exception ex)
                {
                    lastError = Unwrap(ex).Message.Trim();
                }
            }
            r.Problem = "The router refused automatic port forwarding" + (lastError != null ? " (" + lastError + ")" : "") + ".";
            return r;
        }

        private static void FinishForward(PortForwardResult r, object mapping, int external)
        {
            r.Forwarded = true;
            r.ExternalPort = external;
            string ext = null;
            try { ext = mapping != null ? Convert.ToString(Get(mapping, "ExternalIPAddress")) : null; }
            catch { }
            IPAddress ip;
            if (!string.IsNullOrEmpty(ext) && IPAddress.TryParse(ext, out ip))
            {
                if (IsPrivate(ip))
                    r.Problem = "Your router is behind another router or your provider's network (its address " + ext +
                                " is private), so other PCs may not reach this relay. A Cloudflare Tunnel avoids that.";
                else
                    r.PublicAddress = ext;
            }
        }

        private static Exception Unwrap(Exception ex)
        {
            return ex is TargetInvocationException && ex.InnerException != null ? ex.InnerException : ex;
        }

        /// <summary>Removes the forward TryForwardPort made (pass its ExternalPort).</summary>
        public static void TryRemovePortForward(int port)
        {
            try
            {
                Type t = Type.GetTypeFromProgID("HNetCfg.NATUPnP", false);
                if (t == null) return;
                object mappings = Get(Activator.CreateInstance(t), "StaticPortMappingCollection");
                if (mappings == null) return;
                object existing = mappings.GetType().InvokeMember("Item", BindingFlags.InvokeMethod, null, mappings, new object[] { port, "TCP" });
                // Only remove our own forward: same description and pointing at this PC.
                if (existing != null && Convert.ToString(Get(existing, "Description")) == UpnpDescription &&
                    string.Equals(Convert.ToString(Get(existing, "InternalClient")), GetLanIPv4(), StringComparison.OrdinalIgnoreCase))
                    mappings.GetType().InvokeMember("Remove", BindingFlags.InvokeMethod, null, mappings, new object[] { port, "TCP" });
            }
            catch { }
        }

        // ------------------------------------------------------------------ addresses

        /// <summary>This PC's LAN IPv4 address on the interface that reaches the internet (no packets are sent).</summary>
        public static string GetLanIPv4()
        {
            try
            {
                using (var u = new UdpClient(AddressFamily.InterNetwork))
                {
                    u.Connect("8.8.8.8", 53);
                    return ((IPEndPoint)u.Client.LocalEndPoint).Address.ToString();
                }
            }
            catch { return null; }
        }

        /// <summary>
        /// True when https://host:port/health answers with this relay's certificate (pin). Used through the public
        /// address to see which router port really reaches the relay: a manual forward or DMZ on the router can make
        /// a UPnP forward look fine while nothing gets through. Needs a router that supports hairpin connections.
        /// </summary>
        public static bool ProbeRelayHealth(string host, int port, string pin, int timeoutMs)
        {
            if (string.IsNullOrEmpty(host) || port <= 0) return false;
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                var req = (HttpWebRequest)WebRequest.Create("https://" + host + ":" + port + "/health");
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.UserAgent = "OneLink";
                bool pinMatched = pin == null;
                req.ServerCertificateValidationCallback = (sender, cert, chain, errors) =>
                {
                    if (cert != null && pin != null && string.Equals(RelayHelper.CertificatePin(cert), pin, StringComparison.OrdinalIgnoreCase)) pinMatched = true;
                    return pinMatched;
                };
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var r = new StreamReader(resp.GetResponseStream()))
                    return pinMatched && resp.StatusCode == HttpStatusCode.OK && r.ReadToEnd().Contains("\"ok\"");
            }
            catch { return false; }
        }

        /// <summary>Public IPv4 address as seen from the internet, from api.ipify.org. Null if that fails.</summary>
        public static string LookUpPublicIPv4()
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                var req = (HttpWebRequest)WebRequest.Create("https://api.ipify.org");
                req.Timeout = 8000;
                req.UserAgent = "OneLink";
                using (var resp = req.GetResponse())
                using (var r = new StreamReader(resp.GetResponseStream()))
                {
                    string s = r.ReadToEnd().Trim();
                    IPAddress ip;
                    return IPAddress.TryParse(s, out ip) && ip.AddressFamily == AddressFamily.InterNetwork ? s : null;
                }
            }
            catch { return null; }
        }

        public static bool IsPrivate(IPAddress ip)
        {
            if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = ip.GetAddressBytes();
            return b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || (b[0] == 169 && b[1] == 254);
        }

        /// <summary>A host name or IP address someone typed for their relay (a dynamic DNS name, for example). Null if invalid.</summary>
        public static string NormalizePublicAddress(string text)
        {
            string t = (text ?? "").Trim();
            if (t.StartsWith("wss://", StringComparison.OrdinalIgnoreCase)) t = t.Substring(6);
            if (t.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) t = t.Substring(8);
            t = t.TrimEnd('/');
            if (t.Length == 0 || t.Length > 253) return null;
            return Regex.IsMatch(t, "^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$") ? t.ToLowerInvariant() : null;
        }

        /// <summary>wss://address[:port]/ws#sha256=pin</summary>
        public static string BuildRelayUrl(string address, int port, string pin)
        {
            return "wss://" + address + (port == 443 ? "" : ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture)) +
                   "/ws#sha256=" + pin;
        }

        public static string GenerateSecret()
        {
            byte[] b = new byte[18];
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(b);
            return Convert.ToBase64String(b).Replace('+', '-').Replace('/', '_');
        }

        private static object Get(object com, string prop)
        {
            return com.GetType().InvokeMember(prop, BindingFlags.GetProperty, null, com, null);
        }
    }
}
