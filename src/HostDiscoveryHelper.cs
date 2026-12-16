using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace SecureRdpManager
{
    public class LocalHostReadiness
    {
        public string MachineName { get; set; }
        public string CurrentUser { get; set; }
        public bool IsAdmin { get; set; }
        public bool RdpEnabled { get; set; }
        public bool NlaRequired { get; set; }
        public int RdpPort { get; set; }
        public string BestAddress { get; set; }
        public string AddressType { get; set; }
        public string TailscaleName { get; set; }
    }

    public class TailscaleStatusSummary
    {
        public bool Installed { get; set; }
        public bool Connected { get; set; }
        public string SelfName { get; set; }
        public string SelfIp { get; set; }
        public List<DiscoveredPeer> Peers { get; set; }

        public TailscaleStatusSummary()
        {
            Peers = new List<DiscoveredPeer>();
        }
    }

    /// <summary>
    /// Reads local RDP/NLA readiness (read-only) and queries Tailscale peers (if installed)
    /// using full structured JSON parsing so large tailnet payloads are never truncated.
    /// </summary>
    public static class HostDiscoveryHelper
    {
        public static LocalHostReadiness InspectLocalHost()
        {
            var info = new LocalHostReadiness
            {
                MachineName = Environment.MachineName,
                CurrentUser = string.Format("{0}\\{1}", Environment.UserDomainName, Environment.UserName),
                RdpPort = 3389,
                BestAddress = "",
                AddressType = "Not detected",
                TailscaleName = ""
            };

            try
            {
                var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
                if (identity != null)
                {
                    var principal = new System.Security.Principal.WindowsPrincipal(identity);
                    info.IsAdmin = principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                }
            }
            catch { }

            try
            {
                using (RegistryKey tsKey = Registry.LocalMachine.OpenSubKey(@"System\CurrentControlSet\Control\Terminal Server", false))
                {
                    if (tsKey != null)
                    {
                        object deny = tsKey.GetValue("fDenyTSConnections");
                        if (deny is int)
                            info.RdpEnabled = ((int)deny == 0);
                    }
                }
            }
            catch { }

            try
            {
                using (RegistryKey rdpKey = Registry.LocalMachine.OpenSubKey(@"System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", false))
                {
                    if (rdpKey != null)
                    {
                        object ua = rdpKey.GetValue("UserAuthentication");
                        if (ua is int)
                            info.NlaRequired = ((int)ua == 1);

                        object port = rdpKey.GetValue("PortNumber");
                        if (port is int && (int)port > 0 && (int)port <= 65535)
                            info.RdpPort = (int)port;
                    }
                }
            }
            catch { }

            // Prefer Tailscale IP > Private VPN/LAN IP
            string tailscaleIp = null;
            string privateIp = null;
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up)
                        continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                        continue;

                    foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork)
                            continue;
                        if (IPAddress.IsLoopback(ua.Address))
                            continue;

                        if (SecurityGuard.IsTailscaleCgnat(ua.Address))
                        {
                            tailscaleIp = ua.Address.ToString();
                        }
                        else if (SecurityGuard.IsPrivateOrLoopback(ua.Address) && privateIp == null)
                        {
                            byte[] b = ua.Address.GetAddressBytes();
                            if (!(b[0] == 169 && b[1] == 254))
                                privateIp = ua.Address.ToString();
                        }
                    }
                }
            }
            catch { }

            if (!string.IsNullOrEmpty(tailscaleIp))
            {
                info.BestAddress = tailscaleIp;
                info.AddressType = "Tailscale IP (Works over Internet)";
            }
            else if (!string.IsNullOrEmpty(privateIp))
            {
                info.BestAddress = privateIp;
                info.AddressType = "Private LAN / VPN IP";
            }

            return info;
        }

        public static string FindTailscaleExe()
        {
            string[] candidates = new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Tailscale", "tailscale.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Tailscale", "tailscale.exe")
            };
            foreach (string p in candidates)
            {
                if (!string.IsNullOrEmpty(p) && File.Exists(p))
                    return p;
            }
            return null;
        }

        public static Task<TailscaleStatusSummary> QueryTailscalePeersAsync()
        {
            return Task.Run(() =>
            {
                var summary = new TailscaleStatusSummary();
                string exe = FindTailscaleExe();
                if (string.IsNullOrEmpty(exe))
                {
                    summary.Installed = false;
                    return summary;
                }

                summary.Installed = true;
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = exe,
                        Arguments = "status --json",
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        CreateNoWindow = true
                    };

                    using (var proc = Process.Start(psi))
                    {
                        if (proc == null) return summary;
                        string json = proc.StandardOutput.ReadToEnd();
                        if (!proc.WaitForExit(3000))
                        {
                            try { proc.Kill(); } catch { }
                            return summary;
                        }

                        if (proc.ExitCode != 0 || string.IsNullOrWhiteSpace(json))
                            return summary;

                        ParseTailscaleStatusJson(json, summary);
                    }
                }
                catch { }

                return summary;
            });
        }

        /// <summary>
        /// Structured JSON parser for `tailscale status --json` using .NET's JavaScriptSerializer.
        /// Handles arbitrary field order, large peer objects, and IPv4/IPv6 TailscaleIPs cleanly.
        /// </summary>
        public static void ParseTailscaleStatusJson(string json, TailscaleStatusSummary summary)
        {
            if (string.IsNullOrWhiteSpace(json) || summary == null)
                return;

            try
            {
                var serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                var root = serializer.DeserializeObject(json) as Dictionary<string, object>;
                if (root == null) return;

                string backendState = GetString(root, "BackendState");
                summary.Connected = string.Equals(backendState, "Running", StringComparison.OrdinalIgnoreCase);

                var selfDict = GetDict(root, "Self");
                if (selfDict != null)
                {
                    summary.SelfName = GetString(selfDict, "HostName");
                    summary.SelfIp = ExtractFirstIpv4(selfDict);
                }

                var peerMap = GetDict(root, "Peer");
                if (peerMap == null) return;

                foreach (var kv in peerMap)
                {
                    var peerDict = kv.Value as Dictionary<string, object>;
                    if (peerDict == null) continue;

                    string hostName = (GetString(peerDict, "HostName") ?? "").Trim();
                    string dnsName = (GetString(peerDict, "DNSName") ?? "").Trim().TrimEnd('.');
                    string ip = ExtractFirstIpv4(peerDict);
                    bool online = GetBool(peerDict, "Online");

                    if (string.IsNullOrWhiteSpace(hostName) && !string.IsNullOrWhiteSpace(dnsName))
                    {
                        int dot = dnsName.IndexOf('.');
                        hostName = dot > 0 ? dnsName.Substring(0, dot) : dnsName;
                    }

                    if (string.IsNullOrWhiteSpace(hostName) || string.IsNullOrWhiteSpace(ip))
                        continue;

                    if (SecurityGuard.ValidateHost(ip, "Host") != null)
                        continue;

                    summary.Peers.Add(new DiscoveredPeer
                    {
                        DisplayName = hostName,
                        Host = ip,
                        Port = 3389,
                        UsernameHint = "",
                        Source = PeerSource.Tailscale,
                        Online = online,
                        RdpReady = true,
                        NlaReady = true,
                        LastSeenUtc = DateTime.UtcNow
                    });
                }

                // Sort online peers first, then alphabetically by name
                summary.Peers.Sort((a, b) =>
                {
                    int onlineCmp = b.Online.CompareTo(a.Online);
                    if (onlineCmp != 0) return onlineCmp;
                    return string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase);
                });
            }
            catch
            {
                // Ignore malformed JSON gracefully
            }
        }

        private static Dictionary<string, object> GetDict(Dictionary<string, object> parent, string key)
        {
            object val;
            if (parent.TryGetValue(key, out val))
                return val as Dictionary<string, object>;
            return null;
        }

        private static string GetString(Dictionary<string, object> parent, string key)
        {
            object val;
            if (parent.TryGetValue(key, out val) && val != null)
                return val.ToString();
            return null;
        }

        private static bool GetBool(Dictionary<string, object> parent, string key)
        {
            object val;
            if (parent.TryGetValue(key, out val) && val is bool)
                return (bool)val;
            return false;
        }

        private static string ExtractFirstIpv4(Dictionary<string, object> node)
        {
            object ipsObj;
            if (!node.TryGetValue("TailscaleIPs", out ipsObj))
                return null;

            var enumerable = ipsObj as IEnumerable;
            if (enumerable == null) return null;

            foreach (object item in enumerable)
            {
                if (item == null) continue;
                string s = item.ToString().Trim();
                IPAddress ip;
                if (IPAddress.TryParse(s, out ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                    return ip.ToString();
            }
            return null;
        }
    }
}
