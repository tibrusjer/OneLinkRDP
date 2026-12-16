using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace SecureRdpManager
{
    public enum AddressRiskLevel
    {
        Empty,
        Invalid,
        PrivateOrVpn,
        TailscaleCgnat,
        Hostname,
        PublicIpWithGateway,
        PublicIpDirect
    }

    public class AddressAssessment
    {
        public AddressRiskLevel Level { get; set; }
        public string Title { get; set; }
        public string Detail { get; set; }
    }

    public class ReachabilityResult
    {
        public bool Reachable { get; set; }
        public long ElapsedMs { get; set; }
        public string TargetDescription { get; set; }
        public string ErrorMessage { get; set; }
    }

    public static class SecurityGuard
    {
        // Strict hostname / IPv4 / IPv6 pattern: prevents control chars, newlines, quotes, or whitespace injection.
        private static readonly Regex SafeHostPattern = new Regex(
            @"^[A-Za-z0-9._\-\[\]:]+$",
            RegexOptions.Compiled);

        private static readonly Regex SafeUsernamePattern = new Regex(
            @"^[\p{L}\p{N}._\-\\@ ]+$",
            RegexOptions.Compiled);

        private static readonly string[] VpnKeywords = new[]
        {
            "tailscale", "wireguard", "wintun", "openvpn", "tap-windows",
            "cisco", "anyconnect", "globalprotect", "fortinet", "fortissl",
            "nordlynx", "mullvad", "zerotier", "palo alto", "juniper",
            "pulse secure", "ivanti", "vpn", "ppp", "ikev2", "l2tp"
        };

        public static string ValidateHost(string host, string fieldLabel)
        {
            if (string.IsNullOrWhiteSpace(host))
                return fieldLabel + " is required.";

            string trimmed = host.Trim();
            if (trimmed.Length > 253)
                return fieldLabel + " is too long.";

            if (ContainsControlChars(trimmed))
                return fieldLabel + " contains invalid control characters.";

            if (!SafeHostPattern.IsMatch(trimmed))
                return fieldLabel + " contains unsupported characters. Use a hostname or IP address only.";

            // Disallow port suffix inside hostname (except IPv6 literals)
            IPAddress parsed;
            if (!IPAddress.TryParse(trimmed.Trim('[', ']'), out parsed) && trimmed.Contains(":"))
                return fieldLabel + " should not include a port. Enter the port in the Port field.";

            return null;
        }

        public static string ValidatePort(int port)
        {
            if (port < 1 || port > 65535)
                return "Port must be between 1 and 65535.";
            return null;
        }

        public static string ValidateUsername(string username)
        {
            if (string.IsNullOrWhiteSpace(username))
                return null; // Optional — mstsc will prompt.

            string trimmed = username.Trim();
            if (trimmed.Length > 128)
                return "Username is too long.";

            if (ContainsControlChars(trimmed))
                return "Username contains invalid control characters.";

            if (!SafeUsernamePattern.IsMatch(trimmed))
                return "Username contains disallowed characters. Use formats like DOMAIN\\user, .\\Admin, or user@company.com.";

            return null;
        }

        public static string ValidateProfile(ConnectionProfile profile)
        {
            if (profile == null)
                return "Profile cannot be null.";

            if (string.IsNullOrWhiteSpace(profile.Name))
                return "Profile name is required.";

            string hostErr = ValidateHost(profile.Host, "Work PC Host / IP");
            if (hostErr != null) return hostErr;

            string portErr = ValidatePort(profile.Port);
            if (portErr != null) return portErr;

            string userErr = ValidateUsername(profile.Username);
            if (userErr != null) return userErr;

            if (profile.UseRdGateway)
            {
                string gwErr = ValidateHost(profile.GatewayHost, "RD Gateway Host");
                if (gwErr != null) return gwErr;
            }

            return null;
        }

        public static AddressAssessment AssessTarget(string host, bool useRdGateway, string gatewayHost)
        {
            if (string.IsNullOrWhiteSpace(host))
            {
                return new AddressAssessment
                {
                    Level = AddressRiskLevel.Empty,
                    Title = "Enter your Work PC host or VPN IP",
                    Detail = "Use a Corporate VPN, RD Gateway, or Tailscale IP (100.x.x.x). Never port-forward port 3389 directly to the public internet."
                };
            }

            string hostErr = ValidateHost(host, "Host");
            if (hostErr != null)
            {
                return new AddressAssessment
                {
                    Level = AddressRiskLevel.Invalid,
                    Title = "Invalid Host Format",
                    Detail = hostErr
                };
            }

            string clean = host.Trim().Trim('[', ']');
            IPAddress ip;
            if (IPAddress.TryParse(clean, out ip))
            {
                if (IsTailscaleCgnat(ip))
                {
                    return new AddressAssessment
                    {
                        Level = AddressRiskLevel.TailscaleCgnat,
                        Title = "Tailscale / Mesh VPN Address Detected",
                        Detail = "100.64.0.0/10 is private WireGuard/Tailscale space. Traffic stays encrypted end-to-end without exposing port 3389."
                    };
                }

                if (IsPrivateOrLoopback(ip))
                {
                    return new AddressAssessment
                    {
                        Level = AddressRiskLevel.PrivateOrVpn,
                        Title = "Private Network / VPN Address",
                        Detail = "Target is a private address. Ensure your corporate VPN or local network is connected before launching."
                    };
                }

                if (useRdGateway && !string.IsNullOrWhiteSpace(gatewayHost))
                {
                    return new AddressAssessment
                    {
                        Level = AddressRiskLevel.PublicIpWithGateway,
                        Title = "Protected by RD Gateway (HTTPS)",
                        Detail = "RDP traffic will be tunneled over TLS/443 through " + gatewayHost.Trim() + "."
                    };
                }

                return new AddressAssessment
                {
                    Level = AddressRiskLevel.PublicIpDirect,
                    Title = "WARNING: Direct Public IP Without VPN or RD Gateway",
                    Detail = "Exposing RDP (port 3389) directly to the public internet is a major security risk (ransomware & brute-force target). Use your company VPN, RD Gateway, or Tailscale instead."
                };
            }

            if (useRdGateway && !string.IsNullOrWhiteSpace(gatewayHost))
            {
                return new AddressAssessment
                {
                    Level = AddressRiskLevel.PublicIpWithGateway,
                    Title = "Hostname via RD Gateway (HTTPS)",
                    Detail = "Connection will tunnel over HTTPS through " + gatewayHost.Trim() + " with strict certificate checks."
                };
            }

            return new AddressAssessment
            {
                Level = AddressRiskLevel.Hostname,
                Title = "Hostname Target",
                Detail = "Make sure this hostname resolves over your company VPN, Tailscale MagicDNS, or LAN — not a public port-forwarded RDP port."
            };
        }

        public static bool IsTailscaleCgnat(IPAddress ip)
        {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork)
                return false;

            byte[] b = ip.GetAddressBytes();
            // 100.64.0.0/10 => 100.64.0.0 - 100.127.255.255
            return b[0] == 100 && (b[1] >= 64 && b[1] <= 127);
        }

        public static bool IsPrivateOrLoopback(IPAddress ip)
        {
            if (ip == null) return false;

            if (IPAddress.IsLoopback(ip))
                return true;

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                if (b[0] == 10) return true; // 10.0.0.0/8
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true; // 172.16.0.0/12
                if (b[0] == 192 && b[1] == 168) return true; // 192.168.0.0/16
                if (b[0] == 169 && b[1] == 254) return true; // Link-local
                return false;
            }

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal)
                    return true;
                byte[] b = ip.GetAddressBytes();
                // Unique Local Address fc00::/7
                if ((b[0] & 0xFE) == 0xFC) return true;
                return false;
            }

            return false;
        }

        public static List<string> DetectActiveTunnels()
        {
            var found = new List<string>();
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up)
                        continue;

                    string combined = ((nic.Name ?? "") + " " + (nic.Description ?? "")).ToLowerInvariant();
                    bool isTunnelType = nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                                        nic.NetworkInterfaceType == NetworkInterfaceType.Ppp;

                    bool keywordMatch = false;
                    foreach (string kw in VpnKeywords)
                    {
                        if (combined.Contains(kw))
                        {
                            keywordMatch = true;
                            break;
                        }
                    }

                    bool hasTailscaleIp = false;
                    try
                    {
                        foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
                        {
                            if (IsTailscaleCgnat(ua.Address))
                            {
                                hasTailscaleIp = true;
                                break;
                            }
                        }
                    }
                    catch { }

                    if (keywordMatch || hasTailscaleIp || (isTunnelType && !combined.Contains("teredo") && !combined.Contains("isatap") && !combined.Contains("6to4")))
                    {
                        found.Add(nic.Name);
                    }
                }
            }
            catch
            {
                // Non-fatal: sandbox or restricted permissions may limit NIC inspection.
            }

            return found;
        }

        public static async Task<ReachabilityResult> TestReachabilityAsync(ConnectionProfile profile, int timeoutMs)
        {
            string targetHost = (profile.UseRdGateway && !string.IsNullOrWhiteSpace(profile.GatewayHost))
                ? profile.GatewayHost.Trim()
                : profile.Host.Trim();

            int targetPort = (profile.UseRdGateway && !string.IsNullOrWhiteSpace(profile.GatewayHost))
                ? 443
                : profile.Port;

            string desc = string.Format("{0}:{1}{2}",
                targetHost,
                targetPort,
                profile.UseRdGateway ? " (RD Gateway HTTPS)" : " (RDP)");

            var sw = Stopwatch.StartNew();
            try
            {
                using (var client = new TcpClient())
                {
                    Task connectTask = client.ConnectAsync(targetHost, targetPort);
                    Task completed = await Task.WhenAny(connectTask, Task.Delay(timeoutMs)).ConfigureAwait(false);
                    sw.Stop();

                    if (completed != connectTask)
                    {
                        return new ReachabilityResult
                        {
                            Reachable = false,
                            ElapsedMs = sw.ElapsedMilliseconds,
                            TargetDescription = desc,
                            ErrorMessage = "Timed out after " + timeoutMs + " ms. Check that your VPN/Tailscale tunnel is active and Remote Desktop is enabled on the work PC."
                        };
                    }

                    // Propagate any socket exception from connectTask
                    await connectTask.ConfigureAwait(false);

                    return new ReachabilityResult
                    {
                        Reachable = true,
                        ElapsedMs = sw.ElapsedMilliseconds,
                        TargetDescription = desc,
                        ErrorMessage = null
                    };
                }
            }
            catch (Exception ex)
            {
                sw.Stop();
                return new ReachabilityResult
                {
                    Reachable = false,
                    ElapsedMs = sw.ElapsedMilliseconds,
                    TargetDescription = desc,
                    ErrorMessage = ex.Message
                };
            }
        }

        private static bool ContainsControlChars(string value)
        {
            for (int i = 0; i < value.Length; i++)
            {
                if (char.IsControl(value[i]))
                    return true;
            }
            return false;
        }
    }
}
