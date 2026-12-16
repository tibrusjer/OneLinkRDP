using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace SecureRdpManager
{
    public enum PeerSource
    {
        LocalDiscovery,
        Tailscale,
        SavedProfile
    }

    public class DiscoveredPeer
    {
        public string DisplayName { get; set; }
        public string Host { get; set; }
        public int Port { get; set; }
        public string UsernameHint { get; set; }
        public PeerSource Source { get; set; }
        public bool Online { get; set; }
        public bool RdpReady { get; set; }
        public bool NlaReady { get; set; }
        public DateTime LastSeenUtc { get; set; }

        public string SourceLabel
        {
            get
            {
                switch (Source)
                {
                    case PeerSource.Tailscale: return "Tailscale (Internet)";
                    case PeerSource.LocalDiscovery: return "LAN / VPN Live";
                    default: return "Saved Name";
                }
            }
        }

        public override string ToString()
        {
            string status = Online ? "ONLINE" : "OFFLINE";
            string user = string.IsNullOrWhiteSpace(UsernameHint) ? "" : ("  •  User: " + UsernameHint);
            return string.Format("{0}  [{1} • {2}]\n{3}:{4}{5}",
                DisplayName, status, SourceLabel, Host, Port, user);
        }
    }

    [DataContract]
    internal class DiscoveryBeacon
    {
        [DataMember]
        public string Magic { get; set; }

        [DataMember]
        public string Name { get; set; }

        [DataMember]
        public int Port { get; set; }

        [DataMember]
        public string Username { get; set; }

        [DataMember]
        public bool RdpReady { get; set; }

        [DataMember]
        public bool NlaReady { get; set; }
    }

    /// <summary>
    /// Opt-in LAN/VPN friendly-name discovery over multi-interface UDP subnet broadcast.
    /// Never opens a custom remote-control channel — only announces name/port metadata so the
    /// connecting PC can launch hardened Windows RDP (mstsc.exe /admin).
    /// Always trusts the OS socket sender IP (and rejects public IPs) to prevent IP spoofing.
    /// </summary>
    public class PeerDiscoveryService : IDisposable
    {
        public const int DiscoveryPort = 41893;
        private const string MagicHeader = "SRDP_HELLO_V1";
        private static readonly Regex SafeFriendlyName = new Regex(@"^[\p{L}\p{N} ._\-()]{1,64}$", RegexOptions.Compiled);

        private CancellationTokenSource _listenCts;
        private CancellationTokenSource _announceCts;
        private UdpClient _listener;
        private readonly object _lock = new object();
        private readonly Dictionary<string, DiscoveredPeer> _peers = new Dictionary<string, DiscoveredPeer>(StringComparer.OrdinalIgnoreCase);

        public event Action PeersUpdated;

        public bool IsAdvertising { get; private set; }
        public string AdvertisingName { get; private set; }

        public static string ValidateFriendlyName(string name)
        {
            if (string.IsNullOrWhiteSpace(name))
                return "Enter a name for this PC (e.g. WorkPC or Terje-Office).";

            string trimmed = name.Trim();
            if (!SafeFriendlyName.IsMatch(trimmed))
                return "Name can only use letters, numbers, spaces, dots, dashes, underscores, or parentheses (max 64 chars).";

            return null;
        }

        public static IPAddress ComputeDirectedBroadcast(IPAddress ipv4, IPAddress mask)
        {
            if (ipv4 == null || mask == null ||
                ipv4.AddressFamily != AddressFamily.InterNetwork ||
                mask.AddressFamily != AddressFamily.InterNetwork)
                return null;

            byte[] ipBytes = ipv4.GetAddressBytes();
            byte[] maskBytes = mask.GetAddressBytes();
            byte[] bcast = new byte[4];
            for (int i = 0; i < 4; i++)
            {
                bcast[i] = (byte)(ipBytes[i] | (~maskBytes[i] & 0xFF));
            }
            return new IPAddress(bcast);
        }

        public static List<IPAddress> GetPrivateBroadcastTargets()
        {
            var targets = new List<IPAddress>();
            var seen = new HashSet<string>();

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
                        if (!SecurityGuard.IsPrivateOrLoopback(ua.Address) && !SecurityGuard.IsTailscaleCgnat(ua.Address))
                            continue;

                        IPAddress bcast = ComputeDirectedBroadcast(ua.Address, ua.IPv4Mask);
                        if (bcast != null && seen.Add(bcast.ToString()))
                            targets.Add(bcast);
                    }
                }
            }
            catch { }

            if (seen.Add(IPAddress.Broadcast.ToString()))
                targets.Add(IPAddress.Broadcast);

            return targets;
        }

        public static HashSet<string> GetLocalIpSet()
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up)
                        continue;
                    foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
                    {
                        set.Add(ua.Address.ToString());
                    }
                }
            }
            catch { }
            return set;
        }

        public static byte[] SerializeBeacon(string name, int port, string username, bool rdpReady, bool nlaReady)
        {
            string nameErr = ValidateFriendlyName(name);
            if (nameErr != null)
                throw new ArgumentException(nameErr);

            string portErr = SecurityGuard.ValidatePort(port);
            if (portErr != null)
                throw new ArgumentException(portErr);

            var beacon = new DiscoveryBeacon
            {
                Magic = MagicHeader,
                Name = name.Trim(),
                Port = port,
                Username = string.IsNullOrWhiteSpace(username) ? "" : username.Trim(),
                RdpReady = rdpReady,
                NlaReady = nlaReady
            };

            var serializer = new DataContractJsonSerializer(typeof(DiscoveryBeacon));
            using (var ms = new MemoryStream())
            {
                serializer.WriteObject(ms, beacon);
                return ms.ToArray();
            }
        }

        public static DiscoveredPeer ParseBeacon(byte[] data, IPAddress senderIp)
        {
            if (data == null || data.Length == 0 || data.Length > 1024 || senderIp == null)
                return null;

            // Security: only accept LAN, VPN, or Tailscale CGNAT sender addresses
            if (!SecurityGuard.IsPrivateOrLoopback(senderIp) && !SecurityGuard.IsTailscaleCgnat(senderIp))
                return null;

            try
            {
                var serializer = new DataContractJsonSerializer(typeof(DiscoveryBeacon));
                DiscoveryBeacon beacon;
                using (var ms = new MemoryStream(data))
                {
                    beacon = serializer.ReadObject(ms) as DiscoveryBeacon;
                }

                if (beacon == null || !string.Equals(beacon.Magic, MagicHeader, StringComparison.Ordinal))
                    return null;

                if (ValidateFriendlyName(beacon.Name) != null)
                    return null;

                if (SecurityGuard.ValidatePort(beacon.Port) != null)
                    return null;

                if (SecurityGuard.ValidateUsername(beacon.Username) != null)
                    return null;

                return new DiscoveredPeer
                {
                    DisplayName = beacon.Name.Trim(),
                    Host = senderIp.ToString(),
                    Port = beacon.Port,
                    UsernameHint = (beacon.Username ?? "").Trim(),
                    Source = PeerSource.LocalDiscovery,
                    Online = true,
                    RdpReady = beacon.RdpReady,
                    NlaReady = beacon.NlaReady,
                    LastSeenUtc = DateTime.UtcNow
                };
            }
            catch
            {
                return null;
            }
        }

        public void StartListening()
        {
            if (_listenCts != null) return;
            _listenCts = new CancellationTokenSource();
            var token = _listenCts.Token;

            Task.Run(async () =>
            {
                try
                {
                    _listener = new UdpClient();
                    _listener.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    _listener.Client.Bind(new IPEndPoint(IPAddress.Any, DiscoveryPort));

                    while (!token.IsCancellationRequested)
                    {
                        var receiveTask = _listener.ReceiveAsync();
                        var completed = await Task.WhenAny(receiveTask, Task.Delay(1500, token)).ConfigureAwait(false);
                        if (completed != receiveTask)
                        {
                            PruneStalePeers();
                            continue;
                        }

                        UdpReceiveResult res = await receiveTask.ConfigureAwait(false);

                        // Skip self-echoed beacons so you don't accidentally RDP into your own machine
                        HashSet<string> localIps = GetLocalIpSet();
                        if (localIps.Contains(res.RemoteEndPoint.Address.ToString()))
                            continue;

                        var peer = ParseBeacon(res.Buffer, res.RemoteEndPoint.Address);
                        if (peer != null)
                        {
                            string key = peer.DisplayName + "|" + peer.Host;
                            lock (_lock)
                            {
                                _peers[key] = peer;
                            }
                            RaiseUpdated();
                        }
                    }
                }
                catch
                {
                    // Non-fatal if firewall/sandbox blocks UDP socket bind
                }
            }, token);
        }

        public void StartAdvertising(string friendlyName, int rdpPort, string username, bool rdpReady, bool nlaReady)
        {
            StopAdvertising();

            byte[] payload = SerializeBeacon(friendlyName, rdpPort, username, rdpReady, nlaReady);
            AdvertisingName = friendlyName.Trim();
            IsAdvertising = true;

            _announceCts = new CancellationTokenSource();
            var token = _announceCts.Token;

            Task.Run(async () =>
            {
                try
                {
                    using (var sender = new UdpClient())
                    {
                        sender.EnableBroadcast = true;

                        while (!token.IsCancellationRequested)
                        {
                            List<IPAddress> targets = GetPrivateBroadcastTargets();
                            foreach (IPAddress target in targets)
                            {
                                try
                                {
                                    var ep = new IPEndPoint(target, DiscoveryPort);
                                    await sender.SendAsync(payload, payload.Length, ep).ConfigureAwait(false);
                                }
                                catch { }
                            }

                            await Task.Delay(2500, token).ConfigureAwait(false);
                        }
                    }
                }
                catch { }
            }, token);
        }

        public void StopAdvertising()
        {
            IsAdvertising = false;
            AdvertisingName = null;
            if (_announceCts != null)
            {
                try { _announceCts.Cancel(); } catch { }
                _announceCts.Dispose();
                _announceCts = null;
            }
        }

        public List<DiscoveredPeer> GetActivePeers()
        {
            PruneStalePeers();
            lock (_lock)
            {
                return new List<DiscoveredPeer>(_peers.Values);
            }
        }

        private void PruneStalePeers()
        {
            bool changed = false;
            DateTime cutoff = DateTime.UtcNow.AddSeconds(-12);
            lock (_lock)
            {
                var toRemove = new List<string>();
                foreach (var kv in _peers)
                {
                    if (kv.Value.LastSeenUtc < cutoff)
                        toRemove.Add(kv.Key);
                }
                foreach (string k in toRemove)
                {
                    _peers.Remove(k);
                    changed = true;
                }
            }
            if (changed) RaiseUpdated();
        }

        private void RaiseUpdated()
        {
            var handler = PeersUpdated;
            if (handler != null) handler();
        }

        public void Dispose()
        {
            StopAdvertising();
            if (_listenCts != null)
            {
                try { _listenCts.Cancel(); } catch { }
                _listenCts.Dispose();
                _listenCts = null;
            }
            if (_listener != null)
            {
                try { _listener.Close(); } catch { }
                _listener = null;
            }
        }
    }
}
