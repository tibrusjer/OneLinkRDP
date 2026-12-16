using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace SecureRdpManager
{
    /// <summary>
    /// Wake-on-LAN: the host tells a logged-in viewer its network adapters' MAC addresses (packet 36), the viewer
    /// keeps them in the address book, and "Wake up" later broadcasts a magic packet on the viewer's own network.
    /// Works when the viewer PC is on the same network as the sleeping PC and Wake-on-LAN is on in its BIOS and
    /// adapter settings.
    /// </summary>
    public static class WakeOnLan
    {
        public const int MaxAddresses = 8;

        /// <summary>"AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff" or "aabbccddeeff" -> 6 bytes, or null.</summary>
        public static byte[] ParseMac(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return null;
            var hex = new StringBuilder();
            foreach (char c in text.Trim())
            {
                if (c == '-' || c == ':' || c == '.') continue;
                if (!Uri.IsHexDigit(c)) return null;
                hex.Append(c);
            }
            if (hex.Length != 12) return null;
            byte[] mac = new byte[6];
            for (int i = 0; i < 6; i++) mac[i] = Convert.ToByte(hex.ToString(i * 2, 2), 16);
            bool allZero = true, allFF = true;
            foreach (byte b in mac) { if (b != 0) allZero = false; if (b != 0xFF) allFF = false; }
            if (allZero || allFF || (mac[0] & 1) != 0) return null; // not a unicast adapter address
            return mac;
        }

        public static string FormatMac(byte[] mac)
        {
            return BitConverter.ToString(mac); // AA-BB-CC-DD-EE-FF
        }

        /// <summary>6 x 0xFF followed by the MAC 16 times (102 bytes).</summary>
        public static byte[] BuildMagicPacket(byte[] mac)
        {
            if (mac == null || mac.Length != 6) throw new ArgumentException("MAC must be 6 bytes.");
            byte[] p = new byte[102];
            for (int i = 0; i < 6; i++) p[i] = 0xFF;
            for (int r = 0; r < 16; r++) Buffer.BlockCopy(mac, 0, p, 6 + r * 6, 6);
            return p;
        }

        /// <summary>Packet 36 payload: comma-separated MACs.</summary>
        public static byte[] EncodeList(IList<string> macs)
        {
            var clean = CleanList(macs);
            return Encoding.ASCII.GetBytes(string.Join(",", clean.ToArray()));
        }

        public static List<string> DecodeList(byte[] payload)
        {
            if (payload == null || payload.Length == 0 || payload.Length > 512) return new List<string>();
            return CleanList(Encoding.ASCII.GetString(payload).Split(','));
        }

        public static List<string> CleanList(IEnumerable<string> macs)
        {
            var result = new List<string>();
            if (macs == null) return result;
            foreach (string m in macs)
            {
                byte[] mac = ParseMac(m);
                if (mac == null) continue;
                string f = FormatMac(mac);
                if (!result.Contains(f)) result.Add(f);
                if (result.Count >= MaxAddresses) break;
            }
            return result;
        }

        /// <summary>MACs of this PC's physical wired and Wi-Fi adapters, wired first.</summary>
        public static List<string> GetLocalMacs()
        {
            var wired = new List<string>();
            var wifi = new List<string>();
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    bool isWired = nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet ||
                                   nic.NetworkInterfaceType == NetworkInterfaceType.GigabitEthernet;
                    bool isWifi = nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211;
                    if (!isWired && !isWifi) continue;
                    string desc = (nic.Description + " " + nic.Name).ToLowerInvariant();
                    if (desc.Contains("virtual") || desc.Contains("hyper-v") || desc.Contains("vpn") ||
                        desc.Contains("vmware") || desc.Contains("virtualbox") || desc.Contains("tap-") ||
                        desc.Contains("wan miniport") || desc.Contains("bluetooth") || desc.Contains("loopback")) continue;
                    byte[] mac = nic.GetPhysicalAddress().GetAddressBytes();
                    if (mac.Length != 6 || (mac[0] & 2) != 0) continue; // skip locally administered (random) MACs
                    if (ParseMac(FormatMac(mac)) == null) continue;
                    (isWired ? wired : wifi).Add(FormatMac(mac));
                }
            }
            catch { }
            wired.AddRange(wifi);
            return CleanList(wired);
        }

        /// <summary>
        /// Broadcasts magic packets for each MAC to 255.255.255.255 and every local IPv4 subnet's broadcast address,
        /// on UDP ports 9 and 7. Returns how many datagrams were sent.
        /// </summary>
        public static int Send(IEnumerable<string> macs)
        {
            var targets = new List<IPAddress> { IPAddress.Broadcast };
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
                    {
                        IPAddress b = SubnetBroadcast(ua.Address, ua.IPv4Mask);
                        if (b != null && !targets.Contains(b)) targets.Add(b);
                    }
                }
            }
            catch { }

            int sent = 0;
            using (var udp = new UdpClient())
            {
                udp.EnableBroadcast = true;
                foreach (string m in CleanList(macs))
                {
                    byte[] packet = BuildMagicPacket(ParseMac(m));
                    foreach (IPAddress t in targets)
                    {
                        foreach (int port in new[] { 9, 7 })
                        {
                            try { udp.Send(packet, packet.Length, new IPEndPoint(t, port)); sent++; } catch { }
                        }
                    }
                }
            }
            return sent;
        }

        /// <summary>Directed broadcast address of an IPv4 address and mask, or null.</summary>
        public static IPAddress SubnetBroadcast(IPAddress address, IPAddress mask)
        {
            if (address == null || mask == null || address.AddressFamily != AddressFamily.InterNetwork ||
                mask.AddressFamily != AddressFamily.InterNetwork) return null;
            byte[] a = address.GetAddressBytes();
            byte[] m = mask.GetAddressBytes();
            if (a[0] == 127 || (a[0] == 169 && a[1] == 254)) return null;
            if (m[0] == 0 || (m[0] == 255 && m[1] == 255 && m[2] == 255 && m[3] == 255)) return null;
            byte[] b = new byte[4];
            for (int i = 0; i < 4; i++) b[i] = (byte)(a[i] | ~m[i]);
            return new IPAddress(b);
        }
    }
}
