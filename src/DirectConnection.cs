using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace SecureRdpManager
{
    /// <summary>
    /// Direct host-to-viewer TCP link used instead of the relay once both sides reach each other (same network,
    /// or the host's router forwards a port via UPnP). Packets on it are the same E2E-encrypted frames as on the
    /// relay, with a 4-byte length prefix. The link is matched to the session with a random token that was sent
    /// over the encrypted relay channel.
    /// </summary>
    public static class DirectLink
    {
        public const int TokenSize = 16;
        public const int MaxFrameBytes = 4 * 1024 * 1024;
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("OLDC1");

        public static byte[] NewToken()
        {
            byte[] t = new byte[TokenSize];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(t);
            return t;
        }

        /// <summary>DirectOffer payload: [16-byte token][UTF-8 "ip:port;ip:port..."]</summary>
        public static byte[] EncodeOffer(byte[] token, IList<IPEndPoint> candidates)
        {
            var parts = new List<string>();
            foreach (IPEndPoint ep in candidates) parts.Add(ep.Address + ":" + ep.Port);
            byte[] text = Encoding.UTF8.GetBytes(string.Join(";", parts.ToArray()));
            byte[] buf = new byte[TokenSize + text.Length];
            Buffer.BlockCopy(token, 0, buf, 0, TokenSize);
            Buffer.BlockCopy(text, 0, buf, TokenSize, text.Length);
            return buf;
        }

        public static bool TryDecodeOffer(byte[] payload, out byte[] token, out List<IPEndPoint> candidates)
        {
            token = null;
            candidates = new List<IPEndPoint>();
            if (payload == null || payload.Length < TokenSize || payload.Length > 4096) return false;
            token = new byte[TokenSize];
            Buffer.BlockCopy(payload, 0, token, 0, TokenSize);
            string text = Encoding.UTF8.GetString(payload, TokenSize, payload.Length - TokenSize);
            foreach (string part in text.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int colon = part.LastIndexOf(':');
                IPAddress ip;
                int port;
                if (colon <= 0 || !IPAddress.TryParse(part.Substring(0, colon), out ip) ||
                    !int.TryParse(part.Substring(colon + 1), out port) || port < 1 || port > 65535) continue;
                if (ip.AddressFamily != AddressFamily.InterNetwork) continue;
                if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Broadcast)) continue;
                candidates.Add(new IPEndPoint(ip, port));
                if (candidates.Count >= 8) break;
            }
            return candidates.Count > 0;
        }

        /// <summary>IPv4 addresses of this PC's active, non-virtual-looking adapters.</summary>
        public static List<IPAddress> LocalAddresses()
        {
            var list = new List<IPAddress>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback || ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        IPAddress a = ua.Address;
                        if (a.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(a)) continue;
                        byte[] b = a.GetAddressBytes();
                        if (b[0] == 169 && b[1] == 254) continue; // link-local
                        if (!list.Contains(a)) list.Add(a);
                    }
                }
            }
            catch { }
            return list;
        }

        public static bool IsPrivate(IPAddress a)
        {
            byte[] b = a.GetAddressBytes();
            if (b.Length != 4) return true;
            return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || b[0] == 127 || (b[0] == 169 && b[1] == 254);
        }

        public static async Task WriteFrameAsync(Stream s, byte[] data, CancellationToken token)
        {
            byte[] frame = new byte[4 + data.Length];
            frame[0] = (byte)(data.Length >> 24);
            frame[1] = (byte)(data.Length >> 16);
            frame[2] = (byte)(data.Length >> 8);
            frame[3] = (byte)data.Length;
            Buffer.BlockCopy(data, 0, frame, 4, data.Length);
            await s.WriteAsync(frame, 0, frame.Length, token).ConfigureAwait(false);
        }

        /// <summary>Reads one length-prefixed frame; null when the other side closed the link.</summary>
        public static async Task<byte[]> ReadFrameAsync(Stream s, CancellationToken token)
        {
            byte[] hdr = await ReadExactAsync(s, 4, token).ConfigureAwait(false);
            if (hdr == null) return null;
            int len = (hdr[0] << 24) | (hdr[1] << 16) | (hdr[2] << 8) | hdr[3];
            if (len < 0 || len > MaxFrameBytes) throw new IOException("Direct connection sent an oversized frame.");
            if (len == 0) return new byte[0];
            byte[] data = await ReadExactAsync(s, len, token).ConfigureAwait(false);
            if (data == null) throw new IOException("Direct connection closed mid-frame.");
            return data;
        }

        private static async Task<byte[]> ReadExactAsync(Stream s, int count, CancellationToken token)
        {
            byte[] buf = new byte[count];
            int got = 0;
            while (got < count)
            {
                int n = await s.ReadAsync(buf, got, count - got, token).ConfigureAwait(false);
                if (n <= 0) return null;
                got += n;
            }
            return buf;
        }

        /// <summary>Viewer side: tries every candidate at once and returns the first link that accepts the token.</summary>
        public static async Task<TcpClient> ConnectAsync(List<IPEndPoint> candidates, byte[] sessionToken, int timeoutMs, CancellationToken token)
        {
            using (var cts = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                cts.CancelAfter(timeoutMs);
                var attempts = new List<Task<TcpClient>>();
                foreach (IPEndPoint ep in candidates) attempts.Add(TryOneAsync(ep, sessionToken, cts.Token));
                while (attempts.Count > 0)
                {
                    Task<TcpClient> done = await Task.WhenAny(attempts).ConfigureAwait(false);
                    attempts.Remove(done);
                    TcpClient c = null;
                    try { c = done.Result; } catch { c = null; }
                    if (c != null)
                    {
                        cts.Cancel();
                        // Close any other link that also made it
                        foreach (Task<TcpClient> other in attempts)
                        {
                            var unused = other.ContinueWith(t => { if (t.Status == TaskStatus.RanToCompletion && t.Result != null) t.Result.Close(); });
                        }
                        return c;
                    }
                }
                return null;
            }
        }

        private static async Task<TcpClient> TryOneAsync(IPEndPoint ep, byte[] sessionToken, CancellationToken token)
        {
            var client = new TcpClient(AddressFamily.InterNetwork);
            using (token.Register(() => { try { client.Close(); } catch { } }))
            {
                try
                {
                    client.NoDelay = true;
                    await client.ConnectAsync(ep.Address, ep.Port).ConfigureAwait(false);
                    NetworkStream s = client.GetStream();
                    byte[] hello = new byte[Magic.Length + TokenSize];
                    Buffer.BlockCopy(Magic, 0, hello, 0, Magic.Length);
                    Buffer.BlockCopy(sessionToken, 0, hello, Magic.Length, TokenSize);
                    await s.WriteAsync(hello, 0, hello.Length, token).ConfigureAwait(false);
                    byte[] ok = await ReadExactAsync(s, 1, token).ConfigureAwait(false);
                    if (ok == null || ok[0] != 1) { client.Close(); return null; }
                    return client;
                }
                catch
                {
                    try { client.Close(); } catch { }
                    return null;
                }
            }
        }

        /// <summary>Host side: accepts connections until one presents the right token (or time runs out).</summary>
        public static async Task<TcpClient> AcceptAsync(TcpListener listener, byte[] sessionToken, CancellationToken token)
        {
            using (token.Register(() => { try { listener.Stop(); } catch { } }))
            {
                while (!token.IsCancellationRequested)
                {
                    TcpClient c;
                    try { c = await listener.AcceptTcpClientAsync().ConfigureAwait(false); }
                    catch { return null; }
                    try
                    {
                        c.NoDelay = true;
                        NetworkStream s = c.GetStream();
                        s.ReadTimeout = 5000;
                        byte[] hello = await ReadExactAsync(s, Magic.Length + TokenSize, token).ConfigureAwait(false);
                        bool good = hello != null;
                        for (int i = 0; good && i < Magic.Length; i++) good = hello[i] == Magic[i];
                        if (good)
                        {
                            int diff = 0;
                            for (int i = 0; i < TokenSize; i++) diff |= hello[Magic.Length + i] ^ sessionToken[i];
                            good = diff == 0;
                        }
                        if (!good) { c.Close(); continue; }
                        await s.WriteAsync(new byte[] { 1 }, 0, 1, token).ConfigureAwait(false);
                        s.ReadTimeout = Timeout.Infinite;
                        return c;
                    }
                    catch
                    {
                        try { c.Close(); } catch { }
                    }
                }
                return null;
            }
        }
    }

    /// <summary>Minimal UPnP IGD client: asks the router to forward a TCP port to this PC while a session runs.</summary>
    public sealed class UpnpPortMapper
    {
        private string _controlUrl;
        private string _serviceType;
        private IPAddress _localIp;
        public int MappedPort { get; private set; }
        public IPAddress ExternalIp { get; private set; }

        /// <summary>Discovers the router, maps externalPort -> localPort on this PC. Returns null on any failure.</summary>
        public static async Task<UpnpPortMapper> TryMapAsync(int port, int leaseSeconds, int timeoutMs)
        {
            try
            {
                string location = await DiscoverAsync(timeoutMs).ConfigureAwait(false);
                if (location == null) return null;
                var m = new UpnpPortMapper();
                if (!await m.ReadDescriptionAsync(location).ConfigureAwait(false)) return null;
                Uri loc = new Uri(location);
                m._localIp = LocalAddressFor(loc.Host);
                if (m._localIp == null) return null;

                string ipXml = await m.SoapAsync("GetExternalIPAddress", "").ConfigureAwait(false);
                Match ipm = Regex.Match(ipXml ?? "", "<NewExternalIPAddress>([^<]+)</NewExternalIPAddress>");
                IPAddress ext;
                if (!ipm.Success || !IPAddress.TryParse(ipm.Groups[1].Value.Trim(), out ext) || DirectLink.IsPrivate(ext)) return null; // double NAT / CGNAT

                string args = "<NewRemoteHost></NewRemoteHost><NewExternalPort>" + port + "</NewExternalPort><NewProtocol>TCP</NewProtocol>" +
                              "<NewInternalPort>" + port + "</NewInternalPort><NewInternalClient>" + m._localIp + "</NewInternalClient>" +
                              "<NewEnabled>1</NewEnabled><NewPortMappingDescription>OneLink session</NewPortMappingDescription>" +
                              "<NewLeaseDuration>" + leaseSeconds + "</NewLeaseDuration>";
                string res = await m.SoapAsync("AddPortMapping", args).ConfigureAwait(false);
                if (res == null) return null;
                m.MappedPort = port;
                m.ExternalIp = ext;
                return m;
            }
            catch { return null; }
        }

        public async Task RemoveAsync()
        {
            if (MappedPort == 0) return;
            int port = MappedPort;
            MappedPort = 0;
            try
            {
                await SoapAsync("DeletePortMapping", "<NewRemoteHost></NewRemoteHost><NewExternalPort>" + port +
                    "</NewExternalPort><NewProtocol>TCP</NewProtocol>").ConfigureAwait(false);
            }
            catch { }
        }

        private static async Task<string> DiscoverAsync(int timeoutMs)
        {
            using (var udp = new UdpClient(AddressFamily.InterNetwork))
            {
                udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                string[] targets = { "urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:service:WANIPConnection:1" };
                var dest = new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900);
                foreach (string st in targets)
                {
                    byte[] req = Encoding.ASCII.GetBytes("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n");
                    await udp.SendAsync(req, req.Length, dest).ConfigureAwait(false);
                }
                var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
                while (DateTime.UtcNow < deadline)
                {
                    Task<UdpReceiveResult> recv = udp.ReceiveAsync();
                    Task done = await Task.WhenAny(recv, Task.Delay(Math.Max(1, (int)(deadline - DateTime.UtcNow).TotalMilliseconds))).ConfigureAwait(false);
                    if (done != recv) break;
                    string resp = Encoding.ASCII.GetString(recv.Result.Buffer);
                    Match m = Regex.Match(resp, "^LOCATION:\\s*(\\S+)", RegexOptions.IgnoreCase | RegexOptions.Multiline);
                    if (m.Success) return m.Groups[1].Value.Trim();
                }
                return null;
            }
        }

        private async Task<bool> ReadDescriptionAsync(string location)
        {
            string xml;
            using (var wc = new WebClient())
            {
                var t = wc.DownloadStringTaskAsync(location);
                if (await Task.WhenAny(t, Task.Delay(3000)).ConfigureAwait(false) != t) { wc.CancelAsync(); return false; }
                xml = t.Result;
            }
            foreach (string svc in new[] { "urn:schemas-upnp-org:service:WANIPConnection:1", "urn:schemas-upnp-org:service:WANIPConnection:2", "urn:schemas-upnp-org:service:WANPPPConnection:1" })
            {
                int i = xml.IndexOf("<serviceType>" + svc + "</serviceType>", StringComparison.OrdinalIgnoreCase);
                if (i < 0) continue;
                int end = xml.IndexOf("</service>", i, StringComparison.OrdinalIgnoreCase);
                string block = end > i ? xml.Substring(i, end - i) : xml.Substring(i);
                Match m = Regex.Match(block, "<controlURL>([^<]+)</controlURL>", RegexOptions.IgnoreCase);
                if (!m.Success) continue;
                _controlUrl = new Uri(new Uri(location), m.Groups[1].Value.Trim()).ToString();
                _serviceType = svc;
                return true;
            }
            return false;
        }

        private async Task<string> SoapAsync(string action, string args)
        {
            string body = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">" +
                          "<s:Body><u:" + action + " xmlns:u=\"" + _serviceType + "\">" + args + "</u:" + action + "></s:Body></s:Envelope>";
            var req = (HttpWebRequest)WebRequest.Create(_controlUrl);
            req.Method = "POST";
            req.ContentType = "text/xml; charset=\"utf-8\"";
            req.Headers.Add("SOAPACTION", "\"" + _serviceType + "#" + action + "\"");
            req.Timeout = 3000;
            req.Proxy = null;
            byte[] data = Encoding.UTF8.GetBytes(body);
            try
            {
                using (Stream s = await req.GetRequestStreamAsync().ConfigureAwait(false)) s.Write(data, 0, data.Length);
                using (var resp = (HttpWebResponse)await req.GetResponseAsync().ConfigureAwait(false))
                using (var r = new StreamReader(resp.GetResponseStream()))
                    return r.ReadToEnd();
            }
            catch (WebException) { return null; }
        }

        /// <summary>The local address the OS would use to reach the router.</summary>
        private static IPAddress LocalAddressFor(string routerHost)
        {
            try
            {
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    s.Connect(routerHost, 1900);
                    return ((IPEndPoint)s.LocalEndPoint).Address;
                }
            }
            catch { return null; }
        }
    }
}
