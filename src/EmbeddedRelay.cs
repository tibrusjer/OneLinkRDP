using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace SecureRdpManager
{
    /// <summary>Settings for the relay built into OneLink ("Host a relay on this PC").</summary>
    public sealed class EmbeddedRelayOptions
    {
        public int Port = 443;
        public string Secret = "";
        /// <summary>Serves wss:// with this certificate; null serves plain ws:// (tests only).</summary>
        public X509Certificate2 Certificate;
        public int MaxRooms = 50;
        public int RoomFreeFails = 5;
        public int IpFreeFails = 10;
        public int LockBaseMs = 60000;
        public int LockMaxMs = 3600000;
        public int FailWindowMs = 3600000;
        public int ClientJoinsPerMin = 30;
        public bool LoopbackOnly;
    }

    /// <summary>
    /// The OneLink relay, in C#: the same protocol, room rules and wrong-PIN lockouts as relay-server/server.js,
    /// so a Windows PC can host a relay from inside the app without Node.js. Speaks WebSocket over TLS with a
    /// self-signed certificate that the apps pin (see RelayHelper.BuildWsEndpoint).
    /// </summary>
    public sealed class EmbeddedRelayServer : IDisposable
    {
        private const int MaxFrameBytes = 2 * 1024 * 1024;
        private const int MaxQueuedBytes = 64 * 1024 * 1024;
        private const string WsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        private static readonly Regex RoomRegex = new Regex("^[A-Za-z0-9_-]{32,128}$", RegexOptions.Compiled);
        private static readonly Regex TypeRegex = new Regex("\"type\"\\s*:\\s*\"([A-Za-z_]+)\"", RegexOptions.Compiled);

        private readonly EmbeddedRelayOptions _opt;
        private readonly object _gate = new object();
        private readonly Dictionary<string, Room> _rooms = new Dictionary<string, Room>(StringComparer.Ordinal);
        private readonly FailureTracker _roomFailures;
        private readonly FailureTracker _ipFailures;
        private readonly Dictionary<string, JoinBucket> _joinBuckets = new Dictionary<string, JoinBucket>(StringComparer.Ordinal);
        private TcpListener _listener;
        private Timer _keepalive;
        private volatile bool _stopped;

        public EmbeddedRelayServer(EmbeddedRelayOptions options)
        {
            _opt = options ?? new EmbeddedRelayOptions();
            _roomFailures = new FailureTracker(_opt.RoomFreeFails, _opt.LockBaseMs, _opt.LockMaxMs, _opt.FailWindowMs);
            _ipFailures = _opt.IpFreeFails > 0 ? new FailureTracker(_opt.IpFreeFails, _opt.LockBaseMs, _opt.LockMaxMs, _opt.FailWindowMs) : null;
        }

        /// <summary>The port it listens on (useful when started with port 0).</summary>
        public int Port { get; private set; }

        public bool IsRunning { get { return _listener != null && !_stopped; } }

        public int ActiveRooms { get { lock (_gate) return _rooms.Count; } }

        /// <summary>Starts listening. Throws SocketException if the port is taken or not allowed.</summary>
        public void Start()
        {
            if (_listener != null) throw new InvalidOperationException("Already started.");
            TcpListener l;
            if (_opt.LoopbackOnly)
            {
                l = new TcpListener(IPAddress.Loopback, _opt.Port);
            }
            else
            {
                l = new TcpListener(IPAddress.IPv6Any, _opt.Port);
                try { l.Server.DualMode = true; }
                catch { l = new TcpListener(IPAddress.Any, _opt.Port); }
            }
            l.Start(200);
            _listener = l;
            Port = ((IPEndPoint)l.LocalEndpoint).Port;
            _keepalive = new Timer(_ => Housekeeping(), null, 25000, 25000);
            var unused = Task.Run(() => AcceptLoopAsync(l));
        }

        public void Stop()
        {
            if (_stopped) return;
            _stopped = true;
            try { if (_listener != null) _listener.Stop(); } catch { }
            if (_keepalive != null) { _keepalive.Dispose(); _keepalive = null; }
            List<Peer> peers = new List<Peer>();
            lock (_gate)
            {
                foreach (Room r in _rooms.Values)
                {
                    if (r.Host != null) peers.Add(r.Host);
                    if (r.Client != null) peers.Add(r.Client);
                }
                _rooms.Clear();
            }
            foreach (Peer p in peers) p.Abort();
        }

        public void Dispose() { Stop(); }

        private async Task AcceptLoopAsync(TcpListener l)
        {
            while (!_stopped)
            {
                TcpClient tcp;
                try { tcp = await l.AcceptTcpClientAsync().ConfigureAwait(false); }
                catch
                {
                    if (_stopped) return;
                    continue;
                }
                var unused = Task.Run(() => HandleConnectionAsync(tcp));
            }
        }

        private async Task HandleConnectionAsync(TcpClient tcp)
        {
            Stream stream = null;
            bool handedOff = false;
            try
            {
                tcp.NoDelay = true;
                stream = tcp.GetStream();
                if (_opt.Certificate != null)
                {
                    var ssl = new SslStream(stream, false);
                    stream = ssl;
                    Task auth = ssl.AuthenticateAsServerAsync(_opt.Certificate, false, SslProtocols.Tls12, false);
                    if (await Task.WhenAny(auth, Task.Delay(15000)).ConfigureAwait(false) != auth) return;
                    await auth.ConfigureAwait(false);
                }

                var reader = new ConnReader(stream);
                HttpRequestHead req = await ReadRequestHeadAsync(reader).ConfigureAwait(false);
                if (req == null) return;
                string ip = ClientIp(tcp);

                string upgrade;
                req.Headers.TryGetValue("upgrade", out upgrade);
                if (!string.Equals(upgrade, "websocket", StringComparison.OrdinalIgnoreCase))
                {
                    if (req.Path == "/health" || req.Path == "/")
                    {
                        int rooms = ActiveRooms;
                        await WriteHttpAsync(stream, 200, "OK", "application/json",
                            "{\"ok\":true,\"service\":\"secure-rdp-relay\",\"activeRooms\":" + rooms + "}").ConfigureAwait(false);
                    }
                    else
                    {
                        await WriteHttpAsync(stream, 404, "Not Found", "text/plain", "Not found").ConfigureAwait(false);
                    }
                    return;
                }

                handedOff = await HandleUpgradeAsync(tcp, stream, reader, req, ip).ConfigureAwait(false);
            }
            catch { }
            finally
            {
                if (!handedOff)
                {
                    try { if (stream != null) stream.Dispose(); } catch { }
                    try { tcp.Close(); } catch { }
                }
            }
        }

        /// <summary>Returns true when the connection became a WebSocket peer (which then owns it).</summary>
        private async Task<bool> HandleUpgradeAsync(TcpClient tcp, Stream stream, ConnReader reader, HttpRequestHead req, string ip)
        {
            if (req.Path != "/ws") { await RejectAsync(stream, 404, "Not Found").ConfigureAwait(false); return false; }

            if (!string.IsNullOrEmpty(_opt.Secret))
            {
                string provided;
                req.Headers.TryGetValue("x-relay-secret", out provided);
                if (!ConstantTimeEquals(provided ?? "", _opt.Secret))
                {
                    await RejectAsync(stream, 401, "Unauthorized").ConfigureAwait(false);
                    return false;
                }
            }

            string role = req.Query("role");
            string roomToken = req.Query("room") ?? "";
            if ((role != "host" && role != "client") || !RoomRegex.IsMatch(roomToken))
            {
                await RejectAsync(stream, 400, "Invalid role or room token").ConfigureAwait(false);
                return false;
            }
            string wsKey;
            if (!req.Headers.TryGetValue("sec-websocket-key", out wsKey) || string.IsNullOrEmpty(wsKey))
            {
                await RejectAsync(stream, 400, "Missing Sec-WebSocket-Key").ConfigureAwait(false);
                return false;
            }

            string accept;
            using (var sha1 = SHA1.Create())
                accept = Convert.ToBase64String(sha1.ComputeHash(Encoding.ASCII.GetBytes(wsKey.Trim() + WsGuid)));

            Peer peer;
            Room room;
            Peer replacedClient = null;
            int rejectStatus = 0;
            string rejectText = null;
            long lockedMs = 0;
            lock (_gate)
            {
                room = null;
                if (role == "host")
                {
                    if (_rooms.ContainsKey(roomToken)) { rejectStatus = 409; rejectText = "Room already registered"; }
                    else if (_rooms.Count >= _opt.MaxRooms) { rejectStatus = 503; rejectText = "Relay capacity reached"; }
                }
                else
                {
                    long now = NowMs();
                    if (!AllowClientJoin(ip, now)) { rejectStatus = 429; rejectText = "Too many connection attempts"; }
                    else
                    {
                        lockedMs = Math.Max(_roomFailures.LockRemaining(roomToken, now), _ipFailures != null ? _ipFailures.LockRemaining(ip, now) : 0);
                        if (lockedMs == 0)
                        {
                            if (!_rooms.TryGetValue(roomToken, out room) || room.Host == null || room.Host.Closed)
                            {
                                rejectStatus = 404; rejectText = "Host not online for this room";
                            }
                        }
                    }
                }

                if (rejectStatus != 0 || lockedMs > 0)
                {
                    peer = null;
                }
                else
                {
                    peer = new Peer(this, tcp, stream, reader, role, roomToken, ip);
                    // Queue the handshake response first, so nothing another connection sends can overtake it.
                    peer.EnqueueRaw(Encoding.ASCII.GetBytes(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"));
                    if (role == "host")
                    {
                        room = new Room { Host = peer };
                        _rooms[roomToken] = room;
                    }
                    else
                    {
                        // A viewer reconnecting before its old socket closed replaces the old one instead of getting 409.
                        if (room.Client != null && !room.Client.Closed)
                        {
                            replacedClient = room.Client;
                            replacedClient.OnClose = null;
                        }
                        room.Client = peer;
                    }
                    WirePeer(peer, room);
                }
            }

            if (lockedMs > 0)
            {
                await AcceptAndRefuseLockedAsync(stream, wsKey, lockedMs).ConfigureAwait(false);
                return false;
            }
            if (peer == null)
            {
                await RejectAsync(stream, rejectStatus, rejectText).ConfigureAwait(false);
                return false;
            }

            if (replacedClient != null) replacedClient.Close(1000);

            lock (_gate)
            {
                if (role == "host")
                {
                    peer.SendText("{\"type\":\"registered\"}");
                }
                else if (room.Host != null && !room.Host.Closed)
                {
                    room.Host.SendText("{\"type\":\"peer_joined\"}");
                    peer.SendText("{\"type\":\"peer_joined\"}");
                }
            }
            var unused = Task.Run(() => peer.ReceiveLoopAsync());
            return true;
        }

        private void WirePeer(Peer peer, Room room)
        {
            string roomToken = peer.RoomToken;
            if (peer.Role == "host")
            {
                peer.OnMessage = (opcode, data) =>
                {
                    lock (_gate)
                    {
                        Peer client = room.Client;
                        if (client == null || client.Closed) return;
                        if (opcode == 0x2)
                        {
                            client.SendBinary(data);
                            return;
                        }
                        if (opcode != 0x1) return;
                        Match m = TypeRegex.Match(Encoding.UTF8.GetString(data));
                        string type = m.Success ? m.Groups[1].Value : "";
                        if (type == "local_closed")
                        {
                            client.SendText("{\"type\":\"peer_left\"}");
                            client.Close(1000);
                        }
                        else if (type == "auth_failed")
                        {
                            // Host rejected the viewer's PIN: count it against the room and the viewer's IP, then drop the viewer.
                            if (client.AuthVerdict == null)
                            {
                                client.AuthVerdict = "failed";
                                long now = NowMs();
                                _roomFailures.RecordFailure(roomToken, now);
                                if (_ipFailures != null) _ipFailures.RecordFailure(client.Ip, now);
                            }
                            client.SendText("{\"type\":\"peer_left\"}");
                            client.Close(1000);
                        }
                        else if (type == "auth_ok")
                        {
                            if (client.AuthVerdict == null)
                            {
                                client.AuthVerdict = "ok";
                                _roomFailures.Reset(roomToken);
                            }
                        }
                    }
                };
                peer.OnClose = () =>
                {
                    lock (_gate)
                    {
                        Room current;
                        if (_rooms.TryGetValue(roomToken, out current) && current == room) _rooms.Remove(roomToken);
                        if (room.Client != null && !room.Client.Closed)
                        {
                            room.Client.SendText("{\"type\":\"peer_left\"}");
                            room.Client.Close(1000);
                        }
                    }
                };
            }
            else
            {
                peer.OnMessage = (opcode, data) =>
                {
                    lock (_gate)
                    {
                        if (opcode == 0x2 && room.Host != null && !room.Host.Closed) room.Host.SendBinary(data);
                    }
                };
                peer.OnClose = () =>
                {
                    lock (_gate)
                    {
                        if (room.Client == peer)
                        {
                            room.Client = null;
                            if (room.Host != null && !room.Host.Closed) room.Host.SendText("{\"type\":\"peer_left\"}");
                        }
                    }
                };
            }
        }

        private void Housekeeping()
        {
            long now = NowMs();
            var peers = new List<Peer>();
            lock (_gate)
            {
                foreach (Room r in _rooms.Values)
                {
                    if (r.Host != null) peers.Add(r.Host);
                    if (r.Client != null) peers.Add(r.Client);
                }
                _roomFailures.Prune(now);
                if (_ipFailures != null) _ipFailures.Prune(now);
                var stale = new List<string>();
                foreach (var kv in _joinBuckets) if (now - kv.Value.WindowStart >= 60000) stale.Add(kv.Key);
                foreach (string k in stale) _joinBuckets.Remove(k);
            }
            foreach (Peer p in peers)
            {
                if (p.Closed) continue;
                if (now - Interlocked.Read(ref p.LastActivityMs) > 75000) p.Abort();
                else p.Ping();
            }
        }

        private bool AllowClientJoin(string ip, long now)
        {
            if (_opt.ClientJoinsPerMin <= 0) return true;
            JoinBucket b;
            if (!_joinBuckets.TryGetValue(ip, out b) || now - b.WindowStart >= 60000)
            {
                b = new JoinBucket { WindowStart = now };
                _joinBuckets[ip] = b;
            }
            b.Count++;
            return b.Count <= _opt.ClientJoinsPerMin;
        }

        private static string ClientIp(TcpClient tcp)
        {
            try
            {
                var ep = (IPEndPoint)tcp.Client.RemoteEndPoint;
                IPAddress a = ep.Address;
                if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
                return a.ToString();
            }
            catch { return "unknown"; }
        }

        private static long NowMs() { return DateTime.UtcNow.Ticks / TimeSpan.TicksPerMillisecond; }

        private static bool ConstantTimeEquals(string a, string b)
        {
            byte[] x = Encoding.UTF8.GetBytes(a ?? "");
            byte[] y = Encoding.UTF8.GetBytes(b ?? "");
            if (x.Length != y.Length) return false;
            int diff = 0;
            for (int i = 0; i < x.Length; i++) diff |= x[i] ^ y[i];
            return diff == 0;
        }

        // ------------------------------------------------------------------ HTTP

        private sealed class HttpRequestHead
        {
            public string Path;
            public string QueryString;
            public Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            public string Query(string name)
            {
                if (string.IsNullOrEmpty(QueryString)) return null;
                foreach (string part in QueryString.Split('&'))
                {
                    int eq = part.IndexOf('=');
                    string k = eq >= 0 ? part.Substring(0, eq) : part;
                    if (Uri.UnescapeDataString(k.Replace('+', ' ')) == name)
                        return eq >= 0 ? Uri.UnescapeDataString(part.Substring(eq + 1).Replace('+', ' ')) : "";
                }
                return null;
            }
        }

        private static async Task<HttpRequestHead> ReadRequestHeadAsync(ConnReader reader)
        {
            byte[] head = await reader.ReadUntilHeaderEndAsync(8192, 15000).ConfigureAwait(false);
            if (head == null) return null;
            string[] lines = Encoding.ASCII.GetString(head).Split(new[] { "\r\n" }, StringSplitOptions.None);
            string[] first = lines[0].Split(' ');
            if (first.Length < 3) return null;
            var req = new HttpRequestHead();
            string target = first[1];
            int q = target.IndexOf('?');
            req.Path = q >= 0 ? target.Substring(0, q) : target;
            req.QueryString = q >= 0 ? target.Substring(q + 1) : "";
            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                if (colon <= 0) continue;
                req.Headers[lines[i].Substring(0, colon).Trim()] = lines[i].Substring(colon + 1).Trim();
            }
            return req;
        }

        private static async Task WriteHttpAsync(Stream s, int status, string reason, string type, string body)
        {
            byte[] b = Encoding.UTF8.GetBytes(body);
            byte[] h = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + " " + reason + "\r\nContent-Type: " + type +
                "\r\nContent-Length: " + b.Length + "\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n");
            await s.WriteAsync(h, 0, h.Length).ConfigureAwait(false);
            await s.WriteAsync(b, 0, b.Length).ConfigureAwait(false);
            await s.FlushAsync().ConfigureAwait(false);
        }

        private static Task RejectAsync(Stream s, int status, string message)
        {
            return WriteHttpAsync(s, status, message, "text/plain", message);
        }

        private static async Task AcceptAndRefuseLockedAsync(Stream s, string wsKey, long retryAfterMs)
        {
            string accept;
            using (var sha1 = SHA1.Create())
                accept = Convert.ToBase64String(sha1.ComputeHash(Encoding.ASCII.GetBytes(wsKey.Trim() + WsGuid)));
            var ms = new MemoryStream();
            byte[] h = Encoding.ASCII.GetBytes("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n");
            ms.Write(h, 0, h.Length);
            long secs = (retryAfterMs + 999) / 1000;
            byte[] t = EncodeFrame(0x1, Encoding.UTF8.GetBytes("{\"type\":\"auth_locked\",\"retryAfter\":" + secs + "}"));
            ms.Write(t, 0, t.Length);
            byte[] c = EncodeFrame(0x8, new byte[] { 1008 >> 8, 1008 & 0xFF });
            ms.Write(c, 0, c.Length);
            byte[] all = ms.ToArray();
            await s.WriteAsync(all, 0, all.Length).ConfigureAwait(false);
            await s.FlushAsync().ConfigureAwait(false);
        }

        internal static byte[] EncodeFrame(int opcode, byte[] payload)
        {
            int len = payload.Length;
            int hl = len < 126 ? 2 : len < 65536 ? 4 : 10;
            byte[] f = new byte[hl + len];
            f[0] = (byte)(0x80 | (opcode & 0x0F));
            if (len < 126) f[1] = (byte)len;
            else if (len < 65536) { f[1] = 126; f[2] = (byte)(len >> 8); f[3] = (byte)len; }
            else
            {
                f[1] = 127;
                long l = len;
                for (int i = 0; i < 8; i++) f[9 - i] = (byte)(l >> (8 * i));
            }
            Buffer.BlockCopy(payload, 0, f, hl, len);
            return f;
        }

        // ------------------------------------------------------------------ connection plumbing

        /// <summary>Buffered reads on a stream: header parsing first, then exact-length reads for frames.</summary>
        private sealed class ConnReader
        {
            private readonly Stream _s;
            private byte[] _buf = new byte[16384];
            private int _start, _end;

            public ConnReader(Stream s) { _s = s; }

            private async Task<bool> FillAsync()
            {
                if (_start > 0 && _start == _end) { _start = 0; _end = 0; }
                if (_end == _buf.Length)
                {
                    if (_start > 0)
                    {
                        Buffer.BlockCopy(_buf, _start, _buf, 0, _end - _start);
                        _end -= _start; _start = 0;
                    }
                    else Array.Resize(ref _buf, _buf.Length * 2);
                }
                int n = await _s.ReadAsync(_buf, _end, _buf.Length - _end).ConfigureAwait(false);
                if (n <= 0) return false;
                _end += n;
                return true;
            }

            public async Task<byte[]> ReadUntilHeaderEndAsync(int max, int timeoutMs)
            {
                var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
                while (true)
                {
                    for (int i = _start; i + 3 < _end; i++)
                    {
                        if (_buf[i] == '\r' && _buf[i + 1] == '\n' && _buf[i + 2] == '\r' && _buf[i + 3] == '\n')
                        {
                            byte[] head = new byte[i - _start];
                            Buffer.BlockCopy(_buf, _start, head, 0, head.Length);
                            _start = i + 4;
                            return head;
                        }
                    }
                    if (_end - _start > max) return null;
                    TimeSpan left = deadline - DateTime.UtcNow;
                    if (left <= TimeSpan.Zero) return null;
                    Task<bool> fill = FillAsync();
                    if (await Task.WhenAny(fill, Task.Delay(left)).ConfigureAwait(false) != fill) return null;
                    if (!await fill.ConfigureAwait(false)) return null;
                }
            }

            public async Task<bool> ReadExactAsync(byte[] dest, int count)
            {
                int got = 0;
                while (got < count)
                {
                    if (_start == _end && !await FillAsync().ConfigureAwait(false)) return false;
                    int n = Math.Min(count - got, _end - _start);
                    Buffer.BlockCopy(_buf, _start, dest, got, n);
                    _start += n;
                    got += n;
                }
                return true;
            }
        }

        private sealed class Room
        {
            public Peer Host;
            public Peer Client;
        }

        private sealed class JoinBucket
        {
            public long WindowStart;
            public int Count;
        }

        /// <summary>One WebSocket connection. Writes go through a queue drained by one writer, so frames keep their order.</summary>
        private sealed class Peer
        {
            private readonly EmbeddedRelayServer _owner;
            private readonly TcpClient _tcp;
            private readonly Stream _stream;
            private readonly ConnReader _reader;
            private readonly Queue<byte[]> _queue = new Queue<byte[]>();
            private readonly object _qLock = new object();
            private bool _draining;
            private long _queuedBytes;
            private bool _closeQueued;
            private int _cleanedUp;

            public readonly string Role, RoomToken, Ip;
            public string AuthVerdict;
            public long LastActivityMs;
            public volatile bool Closed;
            public Action<int, byte[]> OnMessage;
            public Action OnClose;

            public Peer(EmbeddedRelayServer owner, TcpClient tcp, Stream stream, ConnReader reader, string role, string roomToken, string ip)
            {
                _owner = owner; _tcp = tcp; _stream = stream; _reader = reader;
                Role = role; RoomToken = roomToken; Ip = ip;
                LastActivityMs = NowMs();
            }

            public void SendText(string json) { Enqueue(EncodeFrame(0x1, Encoding.UTF8.GetBytes(json)), false); }
            public void SendBinary(byte[] data) { Enqueue(EncodeFrame(0x2, data), false); }
            public void Ping() { Enqueue(EncodeFrame(0x9, new byte[0]), false); }
            public void EnqueueRaw(byte[] bytes) { Enqueue(bytes, false); }

            /// <summary>Sends a close frame, then drops the connection once everything queued is written.</summary>
            public void Close(int code)
            {
                if (Closed) return;
                Closed = true;
                Enqueue(EncodeFrame(0x8, new byte[] { (byte)(code >> 8), (byte)code }), true);
            }

            private void Enqueue(byte[] frame, bool isClose)
            {
                lock (_qLock)
                {
                    if (_closeQueued || _cleanedUp != 0) return;
                    if (Closed && !isClose) return;
                    if (isClose) _closeQueued = true;
                    _queuedBytes += frame.Length;
                    if (_queuedBytes > MaxQueuedBytes)
                    {
                        // The other side reads far slower than this side sends: drop it rather than buffer without limit.
                        ThreadPool.QueueUserWorkItem(_ => Abort());
                        return;
                    }
                    _queue.Enqueue(frame);
                    if (_draining) return;
                    _draining = true;
                }
                var unused = Task.Run(() => DrainAsync());
            }

            private async Task DrainAsync()
            {
                while (true)
                {
                    byte[] frame;
                    bool last;
                    lock (_qLock)
                    {
                        if (_queue.Count == 0) { _draining = false; return; }
                        frame = _queue.Dequeue();
                        _queuedBytes -= frame.Length;
                        last = _closeQueued && _queue.Count == 0;
                    }
                    try
                    {
                        await _stream.WriteAsync(frame, 0, frame.Length).ConfigureAwait(false);
                        await _stream.FlushAsync().ConfigureAwait(false);
                    }
                    catch
                    {
                        Abort();
                        return;
                    }
                    if (last)
                    {
                        lock (_qLock) _draining = false;
                        Abort();
                        return;
                    }
                }
            }

            public async Task ReceiveLoopAsync()
            {
                byte[] hdr = new byte[14];
                int fragOpcode = 0;
                MemoryStream frag = null;
                try
                {
                    while (true)
                    {
                        if (!await _reader.ReadExactAsync(hdr, 2).ConfigureAwait(false)) break;
                        bool fin = (hdr[0] & 0x80) != 0;
                        int opcode = hdr[0] & 0x0F;
                        bool masked = (hdr[1] & 0x80) != 0;
                        long len = hdr[1] & 0x7F;
                        if (len == 126)
                        {
                            if (!await _reader.ReadExactAsync(hdr, 2).ConfigureAwait(false)) break;
                            len = (hdr[0] << 8) | hdr[1];
                        }
                        else if (len == 127)
                        {
                            if (!await _reader.ReadExactAsync(hdr, 8).ConfigureAwait(false)) break;
                            len = 0;
                            for (int i = 0; i < 8; i++) len = (len << 8) | hdr[i];
                        }
                        if (!masked) { Close(1002); break; }
                        if (len > MaxFrameBytes || len < 0) { Close(1009); break; }
                        byte[] mask = new byte[4];
                        if (!await _reader.ReadExactAsync(mask, 4).ConfigureAwait(false)) break;
                        byte[] payload = new byte[len];
                        if (!await _reader.ReadExactAsync(payload, (int)len).ConfigureAwait(false)) break;
                        for (int i = 0; i < payload.Length; i++) payload[i] ^= mask[i & 3];
                        Interlocked.Exchange(ref LastActivityMs, NowMs());

                        if (opcode == 0x8) { Close(1000); break; }
                        if (opcode == 0x9) { Enqueue(EncodeFrame(0xA, payload), false); continue; }
                        if (opcode == 0xA) continue;
                        if (opcode == 0x1 || opcode == 0x2)
                        {
                            if (fin) Deliver(opcode, payload);
                            else { fragOpcode = opcode; frag = new MemoryStream(); frag.Write(payload, 0, payload.Length); }
                        }
                        else if (opcode == 0x0 && fragOpcode != 0 && frag != null)
                        {
                            if (frag.Length + payload.Length > MaxFrameBytes) { Close(1009); break; }
                            frag.Write(payload, 0, payload.Length);
                            if (fin)
                            {
                                byte[] full = frag.ToArray();
                                int op = fragOpcode;
                                fragOpcode = 0; frag = null;
                                Deliver(op, full);
                            }
                        }
                    }
                }
                catch { }
                if (!_closeQueued) Abort();
            }

            private void Deliver(int opcode, byte[] payload)
            {
                Action<int, byte[]> h = OnMessage;
                if (h != null) h(opcode, payload);
            }

            /// <summary>Drops the connection now and tells the room.</summary>
            public void Abort()
            {
                if (Interlocked.Exchange(ref _cleanedUp, 1) != 0) return;
                Closed = true;
                try { _stream.Dispose(); } catch { }
                try { _tcp.Close(); } catch { }
                Action c = OnClose;
                OnClose = null;
                if (c != null) { try { c(); } catch { } }
            }
        }

        /// <summary>Wrong-PIN counter with escalating lockouts, as in relay-server/server.js.</summary>
        private sealed class FailureTracker
        {
            private sealed class Entry { public int Fails; public long LastFailAt; public long LockedUntil; }
            private readonly int _free;
            private readonly long _baseMs, _maxMs, _windowMs;
            private readonly Dictionary<string, Entry> _entries = new Dictionary<string, Entry>(StringComparer.Ordinal);

            public FailureTracker(int freeFails, long baseMs, long maxMs, long windowMs)
            {
                _free = Math.Max(1, freeFails); _baseMs = baseMs; _maxMs = maxMs; _windowMs = windowMs;
            }

            public long LockRemaining(string key, long now)
            {
                Entry e;
                if (!_entries.TryGetValue(key, out e)) return 0;
                return e.LockedUntil > now ? e.LockedUntil - now : 0;
            }

            public void RecordFailure(string key, long now)
            {
                Entry e;
                if (!_entries.TryGetValue(key, out e) || (e.LockedUntil <= now && now - e.LastFailAt > _windowMs))
                {
                    e = new Entry { LastFailAt = now };
                    _entries[key] = e;
                }
                e.Fails++;
                e.LastFailAt = now;
                if (e.Fails >= _free)
                {
                    int over = Math.Min(e.Fails - _free, 30);
                    long ms = (long)Math.Min(_baseMs * Math.Pow(2, over), _maxMs);
                    e.LockedUntil = Math.Max(e.LockedUntil, now + ms);
                }
            }

            public void Reset(string key) { _entries.Remove(key); }

            public void Prune(long now)
            {
                var drop = new List<string>();
                foreach (var kv in _entries)
                    if (kv.Value.LockedUntil <= now && now - kv.Value.LastFailAt > _windowMs) drop.Add(kv.Key);
                foreach (string k in drop) _entries.Remove(k);
            }
        }
    }
}
